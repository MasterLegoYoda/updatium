//! Detached-signature fetch and staging for artifact updates.
//!
//! Discovery (which URL, if any) is provider work recorded on
//! `provider::Asset`; this module only fetches the single resolved URL
//! during an actual update and stages the bytes privately for the
//! verifier. Nothing is cached: every fetch builds a fresh client and a
//! fresh temporary file, and no verdict is persisted here.

use crate::net;
use crate::provider::SignatureSource;
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

/// Largest signature body fetched from any provider.
pub const MAX_SIGNATURE_BYTES: usize = 1024 * 1024;

/// Signature bytes staged in a private temporary file. The file has a
/// random local name independent of provider metadata and is deleted when
/// this value drops, on success or failure alike.
#[derive(Debug)]
pub struct StagedSignature {
    file: tempfile::NamedTempFile,
    pub size: u64,
    pub sha256: String,
    pub source: SignatureSource,
}

impl StagedSignature {
    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

/// Outcome of fetching one resolved signature URL.
#[derive(Debug)]
pub enum SignatureFetch {
    /// The HTML suffix probe answered 404: the signature is absent. (A 404
    /// from a GitHub sibling or plugin URL advertised in metadata is an
    /// error, not absence.)
    Missing,
    Staged(StagedSignature),
}

/// Why a signature fetch failed, in shapes safe to record: the HTTP status
/// is numeric and every other cause is a fixed reason. It never carries
/// URLs, response bodies, or redirect targets, so the engine can map it
/// straight into history details and user-facing reports.
#[derive(Debug)]
pub enum SignatureFetchError {
    Http(u16),
    Oversize(usize),
    Timeout(Duration),
    /// Plain-HTTP refusal, a non-HTTP(S) scheme, or the redirect limit.
    SchemeRejected,
    Transport,
    Stage,
}

impl SignatureFetchError {
    /// Fixed reason code for history details.
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Http(_) => "http_status",
            Self::Oversize(_) => "oversize",
            Self::Timeout(_) => "timeout",
            Self::SchemeRejected => "policy",
            Self::Transport => "transport",
            Self::Stage => "stage_failed",
        }
    }

    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::Http(status) => Some(*status),
            _ => None,
        }
    }
}

impl std::fmt::Display for SignatureFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(status) => write!(f, "signature fetch failed: HTTP {status}"),
            Self::Oversize(limit) => write!(f, "signature body exceeds {limit} bytes"),
            Self::Timeout(timeout) => write!(f, "signature fetch timed out after {timeout:?}"),
            Self::SchemeRejected => write!(
                f,
                "signature fetch refused by URL policy (non-HTTPS URL or redirect limit)"
            ),
            Self::Transport => write!(f, "signature fetch failed"),
            Self::Stage => write!(f, "could not stage signature file"),
        }
    }
}

impl std::error::Error for SignatureFetchError {}

/// Fetch the single resolved signature URL under the app proxy with a
/// whole-request deadline, HTTPS enforced on the initial URL and every
/// redirect (plain HTTP only with the app opt-in), and a 1 MiB body cap.
pub async fn fetch_signature(
    url: &url::Url,
    source: SignatureSource,
    proxy: Option<&str>,
    allow_insecure_http: bool,
    timeout: Duration,
) -> Result<SignatureFetch, SignatureFetchError> {
    net::ensure_scheme(url, allow_insecure_http)
        .map_err(|_| SignatureFetchError::SchemeRejected)?;
    let client = net::build_client_with_redirect_policy(
        proxy,
        signature_redirect_policy(allow_insecure_http),
    )
    .map_err(|_| SignatureFetchError::Transport)?;
    let fetched = tokio::time::timeout(timeout, fetch_body(&client, url, source))
        .await
        .map_err(|_| SignatureFetchError::Timeout(timeout))?;
    let Some(bytes) = fetched? else {
        return Ok(SignatureFetch::Missing);
    };
    let mut file = tempfile::NamedTempFile::new().map_err(|_| SignatureFetchError::Stage)?;
    file.write_all(&bytes)
        .map_err(|_| SignatureFetchError::Stage)?;
    file.flush().map_err(|_| SignatureFetchError::Stage)?;
    Ok(SignatureFetch::Staged(StagedSignature {
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(&bytes)),
        file,
        source,
    }))
}

async fn fetch_body(
    client: &reqwest::Client,
    url: &url::Url,
    source: SignatureSource,
) -> Result<Option<Vec<u8>>, SignatureFetchError> {
    let response = client.get(url.clone()).send().await.map_err(|e| {
        // Our redirect policy reports its own refusals through the reqwest
        // error chain; keep the classification here so callers only ever
        // see the fixed reasons above.
        let text = err_chain_text(&e);
        if text.contains("refusing signature redirect") || text.contains("exceeded 10 redirects") {
            SignatureFetchError::SchemeRejected
        } else {
            SignatureFetchError::Transport
        }
    })?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND && source == SignatureSource::HtmlSuffix {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(SignatureFetchError::Http(status.as_u16()));
    }
    net::read_bytes_bounded(response, MAX_SIGNATURE_BYTES)
        .await
        .map(Some)
        .map_err(|e| {
            if e.to_string().contains("exceeds") {
                SignatureFetchError::Oversize(MAX_SIGNATURE_BYTES)
            } else {
                SignatureFetchError::Transport
            }
        })
}

fn err_chain_text(err: &(dyn std::error::Error + 'static)) -> String {
    let mut text = err.to_string();
    let mut current = err.source();
    while let Some(source) = current {
        text.push(' ');
        text.push_str(&source.to_string());
        current = source.source();
    }
    text
}

fn signature_redirect_policy(allow_insecure_http: bool) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "signature fetch exceeded 10 redirects",
            ));
        }
        let scheme = attempt.url().scheme().to_owned();
        match scheme.as_str() {
            "https" => attempt.follow(),
            "http" if allow_insecure_http => attempt.follow(),
            _ => attempt.error(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("refusing signature redirect to non-HTTPS URL ({scheme}:)"),
            )),
        }
    })
}
