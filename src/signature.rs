//! Detached-signature fetch and staging for artifact updates.
//!
//! Discovery (which URL, if any) is provider work recorded on
//! `provider::Asset`; this module only fetches the single resolved URL
//! during an actual update and stages the bytes privately for the
//! verifier. Nothing is cached: every fetch builds a fresh client and a
//! fresh temporary file, and no verdict is persisted here.

use crate::net;
use crate::provider::SignatureSource;
use anyhow::{Context, Result, bail};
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

/// Fetch the single resolved signature URL under the app proxy with a
/// whole-request deadline, HTTPS enforced on the initial URL and every
/// redirect (plain HTTP only with the app opt-in), and a 1 MiB body cap.
pub async fn fetch_signature(
    url: &url::Url,
    source: SignatureSource,
    proxy: Option<&str>,
    allow_insecure_http: bool,
    timeout: Duration,
) -> Result<SignatureFetch> {
    net::ensure_scheme(url, allow_insecure_http)?;
    let client = net::build_client_with_redirect_policy(
        proxy,
        signature_redirect_policy(allow_insecure_http),
    )?;
    let fetched = tokio::time::timeout(timeout, fetch_body(&client, url, source))
        .await
        .map_err(|_| anyhow::anyhow!("signature fetch timed out after {timeout:?}"))?;
    let Some(bytes) = fetched? else {
        return Ok(SignatureFetch::Missing);
    };
    let mut file = tempfile::NamedTempFile::new().context("creating signature staging file")?;
    file.write_all(&bytes)
        .context("writing signature staging file")?;
    file.flush().context("writing signature staging file")?;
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
) -> Result<Option<Vec<u8>>> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .context("signature fetch failed")?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND && source == SignatureSource::HtmlSuffix {
        return Ok(None);
    }
    if !status.is_success() {
        bail!("signature fetch failed: HTTP {status}");
    }
    Ok(Some(
        net::read_bytes_bounded(response, MAX_SIGNATURE_BYTES)
            .await
            .context("reading signature body")?,
    ))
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
