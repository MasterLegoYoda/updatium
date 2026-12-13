//! provider = "github-releases": GitHub (or GHES) release assets.

use super::{
    Asset, DigestSource, Provider, Release, SignatureSource, checksum_sibling_names,
    is_signature_sidecar_of_any, signature_sibling_names,
};
use crate::config::{AppSource, SourceKind};
use crate::hash::{Digest, MAX_CHECKSUM_BYTES, resolve_checksum};
use crate::net;
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chrono::DateTime;
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub struct GithubReleases {
    token_cmd: Vec<String>,
    token: OnceCell<Option<String>>,
}

const MAX_PAGES: usize = 5;

#[derive(Deserialize)]
struct GhRelease {
    #[serde(default)]
    tag_name: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<DateTime<chrono::Utc>>,
    #[serde(default)]
    html_url: Option<serde_json::Value>,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: Option<u64>,
    /// Newer GitHub API field: "<algorithm>:<hex>" (sha256 or sha512).
    #[serde(default)]
    digest: Option<String>,
}

impl GithubReleases {
    pub fn new(token_cmd: Vec<String>) -> Self {
        GithubReleases {
            token_cmd,
            token: OnceCell::new(),
        }
    }

    /// Resolve a PAT once per process: `token_cmd` argv first line, else
    /// GITHUB_TOKEN env. Never logged, never persisted.
    async fn bearer(&self) -> Option<String> {
        self.token
            .get_or_init(|| resolve_token(&self.token_cmd))
            .await
            .clone()
    }
}

/// Resolve a GitHub token once: `token_cmd` stdout first line, else
/// `GITHUB_TOKEN`. Token lookup failures are non-fatal. Shared with
/// `self-update` so both paths use the same credential policy.
pub(crate) async fn resolve_token(token_cmd: &[String]) -> Option<String> {
    if !token_cmd.is_empty() {
        match crate::exec::run(token_cmd, None, std::time::Duration::from_secs(30), true).await {
            Ok(out) if out.status => {
                let line = out.stdout_tail.lines().next().unwrap_or("").trim();
                if !line.is_empty() {
                    return Some(line.to_string());
                }
            }
            _ => {} // fall through to env; never fail over token lookup
        }
    }
    std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|token| !token.is_empty())
}

pub(crate) fn validate_repo(repo: &str) -> Result<(&str, &str)> {
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 2
        || parts.iter().any(|p| {
            p.is_empty()
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        bail!("repo must be 'owner/name' with safe characters, got {repo:?}");
    }
    Ok((parts[0], parts[1]))
}

#[async_trait]
impl Provider for GithubReleases {
    fn id(&self) -> &'static str {
        "github-releases"
    }

    async fn check(&self, app: &AppSource, http: &reqwest::Client) -> Result<Vec<Release>> {
        let cfg = match &app.kind {
            SourceKind::GithubReleases(c) => c.clone(),
            _ => bail!("provider mismatch: github-releases got another app kind"),
        };
        let (owner, repo) = validate_repo(&cfg.repo)?;

        let tag_re = match &cfg.tag_regex {
            Some(r) => Some(regex::Regex::new(r).with_context(|| format!("bad tag_regex {r:?}"))?),
            None => None,
        };
        let asset_re = match &cfg.asset_regex {
            Some(r) => {
                Some(regex::Regex::new(r).with_context(|| format!("bad asset_regex {r:?}"))?)
            }
            None => None,
        };

        let api = cfg.api_base.trim_end_matches('/');
        let auth = self.bearer().await;
        let mut out = Vec::new();

        for page in 1..=MAX_PAGES {
            let url = format!("{api}/repos/{owner}/{repo}/releases?per_page=100&page={page}");
            let mut req = http
                .get(&url)
                .header("Accept", "application/vnd.github+json");
            if let Some(tok) = &auth {
                req = req.header("Authorization", format!("Bearer {tok}"));
            }
            let resp = req.send().await.with_context(|| format!("GET {url}"))?;
            let status = resp.status();
            let body = resp.text().await.context("reading releases body")?;
            if !status.is_success() {
                bail!("GET {url} failed: HTTP {status}: {}", truncate(&body, 300));
            }
            let releases: Vec<GhRelease> = serde_json::from_str(&body)
                .with_context(|| format!("decoding releases JSON from {url}"))?;

            let empty = releases.is_empty();
            for r in releases {
                if r.draft {
                    continue;
                }
                if r.prerelease && !cfg.include_prereleases {
                    continue;
                }
                let tag = r.tag_name.clone().unwrap_or_default();
                if tag.is_empty() {
                    continue;
                }
                if let Some(re) = &tag_re {
                    if !re.is_match(&tag) {
                        continue;
                    }
                }
                let signature_enabled = app.signature_policy != crate::config::SignaturePolicy::Off;
                let signature_pin = app.signature_suffix.as_deref();
                let all_names: Vec<&str> = r.assets.iter().map(|a| a.name.as_str()).collect();
                let mut assets = Vec::new();
                for a in &r.assets {
                    if let Some(re) = &asset_re {
                        if !re.is_match(&a.name) {
                            continue;
                        }
                    }
                    if signature_enabled
                        && is_signature_sidecar_of_any(&a.name, &all_names, signature_pin)
                    {
                        continue;
                    }
                    let url = url::Url::parse(&a.browser_download_url)
                        .with_context(|| format!("bad asset URL {:?}", a.browser_download_url))?;
                    // Digest: inline field first, then a checksum sibling.
                    let (digest, digest_source) = match &a.digest {
                        Some(raw) => (
                            Some(
                                Digest::parse(raw)
                                    .with_context(|| {
                                        format!(
                                            "release asset {:?} has an invalid digest {raw:?}",
                                            a.name
                                        )
                                    })?
                                    .to_string(),
                            ),
                            Some(DigestSource::ProviderApi),
                        ),
                        None => match resolve_sums_digest(http, &r.assets, &a.name)
                            .await
                            .with_context(|| {
                                format!("looking up a checksum for release asset {:?}", a.name)
                            })? {
                            Some(digest) => (Some(digest.to_string()), Some(DigestSource::Sidecar)),
                            None => (None, None),
                        },
                    };
                    let (signature_url, signature_source, signature_ambiguous) =
                        signature_fields(&r.assets, &a.name, signature_pin)?;
                    assets.push(Asset {
                        name: a.name.clone(),
                        url,
                        size: a.size,
                        digest,
                        digest_source,
                        signature_url,
                        signature_source,
                        signature_ambiguous,
                    });
                }
                out.push(Release {
                    version: tag,
                    published_at: r.published_at,
                    release_url: r
                        .html_url
                        .as_ref()
                        .and_then(|value| value.as_str())
                        .and_then(|raw| url::Url::parse(raw).ok())
                        .filter(|url| matches!(url.scheme(), "http" | "https")),
                    assets,
                });
            }
            if empty {
                break;
            }
        }
        Ok(out)
    }
}

/// Resolve detached-signature candidates for one asset from the release's
/// full asset list (before `asset_regex` filtering): exactly one match
/// resolves its URL, multiple matches are recorded by name and never tried.
fn signature_fields(
    siblings: &[GhAsset],
    asset_name: &str,
    pin: Option<&str>,
) -> Result<(Option<url::Url>, Option<SignatureSource>, Vec<String>)> {
    let wanted = signature_sibling_names(asset_name, pin);
    let matches: Vec<&GhAsset> = siblings
        .iter()
        .filter(|sibling| {
            wanted
                .iter()
                .any(|name| sibling.name.eq_ignore_ascii_case(name))
        })
        .collect();
    match matches.as_slice() {
        [] => Ok((None, None, Vec::new())),
        [only] => Ok((
            Some(
                url::Url::parse(&only.browser_download_url).with_context(|| {
                    format!("bad signature sibling URL {:?}", only.browser_download_url)
                })?,
            ),
            Some(SignatureSource::GithubSibling),
            Vec::new(),
        )),
        many => Ok((
            None,
            Some(SignatureSource::GithubSibling),
            many.iter().map(|sibling| sibling.name.clone()).collect(),
        )),
    }
}

/// Look for a checksum sibling among the release's other assets and extract
/// this asset's digest. Names are matched case-insensitively and reads are
/// bounded. Network errors and non-success responses degrade to "no digest";
/// malformed checksum content is an error.
async fn resolve_sums_digest(
    http: &reqwest::Client,
    siblings: &[GhAsset],
    asset_name: &str,
) -> Result<Option<Digest>> {
    for wanted in checksum_sibling_names(asset_name) {
        let Some(sibling) = siblings
            .iter()
            .find(|asset| asset.name.eq_ignore_ascii_case(&wanted))
        else {
            continue;
        };
        let response = match http.get(&sibling.browser_download_url).send().await {
            Ok(response) if response.status().is_success() => response,
            _ => continue,
        };
        let text = net::read_text_bounded(response, MAX_CHECKSUM_BYTES)
            .await
            .with_context(|| format!("reading checksum sidecar {:?}", sibling.name))?;
        if let Some(digest) = resolve_checksum(&text, &sibling.name, asset_name)
            .with_context(|| format!("parsing checksum sidecar {:?}", sibling.name))?
        {
            return Ok(Some(digest));
        }
    }
    Ok(None)
}

fn truncate(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

// Keep Arc import used even as signatures evolve.
#[allow(unused)]
fn _assert_send_sync(_: Arc<dyn Provider>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn gh(name: &str) -> GhAsset {
        GhAsset {
            name: name.into(),
            browser_download_url: format!("https://example.com/dl/{name}"),
            size: None,
            digest: None,
        }
    }

    #[test]
    fn signature_fields_resolve_unique_match_case_insensitively() {
        let siblings = vec![gh("App-1.AppImage"), gh("app-1.appimage.MINISIG")];
        let (url, source, ambiguous) = signature_fields(&siblings, "App-1.AppImage", None).unwrap();
        assert_eq!(
            url.as_ref().map(|u| u.path()),
            Some("/dl/app-1.appimage.MINISIG")
        );
        assert_eq!(source, Some(SignatureSource::GithubSibling));
        assert!(ambiguous.is_empty());
    }

    #[test]
    fn signature_fields_record_multiple_matches_without_resolving() {
        let siblings = vec![gh("app"), gh("app.minisig"), gh("app.asc")];
        let (url, source, ambiguous) = signature_fields(&siblings, "app", None).unwrap();
        assert!(url.is_none());
        assert_eq!(source, Some(SignatureSource::GithubSibling));
        assert_eq!(ambiguous, vec!["app.minisig", "app.asc"]);
    }

    #[test]
    fn signature_fields_pin_selects_exactly_one_suffix() {
        let siblings = vec![gh("app"), gh("app.minisig"), gh("app.asc")];
        let (url, _, ambiguous) = signature_fields(&siblings, "app", Some(".asc")).unwrap();
        assert_eq!(url.unwrap().path(), "/dl/app.asc");
        assert!(ambiguous.is_empty());
    }

    #[test]
    fn signature_fields_no_match_is_missing() {
        let siblings = vec![gh("app"), gh("other.minisig")];
        let (url, source, ambiguous) = signature_fields(&siblings, "app", None).unwrap();
        assert!(url.is_none() && source.is_none() && ambiguous.is_empty());
    }
}
