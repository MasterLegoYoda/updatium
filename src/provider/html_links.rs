//! provider = "html-links": scrape AppImage (or any file) links from a vendor page.
//! Every matching link is returned as an asset for its captured version; the
//! app-level `asset_selector` (or the historical largest-URL fallback) decides
//! which one is installed.

use super::{Asset, DigestSource, Provider, Release, SignatureSource, is_signature_sidecar_of_any};
use crate::config::{AppSource, SignaturePolicy, SourceKind};
use crate::hash::{Digest, MAX_CHECKSUM_BYTES, resolve_checksum};
use crate::net;
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use std::collections::HashMap;
use std::time::Duration;

pub struct HtmlLinks;

#[async_trait]
impl Provider for HtmlLinks {
    fn id(&self) -> &'static str {
        "html-links"
    }

    async fn check(&self, app: &AppSource, http: &reqwest::Client) -> Result<Vec<Release>> {
        let cfg = match &app.kind {
            SourceKind::HtmlLinks(c) => c.clone(),
            _ => bail!("provider mismatch: html-links got another app kind"),
        };

        let page = url::Url::parse(&cfg.url).context("bad url in config")?;
        match page.scheme() {
            "https" => {}
            "http" if app.allow_insecure_http => {}
            other => bail!(
                "refusing non-HTTPS url ({other}:) — set allow_insecure_http = true on the app"
            ),
        }

        let link_re = regex::Regex::new(&cfg.link_regex).context("bad link_regex")?;
        if !link_re.capture_names().any(|n| n == Some("href")) {
            bail!("link_regex must define named group 'href'");
        }
        let ver_re = regex::Regex::new(&cfg.version_capture).context("bad version_capture")?;
        if !ver_re.capture_names().any(|n| n == Some("version")) {
            bail!("version_capture must define named group 'version'");
        }

        let base: url::Url = match &cfg.base_url {
            Some(b) => url::Url::parse(b).context("bad base_url")?,
            None => page.clone(),
        };

        let fut = http.get(page.clone()).send();
        let resp = tokio::time::timeout(Duration::from_secs(60), fut)
            .await
            .map_err(|_| anyhow::anyhow!("fetching {} timed out", cfg.url))?
            .with_context(|| format!("GET {}", cfg.url))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("GET {} failed: HTTP {status}", cfg.url);
        }
        let text = resp.text().await.context("reading page body")?;

        // Keep every matching link so the app-level asset_selector can choose
        // by filename or URL. Without a selector, the engine keeps the
        // historical lexicographically-largest URL for compatibility.
        let mut by_version: HashMap<String, Vec<Asset>> = HashMap::new();
        for caps in link_re.captures_iter(&text) {
            let Some(href) = caps.name("href") else {
                continue;
            };
            let href = href.as_str();
            let absolute = base
                .join(href)
                .with_context(|| format!("resolving href {href:?}"))?;
            let Some(vcaps) = ver_re.captures(href) else {
                continue;
            };
            let Some(vm) = vcaps.name("version") else {
                continue;
            };
            let version = vm.as_str().to_string();
            let assets = by_version.entry(version).or_default();
            if assets.iter().any(|asset| asset.url == absolute) {
                continue;
            }
            let name = absolute
                .path_segments()
                .and_then(|s| s.rev().next())
                .unwrap_or_default()
                .to_string();
            let digest = match &cfg.digest_suffix {
                Some(suffix) => probe_digest(http, &absolute, suffix, &name)
                    .await
                    .with_context(|| format!("probing a checksum for {name:?}"))?
                    .map(|digest| digest.to_string()),
                None => None,
            };
            let (signature_url, signature_source) = match app.signature_suffix.as_deref() {
                Some(suffix) => (
                    Some(signature_url_for(&absolute, suffix)),
                    Some(SignatureSource::HtmlSuffix),
                ),
                None => (None, None),
            };
            assets.push(Asset {
                name,
                url: absolute,
                size: None,
                digest_source: digest.as_ref().map(|_| DigestSource::Sidecar),
                digest,
                signature_url,
                signature_source,
                signature_ambiguous: Vec::new(),
            });
        }

        if app.signature_policy != SignaturePolicy::Off {
            let pin = app.signature_suffix.as_deref();
            for assets in by_version.values_mut() {
                let names: Vec<String> = assets.iter().map(|asset| asset.name.clone()).collect();
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                assets.retain(|asset| !is_signature_sidecar_of_any(&asset.name, &refs, pin));
            }
        }

        let mut out = Vec::new();
        for (version, assets) in by_version {
            out.push(Release {
                version,
                published_at: None,
                release_url: None,
                assets,
            });
        }
        Ok(out)
    }
}

/// The detached-signature candidate URL for an HTML asset: the configured
/// suffix appended to the URL path, preserving the query and clearing any
/// fragment. Existence is only probed by fetching during an actual update.
fn signature_url_for(asset_url: &url::Url, suffix: &str) -> url::Url {
    let mut candidate = asset_url.clone();
    candidate.set_path(&format!("{}{}", candidate.path(), suffix));
    candidate.set_fragment(None);
    candidate
}

/// Try `<asset-url><suffix>`; a missing file (404 / fetch error) is simply no
/// digest. Existing but malformed checksum content is an error, and the read
/// is bounded.
async fn probe_digest(
    http: &reqwest::Client,
    asset_url: &url::Url,
    suffix: &str,
    asset_name: &str,
) -> Result<Option<Digest>> {
    let mut candidate = asset_url.clone();
    candidate.set_path(&format!("{}{}", candidate.path(), suffix));
    let response = match http.get(candidate.clone()).send().await {
        Ok(response) if response.status().is_success() => response,
        _ => return Ok(None),
    };
    let text = net::read_text_bounded(response, MAX_CHECKSUM_BYTES)
        .await
        .with_context(|| format!("reading checksum sidecar {candidate}"))?;
    let sidecar_name = candidate
        .path_segments()
        .and_then(|segments| segments.rev().next())
        .unwrap_or_default()
        .to_string();
    resolve_checksum(&text, &sidecar_name, asset_name)
        .with_context(|| format!("parsing checksum sidecar {candidate}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_url_appends_suffix_to_path_keeping_query_dropping_fragment() {
        let asset = url::Url::parse("https://example.com/dl/app.AppImage?token=1#frag").unwrap();
        let candidate = signature_url_for(&asset, ".minisig");
        assert_eq!(candidate.path(), "/dl/app.AppImage.minisig");
        assert_eq!(candidate.query(), Some("token=1"));
        assert_eq!(candidate.fragment(), None);
    }
}
