//! provider = "docker-registry": Docker Hub + generic OCI registry tag tracking.
//!
//! Two flows:
//! - Hub form (`docker.io/<owner>/<name>` or bare `owner/name`):
//!   `GET {api_base}/v2/repositories/<repo>/tags?page_size=100` following the
//!   JSON `next` URL.
//! - Other registries (ghcr.io, ...): bearer token dance
//!   (`auth.<registry>/token?service=...&scope=repository:<repo>:pull`), then
//!   `GET <registry>/v2/<repo>/tags/list` following Link headers.
//! When `api_base` is overridden, both endpoints live under it (fixture/test mode).

use super::{Provider, Release};
use crate::config::{AppSource, SourceKind};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::Deserialize;

pub struct DockerRegistry;

pub const DEFAULT_API_BASE: &str = "https://registry.hub.docker.com";

/// Split an image reference into (registry host, repository path).
pub fn split_image(image: &str) -> Result<(String, String)> {
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    };
    // Registry hosts may carry a port ("localhost:5000", "reg:8443").
    let ok_host = |s: &str| {
        ok(s)
            || s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:_-".contains(&b))
    };
    let parts: Vec<&str> = image.split('/').collect();
    let hostish = |s: &str| s.contains('.') || s.contains(':') || s == "localhost";
    let (reg, repo) = match parts.as_slice() {
        [owner, name] if !hostish(owner) => ("docker.io", format!("{owner}/{name}")),
        [host, rest @ ..] if hostish(host) && !rest.is_empty() => (*host, rest.join("/")),
        _ => bail!("image must be 'owner/name' or '[registry/]owner/name', got {image:?}"),
    };
    if !ok(&repo) || !ok_host(&reg) {
        bail!("image contains unsafe characters: {image:?}");
    }
    Ok((reg.to_string(), repo))
}

#[derive(Deserialize)]
struct HubTags {
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    results: Vec<HubTag>,
}

#[derive(Deserialize)]
struct HubTag {
    name: String,
}

#[derive(Deserialize)]
struct V2Tags {
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct AuthToken {
    #[serde(default, alias = "access_token")]
    token: String,
}

fn extract_next_link(link_header: &str) -> Option<String> {
    // `<url>; rel="next"` — possibly among several comma-separated links.
    for part in link_header.split(',') {
        let mut seg = part.splitn(2, ';');
        let url = seg.next()?.trim();
        let params = seg.next().unwrap_or("");
        if params.split(';').any(|p| {
            p.trim()
                .trim_matches('"')
                .split('=')
                .map(str::trim)
                .eq(["rel", "next"].into_iter())
        }) || params.contains("rel=\"next\"")
        {
            let inner = url.trim_start_matches('<').trim_end_matches('>');
            return Some(inner.to_string());
        }
    }
    None
}

/// One `key="value"` (or bare `key=value`) parameter of a WWW-Authenticate
/// Bearer challenge; values are URLs/scopes without embedded quotes/commas.
fn bearer_param(header: &str, key: &str) -> Option<String> {
    let rest = header.split_once(&format!("{key}="))?.1;
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        Some(quoted[..end].to_string())
    } else {
        let end = rest.find(',').unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

const MAX_PAGES: usize = 10;

#[async_trait]
impl Provider for DockerRegistry {
    fn id(&self) -> &'static str {
        "docker-registry"
    }

    async fn check(&self, app: &AppSource, http: &reqwest::Client) -> Result<Vec<Release>> {
        let cfg = match &app.kind {
            SourceKind::DockerRegistry(c) => c.clone(),
            _ => bail!("provider mismatch: docker-registry got another app kind"),
        };
        let tag_re = match &cfg.tag_regex {
            Some(r) => Some(regex::Regex::new(r).with_context(|| format!("bad tag_regex {r:?}"))?),
            None => None,
        };

        let (reg, repo) = split_image(&cfg.image)?;
        let hub_form = matches!(
            reg.as_str(),
            "docker.io" | "index.docker.io" | "registry-1.docker.io"
        );

        let mut tags: Vec<String> = Vec::new();
        if hub_form {
            let base = cfg.api_base.trim_end_matches('/');
            let mut url = format!("{base}/v2/repositories/{repo}/tags?page_size=100");
            for _ in 0..MAX_PAGES {
                let resp = http
                    .get(&url)
                    .send()
                    .await
                    .with_context(|| format!("GET {url}"))?;
                let status = resp.status();
                let body = resp.text().await?;
                anyhow::ensure!(status.is_success(), "GET {url} failed: HTTP {status}");
                let page: HubTags =
                    serde_json::from_str(&body).with_context(|| format!("decoding {url}"))?;
                tags.extend(page.results.into_iter().map(|t| t.name));
                match page.next {
                    Some(n) => url = n,
                    None => break,
                }
            }
        } else {
            let fixture_mode = cfg.api_base != DEFAULT_API_BASE;
            let reg_base = if fixture_mode {
                cfg.api_base.trim_end_matches('/').to_string()
            } else {
                format!("https://{reg}")
            };
            // Token endpoint: fixtures serve /v2/auth. Real registries differ
            // (Docker Hub: auth.docker.io/token; GHCR: ghcr.io/token, not
            // auth.ghcr.io/token), so discover the realm from the registry's
            // own WWW-Authenticate challenge and fall back to the legacy
            // auth.<registry> guess only when no challenge is returned.
            let auth_url = if fixture_mode {
                format!("{reg_base}/v2/auth?service={reg}&scope=repository:{repo}:pull")
            } else {
                let mut auth_url =
                    format!("https://auth.{reg}/token?service={reg}&scope=repository:{repo}:pull");
                let probe = format!("{reg_base}/v2/{repo}/tags/list");
                if let Ok(resp) = http.get(&probe).send().await {
                    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                        if let Some(challenge) = resp
                            .headers()
                            .get(reqwest::header::WWW_AUTHENTICATE)
                            .and_then(|v| v.to_str().ok())
                        {
                            if let Some(realm) = bearer_param(challenge, "realm") {
                                let service = bearer_param(challenge, "service")
                                    .unwrap_or_else(|| reg.clone());
                                let scope = bearer_param(challenge, "scope")
                                    .unwrap_or_else(|| format!("repository:{repo}:pull"));
                                auth_url = format!("{realm}?service={service}&scope={scope}");
                            }
                        }
                    }
                }
                auth_url
            };
            let authed = http
                .get(auth_url)
                .send()
                .await
                .context("registry token request");
            let tok: AuthToken = match authed {
                Ok(r) if r.status().is_success() => r.json().await.unwrap_or(AuthToken {
                    token: String::new(),
                }),
                _ => AuthToken {
                    token: String::new(),
                },
            };

            let mut url = format!("{reg_base}/v2/{repo}/tags/list");
            for _ in 0..MAX_PAGES {
                let mut req = http.get(&url);
                if !tok.token.is_empty() {
                    req = req.header("Authorization", format!("Bearer {}", tok.token));
                }
                let resp = req.send().await.with_context(|| format!("GET {url}"))?;
                let status = resp.status();
                let link = resp
                    .headers()
                    .get(reqwest::header::LINK)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = resp.text().await?;
                anyhow::ensure!(status.is_success(), "GET {url} failed: HTTP {status}");
                let page: V2Tags =
                    serde_json::from_str(&body).with_context(|| format!("decoding {url}"))?;
                tags.extend(page.tags);
                match link.as_deref().and_then(extract_next_link) {
                    // Registries may return a relative next link (GHCR does);
                    // resolve it against the current page URL.
                    Some(next) => {
                        url = match url::Url::parse(&url)
                            .ok()
                            .and_then(|base| base.join(&next).ok())
                        {
                            Some(joined) => joined.to_string(),
                            None => next,
                        };
                    }
                    None => break,
                }
            }
        }

        Ok(tags
            .into_iter()
            .filter(|t| match &tag_re {
                Some(re) => re.is_match(t),
                None => true,
            })
            .map(|version| Release {
                version,
                published_at: None,
                release_url: None,
                assets: vec![],
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_splitting() {
        assert_eq!(
            split_image("nginx").is_err(),
            true,
            "bare name without owner rejected"
        );
        assert_eq!(
            split_image("library/nginx").unwrap(),
            ("docker.io".into(), "library/nginx".into())
        );
        assert_eq!(
            split_image("ghcr.io/open-webui/open-webui").unwrap(),
            ("ghcr.io".into(), "open-webui/open-webui".into())
        );
        assert_eq!(
            split_image("localhost:5000/my/app").unwrap(),
            ("localhost:5000".into(), "my/app".into())
        );
        assert!(split_image("evil/$(x)").is_err());
    }

    #[test]
    fn link_parsing() {
        assert_eq!(
            extract_next_link(r#"<http://x/v2/a/tags/list?last=b>; rel="next""#),
            Some("http://x/v2/a/tags/list?last=b".to_string())
        );
        assert_eq!(
            extract_next_link(r#"<http://x/prev>; rel="previous", <http://x/next>; rel="next""#),
            Some("http://x/next".to_string())
        );
        assert_eq!(extract_next_link(r#"<http://x>; rel="last""#), None);
    }

    #[test]
    fn bearer_challenge_parsing() {
        let h = r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:ever-jobs/ever-jobs:pull""#;
        assert_eq!(
            bearer_param(h, "realm").as_deref(),
            Some("https://ghcr.io/token")
        );
        assert_eq!(bearer_param(h, "service").as_deref(), Some("ghcr.io"));
        assert_eq!(
            bearer_param(h, "scope").as_deref(),
            Some("repository:ever-jobs/ever-jobs:pull")
        );
        assert_eq!(bearer_param(h, "missing"), None);
        assert_eq!(
            bearer_param(
                "Bearer realm=https://auth.docker.io/token,service=registry.docker.io",
                "realm"
            )
            .as_deref(),
            Some("https://auth.docker.io/token")
        );
    }
}
