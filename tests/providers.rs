//! Provider tests against the local fixture server.
mod common;

use sha2::{Digest as _, Sha256};
use updatium::config::{AppSource, GithubReleasesCfg, HtmlLinksCfg, SourceKind};
use updatium::net;
use updatium::provider::github_releases::GithubReleases;
use updatium::provider::html_links::HtmlLinks;
use updatium::provider::{DigestSource, Provider, Release};

fn app(kind: SourceKind, insecure_http: bool) -> AppSource {
    AppSource {
        allow_insecure_http: insecure_http,
        proxy: None,
        kind,
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    }
}

fn sha(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn gh_cfg(base: &str, include_prereleases: bool) -> GithubReleasesCfg {
    GithubReleasesCfg {
        repo: "demo/app".into(),
        tag_regex: None,
        asset_regex: Some(r"\.AppImage$".into()),
        include_prereleases,
        api_base: format!("{base}/gh"),
    }
}

async fn gh_check(base: &str, include_prereleases: bool) -> anyhow::Result<Vec<Release>> {
    let http = net::build_client()?;
    let p = GithubReleases::new(vec![]);
    p.check(
        &app(
            SourceKind::GithubReleases(gh_cfg(base, include_prereleases)),
            false,
        ),
        &http,
    )
    .await
}

#[tokio::test]
async fn github_release_url_accepts_only_http_and_https() {
    use axum::{Router, extract::RawQuery, routing::get};

    let router = Router::new().route(
        "/gh/repos/demo/app/releases",
        get(|RawQuery(query): RawQuery| async move {
            if query
                .as_deref()
                .is_some_and(|q| q.split('&').any(|part| part == "page=1"))
            {
                r#"[
                    {"tag_name":"https", "html_url":"https://github.com/demo/app/releases/tag/v1"},
                    {"tag_name":"http", "html_url":"http://example.com/changelog"},
                    {"tag_name":"missing"},
                    {"tag_name":"invalid", "html_url":"not a url"},
                    {"tag_name":"scheme", "html_url":"javascript:alert(1)"},
                    {"tag_name":"wrong-type", "html_url":42}
                ]"#
            } else {
                "[]"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let releases = gh_check(&base, false).await.unwrap();
    assert_eq!(releases.len(), 6);
    let url = |version: &str| {
        releases
            .iter()
            .find(|r| r.version == version)
            .unwrap()
            .release_url
            .as_ref()
            .map(|u| u.as_str())
    };
    assert_eq!(
        url("https"),
        Some("https://github.com/demo/app/releases/tag/v1")
    );
    assert_eq!(url("http"), Some("http://example.com/changelog"));
    for version in ["missing", "invalid", "scheme", "wrong-type"] {
        assert_eq!(url(version), None, "{version}");
    }
    server.abort();
}

#[test]
fn plugin_release_without_url_remains_compatible() {
    let release: Release = serde_json::from_str(r#"{"version":"1.0"}"#).unwrap();
    assert!(release.release_url.is_none());
    assert!(
        serde_json::to_value(release)
            .unwrap()
            .get("release_url")
            .is_none()
    );
}

#[tokio::test]
async fn github_pagination_filters_and_digests() {
    let (base, _guard) = common::spawn().await;

    let rels = gh_check(&base, false).await.unwrap();
    let mut versions: Vec<&str> = rels.iter().map(|r| r.version.as_str()).collect();
    versions.sort();
    assert_eq!(
        versions,
        vec!["v1.8.0", "v2.1.0"],
        "draft+prerelease filtered"
    );

    // Prerelease included when flagged; draft still excluded.
    let rels_pre = gh_check(&base, true).await.unwrap();
    let mut versions: Vec<&str> = rels_pre.iter().map(|r| r.version.as_str()).collect();
    versions.sort();
    assert_eq!(versions, vec!["v1.8.0", "v2.0.0", "v2.1.0"]);

    // Digest from inline `digest` field.
    let r210 = rels.iter().find(|r| r.version == "v2.1.0").unwrap();
    assert_eq!(r210.assets.len(), 1, "asset_regex keeps only AppImages");
    assert_eq!(
        r210.assets[0].digest_hex(),
        Some(sha(b"fixture-appimage-bytes-2.1.0").as_str())
    );
    assert_eq!(
        r210.published_at.map(|d| d.to_rfc3339()).as_deref(),
        Some("2026-01-03T10:00:00+00:00")
    );

    // Digest from sibling SHA256SUMS asset (no inline digest).
    let r180 = rels.iter().find(|r| r.version == "v1.8.0").unwrap();
    assert_eq!(
        r180.assets[0].digest_hex(),
        Some(sha(b"fixture-appimage-bytes-1.8.0").as_str())
    );
    assert_eq!(
        r210.assets[0].digest_source,
        Some(DigestSource::ProviderApi)
    );
    assert_eq!(r180.assets[0].digest_source, Some(DigestSource::Sidecar));

    // Pagination: page 2 exists and is empty; provider must terminate cleanly
    // (implicit) and page-2-only tags never appear (explicit).
    assert!(!rels.iter().any(|r| r.version.contains("page2")));
}

#[tokio::test]
async fn github_regex_no_match_yields_empty() {
    let (base, _guard) = common::spawn().await;
    let cfg = GithubReleasesCfg {
        tag_regex: Some(r"^does-not-match-anything$".into()),
        ..gh_cfg(&base, false)
    };
    let http = net::build_client().unwrap();
    let p = GithubReleases::new(vec![]);
    let rels = p
        .check(&app(SourceKind::GithubReleases(cfg), false), &http)
        .await
        .unwrap();
    assert!(
        rels.is_empty(),
        "regex-no-match must be empty vec, not error"
    );
}

#[tokio::test]
async fn github_tag_filter_does_not_match_release_display_name() {
    let (base, _guard) = common::spawn().await;
    let cfg = GithubReleasesCfg {
        tag_regex: Some(r"^Demo".into()),
        ..gh_cfg(&base, false)
    };
    let http = net::build_client().unwrap();
    let releases = GithubReleases::new(vec![])
        .check(&app(SourceKind::GithubReleases(cfg), false), &http)
        .await
        .unwrap();
    assert!(releases.is_empty(), "{releases:?}");
}

#[tokio::test]
async fn html_links_scrapes_and_resolves() {
    let (base, _guard) = common::spawn().await;
    let cfg = HtmlLinksCfg {
        url: format!("{base}/site/"),
        link_regex: r#"href="(?P<href>[^"]+\.AppImage)""#.into(),
        version_capture: r"(?P<version>\d+\.\d+(\.\d+)?)".into(),
        base_url: None,
        digest_suffix: Some(".sha256".into()),
    };
    let http = net::build_client().unwrap();
    let p = HtmlLinks;
    // Fixture serves plain http; the app opts in via allow_insecure_http.
    let rels = p
        .check(&app(SourceKind::HtmlLinks(cfg.clone()), true), &http)
        .await
        .unwrap();

    assert_eq!(rels.len(), 4, "four AppImage hrefs found");
    let by_v = |v: &str| rels.iter().find(|r| r.version == v).unwrap();

    // Relative href resolved against page URL.
    let newest = by_v("2024.06.12");
    assert!(
        newest.assets[0]
            .url
            .as_str()
            .starts_with(&format!("{base}/site/files/")),
        "relative href must resolve under /site/: {}",
        newest.assets[0].url
    );
    assert_eq!(
        newest.assets[0].digest_hex(),
        Some(sha(b"foo-site-download-2024.06.12").as_str())
    );

    // Root-absolute href + sidecar digest.
    let prev = by_v("2024.06.11");
    assert_eq!(
        prev.assets[0].digest_hex(),
        Some(sha(b"foo-site-download-2024.06.11").as_str())
    );

    // Poisoned sidecar parses (format-valid) but carries the decoy hash.
    let poisoned = by_v("2025.99.99");
    assert_eq!(
        poisoned.assets[0].digest_hex(),
        Some(sha(b"totally-different-bytes").as_str())
    );
    assert_eq!(
        poisoned.assets[0].digest_source,
        Some(DigestSource::Sidecar)
    );

    // Missing sidecar = no digest, not an error.
    let old = by_v("2024.06.02");
    assert!(old.assets[0].digest.is_none());

    // Non-matching version capture links skipped silently (docs/readme.md absent).
    assert!(!rels.iter().any(|r| r.version.is_empty()));
}

#[tokio::test]
async fn html_links_requires_https_unless_flagged() {
    let (base, _guard) = common::spawn().await;
    let cfg = HtmlLinksCfg {
        url: format!("{base}/site/"),
        link_regex: r#"href="(?P<href>[^"]+)""#.into(),
        version_capture: r"(?P<version>\d+\.\d+)".into(),
        base_url: None,
        digest_suffix: None,
    };
    let http = net::build_client().unwrap();
    let p = HtmlLinks;

    // Fixture serves plain http -> refused without the flag...
    let res = p
        .check(&app(SourceKind::HtmlLinks(cfg.clone()), false), &http)
        .await;
    assert!(res.is_err());
    assert!(format!("{:#}", res.unwrap_err()).contains("allow_insecure_http"));

    // ...allowed with it.
    let rels = p
        .check(&app(SourceKind::HtmlLinks(cfg), true), &http)
        .await
        .unwrap();
    assert!(!rels.is_empty());
}
