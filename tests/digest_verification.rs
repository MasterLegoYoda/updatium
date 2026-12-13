//! Checksum metadata and verification: sha512 sidecars, declared sizes,
//! checksum sibling discovery, and bounded sidecar reads.

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use sha2::{Digest as _, Sha256, Sha512};
use std::collections::HashMap;
use updatium::config::{AppSource, GithubReleasesCfg, SourceKind};
use updatium::engine::{Engine, UpdateOpts};
use updatium::net;
use updatium::provider::github_releases::GithubReleases;
use updatium::provider::{Provider, Release, SignatureResolution, SignatureSource};

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sha512(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn write_app(home: &std::path::Path, id: &str, body: &str) {
    let dir = home.join("config/apps.d");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{id}.toml")), body).unwrap();
}

fn github_cfg(base: &str) -> GithubReleasesCfg {
    GithubReleasesCfg {
        repo: "demo/app".into(),
        tag_regex: None,
        asset_regex: Some(r"\.AppImage$".into()),
        include_prereleases: false,
        api_base: format!("{base}/gh"),
    }
}

async fn spawn(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, server)
}

#[tokio::test]
async fn sha512_bare_sidecars_verify_and_reject() {
    let router = Router::new()
        .route(
            "/{id}/",
            get(|| async { r#"<a href="app-1.0.0.AppImage">download</a>"# }),
        )
        .route(
            "/{id}/app-1.0.0.AppImage.sha512",
            get(|Path(id): Path<String>| async move {
                if id == "bad" {
                    "f".repeat(128)
                } else {
                    sha512(format!("payload-{id}").as_bytes())
                }
            }),
        )
        .route(
            "/{id}/app-1.0.0.AppImage",
            get(|Path(id): Path<String>| async move { format!("payload-{id}") }),
        );
    let (base, server) = spawn(router).await;
    let home = tempfile::tempdir().unwrap();
    for id in ["ok", "bad"] {
        write_app(
            home.path(),
            id,
            &format!(
                r#"
id = "{id}"
provider = "html-links"
url = "{base}/{id}/"
link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
digest_suffix = ".sha512"
digest_policy = "required"
allow_insecure_http = true

[install]
type = "appimage"
target = "{}"
"#,
                home.path().display()
            ),
        );
    }
    let engine = Engine::new(Some(home.path())).unwrap();

    let ok = engine.update("ok", &UpdateOpts::default()).await.unwrap();
    assert!(ok.installed && ok.failed.is_none(), "{ok:?}");
    assert!(
        ok.actions
            .iter()
            .any(|action| action == "digest verified app-1.0.0.AppImage"),
        "{:?}",
        ok.actions
    );
    assert!(
        ok.actions
            .iter()
            .any(|action| action == "published copy verified for app-1.0.0.AppImage"),
        "{:?}",
        ok.actions
    );
    let events = engine.history(Some("ok"), 100).unwrap();
    let verified = events
        .iter()
        .find(|event| event.kind == "verify_ok")
        .and_then(|event| event.detail.as_deref())
        .unwrap();
    let verified: serde_json::Value = serde_json::from_str(verified).unwrap();
    let expected = format!("sha512:{}", sha512(b"payload-ok"));
    assert_eq!(verified["algorithm"], "sha512");
    assert_eq!(verified["expected"], expected);
    assert_eq!(verified["actual"], expected);
    assert_eq!(verified["size"], 10);
    assert_eq!(verified["digest_source"], "sidecar");
    assert_eq!(verified["asset"], "app-1.0.0.AppImage");

    let bad = engine.update("bad", &UpdateOpts::default()).await.unwrap();
    let failure = bad.failed.as_deref().unwrap();
    assert!(failure.contains("digest mismatch"), "{failure}");
    let events = engine.history(Some("bad"), 100).unwrap();
    let detail = events
        .iter()
        .find(|event| event.kind == "verify_failed")
        .and_then(|event| event.detail.as_deref())
        .unwrap();
    let detail: serde_json::Value = serde_json::from_str(detail).unwrap();
    assert_eq!(detail["expected"], format!("sha512:{}", "f".repeat(128)));
    assert_eq!(
        detail["actual"],
        format!("sha512:{}", sha512(b"payload-bad"))
    );
    assert!(engine.installed_version("bad").await.unwrap().is_none());
    server.abort();
}

#[tokio::test]
async fn declared_asset_size_mismatch_is_reported_distinctly() {
    const BODY: &[u8] = b"0123456789";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route(
            "/gh/repos/demo/app/releases",
            get(
                |State(base): State<String>, Query(query): Query<HashMap<String, String>>| async move {
                    if query.get("page").map(String::as_str).unwrap_or("1") != "1" {
                        return Json(serde_json::json!([]));
                    }
                    Json(serde_json::json!([{
                        "tag_name": "v1.0.0",
                        "assets": [{
                            "name": "app-1.0.0.AppImage",
                            "browser_download_url": format!("{base}/dl/app-1.0.0.AppImage"),
                            "size": BODY.len() - 1,
                            "digest": format!("sha256:{}", sha256(BODY)),
                        }]
                    }]))
                },
            ),
        )
        .route("/dl/app-1.0.0.AppImage", get(|| async { BODY }))
        .with_state(base.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let home = tempfile::tempdir().unwrap();
    write_app(
        home.path(),
        "demo",
        &format!(
            r#"
id = "demo"
provider = "github-releases"
repo = "demo/app"
api_base = "{base}/gh"
digest_policy = "required"
allow_insecure_http = true

[install]
type = "appimage"
target = "{}"
"#,
            home.path().display()
        ),
    );
    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = report.failed.as_deref().unwrap();
    assert!(failure.contains("size mismatch"), "{failure}");
    assert!(!failure.contains("digest mismatch"), "{failure}");
    assert!(!report.installed);
    assert!(engine.installed_version("demo").await.unwrap().is_none());

    let events = engine.history(Some("demo"), 100).unwrap();
    let detail = events
        .iter()
        .find(|event| event.kind == "verify_failed")
        .and_then(|event| event.detail.as_deref())
        .unwrap();
    let detail: serde_json::Value = serde_json::from_str(detail).unwrap();
    assert_eq!(detail["kind"], "size_mismatch");
    assert_eq!(detail["expected"], BODY.len() - 1);
    assert_eq!(detail["actual"], BODY.len());
    assert!(
        !events.iter().any(|event| event.kind == "verify_ok"),
        "{events:?}"
    );
    server.abort();
}

#[tokio::test]
async fn github_rejects_malformed_inline_digests_with_asset_context() {
    let router = Router::new().route(
        "/gh/repos/demo/app/releases",
        get(|| async {
            Json(serde_json::json!([{
                "tag_name": "v1.0.0",
                "assets": [{
                    "name": "app-1.0.0.AppImage",
                    "browser_download_url": "https://example.invalid/app-1.0.0.AppImage",
                    "digest": format!("md5:{}", "a".repeat(32)),
                }]
            }]))
        }),
    );
    let (base, server) = spawn(router).await;
    let http = net::build_client().unwrap();
    let app = AppSource {
        allow_insecure_http: false,
        proxy: None,
        kind: SourceKind::GithubReleases(github_cfg(&base)),
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    let error = GithubReleases::new(vec![])
        .check(&app, &http)
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("app-1.0.0.AppImage"), "{error}");
    assert!(error.contains("unsupported or weak"), "{error}");
    server.abort();
}

#[derive(Clone)]
struct DiscoveryState {
    base: String,
}

async fn discovery_releases(
    State(state): State<DiscoveryState>,
    Query(query): Query<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    if query.get("page").map(String::as_str).unwrap_or("1") != "1" {
        return Json(serde_json::json!([]));
    }
    Json(serde_json::json!([{
        "tag_name": "v1.0.0",
        "assets": [
            {"name": "app-1.0.0.AppImage", "browser_download_url": format!("{}/dl/app-1.0.0.AppImage", state.base)},
            {"name": "APP-1.0.0.APPIMAGE.SHA256SUM", "browser_download_url": format!("{}/dl/APP-1.0.0.APPIMAGE.SHA256SUM", state.base)},
            {"name": "app-2.0.0.AppImage", "browser_download_url": format!("{}/dl/app-2.0.0.AppImage", state.base)},
            {"name": "checksums.txt", "browser_download_url": format!("{}/dl/checksums.txt", state.base)},
            {"name": "app-3.0.0.AppImage", "browser_download_url": format!("{}/dl/app-3.0.0.AppImage", state.base)},
            {"name": "SHA256SUMS.txt", "browser_download_url": format!("{}/dl/SHA256SUMS.txt", state.base)},
        ]
    }, {
        "tag_name": "v0.9.0",
        "assets": [
            {"name": "app-0.9.0.AppImage", "browser_download_url": format!("{}/dl/app-0.9.0.AppImage", state.base)},
        ]
    }]))
}

async fn discovery_download(Path(name): Path<String>) -> Response {
    let one = sha256(b"one");
    let two = sha256(b"two");
    let three = sha256(b"three");
    let body: Vec<u8> = match name.as_str() {
        "app-1.0.0.AppImage" => b"one".to_vec(),
        "app-2.0.0.AppImage" => b"two".to_vec(),
        "app-3.0.0.AppImage" => b"three".to_vec(),
        "APP-1.0.0.APPIMAGE.SHA256SUM" => {
            format!("\u{feff}{one} *app-1.0.0.AppImage\r\n").into_bytes()
        }
        "checksums.txt" => {
            format!("# generated\r\nSHA256 (dir/app-2.0.0.AppImage) = {two}\r\n").into_bytes()
        }
        "SHA256SUMS.txt" => format!("{three}  ./app-3.0.0.AppImage\r\n").into_bytes(),
        _ => return (axum::http::StatusCode::NOT_FOUND, "missing").into_response(),
    };
    (
        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
        body,
    )
        .into_response()
}

#[tokio::test]
async fn github_discovers_common_checksum_siblings_case_insensitively() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/gh/repos/demo/app/releases", get(discovery_releases))
        .route("/dl/{name}", get(discovery_download))
        .with_state(DiscoveryState { base: base.clone() });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let http = net::build_client().unwrap();
    let app = AppSource {
        allow_insecure_http: true,
        proxy: None,
        kind: SourceKind::GithubReleases(github_cfg(&base)),
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    let releases: Vec<Release> = GithubReleases::new(vec![])
        .check(&app, &http)
        .await
        .unwrap();
    let release = releases.iter().find(|r| r.version == "v1.0.0").unwrap();
    let digest = |name: &str| {
        release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .unwrap()
            .digest
            .clone()
            .unwrap()
    };
    assert_eq!(
        digest("app-1.0.0.AppImage"),
        format!("sha256:{}", sha256(b"one"))
    );
    assert_eq!(
        digest("app-2.0.0.AppImage"),
        format!("sha256:{}", sha256(b"two"))
    );
    assert_eq!(
        digest("app-3.0.0.AppImage"),
        format!("sha256:{}", sha256(b"three"))
    );
    server.abort();
}

#[tokio::test]
async fn oversized_checksum_sidecar_is_rejected() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route(
            "/gh/repos/demo/app/releases",
            get(
                |State(base): State<String>, Query(query): Query<HashMap<String, String>>| async move {
                    if query.get("page").map(String::as_str).unwrap_or("1") != "1" {
                        return Json(serde_json::json!([]));
                    }
                    Json(serde_json::json!([{
                        "tag_name": "v1.0.0",
                        "assets": [
                            {"name": "big-1.0.0.AppImage", "browser_download_url": format!("{base}/dl/big-1.0.0.AppImage")},
                            {"name": "checksums.txt", "browser_download_url": format!("{base}/dl/checksums.txt")}
                        ]
                    }]))
                },
            ),
        )
        .route(
            "/dl/checksums.txt",
            get(|| async { "x".repeat(updatium::hash::MAX_CHECKSUM_BYTES + 1) }),
        )
        .route("/dl/big-1.0.0.AppImage", get(|| async { "body" }))
        .with_state(base.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let http = net::build_client().unwrap();
    let app = AppSource {
        allow_insecure_http: true,
        proxy: None,
        kind: SourceKind::GithubReleases(github_cfg(&base)),
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    let error = GithubReleases::new(vec![])
        .check(&app, &http)
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("exceeds"), "{error}");
    assert!(error.contains("checksums.txt"), "{error}");
    server.abort();
}

#[tokio::test]
async fn github_attaches_signature_siblings_and_excludes_them_when_enabled() {
    let router = Router::new().route(
        "/gh/repos/demo/app/releases",
        get(|| async {
            Json(serde_json::json!([{
                "tag_name": "v1.0.0",
                "assets": [
                    {"name": "app-1.0.0.AppImage", "browser_download_url": "https://example.invalid/app-1.0.0.AppImage"},
                    {"name": "APP-1.0.0.APPIMAGE.MINISIG", "browser_download_url": "https://example.invalid/APP-1.0.0.APPIMAGE.MINISIG"},
                    {"name": "other-2.0.0.AppImage", "browser_download_url": "https://example.invalid/other-2.0.0.AppImage"},
                    {"name": "other-2.0.0.AppImage.minisig", "browser_download_url": "https://example.invalid/other-2.0.0.AppImage.minisig"},
                    {"name": "other-2.0.0.AppImage.asc", "browser_download_url": "https://example.invalid/other-2.0.0.AppImage.asc"},
                ]
            }]))
        }),
    );
    let (base, server) = spawn(router).await;
    let http = net::build_client().unwrap();
    let mut cfg = github_cfg(&base);
    cfg.asset_regex = None;
    let app = AppSource {
        allow_insecure_http: false,
        proxy: None,
        kind: SourceKind::GithubReleases(cfg),
        signature_policy: updatium::config::SignaturePolicy::Required,
        signature_suffix: None,
    };
    // The unrelated asset's ambiguity must not abort discovery.
    let releases = GithubReleases::new(vec![])
        .check(&app, &http)
        .await
        .unwrap();
    let release = &releases[0];
    let names: Vec<&str> = release.assets.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, vec!["app-1.0.0.AppImage", "other-2.0.0.AppImage"]);

    let app_asset = &release.assets[0];
    assert_eq!(
        app_asset.signature_resolution(),
        SignatureResolution::Resolved {
            url: url::Url::parse("https://example.invalid/APP-1.0.0.APPIMAGE.MINISIG").unwrap(),
            source: SignatureSource::GithubSibling,
        }
    );
    let other = &release.assets[1];
    assert_eq!(
        other.signature_resolution(),
        SignatureResolution::Ambiguous {
            names: vec![
                "other-2.0.0.AppImage.minisig".into(),
                "other-2.0.0.AppImage.asc".into()
            ],
            source: SignatureSource::GithubSibling,
        }
    );
    server.abort();
}
