//! Engine signature gate (step 4b): required/prefer/off behavior, fetch
//! failures, verifier failures, and ambiguity — all stopping before
//! installer dispatch, mirroring tests/digest_verification.rs. The
//! fixture verifier checks both input files' contents, not just its exit.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use updatium::engine::{Engine, UpdateOpts};
use updatium::store::EventRow;

const ARTIFACT: &str = "APPIMAGE-BYTES\n";
const ASSET: &str = "app-1.0.0.AppImage";
const SIG_NAME: &str = "app-1.0.0.AppImage.minisig";

#[derive(Clone)]
enum SigRoute {
    Body(String),
    Status(u16),
}

#[derive(Clone)]
struct Shared {
    base: String,
    siblings: Vec<(String, SigRoute)>,
    hits: Arc<AtomicUsize>,
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

async fn serve(
    siblings: Vec<(&str, SigRoute)>,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let shared = Shared {
        base: base.clone(),
        siblings: siblings
            .into_iter()
            .map(|(name, route)| (name.to_owned(), route))
            .collect(),
        hits: hits.clone(),
    };
    let router = Router::new()
        .route(
            "/gh/repos/demo/app/releases",
            get(
                |State(s): State<Shared>, Query(q): Query<HashMap<String, String>>| async move {
                    if q.get("page").map(String::as_str).unwrap_or("1") != "1" {
                        return Json(serde_json::json!([]));
                    }
                    let mut assets = vec![serde_json::json!({
                        "name": ASSET,
                        "browser_download_url": format!("{}/dl/{ASSET}", s.base),
                    })];
                    for (name, _) in &s.siblings {
                        assets.push(serde_json::json!({
                            "name": name,
                            "browser_download_url": format!("{}/dl/{name}", s.base),
                        }));
                    }
                    Json(serde_json::json!([{ "tag_name": "v1.0.0", "assets": assets }]))
                },
            ),
        )
        .route(
            "/dl/{name}",
            get(
                |State(s): State<Shared>, Path(name): Path<String>| async move {
                    if name == ASSET {
                        return (StatusCode::OK, ARTIFACT.to_owned()).into_response();
                    }
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    match s.siblings.iter().find(|(n, _)| *n == name) {
                        Some((_, SigRoute::Body(body))) => {
                            (StatusCode::OK, body.clone()).into_response()
                        }
                        Some((_, SigRoute::Status(code))) => {
                            (StatusCode::from_u16(*code).unwrap(), String::new()).into_response()
                        }
                        None => (StatusCode::NOT_FOUND, String::new()).into_response(),
                    }
                },
            ),
        )
        .with_state(shared);
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, hits, server)
}

fn write_app(home: &std::path::Path, base: &str, sig_block: &str) {
    let dir = home.join("config/apps.d");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "github-releases"
repo = "demo/app"
api_base = "{base}/gh"
asset_regex = '\.AppImage$'
allow_insecure_http = true
{sig_block}
[install]
type = "appimage"
target = "{}"
"#,
            home.display()
        ),
    )
    .unwrap();
}

fn sig_block(policy: &str, cmd0: &std::path::Path, timeout: u64) -> String {
    format!(
        "signature_policy = \"{policy}\"\nsignature_cmd = [\"{}\", \"{{artifact}}\", \"{{signature}}\"]\nsignature_timeout_secs = {timeout}\n",
        cmd0.display()
    )
}

fn write_script(home: &std::path::Path, body: &str) -> std::path::PathBuf {
    let path = home.join("verifier.sh");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

/// Verifier that logs both argv paths and accepts only the exact artifact
/// and `GOOD-SIG` sidecar contents.
fn checker_script(home: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let log = home.join("verifier-args.log");
    let script = write_script(
        home,
        &format!(
            r#"printf '%s\n%s\n' "$1" "$2" >> '{}'
grep -qx 'APPIMAGE-BYTES' "$1" || exit 3
grep -qx 'GOOD-SIG' "$2" || {{ echo SECRET-STDERR-XYZ; exit 4; }}
exit 0"#,
            log.display()
        ),
    );
    (script, log)
}

fn detail(events: &[EventRow], outer: &str, kind: &str) -> serde_json::Value {
    for event in events.iter().filter(|e| e.kind == outer) {
        if let Some(text) = &event.detail {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
                if value["kind"] == kind {
                    return value;
                }
            }
        }
    }
    panic!("no {outer} event with kind {kind} in {events:?}");
}

#[tokio::test]
async fn required_valid_signature_installs_and_records() {
    let (base, _hits, server) = serve(vec![(SIG_NAME, SigRoute::Body("GOOD-SIG\n".into()))]).await;
    let home = tempfile::tempdir().unwrap();
    let (script, log) = checker_script(home.path());
    write_app(home.path(), &base, &sig_block("required", &script, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    assert!(rep.installed && rep.failed.is_none(), "{rep:?}");
    assert!(
        rep.actions
            .iter()
            .any(|action| action == &format!("signature verified {ASSET}")),
        "{:?}",
        rep.actions
    );
    assert_eq!(
        engine.installed_version("demo").await.unwrap().as_deref(),
        Some("v1.0.0")
    );

    let events = engine.history(Some("demo"), 100).unwrap();
    let verified = detail(&events, "verify_ok", "signature_verified");
    assert_eq!(verified["asset"], ASSET);
    assert_eq!(verified["policy"], "required");
    assert_eq!(verified["artifact_sha256"], sha256(ARTIFACT.as_bytes()));
    assert_eq!(verified["signature_source"], "github_sibling");
    assert_eq!(verified["signature_size"], 9);
    assert_eq!(verified["signature_sha256"], sha256(b"GOOD-SIG\n"));

    // The verifier saw the checked download (still in cache, exact bytes)
    // and a staged signature that is gone once the update completes.
    let logged = std::fs::read_to_string(&log).unwrap();
    let mut lines = logged.lines();
    let artifact_path = lines.next().unwrap();
    let signature_path = lines.next().unwrap();
    assert_eq!(std::fs::read(artifact_path).unwrap(), ARTIFACT.as_bytes());
    assert!(!std::path::Path::new(signature_path).exists());
    server.abort();
}

#[tokio::test]
async fn required_missing_signature_stops_before_install() {
    let (base, _hits, server) = serve(vec![]).await;
    let home = tempfile::tempdir().unwrap();
    let (script, log) = checker_script(home.path());
    write_app(home.path(), &base, &sig_block("required", &script, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = rep.failed.as_deref().unwrap();
    assert!(failure.contains("no signature available"), "{failure}");
    assert!(!rep.installed, "{rep:?}");
    assert!(engine.installed_version("demo").await.unwrap().is_none());
    assert!(!log.exists(), "verifier must not run without a signature");

    let events = engine.history(Some("demo"), 100).unwrap();
    let missing = detail(&events, "verify_failed", "signature_missing");
    assert_eq!(missing["policy"], "required");
    assert_eq!(missing["artifact_sha256"], sha256(ARTIFACT.as_bytes()));
    assert!(missing["level"].is_null(), "{missing}");

    // The download remains in cache for inspection, as after a digest
    // mismatch.
    let downloaded = events
        .iter()
        .find(|event| event.kind == "download_done")
        .and_then(|event| event.detail.as_deref())
        .unwrap();
    let downloaded: serde_json::Value = serde_json::from_str(downloaded).unwrap();
    assert_eq!(
        std::fs::read(downloaded["path"].as_str().unwrap()).unwrap(),
        ARTIFACT.as_bytes()
    );
    server.abort();
}

#[tokio::test]
async fn prefer_missing_signature_warns_and_installs() {
    let (base, _hits, server) = serve(vec![]).await;
    let home = tempfile::tempdir().unwrap();
    let (script, log) = checker_script(home.path());
    write_app(home.path(), &base, &sig_block("prefer", &script, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    assert!(rep.installed && rep.failed.is_none(), "{rep:?}");
    assert!(
        rep.warnings
            .iter()
            .any(|warning| warning.contains("no signature published")),
        "{:?}",
        rep.warnings
    );
    assert!(!log.exists(), "verifier must not run without a signature");

    let events = engine.history(Some("demo"), 100).unwrap();
    let missing = detail(&events, "verify_failed", "signature_missing");
    assert_eq!(missing["policy"], "prefer");
    assert_eq!(missing["level"], "warn");
    server.abort();
}

#[tokio::test]
async fn invalid_signature_stops_even_with_force_and_leaks_nothing() {
    let (base, _hits, server) = serve(vec![(SIG_NAME, SigRoute::Body("BAD-SIG\n".into()))]).await;
    let home = tempfile::tempdir().unwrap();
    let (script, _log) = checker_script(home.path());
    write_app(home.path(), &base, &sig_block("prefer", &script, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine
        .update(
            "demo",
            &UpdateOpts {
                force: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let failure = rep.failed.as_deref().unwrap();
    assert!(
        failure.contains("signature verification failed"),
        "{failure}"
    );
    assert!(failure.contains("(exit 4)"), "{failure}");
    assert!(!rep.installed, "{rep:?}");
    assert!(engine.installed_version("demo").await.unwrap().is_none());
    assert!(!home.path().join(ASSET).exists());

    let events = engine.history(Some("demo"), 100).unwrap();
    let invalid = detail(&events, "verify_failed", "signature_invalid");
    assert_eq!(invalid["exit_code"], 4);
    assert_eq!(invalid["signature_source"], "github_sibling");
    let raw = events
        .iter()
        .filter(|event| event.kind == "verify_failed")
        .filter_map(|event| event.detail.as_deref())
        .find(|text| text.contains("signature_invalid"))
        .unwrap();
    for secret in ["SECRET-STDERR-XYZ", "BAD-SIG", "127.0.0.1", "verifier.sh"] {
        assert!(!raw.contains(secret), "history leaks {secret}: {raw}");
        assert!(
            !failure.contains(secret),
            "report leaks {secret}: {failure}"
        );
    }
    server.abort();
}

#[tokio::test]
async fn off_policy_never_fetches_or_verifies() {
    let (base, hits, server) = serve(vec![(SIG_NAME, SigRoute::Body("GOOD-SIG\n".into()))]).await;
    let home = tempfile::tempdir().unwrap();
    write_app(home.path(), &base, "");
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    assert!(rep.installed && rep.failed.is_none(), "{rep:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "off must not fetch");

    let events = engine.history(Some("demo"), 100).unwrap();
    for event in &events {
        if let Some(text) = &event.detail {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
                let kind = value["kind"].as_str().unwrap_or("");
                assert!(
                    !kind.starts_with("signature_"),
                    "off recorded a signature event: {value}"
                );
            }
        }
    }
    server.abort();
}

#[tokio::test]
async fn required_fetch_failure_stops() {
    let (base, _hits, server) = serve(vec![(SIG_NAME, SigRoute::Status(500))]).await;
    let home = tempfile::tempdir().unwrap();
    let (script, log) = checker_script(home.path());
    write_app(home.path(), &base, &sig_block("required", &script, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = rep.failed.as_deref().unwrap();
    assert!(failure.contains("signature fetch failed"), "{failure}");
    assert!(!rep.installed, "{rep:?}");
    assert!(!log.exists(), "verifier must not run after a fetch failure");

    let events = engine.history(Some("demo"), 100).unwrap();
    let failed = detail(&events, "verify_failed", "signature_fetch_failed");
    assert_eq!(failed["reason"], "http_status");
    assert_eq!(failed["http_status"], 500);
    assert_eq!(failed["signature_source"], "github_sibling");
    server.abort();
}

#[tokio::test]
async fn missing_verifier_binary_fails_closed() {
    let (base, _hits, server) = serve(vec![(SIG_NAME, SigRoute::Body("GOOD-SIG\n".into()))]).await;
    let home = tempfile::tempdir().unwrap();
    let missing = std::path::Path::new("/nonexistent/updatium-missing-verifier");
    write_app(home.path(), &base, &sig_block("required", missing, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = rep.failed.as_deref().unwrap();
    assert!(failure.contains("(spawn_failed)"), "{failure}");
    assert!(
        !failure.contains("updatium-missing-verifier"),
        "report leaks argv0: {failure}"
    );
    assert!(!rep.installed, "{rep:?}");

    let events = engine.history(Some("demo"), 100).unwrap();
    let failed = detail(&events, "verify_failed", "signature_verifier_failed");
    assert_eq!(failed["reason"], "spawn_failed");
    server.abort();
}

#[tokio::test]
async fn verifier_timeout_fails_closed_bounded() {
    let (base, _hits, server) = serve(vec![(SIG_NAME, SigRoute::Body("GOOD-SIG\n".into()))]).await;
    let home = tempfile::tempdir().unwrap();
    let script = write_script(home.path(), "sleep 30");
    write_app(home.path(), &base, &sig_block("required", &script, 1));
    let engine = Engine::new(Some(home.path())).unwrap();

    let started = std::time::Instant::now();
    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "verifier timeout was not bounded: {:?}",
        started.elapsed()
    );
    let failure = rep.failed.as_deref().unwrap();
    assert!(failure.contains("(timeout)"), "{failure}");
    assert!(!failure.contains("sleep"), "report leaks argv: {failure}");
    assert!(!rep.installed, "{rep:?}");

    let events = engine.history(Some("demo"), 100).unwrap();
    let failed = detail(&events, "verify_failed", "signature_verifier_failed");
    assert_eq!(failed["reason"], "timeout");
    server.abort();
}

#[tokio::test]
async fn ambiguous_siblings_fail_closed_without_fetch() {
    let (base, hits, server) = serve(vec![
        (SIG_NAME, SigRoute::Body("GOOD-SIG\n".into())),
        (
            "app-1.0.0.AppImage.asc",
            SigRoute::Body("GOOD-SIG\n".into()),
        ),
    ])
    .await;
    let home = tempfile::tempdir().unwrap();
    let (script, log) = checker_script(home.path());
    write_app(home.path(), &base, &sig_block("required", &script, 5));
    let engine = Engine::new(Some(home.path())).unwrap();

    let rep = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = rep.failed.as_deref().unwrap();
    assert!(
        failure.contains("ambiguous signature sidecars"),
        "{failure}"
    );
    assert!(failure.contains(SIG_NAME), "{failure}");
    assert!(failure.contains("app-1.0.0.AppImage.asc"), "{failure}");
    assert!(!rep.installed, "{rep:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "ambiguous must not fetch");
    assert!(!log.exists(), "verifier must not run when ambiguous");

    let events = engine.history(Some("demo"), 100).unwrap();
    let ambiguous = detail(&events, "verify_failed", "signature_ambiguous");
    let mut candidates: Vec<&str> = ambiguous["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    candidates.sort_unstable();
    assert_eq!(candidates, vec!["app-1.0.0.AppImage.asc", SIG_NAME]);
    server.abort();
}
