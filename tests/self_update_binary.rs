//! Isolated coverage for verified GitHub release self-updates.

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use updatium::config::SelfUpdateSource;
use updatium::self_update::{Options, Status, run};

const RELEASE_REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD_REV: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NEWER_REV: &str = "cccccccccccccccccccccccccccccccccccccccc";

struct Fixture {
    base: String,
    archive_name: String,
    archive: Vec<u8>,
    digest: String,
    inline_digest: bool,
    compare_status: String,
    asset_requests: AtomicUsize,
}

struct Server {
    base: String,
    state: Arc<Fixture>,
    handle: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn releases(State(state): State<Arc<Fixture>>) -> Json<serde_json::Value> {
    let sidecar = format!("{}.sha256", state.archive_name);
    let mut archive_asset = serde_json::json!({
        "name": state.archive_name,
        "browser_download_url": format!("{}/assets/{}", state.base, state.archive_name),
        "size": state.archive.len(),
    });
    if state.inline_digest {
        archive_asset["digest"] = serde_json::json!(format!("sha256:{}", state.digest));
    }
    Json(serde_json::json!([{
        "tag_name": format!("master-{RELEASE_REV}"),
        "draft": false,
        "prerelease": false,
        "target_commitish": RELEASE_REV,
        "html_url": format!("{}/release", state.base),
        "assets": [
            archive_asset,
            {
                "name": sidecar,
                "browser_download_url": format!("{}/assets/{}", state.base, sidecar),
                "size": 100
            }
        ]
    }]))
}

async fn asset(State(state): State<Arc<Fixture>>, Path(name): Path<String>) -> Response {
    if name == state.archive_name {
        state.asset_requests.fetch_add(1, Ordering::SeqCst);
        return (
            [(axum::http::header::CONTENT_TYPE, "application/gzip")],
            state.archive.clone(),
        )
            .into_response();
    }
    if name == format!("{}.sha256", state.archive_name) {
        return (
            [(axum::http::header::CONTENT_TYPE, "text/plain")],
            format!("{}  {}\n", state.digest, state.archive_name).into_bytes(),
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "missing fixture asset").into_response()
}

async fn compare(
    State(state): State<Arc<Fixture>>,
    Path((_owner, _repo, _basehead)): Path<(String, String, String)>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": state.compare_status}))
}

fn host_arch() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64"),
        "aarch64" => Some("aarch64"),
        _ => None,
    }
}

fn archive(revision: &str) -> Option<(String, Vec<u8>, String)> {
    let arch = host_arch()?;
    let script = format!(
        "#!/bin/sh\n\
         case \"$1\" in\n\
           --version) echo 'updatium 9.9.9' ;;\n\
           build-info) echo '{{\"version\":\"9.9.9\",\"revision\":\"{revision}\",\"dirty\":false}}' ;;\n\
           *) exit 2 ;;\n\
         esac\n"
    );
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(script.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    builder
        .append_data(&mut header, "updatium", script.as_bytes())
        .unwrap();
    let bytes = builder.into_inner().unwrap().finish().unwrap();
    let digest = hex::encode(Sha256::digest(&bytes));
    Some((format!("updatium-linux-{arch}.tar.gz"), bytes, digest))
}

async fn start_with(
    compare_status: &str,
    digest_override: Option<String>,
    asset_name_override: Option<String>,
) -> Option<Server> {
    start_full(compare_status, digest_override, asset_name_override, true).await
}

async fn start_without_inline_digest(compare_status: &str) -> Option<Server> {
    start_full(compare_status, None, None, false).await
}

async fn start_full(
    compare_status: &str,
    digest_override: Option<String>,
    asset_name_override: Option<String>,
    inline_digest: bool,
) -> Option<Server> {
    let (real_name, archive, real_digest) = archive(RELEASE_REV)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let asset_name = asset_name_override.unwrap_or(real_name);
    let digest = digest_override.unwrap_or(real_digest);
    let state = Arc::new(Fixture {
        base: base.clone(),
        archive_name: asset_name,
        archive,
        digest,
        inline_digest,
        compare_status: compare_status.to_owned(),
        asset_requests: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/repos/{owner}/{repo}/releases", get(releases))
        .route("/repos/{owner}/{repo}/compare/{basehead}", get(compare))
        .route("/assets/{name}", get(asset))
        .with_state(state.clone());
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Some(Server {
        base,
        state,
        handle,
    })
}

async fn start(compare_status: &str) -> Option<Server> {
    start_with(compare_status, None, None).await
}

fn write_config(home: &FsPath, base: &str) {
    write_config_with_source(home, base, "binary");
}

fn write_config_with_source(home: &FsPath, base: &str, source: &str) {
    let config = home.join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.toml"),
        format!(
            "[self_update]\nsource = '{source}'\nrepo_url = 'https://github.com/demo/updatium.git'\ngithub_repo = 'demo/updatium'\napi_base = '{base}'\nallow_insecure_http = true\n"
        ),
    )
    .unwrap();
}

fn write_target(path: &FsPath) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, "#!/bin/sh\necho 'updatium 0.1.0'\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn options(target: &FsPath, current: &str) -> Options {
    Options {
        apply: true,
        source: Some(SelfUpdateSource::Binary),
        target: Some(target.to_path_buf()),
        current_revision: Some(current.into()),
        current_dirty: Some(false),
        current_version: Some("0.1.0".into()),
        build_timeout: Some(Duration::from_secs(120)),
        ..Default::default()
    }
}

#[tokio::test]
async fn binary_release_is_verified_and_activated() {
    let Some(server) = start("ahead").await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let report = run(Some(home.path()), &options(&target, OLD_REV))
        .await
        .expect("binary self-update");
    assert_eq!(report.status, Status::Applied, "{report:#?}");
    assert_eq!(report.mode, SelfUpdateSource::Binary);
    assert!(report.failed.is_none(), "{report:#?}");
    assert_eq!(report.candidate_revision.as_deref(), Some(RELEASE_REV));
    assert_eq!(report.asset_sha256.as_deref().map(str::len), Some(64));
    assert_eq!(server.state.asset_requests.load(Ordering::SeqCst), 1);
    let output = std::process::Command::new(&target)
        .arg("--version")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("updatium 9.9.9"));
}

#[tokio::test]
async fn sidecar_digest_is_accepted_when_the_api_omits_it() {
    let Some(server) = start_without_inline_digest("ahead").await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let report = run(Some(home.path()), &options(&target, OLD_REV))
        .await
        .expect("sidecar-verified binary self-update");
    assert_eq!(report.status, Status::Applied, "{report:#?}");
    assert_eq!(server.state.asset_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn auto_mode_selects_the_verified_release() {
    let Some(server) = start("ahead").await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config_with_source(home.path(), &server.base, "auto");
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let mut opts = options(&target, OLD_REV);
    opts.source = None;
    let report = run(Some(home.path()), &opts)
        .await
        .expect("auto self-update");
    assert_eq!(report.status, Status::Applied, "{report:#?}");
    assert_eq!(report.mode, SelfUpdateSource::Binary);
    assert_eq!(server.state.asset_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn current_release_does_not_download_or_replace() {
    let Some(server) = start("ahead").await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let report = run(Some(home.path()), &options(&target, RELEASE_REV))
        .await
        .expect("binary self-update");
    assert_eq!(report.status, Status::UpToDate, "{report:#?}");
    assert_eq!(server.state.asset_requests.load(Ordering::SeqCst), 0);
    let output = std::process::Command::new(&target)
        .arg("--version")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("updatium 0.1.0"));
}

#[tokio::test]
async fn older_release_is_blocked_before_download() {
    let Some(server) = start("behind").await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let report = run(Some(home.path()), &options(&target, NEWER_REV))
        .await
        .expect("binary self-update");
    assert_eq!(report.status, Status::Blocked, "{report:#?}");
    let failed = report.failed.as_deref().expect("downgrade refusal");
    assert!(failed.contains("not provably newer"), "{failed}");
    assert_eq!(server.state.asset_requests.load(Ordering::SeqCst), 0);
    let output = std::process::Command::new(&target)
        .arg("--version")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("updatium 0.1.0"));
}

#[tokio::test]
async fn allow_downgrade_is_explicit() {
    let Some(server) = start("behind").await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let mut opts = options(&target, NEWER_REV);
    opts.allow_downgrade = true;
    let report = run(Some(home.path()), &opts)
        .await
        .expect("binary self-update");
    assert_eq!(report.status, Status::Applied, "{report:#?}");
    assert_eq!(server.state.asset_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn digest_mismatch_preserves_the_existing_executable() {
    let Some(server) = start_with("ahead", Some("00".repeat(32)), None).await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let report = run(Some(home.path()), &options(&target, OLD_REV))
        .await
        .expect("binary self-update");
    let failed = report.failed.as_deref().expect("digest rejection");
    assert!(failed.contains("digest mismatch"), "{failed}");
    let output = std::process::Command::new(&target)
        .arg("--version")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("updatium 0.1.0"));
}

#[tokio::test]
async fn missing_asset_is_reported_without_activation() {
    let Some(server) = start_with("ahead", None, Some("other-asset.tar.gz".into())).await else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &server.base);
    let target = home.path().join("bin/updatium");
    write_target(&target);

    let error = run(Some(home.path()), &options(&target, OLD_REV))
        .await
        .expect_err("missing asset must fail");
    assert!(format!("{error:#}").contains("no asset named"), "{error:#}");
    let output = std::process::Command::new(&target)
        .arg("--version")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("updatium 0.1.0"));
}

#[test]
fn build_info_cli_exposes_provenance() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_updatium"))
        .args(["--json", "build-info"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    assert!(value.get("revision").is_some());
    assert!(value.get("dirty").is_some());
}
