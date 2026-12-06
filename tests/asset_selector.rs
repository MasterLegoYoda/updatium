//! Reusable GitHub artifact selection across releases, with a local GitHub-like
//! API fixture. The selector is generated from release 1.2.3 and then used for
//! validation and installation of later releases whose filenames changed.

use axum::extract::{Path as AxumPath, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
mod common;
use updatium::asset_selector::generate_selector;
use updatium::config::{HomePaths, load_apps};
use updatium::engine::{Engine, UpdateOpts};
use updatium::net;
use updatium::onboarding_validation::validate;
use updatium::provider::github_releases::GithubReleases;
use updatium::provider::html_links::HtmlLinks;

type ReleaseSpec = (&'static str, Vec<(&'static str, &'static [u8])>);

#[derive(Clone)]
struct Fixture {
    base: String,
    releases: Arc<Mutex<Vec<ReleaseSpec>>>,
}

impl Fixture {
    async fn spawn(releases: Vec<ReleaseSpec>) -> Fixture {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let fixture = Fixture {
            base: base.clone(),
            releases: Arc::new(Mutex::new(releases)),
        };
        let app = Router::new()
            .route("/gh/repos/demo/app/releases", get(releases_handler))
            .route("/dl/{name}", get(download_handler))
            .with_state(fixture.clone());
        // The task lives on this test's runtime and is aborted when it ends.
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        fixture
    }

    fn push(&self, release: ReleaseSpec) {
        self.releases.lock().unwrap().push(release);
    }
}

fn sha(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

async fn releases_handler(
    State(fixture): State<Fixture>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if query.get("page").map(String::as_str).unwrap_or("1") != "1" {
        return Json(serde_json::json!([])).into_response();
    }
    let releases = fixture.releases.lock().unwrap();
    let body: Vec<_> = releases
        .iter()
        .map(|(tag, assets)| {
            serde_json::json!({
                "tag_name": tag,
                "name": tag,
                "draft": false,
                "prerelease": false,
                "assets": assets
                    .iter()
                    .map(|(name, bytes)| {
                        serde_json::json!({
                            "name": name,
                            "browser_download_url": format!("{}/dl/{name}", fixture.base),
                            "size": bytes.len(),
                            "digest": format!("sha256:{}", sha(bytes)),
                        })
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    Json(serde_json::json!(body)).into_response()
}

async fn download_handler(
    State(fixture): State<Fixture>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let releases = fixture.releases.lock().unwrap();
    for (_, assets) in releases.iter() {
        for (asset_name, bytes) in assets {
            if *asset_name == name {
                return (
                    [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                    bytes.to_vec(),
                )
                    .into_response();
            }
        }
    }
    (axum::http::StatusCode::NOT_FOUND, format!("no {name}")).into_response()
}

fn write_app(home: &std::path::Path, base: &str, target: &std::path::Path, selector: &str) {
    let apps = home.join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "github-releases"
repo = "demo/app"
allow_insecure_http = true
api_base = "{base}/gh"
asset_selector = "{selector}"
digest_policy = "prefer"

[install]
type = "appimage"
target = "{}"
"#,
            target.display()
        ),
    )
    .unwrap();
}

fn load_app(home: &std::path::Path) -> (HomePaths, updatium::config::AppFile) {
    let paths = HomePaths::resolve(Some(home)).unwrap();
    let app = load_apps(&paths.apps_d()).unwrap().pop().unwrap();
    (paths, app)
}

const SELECTOR: &str = "Example-{version}-{os:linux}-{arch:x86_64}.AppImage";

#[tokio::test]
async fn generated_selector_previews_and_updates_across_renamed_releases() {
    let fixture = Fixture::spawn(vec![
        (
            "v1.2.3",
            vec![
                ("Example-1.2.3-linux-x86_64.AppImage", b"release-1.2.3"),
                ("Example-1.2.3-linux-aarch64.AppImage", b"arm-1.2.3"),
                ("Example-1.2.3-windows-x86_64.exe", b"windows-1.2.3"),
                ("Example-1.2.3-linux-x86_64.AppImage.sha256", b"sidecar"),
            ],
        ),
        (
            "v1.2.4",
            vec![
                ("Example-1.2.4-linux-amd64.AppImage", b"release-1.2.4"),
                ("Example-1.2.4-linux-aarch64.AppImage", b"arm-1.2.4"),
                ("Example-1.2.4-windows-x86_64.exe", b"windows-1.2.4"),
                ("Example-1.2.4-linux-x86_64-cuda.AppImage", b"cuda-1.2.4"),
            ],
        ),
    ])
    .await;

    let generated = generate_selector("Example-1.2.3-linux-x86_64.AppImage", "v1.2.3").unwrap();
    assert_eq!(generated, SELECTOR);

    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("Applications");
    write_app(home.path(), &fixture.base, &target, &generated);

    // Onboarding preview: latest release, changed versioned filename and arch
    // alias, with no ambiguous candidates.
    let (paths, app) = load_app(home.path());
    let http = net::build_client().unwrap();
    let provider = GithubReleases::new(vec![]);
    let report = validate(&app, &paths, &provider, &http).await.unwrap();
    assert_eq!(report.selected_release.version, "v1.2.4");
    assert_eq!(
        report.selected_asset.as_ref().unwrap().name,
        "Example-1.2.4-linux-amd64.AppImage"
    );
    assert_eq!(report.matching_assets.len(), 1);
    assert_eq!(report.destination.as_deref(), Some(target.as_path()));

    // The update installs exactly the previewed artifact.
    let engine = Engine::new(Some(home.path())).unwrap();
    let updated = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    assert!(updated.failed.is_none(), "{:?}", updated.failed);
    assert_eq!(
        std::fs::read(target.join("Example-1.2.4-linux-amd64.AppImage")).unwrap(),
        b"release-1.2.4"
    );
    assert!(!target.join("Example-1.2.4-linux-aarch64.AppImage").exists());
    assert!(!target.join("Example-1.2.4-windows-x86_64.exe").exists());
    assert!(
        !target
            .join("Example-1.2.4-linux-x86_64-cuda.AppImage")
            .exists()
    );
    assert!(
        !target
            .join("Example-1.2.4-linux-amd64.AppImage.sha256")
            .exists()
    );

    // A further release with another alias and no version-adjacent change.
    fixture.push((
        "v1.2.5",
        vec![("Example-1.2.5-linux-x64.AppImage", b"release-1.2.5")],
    ));
    let updated = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    assert!(updated.failed.is_none(), "{:?}", updated.failed);
    assert_eq!(
        std::fs::read(target.join("Example-1.2.5-linux-x64.AppImage")).unwrap(),
        b"release-1.2.5"
    );
}

#[tokio::test]
async fn multiple_matching_builds_fail_instead_of_picking_the_first() {
    let fixture = Fixture::spawn(vec![(
        "v1.2.4",
        vec![
            ("Example-1.2.4-linux-x86_64.AppImage", b"one"),
            ("Example-1.2.4-linux-amd64.AppImage", b"two"),
        ],
    )])
    .await;
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("Applications");
    write_app(home.path(), &fixture.base, &target, SELECTOR);

    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = report.failed.unwrap_or_default();
    assert!(failure.contains("refusing to pick the first"), "{failure}");
    assert!(
        failure.contains("Example-1.2.4-linux-x86_64.AppImage")
            && failure.contains("Example-1.2.4-linux-amd64.AppImage"),
        "{failure}"
    );
    assert!(!target.exists());
}

#[tokio::test]
async fn missing_platform_metadata_cannot_match_a_pinned_selector() {
    let fixture = Fixture::spawn(vec![(
        "v1.2.4",
        vec![("Example-1.2.4.AppImage", b"unmarked")],
    )])
    .await;
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("Applications");
    write_app(home.path(), &fixture.base, &target, SELECTOR);

    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine.update("demo", &UpdateOpts::default()).await.unwrap();
    let failure = report.failed.unwrap_or_default();
    assert!(failure.contains("no asset"), "{failure}");
    assert!(failure.contains("asset_selector"), "{failure}");
    assert!(!target.exists());
}

fn write_html_app(
    home: &std::path::Path,
    base: &str,
    target: &std::path::Path,
    selector: Option<&str>,
) -> std::path::PathBuf {
    let apps = home.join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let selector = selector
        .map(|selector| format!("asset_selector = \"{selector}\"\n"))
        .unwrap_or_default();
    let path = apps.join("site.toml");
    std::fs::write(
        &path,
        format!(
            r#"
id = "site"
provider = "html-links"
url = "{base}/site/variants/"
link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
allow_insecure_http = true
{selector}
[install]
type = "appimage"
target = "{}"
"#,
            target.display()
        ),
    )
    .unwrap();
    path
}

#[tokio::test]
async fn html_links_share_the_reusable_selector() {
    let (base, _guard) = common::spawn().await;
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("Applications");
    write_html_app(
        home.path(),
        &base,
        &target,
        Some("Example-{version}-{os:linux}-{arch:x86_64}.AppImage"),
    );
    let (paths, app) = load_app(home.path());
    let http = net::build_client().unwrap();
    let report = validate(&app, &paths, &HtmlLinks, &http).await.unwrap();
    assert_eq!(report.selected_release.version, "1.2.4");
    assert_eq!(
        report.selected_asset.as_ref().unwrap().name,
        "Example-1.2.4-linux-x86_64.AppImage"
    );
    assert_eq!(report.matching_assets.len(), 1);

    let engine = Engine::new(Some(home.path())).unwrap();
    let updated = engine.update("site", &UpdateOpts::default()).await.unwrap();
    assert!(updated.failed.is_none(), "{:?}", updated.failed);
    assert_eq!(
        std::fs::read(target.join("Example-1.2.4-linux-x86_64.AppImage")).unwrap(),
        b"variant-1.2.4-x86_64"
    );
    assert!(!target.join("Example-1.2.4-linux-aarch64.AppImage").exists());
}

#[tokio::test]
async fn html_links_without_a_selector_keep_the_largest_url() {
    let (base, _guard) = common::spawn().await;
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("Applications");
    write_html_app(home.path(), &base, &target, None);
    let (paths, app) = load_app(home.path());
    let http = net::build_client().unwrap();
    let report = validate(&app, &paths, &HtmlLinks, &http).await.unwrap();
    assert_eq!(report.selected_release.version, "1.2.4");
    assert_eq!(
        report.selected_asset.as_ref().unwrap().url.as_str(),
        format!("{base}/dl/Example-1.2.4-linux-x86_64.AppImage")
    );
    assert_eq!(report.matching_assets.len(), 2);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("historical largest-URL")),
        "{:?}",
        report.warnings
    );

    let engine = Engine::new(Some(home.path())).unwrap();
    let updated = engine.update("site", &UpdateOpts::default()).await.unwrap();
    assert!(updated.failed.is_none(), "{:?}", updated.failed);
    assert_eq!(
        std::fs::read(target.join("Example-1.2.4-linux-x86_64.AppImage")).unwrap(),
        b"variant-1.2.4-x86_64"
    );
}

async fn run_onboard(home: &std::path::Path, args: &[&str], answers: &str) -> std::process::Output {
    use tokio::io::AsyncWriteExt as _;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_updatium"))
        .arg("--home")
        .arg(home)
        .args(["onboard"])
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawning updatium onboard");
    if !answers.is_empty() {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(answers.as_bytes()).await.unwrap();
    }
    child.wait_with_output().await.unwrap()
}

fn write_existing(home: &std::path::Path, body: &str) -> std::path::PathBuf {
    let apps = home.join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let path = apps.join("demo.toml");
    std::fs::write(&path, body).unwrap();
    path
}

#[tokio::test]
async fn reviewed_replacement_upgrades_exact_pins_and_preserves_settings() {
    let fixture = Fixture::spawn(vec![
        (
            "v1.2.3",
            vec![("Example-1.2.3-linux-x86_64.AppImage", b"old")],
        ),
        (
            "v1.2.4",
            vec![
                // No architecture token keeps this fixture host-independent;
                // the wizard treats absent architecture as uncertain, not
                // incompatible.
                ("Example-1.2.4.AppImage", b"new"),
                ("Example-1.2.4-linux-aarch64.AppImage", b"arm"),
            ],
        ),
    ])
    .await;
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("Applications");
    let path = write_existing(
        home.path(),
        &format!(
            r#"
id = "demo"
provider = "github-releases"
repo = "demo/app"
allow_insecure_http = true
api_base = "{base}/gh"
asset_regex = '^Example\-1\.2\.3\-linux\-x86_64\.AppImage$'
digest_policy = "required"

[install]
type = "appimage"
target = "{}"

[install.desktop]
name = "Example"
"#,
            target.display(),
            base = fixture.base
        ),
    );
    let output = run_onboard(
        home.path(),
        &[
            "demo",
            "https://github.com/demo/app",
            "--replace-asset-rule",
        ],
        "1\ny\ny\n",
    )
    .await;
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let value = updatium::config::ConfigFormat::Toml.parse(&text).unwrap();
    assert!(value.get("asset_regex").is_none(), "{value}");
    assert_eq!(value["asset_selector"], "Example-{version}.AppImage");
    assert_eq!(value["digest_policy"], "required");
    assert_eq!(value["install"]["target"], target.to_str().unwrap());
    assert_eq!(value["install"]["desktop"]["name"], "Example");

    // The upgraded rule still resolves its current release through the normal
    // validation path.
    let app = updatium::config::load_apps(&home.path().join("config/apps.d"))
        .unwrap()
        .pop()
        .unwrap();
    let paths = HomePaths::resolve(Some(home.path())).unwrap();
    let report = validate(
        &app,
        &paths,
        &GithubReleases::new(vec![]),
        &net::build_client().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        report.selected_asset.as_ref().unwrap().name,
        "Example-1.2.4.AppImage"
    );
}

#[tokio::test]
async fn replacement_refuses_hand_authored_filters_and_leaves_them_untouched() {
    let fixture = Fixture::spawn(vec![(
        "v1.2.4",
        vec![("Example-1.2.4-linux-amd64.AppImage", b"new")],
    )])
    .await;
    let home = tempfile::tempdir().unwrap();
    let original = format!(
        r#"
id = "demo"
provider = "github-releases"
repo = "demo/app"
allow_insecure_http = true
api_base = "{base}/gh"
asset_regex = '\.AppImage$'

[install]
type = "appimage"
"#,
        base = fixture.base
    );
    let path = write_existing(home.path(), &original);
    let output = run_onboard(
        home.path(),
        &[
            "demo",
            "https://github.com/demo/app",
            "--replace-asset-rule",
        ],
        "",
    )
    .await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not an exact-filename pin"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[tokio::test]
async fn replacement_refuses_symlinked_configuration() {
    let fixture = Fixture::spawn(vec![(
        "v1.2.4",
        vec![("Example-1.2.4-linux-amd64.AppImage", b"new")],
    )])
    .await;
    let home = tempfile::tempdir().unwrap();
    let real = home.path().join("real-demo.toml");
    let original = format!(
        r#"
id = "demo"
provider = "github-releases"
repo = "demo/app"
allow_insecure_http = true
api_base = "{base}/gh"
asset_regex = '^Example\-1\.2\.3\-linux\-x86_64\.AppImage$'

[install]
type = "appimage"
"#,
        base = fixture.base
    );
    std::fs::write(&real, &original).unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::os::unix::fs::symlink(&real, apps.join("demo.toml")).unwrap();

    let output = run_onboard(
        home.path(),
        &[
            "demo",
            "https://github.com/demo/app",
            "--replace-asset-rule",
        ],
        "",
    )
    .await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("is a symlink"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&real).unwrap(), original);
}
