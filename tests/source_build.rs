//! source-build provider against a local git repository fixture.
mod common;

use std::io::Write as _;
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use updatium::config::{AppSource, SourceBuildCfg, SourceKind};
use updatium::net;
use updatium::provider::{Provider, source_build::SourceBuild};

fn app(cfg: SourceBuildCfg) -> AppSource {
    AppSource {
        allow_insecure_http: false,
        proxy: None,
        kind: SourceKind::SourceBuild(cfg),
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    }
}

fn git(dir: &Path, args: &[&str]) {
    let st = StdCommand::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .status()
        .expect("spawning git");
    assert!(st.success(), "git {args:?} failed");
}

/// Local repo with tags: b1000, b2000 (matching), v1.2.3 (filtered out).
fn make_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join("README.md"), b"v1").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "one"]);
    git(dir.path(), &["tag", "b1000"]);
    std::fs::write(dir.path().join("README.md"), b"v2").unwrap();
    git(dir.path(), &["commit", "-qam", "two"]);
    git(dir.path(), &["tag", "b2000"]);
    git(dir.path(), &["tag", "v1.2.3"]);
    git(dir.path(), &["tag", "V2.3.4"]);
    dir
}

#[tokio::test]
async fn lists_and_filters_tags_from_local_repo() {
    let repo = make_repo();
    let cfg = SourceBuildCfg {
        repo_url: repo.path().to_string_lossy().into_owned(),
        ref_regex: r"^refs/tags/b\d+$".into(),
        api_base: None,
        source_dir: None,
        install_dir: None,
        build: crate_build_cfg(),
    };
    let rels = SourceBuild
        .check(&app(cfg), &net::build_client().unwrap())
        .await
        .unwrap();
    let mut versions: Vec<&str> = rels.iter().map(|r| r.version.as_str()).collect();
    versions.sort_unstable();
    assert_eq!(
        versions,
        vec!["b1000", "b2000"],
        "refs/tags/ stripped, regex applied"
    );
    assert!(rels.iter().all(|r| r.assets.is_empty()));
}

#[tokio::test]
async fn preserves_numeric_tag_prefixes() {
    let repo = make_repo();
    let cfg = SourceBuildCfg {
        repo_url: repo.path().to_string_lossy().into_owned(),
        ref_regex: r"^refs/tags/[vV]\d".into(),
        api_base: None,
        source_dir: None,
        install_dir: None,
        build: crate_build_cfg(),
    };
    let rels = SourceBuild
        .check(&app(cfg), &net::build_client().unwrap())
        .await
        .unwrap();
    let mut versions: Vec<&str> = rels.iter().map(|r| r.version.as_str()).collect();
    versions.sort_unstable();
    assert_eq!(versions, vec!["V2.3.4", "v1.2.3"]);
}

#[tokio::test]
async fn github_releases_obey_the_same_ref_filter() {
    let repo = make_repo();
    let (base, _guard) = common::spawn().await;
    let cfg = SourceBuildCfg {
        repo_url: format!("file://{}", repo.path().display()),
        ref_regex: r"^refs/tags/b\d+$".into(),
        api_base: Some(format!("{base}/gh")),
        source_dir: None,
        install_dir: None,
        build: crate_build_cfg(),
    };
    let http = net::build_client().unwrap();
    let rels = SourceBuild.check(&app(cfg.clone()), &http).await.unwrap();
    let mut versions: Vec<&str> = rels.iter().map(|r| r.version.as_str()).collect();
    versions.sort_unstable();
    assert_eq!(versions, vec!["b1000", "b2000"]);

    let cfg = SourceBuildCfg {
        ref_regex: r"^refs/tags/v2\.1\.0$".into(),
        ..cfg
    };
    let rels = SourceBuild.check(&app(cfg), &http).await.unwrap();
    assert_eq!(
        rels.iter().map(|r| r.version.as_str()).collect::<Vec<_>>(),
        vec!["v2.1.0"]
    );
}

#[tokio::test]
async fn matching_tags_beyond_exec_tail_cap_are_not_lost() {
    let repo = make_repo();
    // git ls-remote sorts refs: b1000/b2000 come before v*. Add enough
    // later-sorting tags that the matching refs fall outside exec::run's
    // 200-line tail (the llama.cpp case: >8000 tag refs).
    let head = StdCommand::new("git")
        .args(["-C", repo.path().to_str().unwrap(), "rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(head.status.success());
    let head = String::from_utf8(head.stdout).unwrap();
    let mut updates = String::new();
    for i in 0..210 {
        updates.push_str(&format!("create refs/tags/v9{i:04} {head}"));
    }
    let mut child = StdCommand::new("git")
        .args(["-C", repo.path().to_str().unwrap(), "update-ref", "--stdin"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(updates.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    let cfg = SourceBuildCfg {
        repo_url: repo.path().to_string_lossy().into_owned(),
        ref_regex: r"^refs/tags/b\d+$".into(),
        api_base: None,
        source_dir: None,
        install_dir: None,
        build: crate_build_cfg(),
    };
    let rels = SourceBuild
        .check(&app(cfg), &net::build_client().unwrap())
        .await
        .unwrap();
    let mut versions: Vec<&str> = rels.iter().map(|r| r.version.as_str()).collect();
    versions.sort_unstable();
    assert_eq!(versions, vec!["b1000", "b2000"]);
}

#[tokio::test]
async fn no_matching_refs_is_empty_not_error() {
    let repo = make_repo();
    let cfg = SourceBuildCfg {
        repo_url: repo.path().to_string_lossy().into_owned(),
        ref_regex: r"^refs/tags/nope-\d+$".into(),
        api_base: None,
        source_dir: None,
        install_dir: None,
        build: crate_build_cfg(),
    };
    let rels = SourceBuild
        .check(&app(cfg), &net::build_client().unwrap())
        .await
        .unwrap();
    assert!(rels.is_empty());
}

fn crate_build_cfg() -> updatium::config::BuildCfg {
    toml::from_str(
        r#"
        steps = [["true"]]
        tracked_files = ["CMakeLists.txt"]
        artifacts = []
        install_steps = []
        "#,
    )
    .unwrap()
}
