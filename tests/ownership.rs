use std::path::Path;
use updatium::engine::Engine;
use updatium::store::Store;

fn setup(home: &Path) {
    let apps = home.join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        r#"
id = "demo"
provider = "html-links"
url = "https://example.com/"
link_regex = 'href="(?P<href>[^\"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
[install]
type = "appimage"
"#,
    )
    .unwrap();
}

#[test]
fn untrack_retains_installation_state_and_history() {
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let file = home.path().join("installed");
    std::fs::write(&file, b"user data").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&file, false)))
        .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine.preview_untrack("demo").unwrap();
    assert!(home.path().join("config/apps.d/demo.toml").exists());
    engine.apply_untrack("demo", &preview).unwrap();
    assert!(!home.path().join("config/apps.d/demo.toml").exists());
    assert!(file.exists());
    assert!(!engine.history(Some("demo"), 20).unwrap().is_empty());
    assert!(store.install_target("demo").unwrap().is_some());
}

#[tokio::test]
async fn legacy_installation_and_changed_confirmation_are_preserved() {
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let file = home.path().join("legacy");
    std::fs::write(&file, b"adopted").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&file, false)))
        .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine.preview_uninstall("demo").unwrap();
    assert!(preview.removable.is_empty());
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(file.exists());
    assert!(store.install_target("demo").unwrap().is_some());
    let mut incorrect = engine.preview_untrack("demo").unwrap();
    incorrect.removable.clear();
    assert!(engine.apply_untrack("demo", &incorrect).is_err());
    assert!(home.path().join("config/apps.d/demo.toml").exists());
}

#[test]
fn pending_operation_blocks_removal() {
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.begin_update("demo", "2.0.0").unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    assert!(engine.preview_untrack("demo").is_err());
    assert!(engine.preview_uninstall("demo").is_err());
}

#[tokio::test]
async fn uninstall_removes_only_unchanged_manifest_entries() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    let modified = root.join("modified");
    let foreign = root.join("foreign");
    std::fs::write(&managed, b"owned").unwrap();
    std::fs::write(&modified, b"changed").unwrap();
    std::fs::write(&foreign, b"unknown").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    let mode = std::fs::metadata(&managed).unwrap().permissions().mode() & 0o7777;
    let fingerprint = format!("file:{mode:o}:{}", hex::encode(Sha256::digest(b"owned")));
    let manifest = serde_json::json!([
        {"path": managed, "fingerprint": fingerprint, "installation": true},
        {"path": modified, "fingerprint": "file:644:wrong", "installation": true}
    ]);
    let db = rusqlite::Connection::open(home.path().join("state/state.db")).unwrap();
    db.execute(
        "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', ?1)",
        [manifest.to_string()],
    )
    .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine.preview_uninstall("demo").unwrap();
    assert_eq!(preview.removable.len(), 1);
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(!managed.exists());
    assert!(modified.exists());
    assert!(foreign.exists());
    assert!(store.install_target("demo").unwrap().is_some());
}

#[tokio::test]
async fn installed_files_links_and_desktop_are_removed_without_unowned_files() {
    let repo = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .unwrap();
        assert!(status.success());
    };
    git(&["init", "-q"]);
    std::fs::write(repo.path().join("content"), b"installed").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "one"]);
    git(&["tag", "b1000"]);
    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "source-build"
repo_url = "{}"
ref_regex = '^refs/tags/b\d+$'
[build]
steps = [["cp", "content", "tool"]]
tracked_files = ["content"]
artifacts = ["tool"]
[install]
type = "dir"
link_bins = ["tool"]
[install.desktop]
name = "Demo"
"#,
            repo.path().display()
        ),
    )
    .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine.update("demo", &Default::default()).await.unwrap();
    assert!(
        report.installed && report.recorded && report.integration_failures.is_empty(),
        "{report:?}"
    );
    let root = home.path().join("state/installs/demo/current");
    let link = home.path().join("state/bin/tool");
    let desktop = home.path().join("state/applications/updatium.demo.desktop");
    assert!(root.join("tool").exists() && link.is_symlink() && desktop.exists());
    std::fs::write(root.join("user-data"), b"keep").unwrap();
    let preview = engine.preview_uninstall("demo").unwrap();
    assert_eq!(preview.removable.len(), 3, "{preview:?}");
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(!root.join("tool").exists() && !link.is_symlink() && !desktop.exists());
    assert_eq!(std::fs::read(root.join("user-data")).unwrap(), b"keep");
    assert!(apps.join("demo.toml").exists());
    assert!(!engine.history(Some("demo"), 20).unwrap().is_empty());
    std::fs::remove_file(root.join("user-data")).unwrap();
    let preview = engine.preview_uninstall("demo").unwrap();
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(!root.exists());
    assert!(engine.installed_version("demo").await.unwrap().is_none());
}

#[tokio::test]
async fn provider_hook_requires_explicit_scope_and_renders_argv() {
    use updatium::engine::RemovalSelection;
    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let marker = home.path().join("hook-version");
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "html-links"
url = "https://example.com/"
link_regex = 'href="(?P<href>[^\"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
[install]
type = "appimage"
uninstall_cmd = ["sh", "-c", "printf '%s' \"$1\" > {}", "sh", "{{version}}"]
"#,
            marker.display()
        ),
    )
    .unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.record_install("demo", "1.2.3", None).unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();

    let planned = engine.preview_uninstall("demo").unwrap();
    assert!(planned.provider_removal.is_none());
    assert!(
        !planned
            .scopes
            .contains(&updatium::engine::RemovalScope::Provider)
    );

    let preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap();
    let hook = preview.provider_removal.as_ref().expect("provider hook");
    assert_eq!(hook.source, "install.uninstall_cmd");
    assert!(hook.argv.iter().any(|arg| arg == "1.2.3"), "{hook:?}");
    assert!(
        !preview
            .scopes
            .contains(&updatium::engine::RemovalScope::Managed)
    );
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "1.2.3");
    assert!(apps.join("demo.toml").exists());
    assert_eq!(
        store
            .state("demo")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.2.3")
    );
}

#[test]
fn provider_scope_without_a_hook_is_refused() {
    use updatium::engine::RemovalSelection;
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let error = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("provider-level removal is not configured"),
        "{error}"
    );
}

#[tokio::test]
async fn forget_scope_removes_local_state_but_keeps_installation_files() {
    use updatium::cleanup::download_cache_dir;
    use updatium::engine::RemovalSelection;
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let installed = home.path().join("installed.bin");
    std::fs::write(&installed, b"still installed").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&installed, false)))
        .unwrap();
    store.record_versions("demo", &["1.0.0".into()]).unwrap();
    store.event("check_ok", Some("demo"), None).unwrap();

    let cache = download_cache_dir(
        &updatium::config::HomePaths::resolve(Some(home.path())).unwrap(),
        "demo",
    );
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("asset"), b"cached").unwrap();

    let app_root = home.path().join("state/installs/demo");
    let snapshot = app_root.join("retained/snapshot-abc123");
    std::fs::create_dir_all(snapshot.join("tree")).unwrap();
    std::fs::write(
        snapshot.join("manifest.json"),
        r#"{"format":1,"version":"1.0.0","created_nanos":1}"#,
    )
    .unwrap();
    std::fs::write(snapshot.join("tree/file"), b"old").unwrap();
    let staging = app_root.join(".updatium-staging-abc123");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(
        app_root.join(".updatium-staging-abc123.owner"),
        b"updatium-staging-v1\n",
    )
    .unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, false, true))
        .unwrap();
    let forget = preview.forget.as_ref().expect("forget preview");
    assert_eq!(preview.scopes, vec![updatium::engine::RemovalScope::Forget]);
    assert!(forget.configuration.is_some());
    assert_eq!(forget.retained_snapshots, vec![snapshot.clone()]);
    assert_eq!(forget.staging, vec![staging.clone()]);
    assert!(preview.removable.is_empty());
    engine.apply_uninstall("demo", &preview).await.unwrap();

    assert!(!home.path().join("config/apps.d/demo.toml").exists());
    assert!(!cache.exists());
    assert!(!snapshot.exists());
    assert!(!staging.exists());
    assert_eq!(std::fs::read(&installed).unwrap(), b"still installed");
    assert!(store.list_apps().unwrap().is_empty());
    assert!(store.known_versions("demo").unwrap().is_empty());
    assert!(store.events(Some("demo"), 10).unwrap().is_empty());
    assert!(store.install_target("demo").unwrap().is_none());
}

#[tokio::test]
async fn provider_hook_nonzero_exit_is_reported_without_mutation() {
    use updatium::engine::RemovalSelection;
    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        r#"
id = "demo"
provider = "html-links"
url = "https://example.com/"
link_regex = 'href="(?P<href>[^\"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
[install]
type = "appimage"
uninstall_cmd = ["sh", "-c", "echo boom >&2; exit 7"]
"#,
    )
    .unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.record_install("demo", "1.0.0", None).unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap();
    let error = engine.apply_uninstall("demo", &preview).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("exit code 7"), "{message}");
    assert!(message.contains("boom"), "{message}");
    assert!(apps.join("demo.toml").exists());
    assert_eq!(
        store
            .state("demo")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn managed_uninstall_and_forget_work_after_untrack() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    std::fs::write(&managed, b"owned").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    let mode = std::fs::metadata(&managed).unwrap().permissions().mode() & 0o7777;
    let fingerprint = format!("file:{mode:o}:{}", hex::encode(Sha256::digest(b"owned")));
    let manifest = serde_json::json!([
        {"path": managed, "fingerprint": fingerprint, "installation": true}
    ]);
    let db = rusqlite::Connection::open(home.path().join("state/state.db")).unwrap();
    db.execute(
        "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', ?1)",
        [manifest.to_string()],
    )
    .unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let untrack = engine.preview_untrack("demo").unwrap();
    engine.apply_untrack("demo", &untrack).unwrap();
    assert!(!home.path().join("config/apps.d/demo.toml").exists());

    let preview = engine.preview_uninstall("demo").unwrap();
    assert_eq!(preview.removable.len(), 1, "{preview:?}");
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(!managed.exists());
    assert!(!root.exists());
    assert!(engine.installed_version("demo").await.unwrap().is_none());

    let preview = engine
        .preview_uninstall_with(
            "demo",
            updatium::engine::RemovalSelection::new(false, false, true),
        )
        .unwrap();
    assert!(preview.forget.as_ref().unwrap().configuration.is_none());
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(store.list_apps().unwrap().is_empty());
    assert!(store.state("demo").unwrap().is_none());
}

#[tokio::test]
async fn provider_removal_uses_persisted_hook_after_untrack() {
    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let marker = home.path().join("provider-marker");
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "command"
check_cmd = ["sh", "-c", "printf '1.0.0\n'"]
apply_cmd = ["true"]
remove_cmd = ["sh", "-c", "printf '%s' \"$1\" > {}", "sh", "{{app}}"]
[install]
type = "none"
"#,
            marker.display()
        ),
    )
    .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine
        .update(
            "demo",
            &updatium::engine::UpdateOpts {
                yes: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(report.failed.is_none(), "{report:?}");
    let record = engine.removal_record("demo").unwrap().expect("record");
    assert_eq!(record.provider, "command");
    assert_eq!(record.install_kind, "none");
    assert_eq!(record.installed_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        record.provider_hook.as_ref().unwrap().source,
        "command.remove_cmd"
    );

    let untrack = engine.preview_untrack("demo").unwrap();
    engine.apply_untrack("demo", &untrack).unwrap();
    assert!(!apps.join("demo.toml").exists());

    let preview = engine
        .preview_uninstall_with(
            "demo",
            updatium::engine::RemovalSelection::new(false, true, false),
        )
        .unwrap();
    let hook = preview.provider_removal.as_ref().expect("persisted hook");
    assert!(hook.argv.iter().any(|arg| arg == "demo"), "{hook:?}");
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "demo");
}

#[tokio::test]
async fn forget_after_untrack_removes_managed_source_checkout() {
    let repo = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .unwrap();
        assert!(status.success());
    };
    git(&["init", "-q"]);
    std::fs::write(repo.path().join("content"), b"installed").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "one"]);
    git(&["tag", "b1000"]);

    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "source-build"
repo_url = "{}"
ref_regex = '^refs/tags/b\d+$'
[build]
steps = [["cp", "content", "tool"]]
tracked_files = ["content"]
artifacts = ["tool"]
[install]
type = "dir"
"#,
            repo.path().display()
        ),
    )
    .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine.update("demo", &Default::default()).await.unwrap();
    assert!(report.installed, "{report:?}");
    let checkout = home.path().join("state/src/demo");
    assert!(checkout.exists());
    let record = engine.removal_record("demo").unwrap().expect("record");
    let recorded = record.source_checkout.expect("source checkout");
    assert!(recorded.managed);
    assert_eq!(recorded.path, checkout);

    let untrack = engine.preview_untrack("demo").unwrap();
    engine.apply_untrack("demo", &untrack).unwrap();
    let preview = engine
        .preview_uninstall_with(
            "demo",
            updatium::engine::RemovalSelection::new(false, false, true),
        )
        .unwrap();
    assert_eq!(
        preview.forget.as_ref().unwrap().source_checkout.as_deref(),
        Some(checkout.as_path())
    );
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(!checkout.exists());
}

#[tokio::test]
async fn pending_removal_marker_blocks_other_operations_and_retry_resumes() {
    use updatium::engine::{RemovalScope, RemovalSelection};

    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let fail = home.path().join("fail-provider");
    let marker = home.path().join("provider-ok");
    std::fs::write(&fail, b"fail").unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "html-links"
url = "https://example.com/"
link_regex = 'href="(?P<href>[^\"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
[install]
type = "appimage"
uninstall_cmd = ["sh", "-c", "if test -f {}; then echo boom >&2; exit 7; fi; printf ok > {}", "sh"]
"#,
            fail.display(),
            marker.display()
        ),
    )
    .unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.record_install("demo", "1.0.0", None).unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap();
    assert!(preview.pending_removal.is_none());
    let error = engine.apply_uninstall("demo", &preview).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("did not complete"), "{message}");
    assert!(message.contains("exit code 7"), "{message}");

    let pending = engine
        .pending_removal("demo")
        .unwrap()
        .expect("pending removal marker");
    assert_eq!(pending.scopes, vec![RemovalScope::Provider]);
    assert!(pending.completed.is_empty());
    assert_eq!(pending.remaining(), vec![RemovalScope::Provider]);
    assert!(pending.detail.contains("exit code 7"), "{}", pending.detail);
    assert_eq!(
        store
            .state("demo")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.0.0")
    );

    let wrong_scope = engine.preview_uninstall("demo").unwrap_err().to_string();
    assert!(wrong_scope.contains("same scopes"), "{wrong_scope}");
    let update = engine.update("demo", &Default::default()).await.unwrap();
    assert!(
        update
            .failed
            .as_deref()
            .is_some_and(|failed| failed.contains("pending or interrupted")),
        "{update:?}"
    );
    assert!(
        engine
            .approve("demo")
            .unwrap_err()
            .to_string()
            .contains("pending or interrupted")
    );
    assert!(
        engine
            .rollback_versions("demo")
            .unwrap_err()
            .to_string()
            .contains("pending or interrupted")
    );
    assert!(
        engine
            .preview_untrack("demo")
            .unwrap_err()
            .to_string()
            .contains("pending or interrupted")
    );

    std::fs::remove_file(&fail).unwrap();
    let retry = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap();
    assert!(retry.pending_removal.is_some(), "{retry:?}");
    engine.apply_uninstall("demo", &retry).await.unwrap();
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ok");
    assert!(engine.pending_removal("demo").unwrap().is_none());
}

#[tokio::test]
async fn provider_completion_is_not_repeated_when_managed_removal_fails() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use updatium::engine::{RemovalScope, RemovalSelection};

    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let count = home.path().join("provider-count");
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "command"
check_cmd = ["sh", "-c", "printf '1.0.0\n'"]
apply_cmd = ["true"]
remove_cmd = ["sh", "-c", "printf x >> {}", "sh", "{{{{app}}}}"]
[install]
type = "none"
"#,
            count.display()
        ),
    )
    .unwrap();

    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    std::fs::write(&managed, b"owned").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "command", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    let mode = std::fs::metadata(&managed).unwrap().permissions().mode() & 0o7777;
    let fingerprint = format!("file:{mode:o}:{}", hex::encode(Sha256::digest(b"owned")));
    let manifest = serde_json::json!([
        {"path": managed, "fingerprint": fingerprint, "installation": true}
    ]);
    rusqlite::Connection::open(home.path().join("state/state.db"))
        .unwrap()
        .execute(
            "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', ?1)",
            [manifest.to_string()],
        )
        .unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o555)).unwrap();
    let selection = RemovalSelection::new(true, true, false);
    let preview = engine.preview_uninstall_with("demo", selection).unwrap();
    let error = engine.apply_uninstall("demo", &preview).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("did not complete"),
        "{error:#}"
    );
    assert_eq!(std::fs::read_to_string(&count).unwrap(), "x");
    assert!(managed.exists());
    let marker = engine
        .pending_removal("demo")
        .unwrap()
        .expect("pending removal marker");
    assert_eq!(marker.completed, vec![RemovalScope::Provider]);
    assert_eq!(marker.remaining(), vec![RemovalScope::Managed]);

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let retry = engine.preview_uninstall_with("demo", selection).unwrap();
    assert!(retry.provider_removal.is_none(), "{retry:?}");
    assert!(retry.pending_removal.is_some());
    engine.apply_uninstall("demo", &retry).await.unwrap();
    assert_eq!(std::fs::read_to_string(&count).unwrap(), "x");
    assert!(!managed.exists());
    assert!(engine.pending_removal("demo").unwrap().is_none());
    assert_eq!(
        store.state("demo").unwrap().unwrap().installed_version,
        None
    );
}

#[tokio::test]
async fn desktop_command_entry_and_foreign_link_are_handled_by_ownership_proof() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let repo = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .unwrap();
        assert!(status.success());
    };
    git(&["init", "-q"]);
    std::fs::write(repo.path().join("content"), b"installed").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "one"]);
    git(&["tag", "b1000"]);

    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "source-build"
repo_url = "{}"
ref_regex = '^refs/tags/b\d+$'
[build]
steps = [["cp", "content", "tool"]]
tracked_files = ["content"]
artifacts = ["tool"]
[install]
type = "dir"
link_bins = ["tool"]
[install.desktop]
name = "Demo"
"#,
            repo.path().display()
        ),
    )
    .unwrap();
    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine.update("demo", &Default::default()).await.unwrap();
    assert!(
        report.installed && report.integration_failures.is_empty(),
        "{report:?}"
    );

    let root = home.path().join("state/installs/demo/current");
    let link = home.path().join("state/bin/tool");
    let desktop = home.path().join("state/applications/updatium.demo.desktop");
    assert!(root.join("tool").exists() && link.is_symlink() && desktop.exists());

    // Recreate the desktop entry through the desktop command, so its
    // ownership evidence comes from that path rather than installation.
    std::fs::remove_file(&desktop).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_updatium"))
        .args(["--home", home.path().to_str().unwrap(), "desktop", "demo"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "desktop command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(desktop.exists());

    // A replaced binary link is foreign to the recorded fingerprint and
    // must be preserved, while the proven file and desktop entry are removed.
    std::fs::remove_file(&link).unwrap();
    symlink("/bin/true", &link).unwrap();
    let preview = engine.preview_uninstall("demo").unwrap();
    assert!(
        preview
            .removable
            .iter()
            .any(|path| path == &desktop.display().to_string())
    );
    assert!(
        preview
            .removable
            .iter()
            .any(|path| path == &root.join("tool").display().to_string())
    );
    assert!(
        !preview
            .removable
            .iter()
            .any(|path| path == &link.display().to_string())
    );
    engine.apply_uninstall("demo", &preview).await.unwrap();
    assert!(!desktop.exists());
    assert!(!root.join("tool").exists());
    assert!(link.is_symlink());
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("/bin/true"));
}

fn run_cli_json(home: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_updatium"))
        .arg("--home")
        .arg(home)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), value)
}

#[test]
fn cli_forget_requires_typed_confirmation_and_reports_json() {
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.record_install("demo", "1.0.0", None).unwrap();
    store.record_versions("demo", &["1.0.0".into()]).unwrap();
    store.event("check_ok", Some("demo"), None).unwrap();

    let (code, preview) = run_cli_json(home.path(), &["uninstall", "demo", "--forget"]);
    assert_eq!(code, 0, "{preview}");
    assert!(preview["applied"].is_null(), "{preview}");
    assert!(preview["error"].is_null(), "{preview}");

    for args in [
        vec!["uninstall", "demo", "--forget", "--yes"],
        vec![
            "uninstall",
            "demo",
            "--forget",
            "--yes",
            "--confirm-forget",
            "other",
        ],
    ] {
        let (code, refused) = run_cli_json(home.path(), &args);
        assert_eq!(code, 1, "{refused}");
        assert!(refused["applied"].is_null(), "{refused}");
        assert!(
            refused["error"]
                .as_str()
                .is_some_and(|error| error.contains("refusing to forget")),
            "{refused}"
        );
        assert!(home.path().join("config/apps.d/demo.toml").exists());
        assert!(!store.list_apps().unwrap().is_empty());
    }

    let (code, applied) = run_cli_json(
        home.path(),
        &[
            "uninstall",
            "demo",
            "--forget",
            "--yes",
            "--confirm-forget",
            "demo",
        ],
    );
    assert_eq!(code, 0, "{applied}");
    assert_eq!(applied["applied"]["scopes"], serde_json::json!(["forget"]));
    assert!(applied["error"].is_null(), "{applied}");
    assert!(!home.path().join("config/apps.d/demo.toml").exists());
    assert!(store.list_apps().unwrap().is_empty());
}

#[test]
fn cli_pending_provider_removal_reports_exit_2_then_resumes() {
    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let fail = home.path().join("fail-provider");
    let marker = home.path().join("provider-ok");
    std::fs::write(&fail, b"fail").unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "html-links"
url = "https://example.com/"
link_regex = 'href="(?P<href>[^\"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
[install]
type = "appimage"
uninstall_cmd = ["sh", "-c", "if test -f {}; then echo boom >&2; exit 7; fi; printf ok > {}", "sh"]
"#,
            fail.display(),
            marker.display()
        ),
    )
    .unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.record_install("demo", "1.0.0", None).unwrap();

    let (code, failed) = run_cli_json(home.path(), &["uninstall", "demo", "--provider", "--yes"]);
    assert_eq!(code, 2, "{failed}");
    assert!(failed["applied"].is_null(), "{failed}");
    assert!(
        failed["error"]
            .as_str()
            .is_some_and(|error| error.contains("did not complete")),
        "{failed}"
    );
    assert_eq!(
        failed["pending_removal"]["scopes"],
        serde_json::json!(["provider"])
    );
    assert_eq!(
        store
            .state("demo")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.0.0")
    );

    std::fs::remove_file(&fail).unwrap();
    let (code, applied) = run_cli_json(home.path(), &["uninstall", "demo", "--provider", "--yes"]);
    assert_eq!(code, 0, "{applied}");
    assert!(applied["error"].is_null(), "{applied}");
    assert!(applied["pending_removal"].is_null(), "{applied}");
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ok");
}

#[tokio::test]
async fn malformed_ownership_manifest_is_refused_without_deletion() {
    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    std::fs::write(&managed, b"owned").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    rusqlite::Connection::open(home.path().join("state/state.db"))
        .unwrap()
        .execute(
            "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', '{not json')",
            [],
        )
        .unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let error = engine.preview_uninstall("demo").unwrap_err().to_string();
    assert!(error.contains("invalid ownership manifest"), "{error}");
    assert!(managed.exists());
    assert_eq!(
        store
            .state("demo")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn provider_hook_timeout_leaves_pending_marker_and_state() {
    use updatium::engine::{RemovalScope, RemovalSelection};

    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        r#"
id = "demo"
provider = "html-links"
url = "https://example.com/"
link_regex = 'href="(?P<href>[^\"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
[install]
type = "appimage"
timeout_secs = 1
uninstall_cmd = ["sh", "-c", "sleep 3"]
"#,
    )
    .unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store.record_install("demo", "1.0.0", None).unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap();
    let error = engine.apply_uninstall("demo", &preview).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("timed out"), "{message}");
    let marker = engine
        .pending_removal("demo")
        .unwrap()
        .expect("pending removal marker");
    assert_eq!(marker.scopes, vec![RemovalScope::Provider]);
    assert_eq!(marker.remaining(), vec![RemovalScope::Provider]);
    assert_eq!(
        store
            .state("demo")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn legacy_config_free_provider_is_refused_but_managed_and_forget_work() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    setup(home.path());
    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    std::fs::write(&managed, b"owned").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    // Deliberately use the legacy record_install wrapper: no removal record.
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    let mode = std::fs::metadata(&managed).unwrap().permissions().mode() & 0o7777;
    let fingerprint = format!("file:{mode:o}:{}", hex::encode(Sha256::digest(b"owned")));
    let manifest = serde_json::json!([
        {"path": managed, "fingerprint": fingerprint, "installation": true}
    ]);
    rusqlite::Connection::open(home.path().join("state/state.db"))
        .unwrap()
        .execute(
            "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', ?1)",
            [manifest.to_string()],
        )
        .unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let untrack = engine.preview_untrack("demo").unwrap();
    engine.apply_untrack("demo", &untrack).unwrap();
    assert!(!home.path().join("config/apps.d/demo.toml").exists());

    let error = engine
        .preview_uninstall_with(
            "demo",
            updatium::engine::RemovalSelection::new(false, true, false),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("no persisted removal record"), "{error}");

    let managed_preview = engine.preview_uninstall("demo").unwrap();
    assert!(
        managed_preview
            .removable
            .iter()
            .any(|path| path == &managed.display().to_string())
    );
    engine
        .apply_uninstall("demo", &managed_preview)
        .await
        .unwrap();
    assert!(!managed.exists());

    // Repeated managed removal after success is a harmless no-op preview/apply.
    let repeated = engine.preview_uninstall("demo").unwrap();
    assert!(repeated.removable.is_empty(), "{repeated:?}");
    engine.apply_uninstall("demo", &repeated).await.unwrap();

    let forget = engine
        .preview_uninstall_with(
            "demo",
            updatium::engine::RemovalSelection::new(false, false, true),
        )
        .unwrap();
    assert!(forget.forget.is_some(), "{forget:?}");
    engine.apply_uninstall("demo", &forget).await.unwrap();
    assert!(store.list_apps().unwrap().is_empty());
}

#[tokio::test]
async fn unselected_removal_scopes_remain_untouched() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use updatium::engine::RemovalSelection;

    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("config/apps.d");
    std::fs::create_dir_all(&apps).unwrap();
    let count = home.path().join("provider-count");
    std::fs::write(
        apps.join("demo.toml"),
        format!(
            r#"
id = "demo"
provider = "command"
check_cmd = ["sh", "-c", "printf '1.0.0\n'"]
apply_cmd = ["true"]
remove_cmd = ["sh", "-c", "printf x >> {}", "sh", "{{{{app}}}}"]
[install]
type = "none"
"#,
            count.display()
        ),
    )
    .unwrap();
    let cache_key = hex::encode(Sha256::digest(b"demo"));
    let cache = home
        .path()
        .join("cache/downloads")
        .join(cache_key)
        .join("blob");
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    std::fs::write(&cache, b"cached").unwrap();

    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    std::fs::write(&managed, b"owned").unwrap();
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "command", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    store.record_versions("demo", &["1.0.0".into()]).unwrap();
    let mode = std::fs::metadata(&managed).unwrap().permissions().mode() & 0o7777;
    let fingerprint = format!("file:{mode:o}:{}", hex::encode(Sha256::digest(b"owned")));
    let manifest = serde_json::json!([
        {"path": managed, "fingerprint": fingerprint, "installation": true}
    ]);
    rusqlite::Connection::open(home.path().join("state/state.db"))
        .unwrap()
        .execute(
            "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', ?1)",
            [manifest.to_string()],
        )
        .unwrap();

    let engine = Engine::new(Some(home.path())).unwrap();
    let config = apps.join("demo.toml");

    // Managed only: provider hook, configuration, cache, and history remain.
    let managed_preview = engine.preview_uninstall("demo").unwrap();
    engine
        .apply_uninstall("demo", &managed_preview)
        .await
        .unwrap();
    assert!(!managed.exists());
    assert!(!count.exists());
    assert!(config.exists() && cache.exists());
    assert!(!store.events(Some("demo"), 20).unwrap().is_empty());
    assert!(store.state("demo").unwrap().is_some());

    // Provider only: forget artifacts remain.
    let provider_preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, true, false))
        .unwrap();
    engine
        .apply_uninstall("demo", &provider_preview)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&count).unwrap(), "x");
    assert!(config.exists() && cache.exists());
    assert!(!store.events(Some("demo"), 20).unwrap().is_empty());

    // Forget only: local state finally goes.
    let forget_preview = engine
        .preview_uninstall_with("demo", RemovalSelection::new(false, false, true))
        .unwrap();
    engine
        .apply_uninstall("demo", &forget_preview)
        .await
        .unwrap();
    assert!(!config.exists() && !cache.exists());
    assert!(store.list_apps().unwrap().is_empty());
}
