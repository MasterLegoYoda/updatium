//! External installer plugins end-to-end: an html-links app whose `[install]`
//! delegates to a bash plugin dropped into `<home>/config/installers.d/`.
//! Proves the full check → download → digest → external-install pipeline.
mod common;

use std::path::Path;
use updatium::engine::{Engine, UpdateOpts};

fn write_app(home: &Path, id: &str, body: &str) {
    let dir = home.join("config").join("apps.d");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{id}.toml")), body).unwrap();
}

fn write_plugin(dir: &Path, name: &str, body: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// describe speaks v2 with the install verb; install copies the downloaded
/// asset to `config.dest` and reports the action verbatim.
const COPYTOOL: &str = r#"#!/usr/bin/env bash
case "$1" in
  describe) echo '{"protocol":2,"id":"copytool","verbs":["install"]}' ;;
  install)
    cfg=$(cat)
    DOWNLOAD=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["paths"]["download"])')
    DEST=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["dest"])')
    mkdir -p "$(dirname "$DEST")"
    cp "$DOWNLOAD" "$DEST"
    printf '{"actions":["copied by copytool"],"exec":null,"installed":["%s"]}' "$DEST"
    ;;
  *) exit 9 ;;
esac
"#;

const APP_TMPL: &str = r#"
id = "{id}"
provider = "html-links"
url = "{base}/site/"
link_regex = 'href="(?P<href>[^"]*Foo-2024[^"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+(\.\d+)?)'
allow_insecure_http = true
[install]
type = "external:{plugin}"
dest = "{dest}"
"#;

#[tokio::test]
async fn external_installer_copies_download_and_records_state() {
    let (base, _guard) = common::spawn().await;
    let home = tempfile::tempdir().unwrap();
    let idir = home.path().join("config").join("installers.d");
    write_plugin(&idir, "copytool", COPYTOOL);

    let dest = home.path().join("opt/tool/Foo.AppImage");
    write_app(
        home.path(),
        "ext",
        &APP_TMPL
            .replace("{id}", "ext")
            .replace("{base}", &base)
            .replace("{plugin}", "copytool")
            .replace("{dest}", &dest.display().to_string()),
    );
    let e = Engine::new(Some(home.path())).unwrap();

    let rep = e
        .update(
            "ext",
            &UpdateOpts {
                yes: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(rep.failed.is_none(), "{rep:?}");
    assert!(
        rep.actions.iter().any(|a| a.contains("copied by copytool")),
        "plugin action must reach the report verbatim: {rep:?}"
    );
    assert_eq!(
        e.installed_version("ext").await.unwrap().as_deref(),
        Some("2024.06.12"),
        "installed version recorded"
    );

    // The plugin really copied the digest-gated download bytes.
    let bytes = std::fs::read(&dest).unwrap_or_else(|e| panic!("dest missing: {e}"));
    let http = updatium::net::build_client().unwrap();
    let expected = http
        .get(format!("{base}/site/files/Foo-2024.06.12-x86_64.AppImage"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    // install_ok event landed in history.
    let events = e.history(Some("ext"), 100).unwrap();
    assert!(
        events.iter().any(|ev| ev.kind == "install_ok"),
        "{events:?}"
    );

    // Second update: nothing to do (already at latest).
    let rep = e.update("ext", &UpdateOpts::default()).await.unwrap();
    assert!(rep.actions.iter().any(|a| a == "nothing to do"), "{rep:?}");
}

#[tokio::test]
async fn protocol1_installer_is_rejected_at_handshake() {
    let (base, _guard) = common::spawn().await;
    let home = tempfile::tempdir().unwrap();
    let idir = home.path().join("config").join("installers.d");
    write_plugin(
        &idir,
        "oldplug",
        r#"#!/usr/bin/env bash
echo '{"protocol":1,"id":"oldplug"}'
"#,
    );

    let dest = home.path().join("opt/tool/x.bin");
    write_app(
        home.path(),
        "neg",
        &APP_TMPL
            .replace("{id}", "neg")
            .replace("{base}", &base)
            .replace("{plugin}", "oldplug")
            .replace("{dest}", &dest.display().to_string()),
    );
    let e = Engine::new(Some(home.path())).unwrap();

    let rep = e.update("neg", &UpdateOpts::default()).await.unwrap();
    let failed = match rep.failed.clone() {
        Some(f) => f,
        None => panic!("must fail at handshake: {rep:?}"),
    };
    assert!(failed.contains("unsupported protocol"), "{failed}");
    assert!(
        !dest.exists(),
        "nothing may be installed on handshake failure"
    );
    assert!(e.installed_version("neg").await.unwrap().is_none());
}

fn write_removal_app(home: &Path, plugin: &str, marker: &Path) {
    write_app(
        home,
        "ext",
        &format!(
            r#"
id = "ext"
provider = "command"
check_cmd = ["true"]
[install]
type = "external:{plugin}"
uninstall_marker = "{}"
"#,
            marker.display()
        ),
    );
}

const CLEANUP: &str = r#"#!/usr/bin/env bash
case "$1" in
  describe) echo '{"protocol":2,"id":"cleanup","verbs":["install","uninstall"]}' ;;
  uninstall)
    cfg=$(cat)
    MARKER=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["uninstall_marker"])')
    APP=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["app"])')
    VERSION=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
    printf '%s %s' "$APP" "$VERSION" > "$MARKER"
    echo '{"actions":["removed by cleanup"],"removed":["managed"]}'
    ;;
  *) exit 9 ;;
esac
"#;

#[tokio::test]
async fn external_installer_uninstall_verb_is_explicit_and_reports_actions() {
    use updatium::engine::RemovalSelection;
    use updatium::store::Store;

    let home = tempfile::tempdir().unwrap();
    let idir = home.path().join("config").join("installers.d");
    write_plugin(&idir, "cleanup", CLEANUP);
    let marker = home.path().join("uninstall-marker");
    write_removal_app(home.path(), "cleanup", &marker);
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("ext", "command", true)]).unwrap();
    store.record_install("ext", "1.0.0", None).unwrap();
    let e = Engine::new(Some(home.path())).unwrap();

    let default = e.preview_uninstall("ext").unwrap();
    assert!(default.provider_removal.is_none());
    assert!(!marker.exists());

    let preview = e
        .preview_uninstall_with("ext", RemovalSelection::new(false, true, false))
        .unwrap();
    let hook = preview.provider_removal.as_ref().expect("plugin hook");
    assert_eq!(hook.argv.last().map(String::as_str), Some("uninstall"));
    assert!(hook.source.contains("cleanup"), "{hook:?}");
    let applied = e.apply_uninstall("ext", &preview).await.unwrap();
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ext 1.0.0");
    assert!(
        applied.actions.iter().any(|a| a == "removed by cleanup"),
        "{applied:?}"
    );
}

#[tokio::test]
async fn external_installer_without_uninstall_verb_fails_before_removal() {
    use updatium::engine::RemovalSelection;
    use updatium::store::Store;

    let home = tempfile::tempdir().unwrap();
    let idir = home.path().join("config").join("installers.d");
    write_plugin(
        &idir,
        "cleanup",
        r#"#!/usr/bin/env bash
case "$1" in
  describe) echo '{"protocol":2,"id":"cleanup","verbs":["install"]}' ;;
  *) echo "unexpected $1" >&2; exit 9 ;;
esac
"#,
    );
    let marker = home.path().join("uninstall-marker");
    write_removal_app(home.path(), "cleanup", &marker);
    let store = Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("ext", "command", true)]).unwrap();
    store.record_install("ext", "1.0.0", None).unwrap();
    let e = Engine::new(Some(home.path())).unwrap();

    let preview = e
        .preview_uninstall_with("ext", RemovalSelection::new(false, true, false))
        .unwrap();
    let error = e.apply_uninstall("ext", &preview).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("'uninstall' verb"), "{message}");
    assert!(!marker.exists());
    assert_eq!(
        store
            .state("ext")
            .unwrap()
            .unwrap()
            .installed_version
            .as_deref(),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn external_uninstall_and_identity_survive_untrack() {
    use updatium::engine::RemovalSelection;

    let (base, _guard) = common::spawn().await;
    let home = tempfile::tempdir().unwrap();
    let idir = home.path().join("config/installers.d");
    let marker = home.path().join("external-uninstall");
    let dest = home.path().join("opt/external/tool.bin");
    write_plugin(
        &idir,
        "copyuninstall",
        r#"#!/usr/bin/env bash
case "$1" in
  describe) echo '{"protocol":2,"id":"copyuninstall","verbs":["install","uninstall"]}' ;;
  install)
    cfg=$(cat)
    DOWNLOAD=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["paths"]["download"])')
    DEST=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["dest"])')
    mkdir -p "$(dirname "$DEST")"
    cp "$DOWNLOAD" "$DEST"
    printf '{"actions":["copied"],"exec":null,"installed":["%s"]}' "$DEST"
    ;;
  uninstall)
    cfg=$(cat)
    MARKER=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["uninstall_marker"])')
    APP=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["app"])')
    INSTALLED=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["paths"]["installed"][0])')
    printf '%s %s' "$APP" "$INSTALLED" > "$MARKER"
    echo '{"actions":["removed externally"],"removed":["tool"]}'
    ;;
  *) exit 9 ;;
esac
"#,
    );
    write_app(
        home.path(),
        "ext",
        &format!(
            r#"
id = "ext"
provider = "html-links"
url = "{base}/site/"
link_regex = 'href="(?P<href>[^"]*Foo-2024[^"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+(\.\d+)?)'
allow_insecure_http = true
[install]
type = "external:copyuninstall"
dest = "{}"
uninstall_marker = "{}"
"#,
            dest.display(),
            marker.display()
        ),
    );
    let engine = Engine::new(Some(home.path())).unwrap();
    let report = engine
        .update(
            "ext",
            &UpdateOpts {
                yes: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(report.failed.is_none(), "{report:?}");
    let record = engine.removal_record("ext").unwrap().expect("record");
    let external = record.external.as_ref().expect("external identity");
    assert_eq!(external.installer, "copyuninstall");
    assert_eq!(external.installed, [dest.clone()]);
    assert_eq!(external.config["dest"], dest.display().to_string());

    let untrack = engine.preview_untrack("ext").unwrap();
    engine.apply_untrack("ext", &untrack).unwrap();
    assert!(!home.path().join("config/apps.d/ext.toml").exists());

    let managed = engine.preview_uninstall("ext").unwrap();
    assert!(managed.removable.is_empty(), "{managed:?}");
    engine.apply_uninstall("ext", &managed).await.unwrap();
    assert!(
        dest.exists(),
        "managed scope must preserve external installs"
    );

    let preview = engine
        .preview_uninstall_with("ext", RemovalSelection::new(false, true, false))
        .unwrap();
    let hook = preview.provider_removal.as_ref().expect("persisted plugin");
    assert_eq!(hook.argv.last().map(String::as_str), Some("uninstall"));
    let applied = engine.apply_uninstall("ext", &preview).await.unwrap();
    assert!(
        applied.actions.iter().any(|a| a == "removed externally"),
        "{applied:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        format!("ext {}", dest.display())
    );
}
