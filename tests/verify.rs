//! Non-mutating installed-file verification: manifest drift, foreign paths,
//! JSON output, and CLI exit statuses.

use sha2::{Digest as _, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use updatium::engine::{Engine, VerifiedFileStatus};

fn fingerprint(path: &Path) -> String {
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    format!(
        "file:{mode:o}:{}",
        hex::encode(Sha256::digest(std::fs::read(path).unwrap()))
    )
}

fn insert_manifest(home: &Path, entries: serde_json::Value) {
    let db = rusqlite::Connection::open(home.join("state/state.db")).unwrap();
    db.execute(
        "INSERT INTO ownership_manifests(app_id, manifest) VALUES('demo', ?1)",
        [entries.to_string()],
    )
    .unwrap();
}

/// Create an installation target with one owned file and return both paths.
fn setup(home: &Path) -> (PathBuf, PathBuf) {
    let root = home.join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let managed = root.join("managed");
    std::fs::write(&managed, b"payload").unwrap();
    let store = updatium::store::Store::open(&home.join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    (root, managed)
}

fn entry(path: &Path, fingerprint: &str) -> serde_json::Value {
    serde_json::json!({
        "path": path,
        "fingerprint": fingerprint,
        "installation": true,
    })
}

fn verify_report(path: &Path) -> (i32, serde_json::Value) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_updatium"))
        .arg("--home")
        .arg(path)
        .args(["--json", "verify", "demo"])
        .output()
        .unwrap();
    assert!(
        output.status.code().is_some(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "bad JSON {error}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), report)
}

#[test]
fn verification_reports_drift_without_repairing_anything() {
    let home = tempfile::tempdir().unwrap();
    let (root, managed) = setup(home.path());
    let original = fingerprint(&managed);
    insert_manifest(home.path(), serde_json::json!([entry(&managed, &original)]));

    let engine = Engine::new(Some(home.path())).unwrap();
    let clean = engine.verify_installed("demo").unwrap();
    assert!(clean.ok, "{clean:?}");
    assert!(clean.manifest);
    assert_eq!(clean.counts.unchanged, 1);
    assert_eq!(clean.files[0].status, VerifiedFileStatus::Unchanged);

    // Clean state also exits zero through the CLI.
    let (code, report) = verify_report(home.path());
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["ok"], true);

    std::fs::write(&managed, b"tampered").unwrap();
    let modified = engine.verify_installed("demo").unwrap();
    assert!(!modified.ok);
    assert_eq!(modified.counts.modified, 1);
    let file = modified
        .files
        .iter()
        .find(|file| file.path == managed)
        .unwrap();
    assert_eq!(file.status, VerifiedFileStatus::Modified);
    assert_eq!(
        file.expected_fingerprint.as_deref(),
        Some(original.as_str())
    );
    assert_ne!(file.actual_fingerprint.as_deref(), Some(original.as_str()));
    assert_eq!(std::fs::read(&managed).unwrap(), b"tampered");

    let (code, report) = verify_report(home.path());
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["ok"], false);
    assert_eq!(report["counts"]["modified"], 1);
    assert_eq!(
        report["files"][0]["status"], "modified",
        "CLI JSON must carry per-file status"
    );
    assert_eq!(report["files"][0]["expected_fingerprint"], original);
    assert!(
        report["files"][0]["actual_fingerprint"].is_string(),
        "{report}"
    );
    assert_eq!(std::fs::read(&managed).unwrap(), b"tampered");

    let foreign = root.join("unknown");
    std::fs::write(&foreign, b"not ours").unwrap();
    let with_foreign = engine.verify_installed("demo").unwrap();
    assert_eq!(with_foreign.counts.foreign, 1);
    let foreign_file = with_foreign
        .files
        .iter()
        .find(|file| file.path == foreign)
        .unwrap();
    assert_eq!(foreign_file.status, VerifiedFileStatus::Foreign);
    assert!(with_foreign.files.iter().any(|file| {
        file.status == VerifiedFileStatus::Foreign && file.expected_fingerprint.is_none()
    }));
    assert_eq!(std::fs::read(&foreign).unwrap(), b"not ours");

    std::fs::remove_file(&managed).unwrap();
    std::fs::remove_file(&foreign).unwrap();
    let (code, report) = verify_report(home.path());
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["counts"]["missing"], 1);
    assert_eq!(report["files"][0]["status"], "missing");
    assert_eq!(report["files"][0]["expected_fingerprint"], original);
    assert!(
        report["files"][0]["actual_fingerprint"].is_null(),
        "{report}"
    );
    assert!(!managed.exists(), "verification must not recreate files");
}

#[test]
fn verification_without_a_manifest_is_nonzero_but_read_only() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("state/installs/demo/current");
    std::fs::create_dir_all(&root).unwrap();
    let store = updatium::store::Store::open(&home.path().join("state/state.db")).unwrap();
    store.sync_apps(&[("demo", "html-links", true)]).unwrap();
    store
        .record_install("demo", "1.0.0", Some((&root, true)))
        .unwrap();
    drop(store);

    let (code, report) = verify_report(home.path());
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["manifest"], false);
    assert_eq!(report["ok"], false);
    assert!(report["counts"]["foreign"].as_u64().unwrap_or(0) == 0);
    assert!(!root.join("managed").exists());
}
