//! Embed the Git revision (and dirty flag) of a source build.
//!
//! Self-update uses this identity to distinguish “already at the selected
//! revision” from “built from something unknown”; package version strings alone
//! are not enough because revisions do not necessarily change them.

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/index");
    println!("cargo:rerun-if-env-changed=UPDATIUM_BUILD_REVISION");
    println!("cargo:rerun-if-env-changed=UPDATIUM_BUILD_DIRTY");

    // Repository metadata always wins inside a checkout. The environment
    // override exists for tarball/reproducible builds and must not leak into a
    // self-update's isolated checkout (an inherited variable would otherwise
    // label the new executable with the old process's revision).
    let repository_revision = repository_revision();
    let revision = repository_revision.clone().or_else(|| {
        std::env::var("UPDATIUM_BUILD_REVISION")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| valid_revision(value))
    });
    if let Some(revision) = revision {
        println!("cargo:rustc-env=UPDATIUM_BUILD_REVISION={revision}");
    }

    let dirty = if repository_revision.is_some() {
        repository_dirty()
    } else {
        match std::env::var("UPDATIUM_BUILD_DIRTY") {
            Ok(value) => matches!(value.trim(), "1" | "true" | "yes"),
            Err(_) => false,
        }
    };
    if dirty {
        println!("cargo:rustc-env=UPDATIUM_BUILD_DIRTY=1");
    }
}

/// Accept a full commit hash, or a short hash supplied by a build system.
fn valid_revision(value: &str) -> bool {
    (7..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Only use Git metadata when this package root is the repository root. A
/// source tarball extracted beneath an unrelated checkout must not inherit that
/// checkout's revision.
fn repository_revision() -> Option<String> {
    let root = std::env::var_os("CARGO_MANIFEST_DIR")?;
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let root = std::fs::canonicalize(Path::new(&root)).ok()?;
    let top = std::fs::canonicalize(Path::new(top.trim())).ok()?;
    if root != top {
        return None;
    }
    let revision = git(&["rev-parse", "HEAD"])?;
    let revision = revision.trim().to_owned();
    valid_revision(&revision).then_some(revision)
}

fn repository_dirty() -> bool {
    repository_revision().is_some()
        && git(&["status", "--porcelain", "--untracked-files=no"])
            .map_or(true, |status| !status.trim().is_empty())
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}
