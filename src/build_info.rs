//! Build provenance embedded by `build.rs`.
//!
//! A source build records its Git revision (plus a dirty-tree marker) so
//! self-update can prove whether the selected revision is already installed.
//! Builds without repository metadata report an unknown identity rather than
//! pretending an unchanged package version means an unchanged executable.

use serde::Serialize;

/// Package version shown by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Full Git revision of the source build, when one was available.
pub const REVISION: Option<&str> = option_env!("UPDATIUM_BUILD_REVISION");

/// True when tracked files had uncommitted changes at build time.
pub const DIRTY: bool = option_env!("UPDATIUM_BUILD_DIRTY").is_some();

/// A short revision suitable for status output.
pub fn short_revision(revision: &str) -> &str {
    &revision[..revision.len().min(12)]
}

/// Machine-readable provenance for the running binary and for candidate
/// validation by `self-update`.
#[derive(Debug, Clone, Serialize)]
pub struct Info {
    pub version: &'static str,
    pub revision: Option<&'static str>,
    pub dirty: bool,
}

pub fn info() -> Info {
    Info {
        version: VERSION,
        revision: REVISION,
        dirty: DIRTY,
    }
}
