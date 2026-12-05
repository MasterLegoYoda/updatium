//! Cross-process advisory locks that separate self-update from mutating work.
//!
//! Updates and interactive dashboards hold a shared lock for their lifetime;
//! self-update takes the exclusive lock. Locks are advisory and non-blocking:
//! callers get an actionable error instead of hanging behind a long build.

use crate::config::HomePaths;
use anyhow::{Context, Result};
use std::fs::{File, OpenOptions};

fn open(home: &HomePaths) -> Result<File> {
    std::fs::create_dir_all(&home.state_dir)
        .with_context(|| format!("creating {}", home.state_dir.display()))?;
    let path = home.state_dir.join("operations.lock");
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))
}

/// Hold a shared operation lock (updates and interactive sessions).
pub fn try_shared(home: &HomePaths, operation: &str) -> Result<File> {
    let file = open(home)?;
    file.try_lock_shared().with_context(|| {
        format!(
            "cannot start {operation}: a self-update or another exclusive Updatium operation is running"
        )
    })?;
    Ok(file)
}

/// Hold the exclusive operation lock (self-update). Blocks out updates and
/// interactive sessions, which hold the shared lock.
pub fn try_exclusive(home: &HomePaths) -> Result<File> {
    let file = open(home)?;
    file.try_lock().with_context(|| {
        "cannot start self-update: another Updatium operation (update, TUI session, or \
         self-update) is running; wait for it to finish and try again"
            .to_string()
    })?;
    Ok(file)
}
