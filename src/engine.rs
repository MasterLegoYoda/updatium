//! Orchestration: check/update pipelines, approval gate, notifications.
//!
//! Load-bearing: `update()` executes the 8-step pipeline in the exact order
//! documented in the design; the script-integrity gate (step 5) stops the
//! pipeline before any build step runs when tracked files changed.

use crate::config::{
    self, AppFile, DigestPolicy, GlobalConfig, HomePaths, InstallType, SignaturePolicy, SourceKind,
};
use crate::exec;
use crate::hash;
use crate::installer::{self, InstallOutcome};
use crate::net::{self, DownloadOpts};
use crate::provider::{self, Release};
use crate::removal::{
    AptIdentity, DebIdentity, ExternalIdentity, FlatpakIdentity, RecordedCheckout, RecordedTarget,
    RemovalRecord, StoredRemovalHook,
};
use crate::store::Store;
use crate::version::cmp_version;
use anyhow::{Context as _, Result, bail};
use futures::stream::StreamExt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "ownership.rs"]
pub(crate) mod ownership;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RemovalScope {
    /// Individually proven managed files, binary links, and desktop entries.
    Managed,
    /// A configured provider/installer removal hook (never inferred).
    Provider,
    /// Configuration, database rows, caches, retained snapshots, and history.
    Forget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RemovalSelection {
    pub managed: bool,
    pub provider: bool,
    pub forget: bool,
}

impl RemovalSelection {
    /// Select exactly the requested scopes. An empty selection keeps the
    /// historical `uninstall` default: managed files and integration only.
    pub fn new(managed: bool, provider: bool, forget: bool) -> Self {
        if managed || provider || forget {
            Self {
                managed,
                provider,
                forget,
            }
        } else {
            Self {
                managed: true,
                provider: false,
                forget: false,
            }
        }
    }

    pub const fn managed_only() -> Self {
        Self {
            managed: true,
            provider: false,
            forget: false,
        }
    }

    pub fn enabled(&self, scope: RemovalScope) -> bool {
        match scope {
            RemovalScope::Managed => self.managed,
            RemovalScope::Provider => self.provider,
            RemovalScope::Forget => self.forget,
        }
    }

    pub fn scopes(&self) -> Vec<RemovalScope> {
        [
            RemovalScope::Managed,
            RemovalScope::Provider,
            RemovalScope::Forget,
        ]
        .into_iter()
        .filter(|scope| self.enabled(*scope))
        .collect()
    }

    pub fn from_scopes(scopes: &[RemovalScope]) -> Self {
        Self {
            managed: scopes.contains(&RemovalScope::Managed),
            provider: scopes.contains(&RemovalScope::Provider),
            forget: scopes.contains(&RemovalScope::Forget),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ForgetPreview {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<PathBuf>,
    /// App-keyed download cache directory, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downloads: Option<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub retained_snapshots: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub staging: Vec<PathBuf>,
    /// Managed source-build checkout. A configured `source_dir` is preserved
    /// and never appears here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_checkout: Option<PathBuf>,
    pub database_rows: bool,
    pub history_events: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RemovalPreview {
    pub app_id: String,
    pub operation: String,
    pub scopes: Vec<RemovalScope>,
    pub removable: Vec<String>,
    pub preserved: Vec<String>,
    pub limitations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_removal: Option<crate::installer::RemovalHook>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forget: Option<ForgetPreview>,
    /// Persisted incomplete-removal marker, when a previous attempt stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_removal: Option<PendingRemoval>,
    /// Populated after application only; never part of the confirmed scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
}

pub const PENDING_REMOVAL_FORMAT: u32 = 1;

/// Durable marker written under the app lock before any destructive removal
/// scope runs. It records the selected scopes, the scopes that completed
/// successfully, and the latest failure/detail so a retry can report exactly
/// what remains without repeating completed provider effects.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingRemoval {
    pub format: u32,
    pub started_at: String,
    pub scopes: Vec<RemovalScope>,
    pub completed: Vec<RemovalScope>,
    #[serde(default)]
    pub detail: String,
}

impl PendingRemoval {
    pub fn parse(raw: &str) -> Result<Self> {
        let marker: Self =
            serde_json::from_str(raw).context("persisted pending-removal marker is invalid")?;
        anyhow::ensure!(
            marker.format == PENDING_REMOVAL_FORMAT,
            "persisted pending-removal marker has unsupported format {}",
            marker.format
        );
        anyhow::ensure!(
            !marker.scopes.is_empty(),
            "persisted pending-removal marker has no scopes"
        );
        for (index, scope) in marker.scopes.iter().enumerate() {
            anyhow::ensure!(
                !marker.scopes[..index].contains(scope),
                "persisted pending-removal marker repeats scope {}",
                removal_scope_label(*scope)
            );
        }
        for scope in &marker.completed {
            anyhow::ensure!(
                marker.scopes.contains(scope),
                "persisted pending-removal marker completed unselected scope {}",
                removal_scope_label(*scope)
            );
        }
        Ok(marker)
    }

    pub fn remaining(&self) -> Vec<RemovalScope> {
        self.scopes
            .iter()
            .copied()
            .filter(|scope| !self.completed.contains(scope))
            .collect()
    }

    pub fn summary(&self) -> String {
        format!(
            "completed: {}; remaining: {}",
            removal_scope_labels(&self.completed),
            removal_scope_labels(&self.remaining())
        )
    }
}

fn removal_scope_label(scope: RemovalScope) -> &'static str {
    match scope {
        RemovalScope::Managed => "managed",
        RemovalScope::Provider => "provider",
        RemovalScope::Forget => "forget",
    }
}

fn removal_scope_labels(scopes: &[RemovalScope]) -> String {
    if scopes.is_empty() {
        "none".to_string()
    } else {
        scopes
            .iter()
            .map(|scope| removal_scope_label(*scope))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

struct RemovalPlan {
    preview: RemovalPreview,
    /// Managed state may be cleared if, after removal, every recorded
    /// installation path is gone and no preserved evidence obstructs cleanup.
    managed_clearable: bool,
    provider: Option<ProviderRemovalPlan>,
}

/// The confirmed provider action plus the context needed to execute an
/// external installer plugin. Values may come from the current configuration
/// or the persisted removal record.
struct ProviderRemovalPlan {
    hook: crate::installer::RemovalHook,
    extra: serde_json::Value,
    installed: Vec<PathBuf>,
    target: Option<PathBuf>,
    version: Option<String>,
    proxy: Option<String>,
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    })
}

/// Remove an app-keyed cache entry without following a symlink to its target.
fn remove_cache_entry(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
        Ok(meta) if meta.file_type().is_dir() => {
            std::fs::remove_dir_all(path).with_context(|| format!("removing {}", path.display()))
        }
        Ok(_) => std::fs::remove_file(path).with_context(|| format!("removing {}", path.display())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedFileStatus {
    Unchanged,
    Modified,
    Missing,
    Foreign,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifiedFile {
    pub path: PathBuf,
    pub status: VerifiedFileStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_fingerprint: Option<String>,
    pub installation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VerifyCounts {
    pub unchanged: usize,
    pub modified: usize,
    pub missing: usize,
    pub foreign: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyReport {
    pub app: String,
    pub manifest: bool,
    pub install_target: Option<PathBuf>,
    pub files: Vec<VerifiedFile>,
    pub counts: VerifyCounts,
    pub ok: bool,
}

#[derive(Debug, Clone)]
pub enum Status {
    NeverChecked,
    Ok,
    UpdateAvailable,
    NeedsApproval,
    Disabled,
    /// An available release is excluded from bulk updates by policy.
    Policy(String),
    Error(String),
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::NeverChecked => "· unchecked",
            Status::Ok => "● ok",
            Status::UpdateAvailable => "▲ update",
            Status::NeedsApproval => "⚠ approval",
            Status::Disabled => "○ disabled",
            Status::Policy(_) => "⏸ policy",
            Status::Error(_) => "✖ error",
        }
    }
}

/// How the displayed installed version was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstalledSource {
    Observed,
    Inferred,
    Recorded,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct InstalledInfo {
    pub version: Option<String>,
    pub source: InstalledSource,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub app: String,
    pub provider: String,
    pub installed: Option<String>,
    pub installed_source: InstalledSource,
    pub installed_diagnostic: Option<String>,
    pub latest: Option<String>,
    /// Upstream release page for the latest advertised release, when supplied.
    pub release_url: Option<url::Url>,
    pub status: Status,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOpts {
    pub dry_run: bool,
    pub yes: bool,
    pub force: bool,
}

/// Transient progress for an update; download totals are absent without Content-Length.
#[derive(Debug, Clone)]
pub enum UpdateProgress {
    Stage(&'static str),
    Download { downloaded: u64, total: Option<u64> },
}

type ProgressCallback<'a> = &'a (dyn Fn(UpdateProgress) + Send + Sync);

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct UpdateReport {
    pub app: String,
    pub from: Option<String>,
    pub to: Option<String>,
    /// The target was observed without running an installation or apply operation.
    pub track_only: bool,
    /// Whether the installer or apply operation completed.
    pub installed: bool,
    /// Whether the installed version and success event were committed.
    pub recorded: bool,
    /// None means no post-install check ran; Some(false) means it failed.
    pub verified: Option<bool>,
    pub release_url: Option<url::Url>,
    /// Post-install integration or bookkeeping failures; files were not rolled back.
    pub integration_failures: Vec<String>,
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
    /// Set when the pipeline stopped with a failure (drives exit code 2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
}

pub(crate) fn compare_app_versions(kind: &SourceKind, a: &str, b: &str) -> std::cmp::Ordering {
    if matches!(kind, SourceKind::Apt(_)) {
        provider::apt::compare_versions(a, b)
    } else {
        cmp_version(a, b)
    }
}

pub(crate) fn ensure_same_version_class(kind: &SourceKind, a: &str, b: &str) -> Result<()> {
    if matches!(kind, SourceKind::Apt(_)) {
        for version in [a, b] {
            if !provider::apt::valid_version(version) {
                bail!(
                    "invalid Debian version {version:?}; configure installed_version_cmd to return the full package version including epoch and revision"
                );
            }
        }
    } else if !crate::version::same_version_class(a, b) {
        bail!(
            "incompatible version formats {a:?} and {b:?}; constrain releases with tag_regex, ref_regex, version_capture, or branch_regex and ensure installed_version_cmd uses the same format"
        );
    }
    Ok(())
}

fn validate_versions(app: &AppFile, releases: &[Release], installed: Option<&str>) -> Result<()> {
    if let Some(first) = releases.first() {
        if matches!(app.source_kind, SourceKind::Apt(_)) {
            ensure_same_version_class(&app.source_kind, &first.version, &first.version)?;
        }
        for release in &releases[1..] {
            ensure_same_version_class(&app.source_kind, &first.version, &release.version)?;
        }
        if let Some(installed) = installed {
            ensure_same_version_class(&app.source_kind, &first.version, installed)?;
        }
    }
    Ok(())
}

pub struct Engine {
    global: GlobalConfig,
    store: Store,
    http: reqwest::Client,
    registry: BTreeMap<String, Arc<dyn provider::Provider>>,
    installers: std::collections::HashMap<String, std::sync::Arc<dyn crate::installer::Installer>>,
    home: HomePaths,
}

impl Engine {
    pub fn new(home_override: Option<&Path>) -> Result<Engine> {
        let home = HomePaths::resolve(home_override)?;
        let cfg_path = home.config_file();
        let mut global = GlobalConfig::load(&cfg_path)
            .with_context(|| format!("loading {}", cfg_path.display()))?;
        global.home = home.clone();
        let store = Store::open(&home.db_path())?;
        let registry: std::collections::BTreeMap<_, _> =
            provider::registry(&global).into_iter().collect();
        let http = net::build_client_with_proxy(global.proxy.as_deref())?;
        let installers = crate::installer::registry(&global);
        Ok(Engine {
            global,
            store,
            http,
            registry,
            installers,
            home,
        })
    }

    fn load_apps(&self) -> Result<Vec<AppFile>> {
        config::load_apps(&self.home.apps_d())
    }

    fn app_proxy<'a>(&'a self, app: &'a AppFile) -> Option<&'a str> {
        app.proxy.as_deref().or(self.global.proxy.as_deref())
    }

    fn app_http(&self, app: &AppFile) -> Result<reqwest::Client> {
        match app.proxy.as_deref() {
            Some(proxy) => net::build_client_with_proxy(Some(proxy)),
            None => Ok(self.http.clone()),
        }
    }

    fn app_source(&self, app: &AppFile) -> config::AppSource {
        let mut source = app.app_source();
        source.proxy = self.app_proxy(app).map(str::to_owned);
        source
    }

    // -----------------------------------------------------------------
    // check
    // -----------------------------------------------------------------

    /// Check one app or all enabled apps. One app's failure never fails the
    /// batch — it lands in that row's `Status::Error`.
    pub async fn check(&self, ids: Option<&[String]>) -> Result<Vec<CheckReport>> {
        let apps = self.resolve_apps(ids)?;

        // DB bookkeeping for every known app (insert-missing semantics).
        self.store.sync_apps(
            &apps
                .iter()
                .map(|a| (a.id.as_str(), a.provider.as_str(), a.enabled))
                .collect::<Vec<_>>(),
        )?;

        let parallel = self.global.max_parallel_checks.clamp(1, 32) as usize;

        // Phase 1: concurrent provider checks.
        let fetched: Vec<(AppFile, Result<Vec<Release>>)> =
            futures::stream::iter(apps.into_iter().map(|app| async move {
                if !app.enabled {
                    return (app, Ok(Vec::new()));
                }
                let src = self.app_source(&app);
                let res = match (
                    provider::lookup_btree(&self.registry, &app.provider),
                    self.app_http(&app),
                ) {
                    (Ok(p), Ok(http)) => p.check(&src, &http).await,
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
                (app, res)
            }))
            .buffer_unordered(parallel)
            .collect()
            .await;

        // Phase 2: sequential state writes + status computation.
        let mut reports = Vec::with_capacity(fetched.len());
        for (app, res) in fetched {
            let info = self.installed_info(&app).await;
            let installed = info.version;
            let pending = self.is_pending_approval(&app.id).unwrap_or(false);
            let res = res.and_then(|releases| {
                validate_versions(&app, &releases, installed.as_deref())?;
                Ok(releases)
            });

            match res {
                Err(e) => {
                    let msg = format!("{e:#}");
                    let _ = self.store.touch_check(&app.id, Some(&msg));
                    let _ = self.store.event("check_error", Some(&app.id), Some(&msg));
                    reports.push(CheckReport {
                        app: app.id,
                        provider: app.provider,
                        installed,
                        installed_source: info.source,
                        installed_diagnostic: info.diagnostic,
                        latest: None,
                        release_url: None,
                        status: Status::Error(msg),
                    });
                }
                Ok(mut releases) => {
                    releases.sort_by(|a, b| {
                        compare_app_versions(&app.source_kind, &b.version, &a.version)
                    });
                    releases.dedup_by(|a, b| a.version == b.version);
                    let versions: Vec<String> =
                        releases.iter().map(|r| r.version.clone()).collect();
                    let _ = self.store.record_versions(&app.id, &versions);
                    let _ = self.store.touch_check(&app.id, None);
                    let _ = self.store.event(
                        "check_ok",
                        Some(&app.id),
                        Some(&serde_json::json!({ "count": versions.len() }).to_string()),
                    );

                    // "Latest" is the newest version the provider advertises
                    // right now, not the all-time maximum ever recorded: config
                    // filters (tag_regex, prereleases, ref_regex) can remove a
                    // previously seen version from the current result set.
                    let latest = versions.first().cloned();
                    let mut status = if let Some(version) = self.pending_update(&app.id)? {
                        Status::Error(format!(
                            "update to {version} is incomplete or still running; installed state may be stale"
                        ))
                    } else if pending {
                        Status::NeedsApproval
                    } else if let Some(diagnostic) = &info.diagnostic {
                        Status::Error(diagnostic.clone())
                    } else {
                        match (&installed, &latest) {
                            (_, None) => Status::NeverChecked,
                            (None, Some(_)) => Status::NeverChecked,
                            (Some(i), Some(l)) => {
                                match compare_app_versions(&app.source_kind, l, i) {
                                    std::cmp::Ordering::Greater => {
                                        let _ = self.store.event(
                                            "update_available",
                                            Some(&app.id),
                                            Some(
                                                &serde_json::json!({
                                                    "installed": i, "latest": l
                                                })
                                                .to_string(),
                                            ),
                                        );
                                        Status::UpdateAvailable
                                    }
                                    _ => Status::Ok,
                                }
                            }
                        }
                    };
                    if matches!(status, Status::UpdateAvailable | Status::NeverChecked) {
                        if let Some(version) = &latest {
                            match crate::policy::reason(&app, version, true) {
                                Ok(Some(reason)) => status = Status::Policy(reason),
                                Err(error) => status = Status::Error(format!("policy: {error:#}")),
                                Ok(None) => {}
                            }
                        }
                    }
                    reports.push(CheckReport {
                        app: app.id,
                        provider: app.provider,
                        installed,
                        installed_source: info.source,
                        installed_diagnostic: info.diagnostic,
                        release_url: releases
                            .first()
                            .and_then(|release| release.release_url.clone()),
                        latest,
                        status,
                    });
                }
            }
        }
        reports.sort_by(|a, b| a.app.cmp(&b.app));
        Ok(reports)
    }

    fn resolve_apps(&self, ids: Option<&[String]>) -> Result<Vec<AppFile>> {
        let apps = self.load_apps()?;
        match ids {
            None => Ok(apps.into_iter().filter(|a| a.enabled).collect()),
            Some(ids) => {
                for id in ids {
                    if !apps.iter().any(|a| &a.id == id) {
                        bail!(
                            "unknown app '{id}' (add it under {} first)",
                            self.home.apps_d().display()
                        );
                    }
                }
                Ok(apps.into_iter().filter(|a| ids.contains(&a.id)).collect())
            }
        }
    }

    /// App has a script_changed event newer than its last approved event.
    pub fn is_pending_approval(&self, id: &str) -> Result<bool> {
        let mut events = self.store.events(Some(id), 200)?;
        // events arrive newest-first; replay chronologically so the most recent
        // script_changed/approved decides.
        events.reverse();
        let mut pending = false;
        for e in events {
            match e.kind.as_str() {
                "script_changed" => pending = true,
                "approved" => pending = false,
                _ => {}
            }
        }
        Ok(pending)
    }

    pub fn pending_approvals(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for a in self.store.list_apps()? {
            if self.is_pending_approval(&a.id)? {
                out.push(a.id);
            }
        }
        out.sort();
        Ok(out)
    }

    // -----------------------------------------------------------------
    // update — 8-step pipeline
    // -----------------------------------------------------------------

    pub async fn update(&self, id: &str, o: &UpdateOpts) -> Result<UpdateReport> {
        self.update_with_progress(id, o, &|_| {}).await
    }

    /// Update an app as part of a bulk operation; manual policy is respected.
    pub async fn update_bulk(&self, id: &str, o: &UpdateOpts) -> Result<UpdateReport> {
        self.update_bulk_with_progress(id, o, &|_| {}).await
    }

    pub async fn update_bulk_with_progress(
        &self,
        id: &str,
        o: &UpdateOpts,
        progress: ProgressCallback<'_>,
    ) -> Result<UpdateReport> {
        self.update_inner(id, o, progress, true).await
    }

    /// Run an update while reporting its current stage and asset download progress.
    pub async fn update_with_progress(
        &self,
        id: &str,
        o: &UpdateOpts,
        progress: ProgressCallback<'_>,
    ) -> Result<UpdateReport> {
        self.update_inner(id, o, progress, false).await
    }

    async fn update_inner(
        &self,
        id: &str,
        o: &UpdateOpts,
        progress: ProgressCallback<'_>,
        bulk: bool,
    ) -> Result<UpdateReport> {
        // Updates hold a shared operation lock; self-update needs the exclusive
        // lock and therefore cannot replace the executable mid-update.
        let _operation = crate::lock::try_shared(&self.home, "an update")?;
        progress(UpdateProgress::Stage("Checking for updates"));
        // Step 1: pick target version.
        // Lock before reading configuration so untracking cannot race an update.
        let _lock = self.lock_app(id)?;
        let app = self
            .load_apps()?
            .into_iter()
            .find(|a| a.id == id)
            .with_context(|| format!("unknown app '{id}'"))?;
        anyhow::ensure!(app.enabled, "app '{id}' is disabled");
        // Ensure the FK target row exists even when update runs without a prior
        // check.
        self.store
            .sync_apps(&[(app.id.as_str(), app.provider.as_str(), app.enabled)])?;
        if let Some(marker) = self.pending_removal(id)? {
            return Ok(UpdateReport {
                app: id.to_owned(),
                from: self.installed_for(&app).await,
                failed: Some(format!(
                    "removal of '{id}' is pending or interrupted ({}; {}); rerun uninstall with the same scopes before updating",
                    marker.detail,
                    marker.summary()
                )),
                ..Default::default()
            });
        }
        let pending = self.store.pending_update(id)?;
        if let Some(version) = &pending {
            if !o.force && !o.dry_run {
                return Ok(UpdateReport {
                    app: id.to_owned(),
                    from: self.installed_for(&app).await,
                    to: Some(version.clone()),
                    failed: Some(format!(
                        "previous update to {version} failed or was interrupted; installation state is uncertain. Inspect the installation and history, then use --force to retry"
                    )),
                    ..Default::default()
                });
            }
        }

        let info = self.installed_info(&app).await;
        let from = info.version;
        let track_only = match &app.source_kind {
            SourceKind::Command(c) => c.apply_cmd.is_none(),
            SourceKind::Apt(c) => c.apply_cmd.is_none(),
            SourceKind::Flatpak(c) => c.apply_cmd.is_none(),
            SourceKind::External { .. } => matches!(app.install.kind, InstallType::None),
            _ => false,
        };
        if !track_only
            && app.installed_version_cmd.is_some()
            && info.source == InstalledSource::Unknown
            && !o.force
            && !o.dry_run
        {
            return Ok(UpdateReport {
                app: id.to_owned(),
                from: None,
                failed: Some(format!(
                    "{}. Fix the probe or use --force after inspection",
                    info.diagnostic
                        .as_deref()
                        .unwrap_or("installed state is unknown")
                )),
                ..Default::default()
            });
        }
        let probe_warnings: Vec<String> = info.diagnostic.into_iter().collect();

        let mut releases = match self.check_one_versions(&app).await {
            Ok(releases) => releases,
            Err(error) => {
                return Ok(UpdateReport {
                    app: id.to_owned(),
                    from,
                    warnings: probe_warnings,
                    failed: Some(format!("checking '{id}': {error:#}")),
                    ..Default::default()
                });
            }
        };
        if let Err(error) = validate_versions(&app, &releases, from.as_deref()) {
            return Ok(UpdateReport {
                app: id.to_owned(),
                from,
                warnings: probe_warnings,
                failed: Some(format!("{error:#}")),
                ..Default::default()
            });
        }
        releases.sort_by(|a, b| compare_app_versions(&app.source_kind, &b.version, &a.version));
        releases.dedup_by(|a, b| a.version == b.version);

        // Evaluate every newer candidate in order. Skipping the newest release
        // must not hide an older allowed update or a later future release.
        let mut chosen = None;
        let mut blocked = None;
        for release in &releases {
            if !o.force
                && from.as_deref().is_some_and(|i| {
                    compare_app_versions(&app.source_kind, &release.version, i)
                        != std::cmp::Ordering::Greater
                })
            {
                continue;
            }
            match crate::policy::reason(&app, &release.version, bulk) {
                Ok(None) => {
                    chosen = Some(release.clone());
                    break;
                }
                Ok(Some(reason)) => {
                    if blocked.is_none() {
                        blocked = Some(format!("{}: {reason}", release.version));
                    }
                }
                Err(error) => {
                    return Ok(UpdateReport {
                        app: id.to_owned(),
                        from,
                        warnings: probe_warnings,
                        failed: Some(format!("update policy: {error:#}")),
                        ..Default::default()
                    });
                }
            }
        }

        let target: Release = {
            match chosen {
                Some(r) => r,
                None if pending.is_some() && !o.dry_run => {
                    return Ok(UpdateReport {
                        app: id.to_owned(), from: from.clone(), to: pending.clone(),
                        failed: Some("cannot reconcile interrupted update: provider returned no release to retry".into()),
                        warnings: probe_warnings,
                        ..Default::default()
                    });
                }
                None => {
                    return Ok(UpdateReport {
                        app: id.to_string(),
                        from: from.clone(),
                        to: from.clone(),
                        actions: vec![blocked.unwrap_or_else(|| "nothing to do".into())],
                        warnings: probe_warnings,
                        ..Default::default()
                    });
                }
            }
        };

        // Arbitrary apply commands and external installers do not guarantee that
        // they install the selected version. Never claim to enforce a target
        // restriction when the application mechanism can ignore it.
        if !track_only
            && (app.policy.pin.is_some()
                || app.policy.range.is_some()
                || !app.policy.skip.is_empty())
            && (matches!(
                app.source_kind,
                SourceKind::Command(_)
                    | SourceKind::Apt(_)
                    | SourceKind::Flatpak(_)
                    | SourceKind::DockerRegistry(_)
                    | SourceKind::External { .. }
            ) || matches!(app.install.kind, InstallType::External(_)))
        {
            return Ok(UpdateReport {
                app: id.to_owned(), from, to: Some(target.version), warnings: probe_warnings,
                failed: Some("version pin/range/skip cannot be enforced for arbitrary apply commands or external installers".into()),
                ..Default::default()
            });
        }

        let mut rep = UpdateReport {
            app: id.to_string(),
            from,
            to: Some(target.version.clone()),
            release_url: target.release_url.clone(),
            warnings: probe_warnings,
            ..Default::default()
        };

        if pending.is_some() && track_only && !o.dry_run {
            rep.failed = Some("cannot reconcile an interrupted installation with a track-only configuration; restore the installer before retrying".into());
            return Ok(rep);
        }
        if track_only {
            rep.track_only = true;
            rep.actions.push(format!(
                "track-only: observed {}; no installation performed",
                target.version
            ));
            return Ok(rep);
        }

        if o.dry_run {
            // Steps 1-2 only: resolve the asset URL, print plan, mutate nothing.
            let plan_asset = self.primary_asset(&app, &target)?;
            rep.actions.push(format!(
                "would download {}",
                plan_asset
                    .as_ref()
                    .map(|a| a.url.to_string())
                    .unwrap_or_else(|| "(no assets)".into())
            ));
            self.describe_plan(&app, &target, &mut rep.actions);
            return Ok(rep);
        }
        // Only previously recorded managed trees qualify; an adopted path or a
        // stale/interrupted update is not evidence of a restorable installation.
        if pending.is_none() && self.managed_tree(&app)? {
            if let Some(version) = self
                .store
                .state(id)?
                .and_then(|state| state.installed_version)
            {
                if let Err(error) = crate::retention::record(&self.home, id, &version) {
                    rep.failed = Some(format!(
                        "could not retain the current managed installation: {error:#}; no update was applied"
                    ));
                    return Ok(rep);
                }
                rep.actions.push(format!(
                    "retained managed installation {version} (up to two snapshots)"
                ));
            }
        }

        self.store.begin_update(id, &target.version)?;
        self.store.event(
            "install_started",
            Some(id),
            Some(&serde_json::json!({"to": target.version}).to_string()),
        )?;

        let mut effects_started = false;
        let result = self
            .pipeline(&app, &target, &mut rep, progress, &mut effects_started)
            .await;
        if let Err(error) = result {
            let msg = format!("{error:#}");
            if rep.installed {
                self.integration_failure(
                    &app.id,
                    &mut rep,
                    format!("post-install completion: {msg}"),
                );
            } else {
                rep.failed = Some(if effects_started {
                    format!(
                        "{msg} (installation may have changed; no rollback is implied). Inspect the installation and history before retrying with --force"
                    )
                } else {
                    format!("{msg} (installation may have changed; no rollback is implied)")
                });
                let _ = self.store.event("install_failed", Some(id), Some(&msg));
            }
        }
        if rep.installed {
            if let Some(cmd) = &app.post_install_check_cmd {
                progress(UpdateProgress::Stage("Checking application health"));
                match crate::health::run(cmd).await {
                    Ok(()) => {
                        rep.verified = Some(true);
                        rep.actions.push("post-install health check passed".into());
                    }
                    Err(error) => {
                        rep.verified = Some(false);
                        self.integration_failure(
                            id,
                            &mut rep,
                            format!("post-install health check failed: {error:#}"),
                        );
                    }
                }
            }
        }
        if (pending.is_none() || rep.failed.is_none())
            && (!effects_started || rep.failed.is_none())
            && (!rep.installed || rep.recorded)
        {
            if let Err(error) = self.store.finish_update(id) {
                let detail = format!(
                    "could not finalize update bookkeeping: {error:#}; inspect the installation and retry with --force"
                );
                if rep.installed {
                    self.integration_failure(id, &mut rep, detail);
                } else if let Some(failed) = &mut rep.failed {
                    failed.push_str(&format!("; {detail}"));
                } else {
                    rep.failed = Some(detail);
                }
            }
        }
        Ok(rep)
    }

    /// The target must have been recorded by a supported builtin installer.
    fn managed_tree(&self, app: &AppFile) -> Result<bool> {
        let supported = match &app.source_kind {
            SourceKind::GithubReleases(_) | SourceKind::HtmlLinks(_) => {
                matches!(app.install.kind, InstallType::Archive)
            }
            SourceKind::SourceBuild(sb) => sb.install_dir.is_none(),
            _ => false,
        };
        if !supported {
            return Ok(false);
        }
        let current = self.home.install_current(&app.id);
        let current = if current.is_absolute() {
            current
        } else {
            std::env::current_dir()?.join(current)
        };
        Ok(self
            .store
            .install_target(&app.id)?
            .is_some_and(|(path, is_dir)| is_dir && path == current))
    }

    /// List snapshots only for a currently recorded managed installation.
    pub fn rollback_versions(&self, id: &str) -> Result<Vec<String>> {
        let _lock = self.lock_app(id)?;
        self.ensure_no_pending_removal(id)?;
        let app = self
            .load_apps()?
            .into_iter()
            .find(|app| app.id == id)
            .with_context(|| format!("unknown app '{id}'"))?;
        anyhow::ensure!(
            self.managed_tree(&app)?,
            "rollback is unavailable: no recorded managed archive or directory installation; inspect external state and restore from its own backup"
        );
        crate::retention::list(&self.home, id)
    }

    /// Restore a retained managed tree; external effects and data are untouched.
    pub fn rollback(&self, id: &str, requested: Option<&str>) -> Result<String> {
        let _lock = self.lock_app(id)?;
        self.ensure_no_pending_removal(id)?;
        let app = self
            .load_apps()?
            .into_iter()
            .find(|app| app.id == id)
            .with_context(|| format!("unknown app '{id}'"))?;
        anyhow::ensure!(
            self.managed_tree(&app)?,
            "rollback is unavailable: no recorded managed archive or directory installation; inspect external state and restore from its own backup"
        );
        let versions = crate::retention::list(&self.home, id)?;
        let version = requested
            .or_else(|| versions.first().map(String::as_str))
            .context("no retained versions available")?;
        anyhow::ensure!(
            versions.iter().any(|entry| entry == version),
            "no retained version {version:?}"
        );
        self.store.begin_update(id, version)?;
        crate::retention::rollback(&self.home, id, version)
            .context("rollback failed; inspect installation and history before retrying")?;
        let current = absolute_path(&self.home.install_current(id))?;
        let record = self.build_removal_record(
            &app,
            Some(version),
            Some(&(current.clone(), true)),
            None,
            &[],
        )?;
        let record = serde_json::to_string(&record).context("serializing removal identity")?;
        self.store
            .record_install_with_removal(id, version, Some((&current, true)), Some(&record))
            .context("rollback restored files but recording failed; installation state remains uncertain")?;
        self.store.event(
            "rollback_ok",
            Some(id),
            Some(&serde_json::json!({"version": version}).to_string()),
        )?;
        self.store
            .finish_update(id)
            .context("rollback restored files but finalizing state failed")?;
        Ok(version.to_owned())
    }

    async fn check_one_versions(&self, app: &AppFile) -> Result<Vec<Release>> {
        let p = provider::lookup_btree(&self.registry, &app.provider)?;
        p.check(&self.app_source(app), &self.app_http(app)?).await
    }

    fn describe_plan(&self, app: &AppFile, target: &Release, actions: &mut Vec<String>) {
        match &app.source_kind {
            SourceKind::GithubReleases(_) | SourceKind::HtmlLinks(_) => {}
            SourceKind::SourceBuild(sb) => {
                let checkout = sb
                    .source_dir
                    .as_deref()
                    .map(crate::config::expand_tilde)
                    .unwrap_or_else(|| self.home.src().join(&app.id));
                actions.push(format!(
                    "clone/fetch {} into {}",
                    sb.repo_url,
                    checkout.display()
                ));
                actions.push(format!("checkout --detach {}", target.version));
                for step in &sb.build.steps {
                    actions.push(format!("build command: {}", step.join(" ")));
                }
                for step in &sb.build.install_steps {
                    actions.push(format!(
                        "install command ({{install_dir}} is a staging path): {}",
                        step.join(" ")
                    ));
                }
                if let Some(dir) = &sb.install_dir {
                    actions.push(format!(
                        "replace installation directory {}",
                        crate::config::expand_tilde(dir).display()
                    ));
                    actions.push("automatic rollback is unavailable for external install directories; restore from your own backup".into());
                } else {
                    actions.push(format!(
                        "publish selected artifacts to {}",
                        self.home.install_current(&app.id).display()
                    ));
                }
                actions.push("build commands may change additional files or application data; rollback does not undo those changes".into());
            }
            SourceKind::Command(c) => {
                if let Some(apply) = &c.apply_cmd {
                    actions.push(format!("apply via {}", apply.join(" ")));
                }
            }
            SourceKind::DockerRegistry(d) => {
                actions.push(format!("pull {}", d.pull_cmd.join(" ")));
                if let Some(r) = &d.redeploy_cmd {
                    actions.push(format!("redeploy via {}", r.join(" ")));
                }
            }
            SourceKind::Apt(c) => {
                if let Some(apply) = &c.apply_cmd {
                    actions.push(format!("apply via {}", apply.join(" ")));
                }
            }
            SourceKind::Flatpak(f) => {
                if let Some(apply) = &f.apply_cmd {
                    actions.push(format!("apply via {}", apply.join(" ")));
                }
            }
            SourceKind::External { .. } => {}
        }
        if !matches!(app.source_kind, SourceKind::SourceBuild(_)) {
            match &app.install.kind {
                InstallType::Appimage => {
                    let target_dir = app
                        .install
                        .target
                        .as_deref()
                        .map(crate::config::expand_tilde)
                        .unwrap_or_else(|| self.home.default_appimage_target());
                    actions.push(format!("install AppImage in {}", target_dir.display()));
                    actions.push("automatic rollback is unavailable for AppImages; preserve a backup of the previous executable before updating".into());
                }
                InstallType::Archive | InstallType::Dir => actions.push(format!(
                    "publish selected artifacts to {}",
                    self.home.install_current(&app.id).display()
                )),
                InstallType::Deb => actions.push("install .deb package".into()),
                InstallType::None => {}
                InstallType::External(n) => {
                    actions.push(format!("install via external installer '{n}'"))
                }
            }
        }
        if !app.install.link_bins.is_empty() {
            actions.push(format!(
                "link binaries [{}] in {}",
                app.install.link_bins.join(", "),
                self.home.local_bin.display()
            ));
        }
        if let Some(cmd) = &app.post_install_check_cmd {
            actions.push(format!(
                "post-install health command (three-second timeout): {cmd:?}"
            ));
        }
        if matches!(
            app.source_kind,
            SourceKind::Command(_)
                | SourceKind::Apt(_)
                | SourceKind::Flatpak(_)
                | SourceKind::DockerRegistry(_)
                | SourceKind::External { .. }
        ) || matches!(app.install.kind, InstallType::External(_))
        {
            actions.push("external operations may change additional state; Updatium cannot roll them back. Inspect the application, package manager or plugin and restore from its own backup if needed".into());
        }
        if let Some(d) = &app.install.desktop {
            actions.push(format!(
                "write desktop entry '{}' at {}",
                d.name,
                self.home
                    .desktop_dir
                    .join(format!("updatium.{}.desktop", app.id))
                    .display()
            ));
        }
    }

    /// The primary downloadable asset of the target release, when the app type
    /// carries assets. Selection uses the same rule and fallback policy as
    /// onboarding validation. A configured rule requires exactly one match;
    /// without one, html-links keeps its largest-URL choice and external
    /// providers keep their first-asset contract.
    fn primary_asset(&self, app: &AppFile, target: &Release) -> Result<Option<provider::Asset>> {
        // GitHub and HTML releases always flow through download/verify; an
        // external provider with no installer is track-only and needs none.
        let wants_assets = match &app.source_kind {
            SourceKind::GithubReleases(_) | SourceKind::HtmlLinks(_) => true,
            SourceKind::External { .. } => !matches!(app.install.kind, InstallType::None),
            _ => false,
        };
        if !wants_assets {
            return Ok(None);
        }
        if target.assets.is_empty() {
            bail!(
                "app '{}' expects downloadable assets but release '{}' had none",
                app.id,
                target.version
            );
        }
        let selection = app.select_asset(target)?;
        if let Some(asset) = selection.selected {
            return Ok(Some(asset.clone()));
        }
        match (selection.matching.len(), selection.rule) {
            (0, Some(rule)) => bail!(
                "no asset of release '{}' matches {} '{}' for app '{}'; candidates: {}",
                target.version,
                rule.kind_label(),
                rule.describe(),
                app.id,
                asset_names(&target.assets)
            ),
            (0, None) => bail!(
                "no asset of release '{}' is available for app '{}'",
                target.version,
                app.id
            ),
            (count, Some(rule)) => bail!(
                "release '{}' has {count} assets matching {} '{}' for app '{}' ({}); \
                 refusing to pick the first; make the rule more specific",
                target.version,
                rule.kind_label(),
                rule.describe(),
                app.id,
                selection
                    .matching
                    .iter()
                    .map(|asset| format!("{} ({})", asset.name, asset.url))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            (count, None) => bail!(
                "release '{}' has {count} downloadable assets for app '{}' and no \
                 asset_selector or asset_regex; refusing to guess (candidates: {})",
                target.version,
                app.id,
                asset_names(&target.assets)
            ),
        }
    }

    async fn pipeline(
        &self,
        app: &AppFile,
        target: &Release,
        rep: &mut UpdateReport,
        progress: ProgressCallback<'_>,
        effects_started: &mut bool,
    ) -> Result<()> {
        match &app.source_kind {
            SourceKind::SourceBuild(sb) => {
                // Steps 5-7: no downloadable assets; checkout + gate + build.
                return self
                    .build_and_install_source(app, sb, target, rep, progress, effects_started)
                    .await;
            }
            SourceKind::Command(c) => {
                let apply = c.apply_cmd.as_ref().context("missing apply_cmd")?;
                *effects_started = true;
                progress(UpdateProgress::Stage("Installing"));
                let vars = BTreeMap::from([("version", target.version.as_str())]);
                let argv = exec::substitute(apply, &vars)?;
                let detail = serde_json::json!({"cmd": &argv});
                self.run_apply_cmd(app, &argv, &detail, rep).await?;
                return self.record_install(app, rep, None);
            }
            SourceKind::DockerRegistry(d) => {
                *effects_started = true;
                progress(UpdateProgress::Stage("Applying Docker update"));
                self.apply_docker(app, d, target, rep).await?;
                return self.record_install(app, rep, None);
            }
            SourceKind::Apt(c) => {
                *effects_started = true;
                progress(UpdateProgress::Stage("Applying apt update"));
                self.apply_apt(app, c, target, rep).await?;
                return self.record_install(app, rep, None);
            }
            SourceKind::Flatpak(f) => {
                *effects_started = true;
                progress(UpdateProgress::Stage("Applying Flatpak update"));
                self.apply_flatpak(app, f, target, rep).await?;
                return self.record_install(app, rep, None);
            }
            SourceKind::External { .. } if matches!(app.install.kind, InstallType::None) => {
                bail!("external provider has no installer");
            }
            SourceKind::External { .. } => {} // fall through to the asset path
            SourceKind::GithubReleases(_) | SourceKind::HtmlLinks(_) => {}
        }

        // Asset-carrying shapes: steps 2-4 then installer dispatch (5-7).
        let asset = match self.primary_asset(app, target)? {
            Some(a) => a,
            None => bail!("app '{}' requires assets but none resolved", app.id),
        };

        let expected_digest = asset
            .digest
            .as_deref()
            .map(hash::Digest::parse)
            .transpose()
            .with_context(|| format!("digest for {} is not usable", asset.name))?;
        let opts = DownloadOpts {
            max_bytes: self.global.max_download_mb.saturating_mul(1024 * 1024),
            timeout: std::time::Duration::from_secs(self.global.download_timeout_secs),
            allow_insecure_http: app.allow_insecure_http,
        };
        progress(UpdateProgress::Stage("Downloading"));
        let http = self.app_http(app)?;
        let downloaded = net::download_hashed_with_progress(
            &http,
            &asset.url,
            &self.home.downloads().join(app_key(&app.id)),
            &opts,
            expected_digest.as_ref().map(|digest| digest.algorithm),
            &|downloaded, total| progress(UpdateProgress::Download { downloaded, total }),
        )
        .await
        .context("downloading asset")?;
        let download_path = downloaded.path;
        let downloaded_size = downloaded.size;
        let downloaded_sha256 = downloaded.sha256;
        let downloaded_sha512 = downloaded.sha512;
        self.store.event(
            "download_done",
            Some(&app.id),
            Some(
                &serde_json::json!({
                    "asset": asset.name,
                    "url": asset.url.to_string(),
                    "path": download_path.display().to_string(),
                    "size": downloaded_size,
                    "sha256": &downloaded_sha256,
                })
                .to_string(),
            ),
        )?;
        rep.actions.push(format!("downloaded {}", asset.name));

        // Provider-declared size is checked before the digest so a truncated
        // or substituted body is reported as a size mismatch, not as a generic
        // download failure or a digest mismatch.
        if let Some(expected) = asset.size {
            let actual = downloaded_size;
            if actual != expected {
                let detail = serde_json::json!({
                    "kind": "size_mismatch",
                    "expected": expected,
                    "actual": actual,
                    "asset": asset.name,
                })
                .to_string();
                self.store
                    .event("verify_failed", Some(&app.id), Some(&detail))?;
                bail!(
                    "asset size mismatch for {}: expected {expected} bytes, got {actual}",
                    asset.name
                );
            }
        }

        // Step 4: digest gate.
        progress(UpdateProgress::Stage("Verifying"));
        match (expected_digest.as_ref(), app.digest_policy) {
            (None, DigestPolicy::Required) => {
                bail!(
                    "digest policy 'required' but no digest available for {}",
                    asset.name
                )
            }
            (None, DigestPolicy::Prefer) => {
                let w = format!(
                    "no digest published for {}; accepted under 'prefer'",
                    asset.name
                );
                self.store.event(
                    "verify_failed",
                    Some(&app.id),
                    Some(
                        &serde_json::json!({
                            "kind": "digest_missing", "level": "warn", "detail": w
                        })
                        .to_string(),
                    ),
                )?;
                rep.warnings.push(w);
            }
            (None, DigestPolicy::Off) => {
                rep.actions.push("digest check skipped (off)".into());
            }
            (Some(expected), _) => {
                let actual_hex = match expected.algorithm {
                    hash::DigestAlgorithm::Sha256 => downloaded_sha256.as_str(),
                    hash::DigestAlgorithm::Sha512 => downloaded_sha512
                        .as_deref()
                        .context("download did not produce the requested sha512 digest")?,
                };
                let actual = format!("{}:{actual_hex}", expected.algorithm.tag());
                let digest_source = asset.digest_source.map(|source| source.as_str());
                if actual_hex != expected.hex {
                    let detail = serde_json::json!({
                        "kind": "digest_mismatch",
                        "algorithm": expected.algorithm.tag(),
                        "expected": expected.to_string(),
                        "actual": &actual,
                        "size": downloaded_size,
                        "asset": asset.name,
                        "digest_source": digest_source,
                    })
                    .to_string();
                    self.store
                        .event("verify_failed", Some(&app.id), Some(&detail))?;
                    bail!(
                        "digest mismatch for {}: expected {expected}, got {actual}",
                        asset.name
                    );
                }
                self.store.event(
                    "verify_ok",
                    Some(&app.id),
                    Some(
                        &serde_json::json!({
                            "kind": "verify_ok",
                            "algorithm": expected.algorithm.tag(),
                            "expected": expected.to_string(),
                            "actual": actual,
                            "size": downloaded_size,
                            "asset": asset.name,
                            "digest_source": digest_source,
                        })
                        .to_string(),
                    ),
                )?;
                rep.actions.push(format!("digest verified {}", asset.name));
            }
        }

        // Step 4b: signature gate. Runs on the same checked download the
        // installer will publish; no re-download between the gates.
        if app.signature_policy != SignaturePolicy::Off {
            progress(UpdateProgress::Stage("Verifying signature"));
            self.signature_gate(app, &asset, &download_path, &downloaded_sha256, rep)
                .await?;
        }

        // Steps 5-7: installer registry dispatch.
        let inst = installer::lookup(&self.installers, &app.install.kind.key())?;
        let extra_table = app.install.extra_table();
        if matches!(app.install.kind, InstallType::Archive) {
            progress(UpdateProgress::Stage("Decompressing"));
        } else {
            progress(UpdateProgress::Stage("Installing"));
        }
        let on_extracted = || progress(UpdateProgress::Stage("Installing"));
        let ctx = installer::InstallCtx {
            app_id: &app.id,
            version: &target.version,
            cfg: &app.install,
            extra: &extra_table,
            download: Some(&download_path),
            filename: Some(&asset.name),
            checkout: None,
            artifacts: &[],
            home: &self.home,
            on_extracted: Some(&on_extracted),
        };
        *effects_started = true;
        let outcome = inst.install(&ctx).await?;
        // Copy-only publication can fail independently of the download (for
        // example a truncated local copy). Verify the bytes that actually
        // landed before ownership or installed state is recorded. Archive and
        // source-build shapes keep their member/commit checks.
        if matches!(app.install.kind, InstallType::Appimage) {
            let published = outcome
                .exec_hint
                .as_deref()
                .context("appimage installer did not report the published file")?;
            self.verify_published_copy(
                &app.id,
                &asset.name,
                published,
                expected_digest.as_ref(),
                &downloaded_sha256,
            )
            .await?;
            rep.actions
                .push(format!("published copy verified for {}", asset.name));
        }
        self.finalize_installer_outcome(app, outcome, rep)
    }

    /// Step 4b: detached-signature gate, after the digest gate and before
    /// installer dispatch. The verifier receives the same downloaded file
    /// the installer will publish (no re-download between gates). Any
    /// failure leaves `effects_started` false: the installer never runs,
    /// and the download stays in cache for inspection, exactly as for a
    /// digest mismatch.
    ///
    /// Timeout cleanup kills only the direct verifier child (the
    /// `exec::run_bounded` contract); descendants may survive. History
    /// details and bail messages carry fixed D5 reason codes only — never
    /// argv, URLs, verifier output, or underlying runner errors (the
    /// bounded runner's own timeout error embeds the expanded command).
    async fn signature_gate(
        &self,
        app: &AppFile,
        asset: &provider::Asset,
        artifact: &Path,
        artifact_sha256: &str,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        match asset.signature_resolution() {
            provider::SignatureResolution::Ambiguous { names, source } => {
                let mut detail = Self::signature_detail(
                    "signature_ambiguous",
                    &asset.name,
                    app.signature_policy,
                    artifact_sha256,
                    Some(source),
                );
                detail["candidates"] = serde_json::json!(names);
                self.signature_fail(
                    app,
                    detail,
                    format!(
                        "ambiguous signature sidecars for {} ({}): refusing to install unverified",
                        asset.name,
                        names.join(", ")
                    ),
                )
            }
            provider::SignatureResolution::Missing => {
                self.signature_absent(app, asset, None, artifact_sha256, rep)
                    .await
            }
            provider::SignatureResolution::Resolved { url, source } => {
                let timeout =
                    std::time::Duration::from_secs(app.signature_timeout_secs.unwrap_or(30));
                let staged = match crate::signature::fetch_signature(
                    &url,
                    source,
                    self.app_proxy(app),
                    app.allow_insecure_http,
                    timeout,
                )
                .await
                {
                    Ok(crate::signature::SignatureFetch::Staged(staged)) => staged,
                    Ok(crate::signature::SignatureFetch::Missing) => {
                        return self
                            .signature_absent(app, asset, Some(source), artifact_sha256, rep)
                            .await;
                    }
                    Err(error) => {
                        let mut detail = Self::signature_detail(
                            "signature_fetch_failed",
                            &asset.name,
                            app.signature_policy,
                            artifact_sha256,
                            Some(source),
                        );
                        detail["reason"] = serde_json::json!(error.reason());
                        if let Some(status) = error.http_status() {
                            detail["http_status"] = serde_json::json!(status);
                        }
                        let message = match error.http_status() {
                            Some(status) => format!(
                                "signature fetch failed for {} (http_status {status})",
                                asset.name
                            ),
                            None => format!(
                                "signature fetch failed for {} ({})",
                                asset.name,
                                error.reason()
                            ),
                        };
                        return self.signature_fail(app, detail, message);
                    }
                };
                self.run_signature_verifier(app, asset, artifact, artifact_sha256, &staged, rep)
                    .await
            }
        }
    }

    /// Absence under D2/D3: `prefer` records a warning and continues,
    /// `required` stops. `off` never reaches the gate.
    async fn signature_absent(
        &self,
        app: &AppFile,
        asset: &provider::Asset,
        source: Option<provider::SignatureSource>,
        artifact_sha256: &str,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        let mut detail = Self::signature_detail(
            "signature_missing",
            &asset.name,
            app.signature_policy,
            artifact_sha256,
            source,
        );
        match app.signature_policy {
            SignaturePolicy::Required => self.signature_fail(
                app,
                detail,
                format!(
                    "signature policy 'required' but no signature available for {}",
                    asset.name
                ),
            ),
            SignaturePolicy::Prefer => {
                detail["level"] = serde_json::json!("warn");
                self.store
                    .event("verify_failed", Some(&app.id), Some(&detail.to_string()))?;
                rep.warnings.push(format!(
                    "no signature published for {}; accepted under 'prefer'",
                    asset.name
                ));
                Ok(())
            }
            SignaturePolicy::Off => Ok(()),
        }
    }

    /// Run the configured verifier over the staged signature and the
    /// checked download. The staged file lives until this returns, so it
    /// spans the verifier run and is deleted on every path out. Only exit
    /// 0 passes; a normal nonzero exit is `signature_invalid`, while
    /// render/spawn/signal/timeout/process failures are
    /// `signature_verifier_failed`.
    async fn run_signature_verifier(
        &self,
        app: &AppFile,
        asset: &provider::Asset,
        artifact: &Path,
        artifact_sha256: &str,
        staged: &crate::signature::StagedSignature,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        let mut detail = Self::signature_detail(
            "signature_verified",
            &asset.name,
            app.signature_policy,
            artifact_sha256,
            Some(staged.source),
        );
        detail["signature_size"] = serde_json::json!(staged.size);
        detail["signature_sha256"] = serde_json::json!(staged.sha256);

        // Config validation guarantees a command for enabled policies; the
        // None arm is defensive and reports a fixed reason, never a panic.
        let Some(cmd) = app.signature_cmd.as_ref() else {
            detail["kind"] = serde_json::json!("signature_verifier_failed");
            detail["reason"] = serde_json::json!("not_configured");
            return self.signature_fail(
                app,
                detail,
                format!(
                    "signature verifier could not run for {} (not_configured)",
                    asset.name
                ),
            );
        };
        let artifact_path = artifact.to_string_lossy();
        let signature_path = staged.path().to_string_lossy();
        let vars = BTreeMap::from([
            ("artifact", artifact_path.as_ref()),
            ("signature", signature_path.as_ref()),
        ]);
        let argv = match exec::substitute(cmd, &vars) {
            Ok(argv) => argv,
            Err(_) => {
                detail["kind"] = serde_json::json!("signature_verifier_failed");
                detail["reason"] = serde_json::json!("render_failed");
                return self.signature_fail(
                    app,
                    detail,
                    format!(
                        "signature verifier could not run for {} (render_failed)",
                        asset.name
                    ),
                );
            }
        };
        if !Self::verifier_resolvable(&argv[0]) {
            detail["kind"] = serde_json::json!("signature_verifier_failed");
            detail["reason"] = serde_json::json!("spawn_failed");
            return self.signature_fail(
                app,
                detail,
                format!(
                    "signature verifier could not run for {} (spawn_failed)",
                    asset.name
                ),
            );
        }
        let timeout = std::time::Duration::from_secs(app.signature_timeout_secs.unwrap_or(30));
        let started = std::time::Instant::now();
        match exec::run_bounded(&argv, timeout, 64 * 1024, None, &[], self.app_proxy(app)).await {
            Ok(out) if out.status => {
                self.store
                    .event("verify_ok", Some(&app.id), Some(&detail.to_string()))?;
                rep.actions
                    .push(format!("signature verified {}", asset.name));
                Ok(())
            }
            Ok(out) => match out.code {
                Some(code) => {
                    detail["kind"] = serde_json::json!("signature_invalid");
                    detail["exit_code"] = serde_json::json!(code);
                    self.signature_fail(
                        app,
                        detail,
                        format!(
                            "signature verification failed for {} (exit {code})",
                            asset.name
                        ),
                    )
                }
                None => {
                    detail["kind"] = serde_json::json!("signature_verifier_failed");
                    detail["reason"] = serde_json::json!("signal");
                    self.signature_fail(
                        app,
                        detail,
                        format!(
                            "signature verifier could not run for {} (signal)",
                            asset.name
                        ),
                    )
                }
            },
            Err(_) => {
                // The runner's error text embeds the expanded argv, so it
                // is never surfaced; elapsed time distinguishes a timeout.
                let reason = if started.elapsed() >= timeout {
                    "timeout"
                } else {
                    "process_failed"
                };
                detail["kind"] = serde_json::json!("signature_verifier_failed");
                detail["reason"] = serde_json::json!(reason);
                self.signature_fail(
                    app,
                    detail,
                    format!(
                        "signature verifier could not run for {} ({reason})",
                        asset.name
                    ),
                )
            }
        }
    }

    /// Record a signature-gate failure and stop the update before any
    /// installer runs. Callers build `message` from fixed reason codes;
    /// nothing provider- or runner-controlled reaches it.
    fn signature_fail(
        &self,
        app: &AppFile,
        detail: serde_json::Value,
        message: String,
    ) -> Result<()> {
        self.store
            .event("verify_failed", Some(&app.id), Some(&detail.to_string()))?;
        bail!(message)
    }

    fn signature_detail(
        kind: &str,
        asset: &str,
        policy: SignaturePolicy,
        artifact_sha256: &str,
        source: Option<provider::SignatureSource>,
    ) -> serde_json::Value {
        let mut detail = serde_json::json!({
            "kind": kind,
            "asset": asset,
            "policy": policy.as_str(),
            "artifact_sha256": artifact_sha256,
        });
        if let Some(source) = source {
            detail["signature_source"] = serde_json::Value::String(source.as_str().to_owned());
        }
        detail
    }

    /// Whether argv[0] as configured (literal path or PATH name) resolves
    /// to an executable file. Pre-flighted so a missing verifier reports
    /// `spawn_failed` distinctly from a timeout without inspecting runner
    /// error text, which embeds the expanded argv.
    fn verifier_resolvable(argv0: &str) -> bool {
        if argv0.contains('/') {
            let expanded = crate::config::expand_tilde(argv0);
            return provider::is_executable_file(&expanded);
        }
        std::env::var_os("PATH")
            .map(|path| {
                std::env::split_paths(&path)
                    .any(|dir| provider::is_executable_file(&dir.join(argv0)))
            })
            .unwrap_or(false)
    }

    /// Confirm a copy-only installer published exactly the bytes that passed
    /// the download digest gate. The reference is the provider digest when
    /// present; otherwise the SHA-256 computed while downloading. Hashing runs
    /// off the async executor.
    async fn verify_published_copy(
        &self,
        app_id: &str,
        asset: &str,
        path: &Path,
        expected: Option<&hash::Digest>,
        downloaded_sha256: &str,
    ) -> Result<()> {
        let (algorithm, expected_hex) = match expected {
            Some(digest) => (digest.algorithm, digest.hex.as_str()),
            None => (hash::DigestAlgorithm::Sha256, downloaded_sha256),
        };
        let actual = hash::digest_file_async(path, algorithm)
            .await
            .with_context(|| format!("hashing published file {}", path.display()))?;
        if actual != expected_hex {
            let expected = format!("{}:{expected_hex}", algorithm.tag());
            let actual = format!("{}:{actual}", algorithm.tag());
            let detail = serde_json::json!({
                "kind": "published_mismatch",
                "algorithm": algorithm.tag(),
                "expected": expected,
                "actual": actual,
                "asset": asset,
                "path": path.display().to_string(),
            })
            .to_string();
            self.store
                .event("verify_failed", Some(app_id), Some(&detail))?;
            bail!(
                "published copy {} does not match the verified download: expected {expected}, got {actual}",
                path.display()
            );
        }
        Ok(())
    }

    /// Clone (first time) or fetch an existing checkout, then detach onto the
    /// target tag. Tries the bare version first, then a `v`-prefixed tag.
    /// Fetch/update a configured checkout or the managed source root, then detach onto the target tag.
    async fn checkout_source(
        &self,
        repo_url: &str,
        id: &str,
        version: &str,
        source_dir: Option<&str>,
        proxy: Option<&str>,
    ) -> Result<PathBuf> {
        let dir = source_dir
            .map(crate::config::expand_tilde)
            .unwrap_or_else(|| self.home.src().join(id));
        let timeout = std::time::Duration::from_secs(300);
        if dir.join(".git").exists() {
            let out = exec::run_proxy(
                &[
                    "git".into(),
                    "fetch".into(),
                    "--tags".into(),
                    "--force".into(),
                ],
                Some(&dir),
                timeout,
                true,
                proxy,
            )
            .await?;
            anyhow::ensure!(out.status, "git fetch failed:\n{}", out.stderr_tail);
        } else {
            if dir.exists() {
                bail!(
                    "configured source_dir exists but is not a git checkout: {}",
                    dir.display()
                );
            }
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let out = exec::run_proxy(
                &[
                    "git".into(),
                    "clone".into(),
                    "--filter=blob:none".into(),
                    repo_url.to_string(),
                    dir.to_string_lossy().into_owned(),
                ],
                None,
                timeout,
                true,
                proxy,
            )
            .await?;
            anyhow::ensure!(out.status, "git clone failed:\n{}", out.stderr_tail);
        }
        for tag in [version.to_string(), format!("v{version}")] {
            let out = exec::run_proxy(
                &["git".into(), "checkout".into(), "--detach".into(), tag],
                Some(&dir),
                timeout,
                true,
                proxy,
            )
            .await?;
            if out.status {
                return Ok(dir);
            }
        }
        bail!("tag '{version}' not found in {repo_url}")
    }

    /// Steps 5-7 for provider = source-build.
    async fn build_and_install_source(
        &self,
        app: &AppFile,
        sb: &crate::config::SourceBuildCfg,
        target: &Release,
        rep: &mut UpdateReport,
        progress: ProgressCallback<'_>,
        effects_started: &mut bool,
    ) -> Result<()> {
        // Step 5: checkout + integrity gate.
        progress(UpdateProgress::Stage("Fetching and checking out source"));
        let checkout = self
            .checkout_source(
                &sb.repo_url,
                &app.id,
                &target.version,
                sb.source_dir.as_deref(),
                self.app_proxy(app),
            )
            .await?;
        rep.actions.push(format!("checked out {}", target.version));
        progress(UpdateProgress::Stage("Checking build scripts"));

        let files = hash::collect_files(&checkout, &sb.build.tracked_files)?;
        if files.is_empty() {
            bail!(
                "tracked_files {:?} matched nothing in {}",
                sb.build.tracked_files,
                checkout.display()
            );
        }
        let bundle = hash::bundle_hash(&files);
        let stored = self.store.script_hash(&app.id)?;
        match stored.as_deref() {
            None => {
                self.store.set_script_hash(&app.id, Some(&bundle))?;
            }
            Some(prev) if prev != bundle => {
                // Preserve the CHANGED candidate for `--show-diff` review
                // (the previously approved state is already on file from the
                // last successful build), then STOP. Only `approve` clears.
                hash::save_snapshot(&self.home.script_snapshots().join(&app.id), &bundle, &files)
                    .context("saving changed-scripts snapshot")?;
                let detail = serde_json::json!({
                    "old": prev, "new": bundle,
                    "hint": "review with: updatium approve"
                })
                .to_string();
                self.store
                    .event("script_changed", Some(&app.id), Some(&detail))?;
                bail!(
                    "build scripts changed since last approval ({} -> {}); run `updatium approve {}` after review",
                    &prev[..12],
                    &bundle[..12],
                    app.id
                );
            }
            Some(_) => {}
        }

        // Persist the now-approved script state so future gates can diff
        // against exactly these bytes.
        hash::save_snapshot(&self.home.script_snapshots().join(&app.id), &bundle, &files)?;
        *effects_started = true;

        // Step 6: build steps sequentially.
        progress(UpdateProgress::Stage("Building"));
        let timeout = std::time::Duration::from_secs(sb.build.timeout_secs);
        for (i, step) in sb.build.steps.iter().enumerate() {
            let out = exec::run_env_proxy(
                step,
                Some(&checkout),
                timeout,
                &sb.build.env,
                true,
                self.app_proxy(app),
            )
            .await
            .with_context(|| {
                format!("build step {} ({}) failed to start", i + 1, step.join(" "))
            })?;
            anyhow::ensure!(
                out.status,
                "build step {} ({}) failed:\n{}",
                i + 1,
                step.join(" "),
                out.stderr_tail
            );
            rep.actions.push(format!("build[{}] ok", step[0]));
        }

        // Step 7: install into a configured external directory via a staging prefix.
        progress(UpdateProgress::Stage("Installing"));
        if let Some(install_dir) = sb.install_dir.as_deref() {
            if sb.build.install_steps.is_empty() {
                bail!("install_dir requires at least one build.install_steps command");
            }
            let destination = crate::config::expand_tilde(install_dir);
            let staging_root = installer::stage_directory(&destination)?;
            let staging_text = staging_root.path().to_string_lossy().into_owned();
            let mut vars = BTreeMap::new();
            vars.insert("install_dir", staging_text.as_str());
            for (i, step) in sb.build.install_steps.iter().enumerate() {
                let command = exec::substitute(step, &vars)?;
                let out = exec::run_env_proxy(
                    &command,
                    Some(&checkout),
                    timeout,
                    &sb.build.env,
                    true,
                    self.app_proxy(app),
                )
                .await
                .with_context(|| {
                    format!(
                        "install step {} ({}) failed to start",
                        i + 1,
                        command.join(" ")
                    )
                })?;
                anyhow::ensure!(
                    out.status,
                    "install step {} ({}) failed:\n{}",
                    i + 1,
                    command.join(" "),
                    out.stderr_tail
                );
                rep.actions.push(format!("install[{}] ok", command[0]));
            }
            installer::activate_directory(staging_root.path(), &destination)?;
            return self.record_install(app, rep, Some((&destination, true)));
        }

        // Default path: publish through Updatium's managed installer tree.
        let inst = installer::lookup(&self.installers, "dir")?;
        let empty_extra = serde_json::Value::Object(Default::default());
        let ctx = installer::InstallCtx {
            app_id: &app.id,
            version: &target.version,
            cfg: &app.install,
            extra: &empty_extra,
            download: None,
            filename: None,
            checkout: Some(&checkout),
            artifacts: &sb.build.artifacts,
            home: &self.home,
            on_extracted: None,
        };
        let outcome = inst.install(&ctx).await?;
        anyhow::ensure!(
            outcome.publication.is_some(),
            "dir installer returned no publication"
        );
        self.finalize_installer_outcome(app, outcome, rep)
    }
    fn record_install(
        &self,
        app: &AppFile,
        rep: &mut UpdateReport,
        target: Option<(&Path, bool)>,
    ) -> Result<()> {
        self.record_install_with_extras(app, rep, target, None, &[])
    }

    fn record_install_with_extras(
        &self,
        app: &AppFile,
        rep: &mut UpdateReport,
        target: Option<(&Path, bool)>,
        package: Option<&str>,
        installed: &[String],
    ) -> Result<()> {
        let version = rep.to.as_deref().context("missing installation target")?;
        rep.installed = true;
        let supported = match &app.source_kind {
            SourceKind::SourceBuild(sb) => sb.install_dir.is_none(),
            SourceKind::GithubReleases(_) | SourceKind::HtmlLinks(_) => matches!(
                app.install.kind,
                InstallType::Appimage | InstallType::Archive
            ),
            _ => false,
        };
        if !supported {
            self.store.forget_ownership(&app.id)?;
        }
        let target = target
            .map(|(path, is_dir)| -> Result<_> { Ok((absolute_path(path)?, is_dir)) })
            .transpose()?;
        let record =
            self.build_removal_record(app, Some(version), target.as_ref(), package, installed)?;
        let record = serde_json::to_string(&record).context("serializing removal identity")?;
        self.store
            .record_install_with_removal(
                &app.id,
                version,
                target
                    .as_ref()
                    .map(|(path, is_dir)| (path.as_path(), *is_dir)),
                Some(&record),
            )
            .context("recording installed version")?;
        rep.recorded = true;
        rep.actions.push(format!("set installed = {version}"));
        Ok(())
    }

    /// Capture the provider identity and explicit removal hook that apply to
    /// this installation. This runs after every successful install; managed
    /// ownership evidence remains separate.
    fn build_removal_record(
        &self,
        app: &AppFile,
        version: Option<&str>,
        target: Option<&(PathBuf, bool)>,
        package: Option<&str>,
        installed: &[String],
    ) -> Result<RemovalRecord> {
        let source_checkout = match &app.source_kind {
            SourceKind::SourceBuild(sb) => {
                let (path, managed) = match sb.source_dir.as_deref() {
                    Some(dir) => (config::expand_tilde(dir), false),
                    None => (self.home.src().join(&app.id), true),
                };
                Some(RecordedCheckout {
                    path: absolute_path(&path)?,
                    managed,
                })
            }
            _ => None,
        };
        let apt = match &app.source_kind {
            SourceKind::Apt(cfg) => Some(AptIdentity {
                package: cfg.package.clone(),
                action: cfg.remove_action,
            }),
            _ => None,
        };
        let flatpak = match &app.source_kind {
            SourceKind::Flatpak(cfg) => Some(FlatpakIdentity {
                app_id: cfg.app_id.clone(),
                remote: cfg.remote.clone(),
                user: cfg.user,
                version_field: cfg.version_field.clone(),
                branch_regex: cfg.branch_regex.clone(),
            }),
            _ => None,
        };
        let deb = matches!(app.install.kind, InstallType::Deb).then(|| DebIdentity {
            package: package.map(str::to_owned),
        });
        let external = match &app.install.kind {
            InstallType::External(name) => Some(ExternalIdentity {
                installer: name.clone(),
                installed: installed.iter().map(PathBuf::from).collect(),
                config: app.install.extra_table(),
            }),
            _ => None,
        };
        Ok(RemovalRecord {
            format: crate::removal::FORMAT,
            provider: app.provider.clone(),
            install_kind: app.install.kind.key(),
            installed_version: version.map(str::to_owned),
            target: target.map(|(path, is_dir)| RecordedTarget {
                path: path.clone(),
                is_dir: *is_dir,
            }),
            source_checkout,
            apt,
            flatpak,
            deb,
            external,
            provider_hook: self.removal_hook_spec(app),
        })
    }

    /// Build the unrendered explicit removal hook from current configuration.
    /// Dynamic values are inserted by [`StoredRemovalHook::render`].
    fn removal_hook_spec(&self, app: &AppFile) -> Option<StoredRemovalHook> {
        let timeout_secs = app.install.timeout_secs.unwrap_or(600);
        let command = |source: &str,
                       template: &[String],
                       vars: BTreeMap<String, String>|
         -> StoredRemovalHook {
            StoredRemovalHook {
                source: source.into(),
                template: template.to_vec(),
                vars,
                timeout_secs,
                plugin: None,
            }
        };
        let app_var = || BTreeMap::from([("app".to_string(), app.id.clone())]);
        match &app.source_kind {
            SourceKind::Command(cfg) => {
                if let Some(template) = &cfg.remove_cmd {
                    return Some(command("command.remove_cmd", template, app_var()));
                }
            }
            SourceKind::DockerRegistry(cfg) => {
                if let Some(template) = &cfg.remove_cmd {
                    let (registry, repo) =
                        provider::docker_registry::split_image(&cfg.image).ok()?;
                    let mut vars = app_var();
                    vars.insert("image".into(), cfg.image.clone());
                    vars.insert("registry".into(), registry);
                    vars.insert("repo".into(), repo);
                    return Some(command("docker-registry.remove_cmd", template, vars));
                }
            }
            SourceKind::Apt(cfg) => {
                let mut vars = app_var();
                vars.insert("package".into(), cfg.package.clone());
                if let Some(template) = &cfg.remove_cmd {
                    return Some(command("apt.remove_cmd", template, vars));
                }
                if let Some(action) = cfg.remove_action {
                    return Some(command(
                        "apt.remove_action",
                        &[
                            "apt-get".into(),
                            action.as_str().into(),
                            "-y".into(),
                            "{package}".into(),
                        ],
                        vars,
                    ));
                }
            }
            SourceKind::Flatpak(cfg) => {
                if let Some(template) = &cfg.remove_cmd {
                    let mut vars = app_var();
                    vars.insert("app_id".into(), cfg.app_id.clone());
                    vars.insert("remote".into(), cfg.remote.clone());
                    vars.insert(
                        "scope".into(),
                        if cfg.user { "--user" } else { "--system" }.into(),
                    );
                    return Some(command("flatpak.remove_cmd", template, vars));
                }
            }
            _ => {}
        }

        match &app.install.kind {
            InstallType::None => None,
            InstallType::External(name) => Some(StoredRemovalHook {
                source: format!("external installer '{name}' uninstall"),
                template: Vec::new(),
                vars: BTreeMap::new(),
                timeout_secs,
                plugin: installer::external_named(&self.global, name),
            }),
            _ => app
                .install
                .uninstall_cmd
                .as_ref()
                .map(|template| command("install.uninstall_cmd", template, app_var())),
        }
    }

    fn integration_failure(&self, app: &str, rep: &mut UpdateReport, detail: String) {
        let _ = self
            .store
            .event("integration_failed", Some(app), Some(&detail));
        rep.integration_failures.push(detail);
    }

    fn desktop_integration(&self, app: &AppFile, exec_hint: Option<&Path>, rep: &mut UpdateReport) {
        let Some(d) = &app.install.desktop else {
            return;
        };
        let Some(exec) = exec_hint else {
            self.integration_failure(
                &app.id,
                rep,
                "desktop requested but installer returned no exec path".into(),
            );
            return;
        };
        let icon = d.icon.as_deref().map(crate::config::expand_tilde);
        let path = self
            .home
            .desktop_dir
            .join(format!("updatium.{}.desktop", app.id));
        if path.symlink_metadata().is_ok() {
            let owned = self.desktop_is_owned(&app.id, &path).unwrap_or(false);
            if !owned {
                self.integration_failure(
                    &app.id,
                    rep,
                    format!(
                        "desktop entry {} exists without matching ownership proof; left untouched",
                        path.display()
                    ),
                );
                return;
            }
        }
        match desktop_entry_write(
            &self.home.desktop_dir,
            &app.id,
            &d.name,
            exec,
            icon.as_deref(),
            &d.categories,
            d.terminal,
        ) {
            Ok(path) => {
                let result = (|| -> Result<()> {
                    let mut entries = self.ownership_entries(&app.id)?;
                    ownership::capture(&mut entries, &path, false)?;
                    self.save_ownership(&app.id, &entries)
                })();
                if let Err(error) = result {
                    self.integration_failure(
                        &app.id,
                        rep,
                        format!("recording desktop ownership: {error:#}"),
                    );
                }
                rep.actions.push(format!("desktop entry '{}'", d.name));
            }
            Err(error) => {
                self.integration_failure(&app.id, rep, format!("desktop entry: {error:#}"))
            }
        }
    }

    /// Record a completed installer operation before optional integrations.
    fn finalize_installer_outcome(
        &self,
        app: &AppFile,
        outcome: InstallOutcome,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        rep.actions.extend(outcome.actions);
        // The installer has already published files; bookkeeping failures below
        // must not report that installation never happened.
        rep.installed = true;
        let current = self.home.install_current(&app.id);
        let exec_hint = match &outcome.publication {
            Some(pubn) => {
                Some(current.join(pubn.published.first().map(String::as_str).unwrap_or("")))
            }
            None => outcome.exec_hint,
        };
        let target = if outcome.publication.is_some() {
            Some((current.as_path(), true))
        } else if matches!(app.install.kind, InstallType::Appimage) {
            exec_hint.as_deref().map(|path| (path, false))
        } else {
            None
        };
        let mut owned = self.ownership_entries(&app.id)?;
        if let Some(pubn) = &outcome.publication {
            for rel in &pubn.published {
                ownership::capture(&mut owned, &current.join(rel), true)?;
            }
        } else if matches!(app.install.kind, InstallType::Appimage) {
            if let Some(path) = exec_hint.as_deref() {
                ownership::capture(&mut owned, path, true)?;
            }
        }
        self.save_ownership(&app.id, &owned)
            .context("recording installation ownership")?;
        self.record_install_with_extras(
            app,
            rep,
            target,
            outcome.package.as_deref(),
            &outcome.installed,
        )?;
        if let Some(pubn) = outcome.publication {
            if !app.install.link_bins.is_empty() {
                let mut allowed = Vec::new();
                for name in &app.install.link_bins {
                    let path = self.home.local_bin.join(name);
                    let absolute = if path.is_absolute() {
                        path.clone()
                    } else {
                        std::env::current_dir()?.join(&path)
                    };
                    if path.symlink_metadata().is_err()
                        || owned.iter().any(|entry| {
                            entry.path == absolute && ownership::matches(entry).unwrap_or(false)
                        })
                    {
                        allowed.push(name.clone());
                    } else {
                        self.integration_failure(&app.id, rep, format!("binary link {} is foreign or modified without matching ownership proof; left untouched", path.display()));
                    }
                }
                match installer::link_bins(
                    pubn,
                    &current,
                    &app.id,
                    &self.home.installs(),
                    &allowed,
                    &self.home.local_bin,
                ) {
                    Ok(pubn) => {
                        for link in &pubn.linked {
                            ownership::capture(&mut owned, link, false)?;
                        }
                        self.save_ownership(&app.id, &owned)
                            .context("recording link ownership")?;
                        for link in &pubn.linked {
                            rep.actions.push(format!("linked {}", link.display()));
                        }
                        for conflict in pubn.conflicts {
                            self.integration_failure(&app.id, rep, conflict);
                        }
                    }
                    Err(error) => self.integration_failure(
                        &app.id,
                        rep,
                        format!("linking binaries: {error:#}"),
                    ),
                }
            }
        }
        self.desktop_integration(app, exec_hint.as_deref(), rep);
        Ok(())
    }

    /// Run a provider `apply_cmd`, recording the `applied` event and a report
    /// action. Shares the docker apply timeout rule.
    async fn run_apply_cmd(
        &self,
        app: &AppFile,
        argv: &[String],
        detail: &serde_json::Value,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        let out = exec::run_proxy(
            argv,
            None,
            std::time::Duration::from_secs(self.global.download_timeout_secs.max(600)),
            true,
            self.app_proxy(app),
        )
        .await?;
        anyhow::ensure!(out.status, "apply_cmd failed:\n{}", out.stderr_tail);
        self.store
            .event("applied", Some(&app.id), Some(&detail.to_string()))?;
        rep.actions.push(format!("applied via {}", argv.join(" ")));
        Ok(())
    }

    async fn apply_apt(
        &self,
        app: &AppFile,
        cfg: &crate::config::AptCfg,
        target: &Release,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        let apply = cfg.apply_cmd.as_ref().context("missing apt apply_cmd")?;
        let vars: BTreeMap<&str, &str> = BTreeMap::from([
            ("package", cfg.package.as_str()),
            ("version", target.version.as_str()),
        ]);
        let argv = exec::substitute(apply, &vars)?;
        let detail = serde_json::json!({"package": cfg.package, "version": target.version});
        self.run_apply_cmd(app, &argv, &detail, rep).await
    }

    async fn apply_flatpak(
        &self,
        app: &AppFile,
        cfg: &crate::config::FlatpakCfg,
        target: &Release,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        let apply = cfg
            .apply_cmd
            .as_ref()
            .context("missing Flatpak apply_cmd")?;
        let vars: BTreeMap<&str, &str> = BTreeMap::from([
            ("app_id", cfg.app_id.as_str()),
            ("remote", cfg.remote.as_str()),
            ("version", target.version.as_str()),
        ]);
        let argv = exec::substitute(apply, &vars)?;
        let detail = serde_json::json!({"app_id": cfg.app_id, "remote": cfg.remote, "version": target.version});
        self.run_apply_cmd(app, &argv, &detail, rep).await
    }

    async fn apply_docker(
        &self,
        app: &AppFile,
        cfg: &crate::config::DockerRegistryCfg,
        target: &Release,
        rep: &mut UpdateReport,
    ) -> Result<()> {
        let cfg = cfg.clone();
        let (registry_host, repo) = provider::docker_registry::split_image(&cfg.image)?;
        let vars: BTreeMap<&str, &str> = BTreeMap::from([
            ("version", target.version.as_str()),
            ("image", cfg.image.as_str()),
            ("registry", registry_host.as_str()),
            ("repo", repo.as_str()),
        ]);
        let pull = exec::substitute(&cfg.pull_cmd, &vars)?;
        let out = exec::run_proxy(
            &pull,
            None,
            std::time::Duration::from_secs(self.global.download_timeout_secs.max(600)),
            true,
            self.app_proxy(app),
        )
        .await?;
        anyhow::ensure!(out.status, "pull_cmd failed:\n{}", out.stderr_tail);
        rep.actions.push(format!("pulled {}", cfg.image));

        if let Some(rd) = &cfg.redeploy_cmd {
            let rd_argv = exec::substitute(rd, &vars)?;
            let out = exec::run_proxy(
                &rd_argv,
                None,
                std::time::Duration::from_secs(600),
                true,
                self.app_proxy(app),
            )
            .await?;
            anyhow::ensure!(out.status, "redeploy_cmd failed:\n{}", out.stderr_tail);
            rep.actions
                .push(format!("redeployed via {}", rd_argv.join(" ")));
        }
        self.store.event(
            "applied",
            Some(&app.id),
            Some(&serde_json::json!({"image": cfg.image, "tag": target.version}).to_string()),
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------
    // Introspection for CLI/TUI/tests
    // -----------------------------------------------------------------

    /// Observe an explicit probe on every read; otherwise report historical
    /// installation state without presenting it as a current observation.
    pub async fn installed_info(&self, app: &AppFile) -> InstalledInfo {
        if let Some(argv) = &app.installed_version_cmd {
            let result = exec::run_probe(argv).await.and_then(|output| {
                output
                    .lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("probe returned no nonempty stdout line"))
            });
            return match result {
                Ok(version) => InstalledInfo {
                    version: Some(version),
                    source: InstalledSource::Observed,
                    diagnostic: None,
                },
                Err(error) => InstalledInfo {
                    version: None,
                    source: InstalledSource::Unknown,
                    diagnostic: Some(format!(
                        "installed-version probe failed: {error:#}; installed state is unknown"
                    )),
                },
            };
        }
        let recorded = match self.store.state(&app.id) {
            Ok(state) => state.and_then(|s| s.installed_version),
            Err(_) => {
                return InstalledInfo {
                    version: None,
                    source: InstalledSource::Unknown,
                    diagnostic: None,
                };
            }
        };
        if let Some(version) = recorded {
            let target = match self.store.install_target(&app.id) {
                Ok(target) => target.or_else(|| self.legacy_install_target(app)),
                Err(_) => {
                    return InstalledInfo {
                        version: None,
                        source: InstalledSource::Unknown,
                        diagnostic: None,
                    };
                }
            };
            if let Some((path, is_dir)) = target {
                if !(if is_dir {
                    path.is_dir()
                } else {
                    path.is_file()
                }) {
                    return InstalledInfo {
                        version: None,
                        source: InstalledSource::Unknown,
                        diagnostic: None,
                    };
                }
            }
            return InstalledInfo {
                version: Some(version),
                source: InstalledSource::Recorded,
                diagnostic: None,
            };
        }
        match self.detect_source_build_version(app) {
            Some(version) => InstalledInfo {
                version: Some(version),
                source: InstalledSource::Inferred,
                diagnostic: None,
            },
            None => InstalledInfo {
                version: None,
                source: InstalledSource::Unknown,
                diagnostic: None,
            },
        }
    }
    fn legacy_install_target(&self, app: &AppFile) -> Option<(PathBuf, bool)> {
        if let SourceKind::SourceBuild(sb) = &app.source_kind {
            return Some((
                sb.install_dir
                    .as_deref()
                    .map(crate::config::expand_tilde)
                    .unwrap_or_else(|| self.home.install_current(&app.id)),
                true,
            ));
        }
        if matches!(
            app.source_kind,
            SourceKind::GithubReleases(_) | SourceKind::HtmlLinks(_) | SourceKind::External { .. }
        ) && matches!(app.install.kind, InstallType::Archive | InstallType::Dir)
        {
            return Some((self.home.install_current(&app.id), true));
        }
        None
    }

    pub async fn installed_for(&self, app: &AppFile) -> Option<String> {
        self.installed_info(app).await.version
    }

    /// Derive the installed version of a source-build app from the tag checked
    /// out in its `source_dir` (or managed `src/<id>` checkout) when an install
    /// target exists. Detached HEADs without a matching tag yield None.
    fn detect_source_build_version(&self, app: &AppFile) -> Option<String> {
        let SourceKind::SourceBuild(sb) = &app.source_kind else {
            return None;
        };
        let checkout = sb
            .source_dir
            .as_deref()
            .map(crate::config::expand_tilde)
            .unwrap_or_else(|| self.home.src().join(&app.id));
        let installed_exists = match sb.install_dir.as_deref() {
            Some(dir) => crate::config::expand_tilde(dir).exists(),
            None => self.home.install_current(&app.id).exists(),
        };
        if !installed_exists || !checkout.join(".git").exists() {
            return None;
        }
        let re = regex::Regex::new(&sb.ref_regex).ok()?;
        let out = std::process::Command::new("git")
            .args(["tag", "--points-at", "HEAD"])
            .current_dir(&checkout)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut versions: Vec<String> = stdout
            .lines()
            .map(str::trim)
            .filter(|tag| !tag.is_empty() && re.is_match(&format!("refs/tags/{tag}")))
            .map(str::to_owned)
            .collect();
        versions.sort_by(|a, b| cmp_version(a, b));
        versions.pop()
    }

    pub async fn installed_version(&self, id: &str) -> Result<Option<String>> {
        if let Some(app) = self.load_apps()?.into_iter().find(|a| a.id == id) {
            return Ok(self.installed_for(&app).await);
        }
        Ok(self.store.state(id)?.and_then(|s| s.installed_version))
    }

    pub fn script_hash_of(&self, id: &str) -> Result<Option<String>> {
        self.store.script_hash(id)
    }

    pub fn history(&self, id: Option<&str>, limit: u32) -> Result<Vec<crate::store::EventRow>> {
        self.store.events(id, limit)
    }

    pub fn latest_known_pub(&self, id: &str) -> Result<Option<String>> {
        if let Some(error) = self.store.state(id)?.and_then(|state| state.last_error) {
            bail!("last check failed: {error}");
        }
        let apps = self.load_apps()?;
        let Some(app) = apps.iter().find(|app| app.id == id) else {
            return self.store.latest_known(id);
        };
        let versions = self.store.known_versions(id)?;
        if let Some(first) = versions.first() {
            if matches!(app.source_kind, SourceKind::Apt(_)) {
                ensure_same_version_class(&app.source_kind, first, first)?;
            }
            for version in &versions[1..] {
                ensure_same_version_class(&app.source_kind, first, version)?;
            }
        }
        Ok(versions
            .into_iter()
            .max_by(|a, b| compare_app_versions(&app.source_kind, a, b)))
    }

    /// A durable marker remains until the update finishes or is explicitly retried.
    pub fn pending_update(&self, id: &str) -> Result<Option<String>> {
        self.store.pending_update(id)
    }

    /// (id, provider, installed) rows for `updatium list` and the TUI frame.
    pub async fn store_list(&self) -> Result<Vec<(String, String, InstalledInfo)>> {
        let apps: std::collections::HashMap<String, AppFile> = self
            .load_apps()?
            .into_iter()
            .map(|a| (a.id.clone(), a))
            .collect();
        let mut out = Vec::new();
        for a in self.store.list_apps()? {
            let installed = match apps.get(&a.id) {
                Some(app) => self.installed_info(app).await,
                None => {
                    let version = self.store.state(&a.id)?.and_then(|s| s.installed_version);
                    let target = self.store.install_target(&a.id)?;
                    let exists = target
                        .as_ref()
                        .is_none_or(|(p, is_dir)| if *is_dir { p.is_dir() } else { p.is_file() });
                    if exists && version.is_some() {
                        InstalledInfo {
                            version,
                            source: InstalledSource::Recorded,
                            diagnostic: None,
                        }
                    } else {
                        InstalledInfo {
                            version: None,
                            source: InstalledSource::Unknown,
                            diagnostic: None,
                        }
                    }
                }
            };
            out.push((a.id, a.provider, installed));
        }
        Ok(out)
    }

    /// Enabled app ids from apps.d/ (for update --all).
    pub fn load_enabled_ids(&self) -> Result<Vec<String>> {
        Ok(self
            .load_apps()?
            .into_iter()
            .filter(|a| a.enabled)
            .map(|a| a.id)
            .collect())
    }

    pub fn home_paths(&self) -> &HomePaths {
        &self.home
    }
    fn ownership_entries(&self, id: &str) -> Result<Vec<ownership::Entry>> {
        self.store
            .ownership_manifest(id)?
            .map(|s| serde_json::from_str(&s).context("invalid ownership manifest"))
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    fn save_ownership(&self, id: &str, entries: &[ownership::Entry]) -> Result<()> {
        self.store
            .set_ownership_manifest(id, &serde_json::to_string(entries)?)
    }

    /// Re-hash recorded installation files and report drift without changing
    /// anything on disk or in the database.
    pub fn verify_installed(&self, id: &str) -> Result<VerifyReport> {
        let manifest = self.store.ownership_manifest(id)?;
        let install_target = self.store.install_target(id)?;
        if manifest.is_none() && install_target.is_none() {
            bail!("no recorded installation or ownership manifest for '{id}'");
        }

        let mut entries = std::collections::BTreeMap::<PathBuf, ownership::Entry>::new();
        if let Some(raw) = &manifest {
            let parsed: Vec<ownership::Entry> = serde_json::from_str(raw)
                .with_context(|| format!("invalid ownership manifest for '{id}'"))?;
            for entry in parsed {
                entries
                    .entry(entry.path.clone())
                    .and_modify(|existing| existing.installation |= entry.installation)
                    .or_insert(entry);
            }
        }

        let mut files = Vec::new();
        for (path, entry) in &entries {
            let (status, actual_fingerprint, diagnostic) = match std::fs::symlink_metadata(path) {
                Ok(_) => {
                    let actual = ownership::fingerprint(path)?;
                    if actual.as_deref() == Some(entry.fingerprint.as_str()) {
                        (VerifiedFileStatus::Unchanged, actual, None)
                    } else {
                        let diagnostic = actual.is_none().then(|| {
                            "path is not a regular file or link, or has an unsafe symlink ancestor"
                                .to_string()
                        });
                        (VerifiedFileStatus::Modified, actual, diagnostic)
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    (VerifiedFileStatus::Missing, None, None)
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", path.display()));
                }
            };
            files.push(VerifiedFile {
                path: path.clone(),
                status,
                expected_fingerprint: Some(entry.fingerprint.clone()),
                actual_fingerprint,
                installation: entry.installation,
                diagnostic,
            });
        }

        if let Some((root, is_dir)) = &install_target {
            if *is_dir {
                if root
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.file_type().is_dir())
                {
                    for item in walkdir::WalkDir::new(root).follow_links(false).min_depth(1) {
                        let item =
                            item.with_context(|| format!("inspecting {}", root.display()))?;
                        let owned = if item.file_type().is_dir() {
                            entries.values().any(|entry| {
                                entry.installation && entry.path.starts_with(item.path())
                            })
                        } else {
                            entries.contains_key(item.path())
                        };
                        if !owned {
                            files.push(VerifiedFile {
                                path: item.path().to_path_buf(),
                                status: VerifiedFileStatus::Foreign,
                                expected_fingerprint: None,
                                actual_fingerprint: None,
                                installation: false,
                                diagnostic: None,
                            });
                        }
                    }
                }
            } else if root.symlink_metadata().is_ok() && !entries.contains_key(root) {
                files.push(VerifiedFile {
                    path: root.clone(),
                    status: VerifiedFileStatus::Foreign,
                    expected_fingerprint: None,
                    actual_fingerprint: None,
                    installation: false,
                    diagnostic: None,
                });
            }
        }

        files.sort_by(|a, b| a.path.cmp(&b.path));
        let mut counts = VerifyCounts::default();
        for file in &files {
            match file.status {
                VerifiedFileStatus::Unchanged => counts.unchanged += 1,
                VerifiedFileStatus::Modified => counts.modified += 1,
                VerifiedFileStatus::Missing => counts.missing += 1,
                VerifiedFileStatus::Foreign => counts.foreign += 1,
            }
        }
        let ok = manifest.is_some()
            && counts.modified == 0
            && counts.missing == 0
            && counts.foreign == 0;
        Ok(VerifyReport {
            app: id.to_owned(),
            manifest: manifest.is_some(),
            install_target: install_target.map(|(path, _)| path),
            files,
            counts,
            ok,
        })
    }

    pub(crate) fn desktop_is_owned(&self, id: &str, path: &Path) -> Result<bool> {
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        for entry in self.ownership_entries(id)? {
            if entry.path == path && ownership::matches(&entry)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn record_desktop_ownership(&self, app: &AppFile, path: &Path) -> Result<()> {
        self.store
            .sync_apps(&[(app.id.as_str(), app.provider.as_str(), app.enabled)])?;
        let mut entries = self.ownership_entries(&app.id)?;
        ownership::capture(&mut entries, path, false)?;
        self.save_ownership(&app.id, &entries)
    }

    fn app_config_path(&self, id: &str) -> Result<Option<PathBuf>> {
        let dir = self.home.apps_d();
        if !dir.exists() {
            return Ok(None);
        }
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.file_stem().and_then(|s| s.to_str()) == Some(id)
                && path
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| matches!(s, "toml" | "yaml" | "yml" | "json"))
            {
                found.push(path);
            }
        }
        found.sort();
        match found.len() {
            0 => Ok(None),
            1 => Ok(found.pop()),
            _ => bail!(
                "multiple configuration files for '{id}': {}",
                found
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    /// Read the persisted pending-removal marker, if a previous removal did
    /// not complete. This remains available without app configuration.
    pub fn pending_removal(&self, id: &str) -> Result<Option<PendingRemoval>> {
        let Some(raw) = self.store.pending_removal(id)? else {
            return Ok(None);
        };
        PendingRemoval::parse(&raw).map(Some)
    }

    fn persist_pending_removal(&self, id: &str, marker: &PendingRemoval) -> Result<()> {
        self.store
            .set_pending_removal(id, Some(&serde_json::to_string(marker)?))
    }

    pub(crate) fn ensure_no_pending_removal(&self, id: &str) -> Result<()> {
        if let Some(marker) = self.pending_removal(id)? {
            let detail = if marker.detail.is_empty() {
                "previous removal did not complete".to_string()
            } else {
                marker.detail.clone()
            };
            bail!(
                "removal of '{id}' is pending or interrupted ({detail}; {}). \
                 Rerun uninstall with the same scopes to resume it; updates, approvals, rollback, and desktop changes are blocked meanwhile",
                marker.summary()
            );
        }
        Ok(())
    }

    /// Read the persisted removal identity. This is separate from ownership
    /// evidence and is available after `apps.d` configuration is removed.
    pub fn removal_record(&self, id: &str) -> Result<Option<RemovalRecord>> {
        let Some(raw) = self.store.removal_record(id)? else {
            return Ok(None);
        };
        RemovalRecord::parse(&raw).map(Some)
    }

    /// Recognized staging directories created by `stage_directory`.
    fn recognized_staging(&self, id: &str) -> Result<Vec<PathBuf>> {
        let app = self.home.installs().join(id);
        let mut found = Vec::new();
        for parent in [app.clone(), app.join("retained")] {
            match std::fs::symlink_metadata(&parent) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", parent.display()));
                }
                Ok(meta) if !meta.file_type().is_dir() => continue,
                Ok(_) => {}
            }
            for entry in std::fs::read_dir(&parent)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let recognized = name
                    .strip_prefix(".updatium-staging-")
                    .is_some_and(|suffix| {
                        suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                    });
                if !recognized || !entry.file_type()?.is_dir() {
                    continue;
                }
                let path = entry.path();
                let marker = path.with_extension("owner");
                if std::fs::symlink_metadata(&marker).is_ok_and(|m| m.file_type().is_file())
                    && std::fs::read(&marker).is_ok_and(|bytes| bytes == b"updatium-staging-v1\n")
                {
                    found.push(path);
                }
            }
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    fn forget_preview(
        &self,
        id: &str,
        app: Option<&AppFile>,
        record: Option<&RemovalRecord>,
    ) -> Result<ForgetPreview> {
        let downloads_path = crate::cleanup::download_cache_dir(&self.home, id);
        let downloads = match std::fs::symlink_metadata(&downloads_path) {
            Ok(_) => Some(downloads_path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspecting {}", downloads_path.display()));
            }
        };
        let source_checkout = record
            .and_then(|record| record.source_checkout.as_ref())
            .filter(|checkout| {
                checkout.managed
                    && checkout.path.starts_with(self.home.src())
                    && checkout.path != self.home.src()
            })
            .map(|checkout| checkout.path.clone())
            .or_else(|| {
                app.and_then(|app| match &app.source_kind {
                    SourceKind::SourceBuild(build) if build.source_dir.is_none() => {
                        Some(self.home.src().join(&app.id))
                    }
                    _ => None,
                })
            });
        let source_checkout = match source_checkout {
            Some(path) => match std::fs::symlink_metadata(&path) {
                Ok(_) => Some(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", path.display()));
                }
            },
            None => None,
        };
        Ok(ForgetPreview {
            configuration: self.app_config_path(id)?,
            downloads,
            retained_snapshots: crate::retention::pending_removal(&self.home, id)?,
            staging: self.recognized_staging(id)?,
            source_checkout,
            database_rows: true,
            history_events: true,
        })
    }

    fn removal_plan(
        &self,
        id: &str,
        uninstall: bool,
        selection: RemovalSelection,
    ) -> Result<RemovalPlan> {
        let app = self.load_apps()?.into_iter().find(|app| app.id == id);
        if app.is_none() && !self.store.has_local_state(id)? {
            bail!("unknown app '{id}'");
        }
        if let Some(version) = self.store.pending_update(id)? {
            bail!("update to {version} is pending or interrupted; resolve it before removal");
        }
        let pending_removal = self.pending_removal(id)?;
        if !uninstall {
            self.ensure_no_pending_removal(id)?;
        } else if let Some(marker) = &pending_removal {
            anyhow::ensure!(
                selection.scopes() == marker.scopes,
                "removal of '{id}' is pending with scopes [{}]; rerun uninstall with the same scopes ({})",
                removal_scope_labels(&marker.scopes),
                marker.summary()
            );
        }
        let scopes = if uninstall {
            selection.scopes()
        } else {
            Vec::new()
        };
        let mut preview = RemovalPreview {
            app_id: id.to_owned(),
            operation: if uninstall { "uninstall" } else { "untrack" }.into(),
            scopes,
            removable: Vec::new(),
            preserved: Vec::new(),
            limitations: Vec::new(),
            provider_removal: None,
            forget: None,
            pending_removal: if uninstall {
                pending_removal.clone()
            } else {
                None
            },
            actions: Vec::new(),
        };
        let mut managed_clearable = false;
        let mut provider_plan = None;
        if !uninstall {
            let app = app
                .as_ref()
                .with_context(|| format!("unknown app '{id}'; untrack requires configuration"))?;
            let path = self.app_config_path(&app.id)?.with_context(|| {
                format!("expected exactly one configuration file for '{}'", app.id)
            })?;
            preview.removable.push(path.display().to_string());
            preview.preserved.push(
                "Installation, recorded state, ownership evidence, history, caches, and retained snapshots"
                    .into(),
            );
            preview.limitations.push(
                "Untrack removes only the app configuration; it does not reverse installation or provider effects."
                    .into(),
            );
        } else {
            let raw_record = self.store.removal_record(id)?;
            let record = raw_record
                .as_deref()
                .and_then(|raw| RemovalRecord::parse(raw).ok());
            if let Some(marker) = &pending_removal {
                preview.limitations.push(format!(
                    "A previous removal is pending or interrupted ({}); rerunning the same scopes skips completed scopes and retains installed state and ownership evidence until each remaining scope succeeds.",
                    marker.summary()
                ));
            }
            preview.limitations.push(
                "Only individually recorded, fingerprint-matching files and links are removed; legacy, adopted, external, and modified targets are preserved."
                    .into(),
            );
            preview.limitations.push(
                "Empty parent directories of removed managed files may also be removed; unowned directories are preserved."
                    .into(),
            );
            if selection.managed {
                let entries = self.ownership_entries(id)?;
                let mut paths = std::collections::BTreeMap::<PathBuf, bool>::new();
                for entry in &entries {
                    let matches = ownership::matches(entry)?;
                    paths
                        .entry(entry.path.clone())
                        .and_modify(|value| *value |= matches)
                        .or_insert(matches);
                }
                let mut obstructed = entries.is_empty();
                for (path, matches) in paths {
                    if matches {
                        preview.removable.push(path.display().to_string());
                    } else if path.symlink_metadata().is_ok() {
                        obstructed = true;
                        preview
                            .preserved
                            .push(format!("modified or unverified: {}", path.display()));
                    }
                }
                if entries.is_empty() {
                    preview.preserved.push(
                        "Installation has no ownership manifest; installed state is retained"
                            .into(),
                    );
                }
                if let Some((root, true)) = self.store.install_target(id)? {
                    if root
                        .symlink_metadata()
                        .is_ok_and(|m| m.file_type().is_dir())
                    {
                        for item in walkdir::WalkDir::new(&root)
                            .follow_links(false)
                            .min_depth(1)
                        {
                            let item =
                                item.with_context(|| format!("inspecting {}", root.display()))?;
                            let owned = if item.file_type().is_dir() {
                                entries.iter().any(|entry| {
                                    entry.installation && entry.path.starts_with(item.path())
                                })
                            } else {
                                entries
                                    .iter()
                                    .any(|entry| entry.installation && entry.path == item.path())
                            };
                            if !owned {
                                obstructed = true;
                                preview
                                    .preserved
                                    .push(format!("unowned: {}", item.path().display()));
                            }
                        }
                    }
                }
                managed_clearable = !obstructed && entries.iter().any(|entry| entry.installation);
                if managed_clearable {
                    preview.limitations.push(
                        "Installed state is cleared only if all recorded installation files are absent and the managed directory can be removed."
                            .into(),
                    );
                } else {
                    preview.preserved.push(
                        "Installed state is retained when installation ownership is incomplete or files remain"
                            .into(),
                    );
                }
            } else {
                preview.preserved.push(
                    "Installation files, binary links, and desktop entries (managed scope not selected)"
                        .into(),
                );
            }
            let provider_already_completed = pending_removal
                .as_ref()
                .is_some_and(|marker| marker.completed.contains(&RemovalScope::Provider));
            if selection.provider && provider_already_completed {
                preview.limitations.push(
                    "Provider removal already completed and will not be repeated during this pending-removal retry."
                        .into(),
                );
            } else if selection.provider {
                let version = self
                    .store
                    .state(id)?
                    .and_then(|state| state.installed_version)
                    .or_else(|| {
                        record
                            .as_ref()
                            .and_then(|record| record.installed_version.clone())
                    });
                let target = self
                    .store
                    .install_target(id)?
                    .map(|(path, _)| path)
                    .or_else(|| {
                        record
                            .as_ref()
                            .and_then(|record| record.target.as_ref())
                            .map(|target| target.path.clone())
                    });
                let package = record
                    .as_ref()
                    .and_then(|record| record.deb.as_ref())
                    .and_then(|deb| deb.package.as_deref());
                let (spec, extra, installed, proxy) = if let Some(app) = &app {
                    let spec = self.removal_hook_spec(app).with_context(|| {
                        format!(
                            "provider-level removal is not configured for '{id}'; configure a provider remove_cmd/remove_action or [install] uninstall_cmd, or omit --provider"
                        )
                    })?;
                    let installed = record
                        .as_ref()
                        .and_then(|record| record.external.as_ref())
                        .map(|external| external.installed.clone())
                        .unwrap_or_default();
                    (
                        spec,
                        app.install.extra_table(),
                        installed,
                        self.app_proxy(app).map(str::to_owned),
                    )
                } else {
                    let raw = raw_record.as_deref().with_context(|| {
                        format!(
                            "configuration for '{id}' is missing and no persisted removal record exists; reinstall or restore configuration"
                        )
                    })?;
                    let stored = RemovalRecord::parse(raw).context(
                        "persisted removal record is invalid; reinstall or restore configuration",
                    )?;
                    let spec = stored.provider_hook.clone().with_context(|| {
                        format!(
                            "configuration for '{id}' is missing and its persisted removal record has no provider removal hook; reinstall or restore configuration"
                        )
                    })?;
                    let external = stored.external.as_ref();
                    (
                        spec,
                        external
                            .map(|external| external.config.clone())
                            .unwrap_or_else(|| serde_json::json!({})),
                        external
                            .map(|external| external.installed.clone())
                            .unwrap_or_default(),
                        self.global.proxy.clone(),
                    )
                };
                let hook = spec.render(
                    id,
                    version.as_deref(),
                    target.as_deref(),
                    package,
                    &self.home.install_current(id),
                )?;
                preview.provider_removal = Some(hook.clone());
                preview.limitations.push(
                    "Provider removal runs exactly the rendered argv without adding sudo or another privilege escalation; external installer support is verified immediately before execution."
                        .into(),
                );
                provider_plan = Some(ProviderRemovalPlan {
                    hook,
                    extra,
                    installed,
                    target,
                    version,
                    proxy,
                });
            } else {
                preview
                    .preserved
                    .push("Provider/package-manager effects (provider scope not selected)".into());
            }
            if selection.forget {
                preview.forget = Some(self.forget_preview(id, app.as_ref(), record.as_ref())?);
                preview.limitations.push(
                    "Forget permanently removes configuration, database rows, caches, retained snapshots, source-build checkout, and history; it cannot be undone."
                        .into(),
                );
            } else {
                preview.preserved.push(
                    "Configuration, database rows, caches, retained snapshots, and history (forget scope not selected)"
                        .into(),
                );
            }
        }
        preview.removable.sort();
        preview.preserved.sort();
        preview.limitations.sort();
        Ok(RemovalPlan {
            preview,
            managed_clearable,
            provider: provider_plan,
        })
    }

    pub fn preview_untrack(&self, id: &str) -> Result<RemovalPreview> {
        let _lock = self.lock_app(id)?;
        Ok(self
            .removal_plan(id, false, RemovalSelection::default())?
            .preview)
    }

    pub fn apply_untrack(&self, id: &str, confirmed: &RemovalPreview) -> Result<RemovalPreview> {
        let _lock = self.lock_app(id)?;
        let plan = self.removal_plan(id, false, RemovalSelection::default())?;
        anyhow::ensure!(
            plan.preview == *confirmed,
            "removal scope changed; preview and confirm again"
        );
        let path = self
            .app_config_path(id)?
            .context("configuration disappeared before untracking")?;
        std::fs::remove_file(path)?;
        Ok(plan.preview)
    }

    pub fn preview_uninstall(&self, id: &str) -> Result<RemovalPreview> {
        self.preview_uninstall_with(id, RemovalSelection::managed_only())
    }

    pub fn preview_uninstall_with(
        &self,
        id: &str,
        selection: RemovalSelection,
    ) -> Result<RemovalPreview> {
        let _lock = self.lock_app(id)?;
        Ok(self.removal_plan(id, true, selection)?.preview)
    }

    pub async fn apply_uninstall(
        &self,
        id: &str,
        confirmed: &RemovalPreview,
    ) -> Result<RemovalPreview> {
        let _operation = crate::lock::try_shared(&self.home, "an uninstall")?;
        let _lock = self.lock_app(id)?;
        anyhow::ensure!(
            !confirmed.scopes.is_empty(),
            "no removal scope selected; preview and select at least one scope"
        );
        let selection = RemovalSelection::from_scopes(&confirmed.scopes);
        let existing_marker = self.pending_removal(id)?;
        let plan = self.removal_plan(id, true, selection)?;
        let mut expected = confirmed.clone();
        expected.actions.clear();
        anyhow::ensure!(
            plan.preview == expected,
            "removal scope changed; preview and confirm again"
        );

        // Persist the marker after the preview/scope recheck, before any
        // destructive provider, managed, or forget work starts. A retry
        // reuses the marker and skips only scopes recorded as completed.
        let mut marker = if let Some(marker) = existing_marker {
            marker
        } else {
            let marker = PendingRemoval {
                format: PENDING_REMOVAL_FORMAT,
                started_at: chrono::Utc::now().to_rfc3339(),
                scopes: selection.scopes(),
                completed: Vec::new(),
                detail: "removal started".to_string(),
            };
            self.persist_pending_removal(id, &marker)?;
            let _ = self.store.event(
                "removal_started",
                Some(id),
                Some(
                    &serde_json::json!({
                        "scopes": marker
                            .scopes
                            .iter()
                            .map(|scope| removal_scope_label(*scope))
                            .collect::<Vec<_>>(),
                    })
                    .to_string(),
                ),
            );
            marker
        };

        let mut actions = Vec::new();
        let mut forget_completed = false;
        for scope in [
            RemovalScope::Provider,
            RemovalScope::Managed,
            RemovalScope::Forget,
        ] {
            if !selection.enabled(scope) {
                continue;
            }
            if marker.completed.contains(&scope) {
                actions.push(format!(
                    "{} removal already completed; not repeated",
                    removal_scope_label(scope)
                ));
                continue;
            }

            let stage_result: Result<Vec<String>> = match scope {
                RemovalScope::Provider => match plan.provider.as_ref() {
                    Some(provider) => self.run_provider_removal(id, provider).await,
                    None => Err(anyhow::anyhow!(
                        "provider removal hook disappeared before execution"
                    )),
                },
                RemovalScope::Managed => {
                    let mut stage_actions = Vec::new();
                    self.apply_managed_removal(id, &plan, &mut stage_actions)
                        .map(|()| stage_actions)
                }
                RemovalScope::Forget => match plan.preview.forget.as_ref() {
                    Some(forget) => {
                        let mut stage_actions = Vec::new();
                        self.apply_forget(id, forget, &mut stage_actions)
                            .map(|()| stage_actions)
                    }
                    None => Err(anyhow::anyhow!("forget scope disappeared before execution")),
                },
            };

            match stage_result {
                Ok(stage_actions) => {
                    actions.extend(stage_actions);
                    if !marker.completed.contains(&scope) {
                        marker.completed.push(scope);
                    }
                    marker.detail = format!("{} removal completed", removal_scope_label(scope));
                    if scope == RemovalScope::Forget {
                        // Successful forget_app deletes every row, including this marker.
                        forget_completed = true;
                    } else if let Err(error) = self.persist_pending_removal(id, &marker) {
                        marker.detail = format!(
                            "{} removal completed but recording progress failed: {error:#}",
                            removal_scope_label(scope)
                        );
                        let _ = self.record_removal_failure(id, &marker);
                        return Err(error).context(format!(
                            "removal of '{id}' did not complete ({}); installed state and ownership evidence retained",
                            marker.summary()
                        ));
                    }
                }
                Err(error) => {
                    marker.detail =
                        format!("{} removal failed: {error:#}", removal_scope_label(scope));
                    let _ = self.record_removal_failure(id, &marker);
                    return Err(error).context(format!(
                        "removal of '{id}' did not complete ({}; {}); installed state and ownership evidence retained. Inspect the installation and history, fix the cause, then rerun uninstall with the same scopes",
                        marker.detail, marker.summary()
                    ));
                }
            }
        }

        if !forget_completed {
            self.store.set_pending_removal(id, None)?;
            let _ = self.store.event(
                "removal_completed",
                Some(id),
                Some(
                    &serde_json::json!({
                        "scopes": marker
                            .scopes
                            .iter()
                            .map(|scope| removal_scope_label(*scope))
                            .collect::<Vec<_>>(),
                    })
                    .to_string(),
                ),
            );
        }
        let mut result = plan.preview;
        result.pending_removal = None;
        result.actions = actions;
        Ok(result)
    }

    fn record_removal_failure(&self, id: &str, marker: &PendingRemoval) -> Result<()> {
        self.persist_pending_removal(id, marker)?;
        let _ = self.store.event(
            "removal_failed",
            Some(id),
            Some(
                &serde_json::json!({
                    "detail": marker.detail,
                    "completed": marker
                        .completed
                        .iter()
                        .map(|scope| removal_scope_label(*scope))
                        .collect::<Vec<_>>(),
                    "remaining": marker
                        .remaining()
                        .iter()
                        .map(|scope| removal_scope_label(*scope))
                        .collect::<Vec<_>>(),
                })
                .to_string(),
            ),
        );
        Ok(())
    }

    async fn run_provider_removal(
        &self,
        id: &str,
        provider: &ProviderRemovalPlan,
    ) -> Result<Vec<String>> {
        let hook = &provider.hook;
        if let Some(plugin) = hook.plugin() {
            let ctx = installer::ExternalUninstallCtx {
                app_id: id,
                version: provider.version.as_deref(),
                extra: &provider.extra,
                home: &self.home,
                target: provider.target.as_deref(),
                installed: &provider.installed,
            };
            let mut actions = vec![format!("provider removal via `{}`", hook.argv.join(" "))];
            actions.extend(plugin.uninstall(&ctx, hook.timeout_secs).await?);
            return Ok(actions);
        }
        let out = exec::run_bounded(
            &hook.argv,
            std::time::Duration::from_secs(hook.timeout_secs),
            64 * 1024,
            None,
            &[],
            provider.proxy.as_deref(),
        )
        .await
        .with_context(|| format!("running provider removal `{}`", hook.argv.join(" ")))?;
        anyhow::ensure!(
            out.status,
            "provider removal `{}` failed ({}){}",
            hook.argv.join(" "),
            out.code
                .map(|code| format!("exit code {code}"))
                .unwrap_or_else(|| "terminated by signal".into()),
            if out.stderr_tail.is_empty() {
                String::new()
            } else {
                format!(":\n{}", out.stderr_tail)
            }
        );
        Ok(vec![format!(
            "provider removal via `{}`",
            hook.argv.join(" ")
        )])
    }

    fn apply_managed_removal(
        &self,
        id: &str,
        plan: &RemovalPlan,
        actions: &mut Vec<String>,
    ) -> Result<()> {
        let entries = self.ownership_entries(id)?;
        let mut paths = std::collections::BTreeSet::new();
        for entry in &entries {
            if ownership::matches(entry)? {
                paths.insert(entry.path.clone());
            }
        }
        let mut removed = 0;
        for path in &paths {
            match std::fs::remove_file(path) {
                Ok(()) => removed += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("removing {}", path.display()));
                }
            }
        }
        if removed != 0 {
            actions.push(format!("removed {removed} owned path(s)"));
        }
        let installation: Vec<_> = entries.iter().filter(|entry| entry.installation).collect();
        let mut clear = plan.managed_clearable
            && !installation.is_empty()
            && installation
                .iter()
                .all(|entry| entry.path.symlink_metadata().is_err());
        if let Some((root, true)) = self.store.install_target(id)? {
            let current = self.home.install_current(id);
            let current = if current.is_absolute() {
                current
            } else {
                std::env::current_dir()?.join(current)
            };
            if root == current {
                let mut parents = std::collections::BTreeSet::new();
                for entry in &installation {
                    let mut parent = entry.path.parent();
                    while let Some(path) = parent {
                        if !path.starts_with(&root) {
                            break;
                        }
                        parents.insert(path.to_path_buf());
                        if path == root {
                            break;
                        }
                        parent = path.parent();
                    }
                }
                let mut parents: Vec<_> = parents.into_iter().collect();
                parents.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
                for path in parents {
                    let _ = std::fs::remove_dir(path);
                }
                clear &= root
                    .symlink_metadata()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            } else {
                clear = false;
            }
        }
        if clear {
            self.store.clear_installed(id)?;
            actions.push("cleared recorded installed state".into());
        }
        Ok(())
    }

    fn apply_forget(
        &self,
        id: &str,
        forget: &ForgetPreview,
        actions: &mut Vec<String>,
    ) -> Result<()> {
        if let Some(path) = &forget.configuration {
            match std::fs::remove_file(path) {
                Ok(()) => actions.push(format!("removed configuration {}", path.display())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("removing {}", path.display()));
                }
            }
        }
        if let Some(path) = &forget.downloads {
            remove_cache_entry(path)?;
            actions.push(format!("removed download cache {}", path.display()));
        }
        for path in &forget.retained_snapshots {
            match std::fs::remove_dir_all(path) {
                Ok(()) => actions.push(format!("removed retained snapshot {}", path.display())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("removing retained snapshot {}", path.display()));
                }
            }
        }
        for path in &forget.staging {
            match std::fs::remove_dir_all(path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(path.with_extension("owner"));
                    actions.push(format!("removed staging directory {}", path.display()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let _ = std::fs::remove_file(path.with_extension("owner"));
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("removing staging directory {}", path.display()));
                }
            }
        }
        if let Some(path) = &forget.source_checkout {
            anyhow::ensure!(
                path.starts_with(self.home.src()) && path != &self.home.src(),
                "refusing to remove unmanaged source checkout {}",
                path.display()
            );
            remove_cache_entry(path)?;
            let _ = std::fs::remove_dir(self.home.src());
            actions.push(format!(
                "removed managed source checkout {}",
                path.display()
            ));
        }
        let app_root = self.home.installs().join(id);
        let _ = std::fs::remove_dir(app_root.join("retained"));
        let _ = std::fs::remove_dir(&app_root);
        self.store.forget_app(id)?;
        actions.push(format!(
            "forgot database rows, ownership evidence, and history for '{id}'"
        ));
        Ok(())
    }

    pub(crate) fn lock_app(&self, id: &str) -> Result<std::fs::File> {
        let locks = self.home.state_dir.join("update-locks");
        std::fs::create_dir_all(&locks)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .open(locks.join(app_key(id)))?;
        // A concurrent fork in another thread can briefly inherit the file
        // description before its exec closes it. Retry only that bounded
        // window; a real concurrent operation still fails.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("another update or approval of '{id}' is running")
                    });
                }
            }
        }
        Ok(lock)
    }

    /// Recompute the tracked-files bundle and clear the approval gate.
    /// Returns (old_hash, new_hash).
    pub fn approve(&self, id: &str) -> Result<(Option<String>, String)> {
        let _lock = self.lock_app(id)?;
        self.ensure_no_pending_removal(id)?;
        let app = self
            .load_apps()?
            .into_iter()
            .find(|a| a.id == id)
            .with_context(|| format!("unknown app '{id}'"))?;
        let sb = match &app.source_kind {
            SourceKind::SourceBuild(sb) => sb.clone(),
            _ => bail!("approval gate applies only to source-build apps"),
        };
        let checkout = sb
            .source_dir
            .as_deref()
            .map(crate::config::expand_tilde)
            .unwrap_or_else(|| self.home.src().join(id));
        anyhow::ensure!(
            checkout.exists(),
            "no checkout at {} for '{id}' — run an update first",
            checkout.display()
        );
        let files = hash::collect_files(&checkout, &sb.build.tracked_files)?;
        if files.is_empty() {
            bail!("tracked_files matched nothing under {}", checkout.display());
        }
        let new = hash::bundle_hash(&files);
        let old = self.store.script_hash(id)?;
        self.store.set_script_hash(id, Some(&new))?;
        self.store.event(
            "approved",
            Some(id),
            Some(&serde_json::json!({"hash": new}).to_string()),
        )?;
        Ok((old, new))
    }

    /// Two newest snapshots for `approve --show-diff`.
    pub fn newest_snapshots(&self, id: &str) -> Result<Vec<PathBuf>> {
        let dir = self.home.script_snapshots().join(id);
        let mut snaps: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "tar") {
                    e.metadata().ok()?.modified().ok().map(|m| (m, p))
                } else {
                    None
                }
            })
            .collect();
        snaps.sort_by(|a, b| b.0.cmp(&a.0));
        Ok(snaps.into_iter().map(|(_, p)| p).take(2).collect())
    }

    /// Pipe a JSON summary into notify_cmd when configured.
    pub fn notify(&self, updates: &[CheckReport], failures: &[String]) -> Result<bool> {
        let cmd = match &self.global.notify_cmd {
            c if c.is_empty() => return Ok(false),
            c => c,
        };
        let payload = serde_json::json!({
            "updates": updates.iter().filter(|r| matches!(r.status, Status::UpdateAvailable))
                .map(|r| serde_json::json!({"app": r.app, "installed": r.installed, "latest": r.latest}))
                .collect::<Vec<_>>(),
            "failures": failures,
        });
        let payload_str = payload.to_string();
        let rt = tokio::runtime::Handle::try_current()
            .map(|h| h.clone())
            .ok();
        let result = match rt {
            Some(h) => h.block_on(async {
                exec::run_with_stdin(
                    cmd,
                    None,
                    std::time::Duration::from_secs(30),
                    true,
                    Some(payload_str.as_bytes()),
                    &[],
                )
                .await
            }),
            None => Err(anyhow::anyhow!("no async runtime for notify")),
        };
        match result {
            Ok(out) if out.status => {
                let _ = self.store.event("notified", None, Some(&payload_str));
            }
            Ok(out) => {
                let _ = self.store.event(
                    "notified",
                    None,
                    Some(&format!("notify command failed: {}", out.stderr_tail)),
                );
            }
            Err(e) => {
                let _ = self
                    .store
                    .event("notified", None, Some(&format!("notify error: {e:#}")));
            }
        }
        Ok(true)
    }
}

fn app_key(id: &str) -> String {
    use sha2::{Digest as _, Sha256};
    hex::encode(Sha256::digest(id.as_bytes()))
}

fn asset_names(assets: &[provider::Asset]) -> String {
    if assets.is_empty() {
        "none".into()
    } else {
        assets
            .iter()
            .map(|asset| asset.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Thin wrapper so both install paths share the desktop writer call.
#[allow(clippy::too_many_arguments)]
fn desktop_entry_write(
    dir: &Path,
    id: &str,
    name: &str,
    exec_path: &Path,
    icon: Option<&Path>,
    categories: &[String],
    terminal: bool,
) -> Result<PathBuf> {
    crate::desktop::write_desktop(dir, id, name, exec_path, icon, categories, terminal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    fn sha256(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn removal_record_captures_each_shape_and_provider_identity() {
        let home = tempfile::tempdir().unwrap();
        let engine = Engine::new(Some(home.path())).unwrap();
        let current = engine.home.install_current("pkg");

        let apt = AppFile::parse(
            r#"
            id = "pkg"
            provider = "apt"
            package = "demo"
            remove_action = "purge"
            "#,
            "apps.d/pkg.toml",
        )
        .unwrap();
        let record = engine
            .build_removal_record(&apt, Some("1.0.0"), None, None, &[])
            .unwrap();
        let identity = record.apt.as_ref().expect("apt identity");
        assert_eq!(identity.package, "demo");
        assert_eq!(identity.action, Some(crate::config::AptRemoveAction::Purge));
        let hook = record
            .provider_hook
            .as_ref()
            .unwrap()
            .render("pkg", Some("1:2.0-1"), None, None, &current)
            .unwrap();
        assert_eq!(hook.argv, ["apt-get", "purge", "-y", "demo"]);
        assert_eq!(hook.source, "apt.remove_action");

        let flatpak = AppFile::parse(
            r#"
            id = "flat"
            provider = "flatpak"
            app_id = "org.example.Flat"
            remote = "flathub"
            user = false
            remove_cmd = ["flatpak", "uninstall", "{scope}", "{app_id}"]
            "#,
            "apps.d/flat.toml",
        )
        .unwrap();
        let record = engine
            .build_removal_record(&flatpak, Some("1.0.0"), None, None, &[])
            .unwrap();
        let identity = record.flatpak.as_ref().expect("flatpak identity");
        assert!(!identity.user);
        assert_eq!(identity.app_id, "org.example.Flat");
        let hook = record
            .provider_hook
            .as_ref()
            .unwrap()
            .render("flat", None, None, None, &current)
            .unwrap();
        assert_eq!(
            hook.argv,
            ["flatpak", "uninstall", "--system", "org.example.Flat"]
        );

        let deb = AppFile::parse(
            r#"
            id = "deb"
            provider = "github-releases"
            repo = "owner/repo"
            [install]
            type = "deb"
            uninstall_cmd = ["dpkg", "--remove", "{package}"]
            "#,
            "apps.d/deb.toml",
        )
        .unwrap();
        let deb_path = home.path().join("demo.deb");
        let record = engine
            .build_removal_record(
                &deb,
                Some("1.0.0"),
                Some(&(deb_path.clone(), false)),
                Some("demo"),
                &[],
            )
            .unwrap();
        assert_eq!(record.install_kind, "deb");
        assert_eq!(
            record.deb.as_ref().unwrap().package.as_deref(),
            Some("demo")
        );
        assert_eq!(
            record.target.as_ref().unwrap().path.as_path(),
            deb_path.as_path()
        );
        assert!(!record.target.as_ref().unwrap().is_dir);
        let hook = record
            .provider_hook
            .as_ref()
            .unwrap()
            .render(
                "deb",
                Some("1.0.0"),
                Some(&deb_path),
                Some("demo"),
                &current,
            )
            .unwrap();
        assert_eq!(hook.argv, ["dpkg", "--remove", "demo"]);

        let image = AppFile::parse(
            r#"
            id = "img"
            provider = "html-links"
            url = "https://example.com/"
            link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
            version_capture = '(?P<version>\d+\.\d+\.\d+)'
            [install]
            type = "appimage"
            "#,
            "apps.d/img.toml",
        )
        .unwrap();
        let image_path = home.path().join("Apps/Demo.AppImage");
        let record = engine
            .build_removal_record(
                &image,
                Some("1.0.0"),
                Some(&(image_path.clone(), false)),
                None,
                &[],
            )
            .unwrap();
        assert_eq!(record.install_kind, "appimage");
        assert_eq!(
            record.target.as_ref().unwrap().path.as_path(),
            image_path.as_path()
        );
        assert!(!record.target.as_ref().unwrap().is_dir);

        let source = AppFile::parse(
            r#"
            id = "srcapp"
            provider = "source-build"
            repo_url = "https://example.com/repo.git"
            ref_regex = '^refs/tags/v\d+$'
            [build]
            steps = [["true"]]
            tracked_files = ["Cargo.toml"]
            artifacts = ["tool"]
            [install]
            type = "dir"
            "#,
            "apps.d/srcapp.toml",
        )
        .unwrap();
        let record = engine
            .build_removal_record(
                &source,
                Some("1.0.0"),
                Some(&(engine.home.install_current("srcapp"), true)),
                None,
                &[],
            )
            .unwrap();
        let checkout = record.source_checkout.as_ref().expect("checkout");
        assert!(checkout.managed);
        assert_eq!(checkout.path, home.path().join("state/src/srcapp"));
        assert!(record.target.as_ref().unwrap().is_dir);
    }

    #[tokio::test]
    async fn published_copy_must_match_the_verified_download() {
        let home = tempfile::tempdir().unwrap();
        let engine = Engine::new(Some(home.path())).unwrap();
        let path = home.path().join("demo.AppImage");
        std::fs::write(&path, b"payload").unwrap();
        let downloaded = sha256(b"payload");

        // Without a provider digest the streamed download SHA-256 is the
        // reference.
        engine
            .verify_published_copy("demo", "demo.AppImage", &path, None, &downloaded)
            .await
            .unwrap();

        let expected = hash::Digest::parse(&format!("sha256:{downloaded}")).unwrap();
        engine
            .verify_published_copy("demo", "demo.AppImage", &path, Some(&expected), &downloaded)
            .await
            .unwrap();

        std::fs::write(&path, b"tampered").unwrap();
        let error = engine
            .verify_published_copy("demo", "demo.AppImage", &path, Some(&expected), &downloaded)
            .await
            .unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains("does not match the verified download"),
            "{error}"
        );

        let events = engine.history(Some("demo"), 20).unwrap();
        let detail = events
            .iter()
            .find(|event| event.kind == "verify_failed")
            .and_then(|event| event.detail.as_deref())
            .unwrap();
        let detail: serde_json::Value = serde_json::from_str(detail).unwrap();
        assert_eq!(detail["kind"], "published_mismatch");
        assert_eq!(detail["algorithm"], "sha256");
        assert_eq!(detail["expected"], format!("sha256:{downloaded}"));
        assert_eq!(detail["actual"], format!("sha256:{}", sha256(b"tampered")));
        assert_eq!(detail["asset"], "demo.AppImage");
        assert_eq!(detail["path"], path.display().to_string());
    }
}
