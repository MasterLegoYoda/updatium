//! Deliberate source-build self-update.
//!
//! The default policy resolves a trusted upstream repository's `HEAD` to an
//! exact commit, builds it in an isolated checkout with the lockfile honored,
//! validates the candidate, and atomically replaces the running executable.
//! Preview is the default; `--yes` is required to build and activate.
//!
//! Guarantees and limits:
//! - The user's checkout and target directory are never used for the build.
//! - The previous executable is copied beside the target before replacement and
//!   restored if the new executable fails post-activation validation.
//! - Process interruption before replacement leaves the old binary intact.
//!   Interruption after replacement leaves the already-validated new binary and
//!   a hidden `.<binary>.updatium-previous` backup for manual recovery.
//! - Configuration, installation state, managed installations, and application
//!   data are not changed. An apply attempt may append an audit event to an
//!   existing state database; the new binary is not run against it. Power-loss
//!   durability and cross-version database compatibility are not guaranteed.

use crate::build_info;
use crate::config::{GlobalConfig, HomePaths, SelfUpdateCfg, SelfUpdateSource};
use crate::exec;
use crate::store::Store;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod binary;

const LS_REMOTE_TIMEOUT: Duration = Duration::from_secs(60);
const GIT_OPERATION_TIMEOUT: Duration = Duration::from_secs(600);
const TOOL_TIMEOUT: Duration = Duration::from_secs(10);
const VERSION_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_RUST: (u64, u64, u64) = (1, 90, 0);

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Build and activate after the preview. Without this, `run` is read-only.
    pub apply: bool,
    /// Deliberate custom source; otherwise `[self_update].repo_url` is used.
    pub repo_url: Option<String>,
    /// Deliberate branch, tag, `HEAD`, or full commit override.
    pub git_ref: Option<String>,
    /// Replace this path instead of the running executable (tests/advanced).
    pub target: Option<PathBuf>,
    /// Test/build override for the current binary's recorded revision.
    pub current_revision: Option<String>,
    /// Test/build override for the dirty-source marker.
    pub current_dirty: Option<bool>,
    /// Test/build override for the current package version.
    pub current_version: Option<String>,
    /// Test override for the isolated build deadline.
    pub build_timeout: Option<Duration>,
    /// Write the selected revision and destination to stderr before building.
    /// The CLI enables this for one-shot `--yes` invocations.
    pub announce: bool,
    /// Payload source override; otherwise `[self_update].source`.
    pub source: Option<SelfUpdateSource>,
    /// Allow a release whose revision is older than or incomparable with the
    /// running build. Binary mode refuses these by default.
    pub allow_downgrade: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    UpToDate,
    UpdateAvailable,
    UnknownCurrent,
    Blocked,
    Applied,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::UpToDate => "up to date",
            Status::UpdateAvailable => "update available",
            Status::UnknownCurrent => "current build identity unknown",
            Status::Blocked => "blocked: release is not provably newer",
            Status::Applied => "applied",
        }
    }
}

/// Relationship between the running revision and the candidate revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionRelation {
    Same,
    Ahead,
    Behind,
    Diverged,
    Unknown,
}

impl RevisionRelation {
    pub fn label(self) -> &'static str {
        match self {
            RevisionRelation::Same => "same revision",
            RevisionRelation::Ahead => "candidate is newer",
            RevisionRelation::Behind => "candidate is older",
            RevisionRelation::Diverged => "revisions diverged",
            RevisionRelation::Unknown => "relation unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutableReport {
    pub invoked_as: String,
    pub running: String,
    pub target: String,
    pub on_path: Option<String>,
    pub path_mismatch: bool,
    pub parent_writable: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub status: Status,
    pub mode: SelfUpdateSource,
    pub source: String,
    pub requested_ref: String,
    pub resolved_revision: String,
    pub release_tag: Option<String>,
    pub release_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_sha256: Option<String>,
    pub revision_relation: Option<RevisionRelation>,
    pub current_version: String,
    pub current_revision: Option<String>,
    pub current_dirty: bool,
    pub previous_executable_sha256: Option<String>,
    pub executable: ExecutableReport,
    pub candidate_version: Option<String>,
    pub candidate_revision: Option<String>,
    pub candidate_sha256: Option<String>,
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
    pub failed: Option<String>,
}

/// Resolve, preview, and optionally apply a self-update.
pub async fn run(home_override: Option<&Path>, options: &Options) -> Result<Report> {
    let home = HomePaths::resolve(home_override)?;
    let config_path = home.config_file();
    let global = GlobalConfig::load(&config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;
    let settings = &global.self_update;
    let requested = options.source.unwrap_or(settings.source);
    if requested == SelfUpdateSource::Binary && options.git_ref.is_some() {
        bail!("--ref applies only to --source git");
    }
    let repo = options
        .repo_url
        .clone()
        .unwrap_or_else(|| settings.repo_url.clone());
    let (current_version, current_revision, current_dirty) = current_identity(options);
    let running = std::env::current_exe().context("locating the running executable")?;
    let running = canonical_existing(&running)?;
    let target = match &options.target {
        Some(path) => canonical_existing(path)?,
        None => running.clone(),
    };
    let executable = executable_report(&target, &running)?;
    let current_hash = sha256_file(&target).ok();
    let mut warnings = Vec::new();

    let mode;
    let plan = if requested == SelfUpdateSource::Git
        || (requested == SelfUpdateSource::Auto && options.git_ref.is_some())
    {
        if requested == SelfUpdateSource::Auto {
            warnings.push("explicit --ref selects source mode".into());
        }
        mode = SelfUpdateSource::Git;
        let requested_ref = options
            .git_ref
            .clone()
            .unwrap_or_else(|| settings.git_ref.clone());
        Plan::Git(git_plan(&repo, &requested_ref).await?)
    } else {
        match binary_plan(settings, &global, options).await {
            Ok(Some(plan)) => {
                mode = SelfUpdateSource::Binary;
                Plan::Binary(Box::new(plan))
            }
            Ok(None) => {
                if requested == SelfUpdateSource::Binary {
                    bail!(
                        "no eligible GitHub release asset was found; check self_update.github_repo/api_base or use --source git"
                    );
                }
                mode = SelfUpdateSource::Git;
                warnings.push(
                    "no eligible GitHub release asset was found; falling back to a source build"
                        .into(),
                );
                let requested_ref = options
                    .git_ref
                    .clone()
                    .unwrap_or_else(|| settings.git_ref.clone());
                Plan::Git(git_plan(&repo, &requested_ref).await?)
            }
            Err(error) => {
                if requested == SelfUpdateSource::Binary {
                    return Err(error).context("selecting a prebuilt GitHub release");
                }
                mode = SelfUpdateSource::Git;
                warnings.push(format!(
                    "prebuilt release unavailable: {error:#}; falling back to a source build"
                ));
                let requested_ref = options
                    .git_ref
                    .clone()
                    .unwrap_or_else(|| settings.git_ref.clone());
                Plan::Git(git_plan(&repo, &requested_ref).await?)
            }
        }
    };

    let mut revision_relation = None;
    let (
        source,
        requested_ref,
        resolved_revision,
        release_tag,
        release_url,
        asset_name,
        asset_sha256,
        status,
    ) = match &plan {
        Plan::Git(plan) => (
            display_source(&plan.repo),
            plan.requested_ref.clone(),
            plan.resolved.revision.clone(),
            None,
            None,
            None,
            None,
            current_status(
                current_revision.as_deref(),
                current_dirty,
                &plan.resolved.revision,
            ),
        ),
        Plan::Binary(plan) => {
            let release = &plan.release;
            let relation = match (current_revision.as_deref(), release.revision.as_deref()) {
                (Some(current), Some(candidate)) => {
                    match binary::revision_relation(&plan.github, current, candidate).await {
                        Ok(relation) => Some(relation),
                        Err(error) => {
                            warnings.push(format!(
                                "could not compare running and release revisions: {error:#}"
                            ));
                            Some(RevisionRelation::Unknown)
                        }
                    }
                }
                _ => None,
            };
            revision_relation = relation;
            let status = binary_status(
                relation,
                current_revision.as_deref(),
                release.revision.as_deref(),
                current_dirty,
                options.allow_downgrade,
                &mut warnings,
            );
            let source = release.release_url.clone().unwrap_or_else(|| {
                format!(
                    "github:{}/{}@{}",
                    plan.github.owner, plan.github.repo, release.tag
                )
            });
            (
                source,
                release.tag.clone(),
                release.revision.clone().unwrap_or_else(|| "unknown".into()),
                Some(release.tag.clone()),
                release.release_url.clone(),
                Some(release.asset_name.clone()),
                Some(release.asset_digest.hex.clone()),
                status,
            )
        }
    };

    let mut report = Report {
        status,
        mode,
        source,
        requested_ref,
        resolved_revision,
        release_tag,
        release_url,
        asset_name,
        asset_sha256,
        revision_relation,
        current_version,
        current_revision: current_revision.clone(),
        current_dirty,
        previous_executable_sha256: current_hash,
        executable,
        candidate_version: None,
        candidate_revision: None,
        candidate_sha256: None,
        actions: Vec::new(),
        warnings,
        failed: None,
    };

    if options
        .repo_url
        .as_deref()
        .is_some_and(|value| value != settings.repo_url)
    {
        report.warnings.push(format!(
            "custom source override; trusted default is {}",
            display_source(&settings.repo_url)
        ));
    }
    if mode == SelfUpdateSource::Git
        && options
            .git_ref
            .as_deref()
            .is_some_and(|value| value != settings.git_ref)
    {
        report.warnings.push(format!(
            "custom revision override; trusted default is {}",
            settings.git_ref
        ));
    }
    if current_revision.is_none() {
        report
            .warnings
            .push("the running executable has no embedded source revision; an update cannot be proven unnecessary".into());
    } else if current_dirty {
        report.warnings.push(
            "the running executable was built from a dirty source tree; the clean upstream revision is not identical".into(),
        );
    } else if mode == SelfUpdateSource::Git
        && let Some(current) = &current_revision
        && !current.eq_ignore_ascii_case(&report.resolved_revision)
    {
        report.warnings.push(format!(
            "selected revision {} differs from running revision {}; revisions are not ordered, so confirm the direction before applying",
            build_info::short_revision(&report.resolved_revision),
            build_info::short_revision(current)
        ));
    }
    if report.executable.path_mismatch {
        report.warnings.push(
            "another `updatium` on PATH resolves to a different executable; only the displayed target is replaced".into(),
        );
    }
    if !report.executable.parent_writable {
        report.warnings.push(
            "the destination directory is not writable by this user; an externally managed installation must be upgraded through its owner (no sudo is invoked implicitly)".into(),
        );
    }
    match pending_updates(&home) {
        Ok(pending) if !pending.is_empty() => report.warnings.push(format!(
            "pending or interrupted application updates exist ({}); self-update application will refuse until they are resolved",
            format_pending(&pending)
        )),
        Ok(_) => {}
        Err(error) => report
            .warnings
            .push(format!("could not inspect pending application updates: {error:#}")),
    }

    if !options.apply {
        report.actions.push(match report.status {
            Status::UpToDate => {
                "already at the selected revision; no build/download performed".into()
            }
            Status::Blocked => {
                "no changes made; the release is not provably newer than the running build".into()
            }
            _ => format!(
                "no changes made; pass --yes to {} and replace this executable",
                if report.mode == SelfUpdateSource::Binary {
                    "download the verified release asset"
                } else {
                    "build the selected revision"
                }
            ),
        });
        return Ok(report);
    }
    if report.status == Status::UpToDate {
        report
            .actions
            .push("already at the selected revision; no build/download performed".into());
        return Ok(report);
    }
    if report.status == Status::Blocked && !options.allow_downgrade {
        report.failed = Some(blocked_message(&report));
        log_event(&home, "self_update_failed", &report);
        return Ok(report);
    }
    // Hold the exclusive lock through build/download, activation, and audit
    // logging so an immediately started new process cannot overlap the old
    // one's final state write.
    let _lock = match crate::lock::try_exclusive(&home) {
        Ok(lock) => lock,
        Err(error) => {
            // Do not touch the database while another operation owns it.
            report.failed = Some(sanitize_error(&format!("{error:#}"), &repo));
            return Ok(report);
        }
    };
    let result = apply(&home, &global, &plan, &target, options, &mut report).await;
    match result {
        Ok(()) => log_event(&home, "self_update_ok", &report),
        Err(error) => {
            let message = sanitize_error(&format!("{error:#}"), &repo);
            report.failed = Some(message);
            log_event(&home, "self_update_failed", &report);
        }
    }
    Ok(report)
}

fn binary_status(
    relation: Option<RevisionRelation>,
    current: Option<&str>,
    release: Option<&str>,
    dirty: bool,
    allow_downgrade: bool,
    warnings: &mut Vec<String>,
) -> Status {
    if current.is_none() {
        return Status::UpdateAvailable;
    }
    let current = current.unwrap_or("");
    match relation {
        Some(RevisionRelation::Same) if !dirty => Status::UpToDate,
        Some(RevisionRelation::Same) => Status::UnknownCurrent,
        Some(RevisionRelation::Ahead) => Status::UpdateAvailable,
        Some(RevisionRelation::Behind) | Some(RevisionRelation::Diverged) => {
            if allow_downgrade {
                warnings.push(format!(
                    "release {} is not newer than running revision {}; installing it because --allow-downgrade was given",
                    release
                        .map(build_info::short_revision)
                        .unwrap_or("unknown"),
                    build_info::short_revision(current)
                ));
                Status::UpdateAvailable
            } else {
                warnings.push(format!(
                    "release {} is not newer than running revision {}; use --source git for a custom source build, or --allow-downgrade only if intentional",
                    release
                        .map(build_info::short_revision)
                        .unwrap_or("unknown"),
                    build_info::short_revision(current)
                ));
                Status::Blocked
            }
        }
        Some(RevisionRelation::Unknown) => {
            warnings.push(
                "could not prove that the release is newer than the running build; use --source git for a custom source build, or --allow-downgrade only if intentional"
                    .into(),
            );
            if allow_downgrade {
                Status::UpdateAvailable
            } else {
                Status::Blocked
            }
        }
        None => {
            warnings.push(
                "the release does not identify a source revision; apply will verify the candidate build identity"
                    .into(),
            );
            Status::UpdateAvailable
        }
    }
}

fn blocked_message(report: &Report) -> String {
    format!(
        "release {} is not provably newer than running revision {}; no files were changed. \
         Use --source git for a custom source build, or --allow-downgrade only if the downgrade is intentional",
        report.release_tag.as_deref().unwrap_or("unknown"),
        report
            .current_revision
            .as_deref()
            .map(build_info::short_revision)
            .unwrap_or("unknown")
    )
}

struct GitPlan {
    repo: String,
    requested_ref: String,
    resolved: Resolved,
}

struct BinaryPlan {
    github: binary::GithubContext,
    release: binary::Release,
}

enum Plan {
    Git(GitPlan),
    Binary(Box<BinaryPlan>),
}

async fn git_plan(repo: &str, requested_ref: &str) -> Result<GitPlan> {
    validate_source(repo)?;
    validate_ref(requested_ref)?;
    let resolved = resolve_ref(repo, requested_ref)
        .await
        .map_err(|error| anyhow!(sanitize_error(&format!("{error:#}"), repo)))?;
    Ok(GitPlan {
        repo: repo.to_owned(),
        requested_ref: requested_ref.to_owned(),
        resolved,
    })
}

async fn binary_plan(
    settings: &SelfUpdateCfg,
    global: &GlobalConfig,
    options: &Options,
) -> Result<Option<BinaryPlan>> {
    let github = binary::context(settings, global, options.repo_url.as_deref()).await?;
    let release = binary::select_release(&github, settings).await?;
    Ok(release.map(|release| BinaryPlan { github, release }))
}

#[allow(clippy::too_many_arguments)]
async fn apply(
    home: &HomePaths,
    global: &GlobalConfig,
    plan: &Plan,
    target: &Path,
    options: &Options,
    report: &mut Report,
) -> Result<()> {
    let pending = pending_updates(home)?;
    if !pending.is_empty() {
        bail!(
            "pending or interrupted application updates exist ({}); resolve them before replacing the executable",
            format_pending(&pending)
        );
    }

    // Re-check the actual destination under the lock. The preview may be stale.
    let target = canonical_existing(target)
        .with_context(|| format!("re-checking destination {}", target.display()))?;
    let parent = target
        .parent()
        .with_context(|| format!("destination {} has no parent", target.display()))?;
    if !destination_writable(parent) {
        bail!(
            "destination directory {} is not writable; this looks like an externally managed installation. \
             Upgrade it through its package manager or owner; Updatium does not invoke sudo.",
            parent.display()
        );
    }
    if matches!(plan, Plan::Git(_)) {
        check_tools().await?;
    }

    // Show the exact source and destination before any build code runs. This
    // matters for a one-shot `--yes` invocation that did not print a preview
    // first. stderr keeps JSON stdout clean.
    if options.announce {
        match plan {
            Plan::Git(plan) => eprintln!(
                "self-update: selected {} at {}; replacing {}",
                plan.requested_ref,
                plan.resolved.revision,
                target.display()
            ),
            Plan::Binary(plan) => eprintln!(
                "self-update: release {} asset {} at {}; replacing {}",
                plan.release.tag,
                plan.release.asset_name,
                plan.release.revision.as_deref().unwrap_or("unknown"),
                target.display()
            ),
        }
    }

    // Subprocesses run with the checkout as their working directory, so the
    // staging path must be absolute even when --home was relative.
    let stage_root = std::path::absolute(home.cache_dir.join("self-update"))
        .context("resolving the self-update work directory")?;
    std::fs::create_dir_all(&stage_root)
        .with_context(|| format!("creating {}", stage_root.display()))?;
    let stage = tempfile::Builder::new()
        .prefix("run-")
        .tempdir_in(&stage_root)
        .with_context(|| {
            format!(
                "creating isolated work directory under {}",
                stage_root.display()
            )
        })?;
    report.actions.push(format!(
        "isolated work directory: {}",
        stage.path().display()
    ));

    let candidate = match plan {
        Plan::Git(plan) => {
            let checkout = stage.path().join("checkout");
            prepare_checkout(&plan.repo, &plan.resolved, &checkout).await?;
            let source_version = verify_checkout(&checkout)?;
            report.actions.push(format!(
                "checked out {} (updatium {source_version})",
                build_info::short_revision(&plan.resolved.revision)
            ));
            let target_dir = stage.path().join("target");
            let build_timeout = options
                .build_timeout
                .unwrap_or_else(|| Duration::from_secs(global.self_update.timeout_secs));
            let candidate = build_candidate(&checkout, &target_dir, build_timeout).await?;
            report
                .actions
                .push("cargo build --release --locked completed".into());
            report.actions.push(format!(
                "requested ref {} resolved to {}",
                plan.requested_ref, plan.resolved.revision
            ));
            candidate
        }
        Plan::Binary(plan) => {
            let downloads = stage.path().join("downloads");
            let max_bytes = global.max_download_mb.saturating_mul(1024 * 1024);
            let timeout = Duration::from_secs(global.download_timeout_secs);
            let archive = binary::download_archive(
                &plan.github,
                &plan.release,
                &downloads,
                max_bytes,
                timeout,
            )
            .await?;
            report.actions.push(format!(
                "downloaded and verified {} ({})",
                plan.release.asset_name, plan.release.asset_digest
            ));
            let candidate = stage.path().join("updatium");
            binary::extract_updatium(&archive, &candidate)?;
            report
                .actions
                .push(format!("extracted {}", candidate.display()));
            candidate
        }
    };

    validate_executable_file(&candidate)?;
    let candidate_version = executable_version(&candidate).await?;
    report.candidate_version = Some(candidate_version);
    report.candidate_revision = match plan {
        Plan::Git(plan) => Some(plan.resolved.revision.clone()),
        Plan::Binary(plan) => {
            let info = binary::candidate_info(&candidate).await?;
            if let Some(info) = &info {
                report.actions.push(format!(
                    "candidate build identity: {} revision {}",
                    info.version,
                    info.revision.as_deref().unwrap_or("unknown")
                ));
                if info.dirty {
                    report
                        .warnings
                        .push("release asset reports a dirty source build".into());
                }
                if let (Some(expected), Some(actual)) =
                    (plan.release.revision.as_deref(), info.revision.as_deref())
                    && !expected.eq_ignore_ascii_case(actual)
                {
                    report.warnings.push(format!(
                        "release metadata names revision {}, but the asset reports {}",
                        build_info::short_revision(expected),
                        build_info::short_revision(actual)
                    ));
                }
            } else {
                report.warnings.push(
                    "release asset does not report build identity; using release metadata".into(),
                );
            }
            let actual = info
                .as_ref()
                .and_then(|info| info.revision.clone())
                .or_else(|| plan.release.revision.clone());
            if report.resolved_revision == "unknown"
                && let Some(actual) = &actual
            {
                report.resolved_revision = actual.clone();
            }
            actual
        }
    };

    if let Plan::Binary(plan) = plan {
        if let (Some(current), Some(candidate_revision)) = (
            report.current_revision.as_deref(),
            report.candidate_revision.as_deref(),
        ) {
            let relation =
                match binary::revision_relation(&plan.github, current, candidate_revision).await {
                    Ok(relation) => relation,
                    Err(error) => {
                        report.warnings.push(format!(
                            "could not verify the candidate revision relation: {error:#}"
                        ));
                        RevisionRelation::Unknown
                    }
                };
            report.revision_relation = Some(relation);
            match relation {
                RevisionRelation::Same if !report.current_dirty => {
                    report.status = Status::UpToDate;
                    report.actions.push(
                        "candidate reports the running revision; nothing was replaced".into(),
                    );
                    return Ok(());
                }
                RevisionRelation::Same | RevisionRelation::Ahead => {}
                RevisionRelation::Behind
                | RevisionRelation::Diverged
                | RevisionRelation::Unknown => {
                    if !options.allow_downgrade {
                        report.status = Status::Blocked;
                        bail!(
                            "candidate release {} reports revision {}, which is not provably newer than running revision {}; \
                             pass --allow-downgrade only if intentional",
                            plan.release.tag,
                            build_info::short_revision(candidate_revision),
                            build_info::short_revision(current)
                        );
                    }
                    report.warnings.push(
                        "installing a release that is not provably newer because --allow-downgrade was given"
                            .into(),
                    );
                }
            }
        } else if report.current_revision.is_some()
            && report.candidate_revision.is_none()
            && !options.allow_downgrade
        {
            report.status = Status::Blocked;
            bail!(
                "candidate release does not report a source revision; cannot prove it is newer than the running build; \
                 pass --allow-downgrade only if intentional"
            );
        }
    }

    let candidate_hash = sha256_file(&candidate)?;
    let target_hash = sha256_file(&target)?;
    report.candidate_sha256 = Some(candidate_hash.clone());
    if candidate_hash == target_hash {
        report.status = Status::UpToDate;
        report.actions.push(
            "candidate is byte-identical to the current executable; nothing was replaced".into(),
        );
        return Ok(());
    }
    report.actions.push(format!(
        "candidate {} is {}",
        report
            .candidate_revision
            .as_deref()
            .map(build_info::short_revision)
            .unwrap_or("unknown"),
        candidate_hash
    ));

    let activation = activate(&candidate, &target)?;
    report
        .actions
        .push(format!("atomically replaced {}", target.display()));
    match executable_version(&target).await {
        Ok(version) => {
            activation.commit();
            report
                .actions
                .push(format!("post-activation verification passed: {version}"));
            report.status = Status::Applied;
            Ok(())
        }
        Err(error) => {
            let restore = activation.rollback();
            match restore {
                Ok(()) => {
                    let restored = executable_version(&target).await;
                    match restored {
                        Ok(version) => bail!(
                            "new executable failed post-activation validation: {error:#}; \
                             the previous executable was restored and reports {version}"
                        ),
                        Err(restored_error) => bail!(
                            "new executable failed post-activation validation: {error:#}; \
                             the previous executable was restored but does not validate: {restored_error:#}"
                        ),
                    }
                }
                Err(restore_error) => bail!(
                    "new executable failed post-activation validation: {error:#}; \
                     restoring the previous executable also failed: {restore_error:#}; \
                     inspect the target and the hidden .<binary>.updatium-previous backup"
                ),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Resolved {
    /// Ref used for the isolated fetch.
    fetch_ref: String,
    /// Exact commit the selected source must resolve to.
    revision: String,
}

async fn resolve_ref(repo: &str, requested: &str) -> Result<Resolved> {
    if is_full_commit(requested) {
        let revision = requested.to_ascii_lowercase();
        return Ok(Resolved {
            fetch_ref: revision.clone(),
            revision,
        });
    }

    let wanted: Vec<String> = if requested == "HEAD" {
        vec!["HEAD".into()]
    } else if requested.starts_with("refs/") {
        vec![requested.into()]
    } else {
        vec![
            format!("refs/heads/{requested}"),
            format!("refs/tags/{requested}"),
        ]
    };
    let mut argv = vec!["ls-remote".to_string(), repo.to_string()];
    argv.extend(wanted.iter().cloned());
    let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let output = run_git(&argv_refs, None, LS_REMOTE_TIMEOUT)
        .await
        .with_context(|| format!("resolving {requested} from {}", display_source(repo)))?;
    if !output.status {
        bail!(
            "git ls-remote failed for {}: {}",
            display_source(repo),
            output.stderr_tail.trim()
        );
    }

    let (direct, peeled) = parse_remote_refs(&output.stdout_tail);
    let mut matches = Vec::new();
    for name in &wanted {
        if let Some(revision) = peeled.get(name).or_else(|| direct.get(name)) {
            matches.push((name.clone(), revision.clone()));
        }
    }
    match matches.len() {
        0 => bail!(
            "no branch or tag named {requested:?} in {}; tried {}. Pass a full ref or a 40-character commit",
            display_source(repo),
            wanted.join(", ")
        ),
        1 => {
            let (fetch_ref, revision) = matches.remove(0);
            Ok(Resolved {
                fetch_ref,
                revision,
            })
        }
        _ => bail!(
            "{requested:?} is ambiguous in {} (matches {}); pass the full ref",
            display_source(repo),
            matches
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Parse `git ls-remote` output, keeping peeled tag commits separate.
fn parse_remote_refs(text: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut direct = BTreeMap::new();
    let mut peeled = BTreeMap::new();
    for line in text.lines() {
        let Some((hash, name)) = line.split_once('\t') else {
            continue;
        };
        let hash = hash.trim();
        if name.ends_with("^{}") {
            peeled.insert(name.trim_end_matches("^{}").to_string(), hash.to_string());
        } else {
            direct.insert(name.to_string(), hash.to_string());
        }
    }
    (direct, peeled)
}

async fn prepare_checkout(repo: &str, resolved: &Resolved, checkout: &Path) -> Result<()> {
    std::fs::create_dir_all(checkout)
        .with_context(|| format!("creating {}", checkout.display()))?;
    run_git_checked(&["init", "-q"], Some(checkout), GIT_OPERATION_TIMEOUT).await?;
    run_git_checked(
        &["remote", "add", "origin", repo],
        Some(checkout),
        GIT_OPERATION_TIMEOUT,
    )
    .await?;
    let fetch = run_git(
        &[
            "fetch",
            "--quiet",
            "--depth",
            "1",
            "--no-tags",
            "origin",
            &resolved.fetch_ref,
        ],
        Some(checkout),
        GIT_OPERATION_TIMEOUT,
    )
    .await
    .context("fetching the selected revision")?;
    if !fetch.status {
        bail!(
            "fetching {} failed: {}. If this is a raw commit, use a branch or tag supported by the remote",
            resolved.fetch_ref,
            fetch.stderr_tail.trim()
        );
    }
    let fetched = rev_parse(checkout, "FETCH_HEAD^{commit}").await?;
    if !fetched.eq_ignore_ascii_case(&resolved.revision) {
        bail!(
            "upstream moved while the update was being prepared (expected {}, fetched {fetched}); \
             re-run the check and confirm again",
            resolved.revision
        );
    }
    run_git_checked(
        &["checkout", "--quiet", "--detach", &resolved.revision],
        Some(checkout),
        GIT_OPERATION_TIMEOUT,
    )
    .await?;
    let head = rev_parse(checkout, "HEAD").await?;
    if !head.eq_ignore_ascii_case(&resolved.revision) {
        bail!(
            "isolated checkout resolved to {head}, expected {}; no build was started",
            resolved.revision
        );
    }
    Ok(())
}

async fn rev_parse(checkout: &Path, revision: &str) -> Result<String> {
    let output = run_git(
        &["rev-parse", revision],
        Some(checkout),
        GIT_OPERATION_TIMEOUT,
    )
    .await?;
    if !output.status {
        bail!(
            "git rev-parse {revision} failed: {}",
            output.stderr_tail.trim()
        );
    }
    let value = output
        .stdout_tail
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if value.is_empty() {
        bail!("git rev-parse {revision} returned no revision");
    }
    Ok(value)
}

fn verify_checkout(checkout: &Path) -> Result<String> {
    let lockfile = checkout.join("Cargo.lock");
    if !lockfile.is_file() {
        bail!(
            "the selected revision has no Cargo.lock at {}; refusing an unlocked build",
            lockfile.display()
        );
    }
    let manifest_path = checkout.join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    let manifest: toml::Value =
        toml::from_str(&text).with_context(|| format!("parsing {}", manifest_path.display()))?;
    let package = manifest
        .get("package")
        .and_then(toml::Value::as_table)
        .with_context(|| format!("{} has no [package] table", manifest_path.display()))?;
    let name = package
        .get("name")
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    if name != "updatium" {
        bail!(
            "selected source is not Updatium: {} declares package name {name:?}",
            manifest_path.display()
        );
    }
    let version = package
        .get("version")
        .and_then(toml::Value::as_str)
        .unwrap_or("unknown");
    Ok(version.to_string())
}

async fn build_candidate(checkout: &Path, target_dir: &Path, timeout: Duration) -> Result<PathBuf> {
    let manifest = checkout.join("Cargo.toml");
    let argv = vec![
        "cargo".to_string(),
        "build".to_string(),
        "--release".to_string(),
        "--locked".to_string(),
        "--quiet".to_string(),
        "--bin".to_string(),
        "updatium".to_string(),
        "--manifest-path".to_string(),
        manifest.to_string_lossy().into_owned(),
        "--target-dir".to_string(),
        target_dir.to_string_lossy().into_owned(),
    ];
    let env = BTreeMap::from([("CARGO_TERM_COLOR".to_string(), "never".to_string())]);
    let output = exec::run_env(&argv, Some(checkout), timeout, &env, true)
        .await
        .context("running cargo build")?;
    if !output.status {
        let detail = if output.stderr_tail.trim().is_empty() {
            output.stdout_tail.trim()
        } else {
            output.stderr_tail.trim()
        };
        bail!("cargo build --release --locked failed:\n{detail}");
    }
    locate_candidate(target_dir)
}

fn locate_candidate(target_dir: &Path) -> Result<PathBuf> {
    let direct = target_dir.join("release").join("updatium");
    if direct.is_file() {
        return Ok(direct);
    }
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(target_dir) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("release").join("updatium");
            if candidate.is_file() {
                found.push(candidate);
            }
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => bail!(
            "cargo build succeeded but produced no release/updatium under {}",
            target_dir.display()
        ),
        _ => bail!(
            "cargo build produced multiple candidate executables under {}; refusing to guess",
            target_dir.display()
        ),
    }
}

async fn check_tools() -> Result<()> {
    let mut rustc_output = String::new();
    for tool in ["git", "cargo", "rustc"] {
        let argv = vec![tool.to_string(), "--version".to_string()];
        let output = exec::run(&argv, None, TOOL_TIMEOUT, true)
            .await
            .with_context(|| {
                format!("required tool {tool:?} is not available or failed to start")
            })?;
        if !output.status {
            bail!(
                "required tool {tool:?} failed: {}",
                output.stderr_tail.trim()
            );
        }
        if tool == "rustc" {
            rustc_output = output.stdout_tail;
        }
    }
    let rust = parse_rust_version(&rustc_output)
        .with_context(|| format!("cannot parse rustc version from {rustc_output:?}"))?;
    if rust < MIN_RUST {
        bail!(
            "Rust {}.{}.{} or newer is required for self-update; found {}.{}.{}",
            MIN_RUST.0,
            MIN_RUST.1,
            MIN_RUST.2,
            rust.0,
            rust.1,
            rust.2
        );
    }

    let mut compiler = None;
    for tool in ["cc", "gcc", "clang"] {
        let argv = vec![tool.to_string(), "--version".to_string()];
        if let Ok(output) = exec::run(&argv, None, TOOL_TIMEOUT, true).await {
            if output.status {
                compiler = Some(tool);
                break;
            }
        }
    }
    if compiler.is_none() {
        bail!(
            "a C compiler (cc, gcc, or clang) is required to build the bundled SQLite dependency"
        );
    }
    Ok(())
}

fn parse_rust_version(output: &str) -> Option<(u64, u64, u64)> {
    let token = output.split_whitespace().nth(1)?;
    let mut numbers = token
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty());
    let major = numbers.next()?.parse().ok()?;
    let minor = numbers.next()?.parse().ok()?;
    let patch = numbers
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

fn current_identity(options: &Options) -> (String, Option<String>, bool) {
    let version = options
        .current_version
        .clone()
        .unwrap_or_else(|| build_info::VERSION.to_string());
    let revision = options
        .current_revision
        .clone()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| build_info::REVISION.map(str::to_owned))
        .map(|value| value.to_ascii_lowercase());
    let dirty = options.current_dirty.unwrap_or(build_info::DIRTY);
    (version, revision, dirty)
}

fn current_status(current: Option<&str>, dirty: bool, resolved: &str) -> Status {
    match current {
        Some(revision) if revision.eq_ignore_ascii_case(resolved) && !dirty => Status::UpToDate,
        Some(revision) if revision.eq_ignore_ascii_case(resolved) => Status::UnknownCurrent,
        Some(_) => Status::UpdateAvailable,
        None => Status::UnknownCurrent,
    }
}

fn executable_report(target: &Path, running: &Path) -> Result<ExecutableReport> {
    let metadata = std::fs::metadata(target)
        .with_context(|| format!("reading destination {}", target.display()))?;
    if !metadata.is_file() {
        bail!("destination {} is not a regular file", target.display());
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        bail!("destination {} is not executable", target.display());
    }
    let invoked = std::env::args_os()
        .next()
        .map(|value| PathBuf::from(value).display().to_string())
        .unwrap_or_else(|| "updatium".into());
    let on_path = find_on_path("updatium");
    let path_mismatch = on_path.as_deref().is_some_and(|path| path != target);
    let mut notes = Vec::new();
    if target != running {
        notes.push(format!(
            "destination {} differs from the running executable {}",
            target.display(),
            running.display()
        ));
    }
    let invoked_path = Path::new(&invoked);
    if invoked_path.components().count() > 1 {
        if let Ok(resolved) = std::fs::canonicalize(invoked_path) {
            if resolved != running {
                notes.push(format!(
                    "invoked through {} which resolves to {}",
                    invoked,
                    resolved.display()
                ));
            }
        }
    }
    if let Some(path) = &on_path {
        if path != target {
            notes.push(format!(
                "PATH resolves `updatium` to {}; this operation replaces {}",
                path.display(),
                target.display()
            ));
        }
    } else {
        notes.push("`updatium` is not currently found on PATH".into());
    }
    let parent = target
        .parent()
        .with_context(|| format!("destination {} has no parent", target.display()))?;
    let parent_writable = destination_writable(parent);
    if !parent_writable {
        notes.push(format!(
            "{} is not writable; the installation is externally managed or needs owner action",
            parent.display()
        ));
    }
    if ["/usr/", "/nix/store/", "/snap/", "/var/lib/"]
        .iter()
        .any(|prefix| target.starts_with(prefix))
    {
        notes.push(
            "this path is typically managed by the system or a package manager; prefer upgrading it through its owner"
                .into(),
        );
    }
    Ok(ExecutableReport {
        invoked_as: invoked,
        running: running.display().to_string(),
        target: target.display().to_string(),
        on_path: on_path.map(|path| path.display().to_string()),
        path_mismatch,
        parent_writable,
        notes,
    })
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        let candidate = directory.join(name);
        let metadata = match std::fs::metadata(&candidate) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
            return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
        }
    }
    None
}

fn destination_writable(parent: &Path) -> bool {
    rustix::fs::access(parent, rustix::fs::Access::WRITE_OK).is_ok()
}

fn pending_updates(home: &HomePaths) -> Result<Vec<(String, String)>> {
    if !home.db_path().exists() {
        return Ok(Vec::new());
    }
    Store::open(&home.db_path())?.pending_update_list()
}

fn format_pending(pending: &[(String, String)]) -> String {
    pending
        .iter()
        .map(|(app, version)| format!("{app}@{version}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn log_event(home: &HomePaths, kind: &str, report: &Report) {
    if !home.db_path().exists() {
        return;
    }
    let detail = serde_json::json!({
        "mode": report.mode,
        "source": report.source,
        "requested_ref": report.requested_ref,
        "resolved_revision": report.resolved_revision,
        "release_tag": report.release_tag,
        "release_url": report.release_url,
        "asset_name": report.asset_name,
        "asset_sha256": report.asset_sha256,
        "revision_relation": report.revision_relation,
        "executable": report.executable.target,
        "current_version": report.current_version,
        "current_revision": report.current_revision,
        "previous_executable_sha256": report.previous_executable_sha256,
        "candidate_version": report.candidate_version,
        "candidate_revision": report.candidate_revision,
        "candidate_sha256": report.candidate_sha256,
        "status": report.status,
        "failed": report.failed,
    });
    if let Ok(store) = Store::open(&home.db_path()) {
        let _ = store.event(kind, None, Some(&detail.to_string()));
    }
}

fn validate_source(source: &str) -> Result<()> {
    if source.trim().is_empty() {
        bail!("self-update source must not be empty");
    }
    if source != source.trim() {
        bail!("self-update source must not have leading or trailing whitespace");
    }
    if source.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("self-update source must not contain control characters");
    }
    if source.starts_with('-') {
        bail!("self-update source must not begin with '-'");
    }
    if source.starts_with("http://") || source.starts_with("git://") {
        bail!(
            "insecure source {source:?} is refused; use https://, ssh://, git@, file://, or an absolute local path"
        );
    }
    let allowed = source.starts_with("https://")
        || source.starts_with("ssh://")
        || source.starts_with("git+ssh://")
        || source.starts_with("git@")
        || source.starts_with("file://")
        || Path::new(source).is_absolute();
    if !allowed {
        bail!(
            "unsupported self-update source {source:?}; use https://, ssh://, git@, file://, or an absolute local path"
        );
    }
    Ok(())
}

fn validate_ref(reference: &str) -> Result<()> {
    if reference.trim().is_empty() {
        bail!("self-update ref must not be empty");
    }
    if reference != reference.trim() {
        bail!("self-update ref must not have leading or trailing whitespace");
    }
    if reference.starts_with('-') {
        bail!("self-update ref must not begin with '-'");
    }
    if reference
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        bail!("self-update ref must not contain whitespace or control characters");
    }
    if reference.contains("..") {
        bail!("self-update ref must not contain '..'");
    }
    Ok(())
}

fn is_full_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn display_source(source: &str) -> String {
    if let Ok(mut url) = url::Url::parse(source) {
        if !url.username().is_empty() || url.password().is_some() {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            return url.to_string();
        }
    }
    source.to_string()
}

fn sanitize_error(message: &str, repo: &str) -> String {
    let shown = display_source(repo);
    if shown != repo {
        message.replace(repo, &shown)
    } else {
        message.to_string()
    }
}

fn canonical_existing(path: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(path)
        .with_context(|| format!("resolving existing path {}", path.display()))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn validate_executable_file(path: &Path) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("candidate {:?} is missing", path.display()))?;
    if !metadata.is_file() {
        bail!("candidate {} is not a regular file", path.display());
    }
    if metadata.len() == 0 {
        bail!("candidate {} is empty", path.display());
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        bail!("candidate {} is not executable", path.display());
    }
    Ok(())
}

/// Run a freshly written candidate without treating a transient Linux
/// `ETXTBSY` as a validation failure. A concurrent `fork` in another thread can
/// briefly inherit the write descriptor even after this thread closed it; the
/// child releases it at `exec`.
async fn run_executable_with_retry(argv: &[String], timeout: Duration) -> Result<exec::RunOut> {
    const ETXTBSY: i32 = 26;
    const ATTEMPTS: usize = 20;
    for attempt in 0..ATTEMPTS {
        match exec::run(argv, None, timeout, true).await {
            Err(error)
                if attempt + 1 < ATTEMPTS
                    && error.chain().any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|error| error.raw_os_error() == Some(ETXTBSY))
                    }) =>
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            result => return result,
        }
    }
    unreachable!("retry loop returns on its final attempt")
}

async fn executable_version(path: &Path) -> Result<String> {
    validate_executable_file(path)?;
    let path_text = path
        .to_str()
        .with_context(|| format!("candidate path {} is not valid UTF-8", path.display()))?;
    let argv = vec![path_text.to_string(), "--version".to_string()];
    let output = run_executable_with_retry(&argv, VERSION_TIMEOUT)
        .await
        .with_context(|| format!("running {} --version", path.display()))?;
    if !output.status {
        bail!(
            "{} --version failed: {}",
            path.display(),
            output.stderr_tail.trim()
        );
    }
    let line = output.stdout_tail.lines().next().unwrap_or("").trim();
    if !line.starts_with("updatium ") {
        bail!(
            "{} did not identify as Updatium (output {line:?})",
            path.display()
        );
    }
    Ok(line.to_string())
}

async fn run_git(args: &[&str], cwd: Option<&Path>, timeout: Duration) -> Result<exec::RunOut> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("git".to_string());
    argv.extend(args.iter().map(|value| (*value).to_string()));
    let env = BTreeMap::from([("GIT_TERMINAL_PROMPT".to_string(), "0".to_string())]);
    exec::run_env(&argv, cwd, timeout, &env, true).await
}

async fn run_git_checked(args: &[&str], cwd: Option<&Path>, timeout: Duration) -> Result<()> {
    let output = run_git(args, cwd, timeout)
        .await
        .with_context(|| format!("git {}", args.first().copied().unwrap_or("")))?;
    if !output.status {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            output.stderr_tail.trim()
        );
    }
    Ok(())
}

/// Guard for a replaced executable. The previous binary remains available at
/// the backup path until `commit`; `rollback` restores it atomically.
pub(crate) struct Activation {
    target: PathBuf,
    backup: PathBuf,
}

impl Activation {
    pub(crate) fn commit(self) {
        let _ = std::fs::remove_file(&self.backup);
        if let Some(parent) = self.target.parent() {
            let _ = sync_dir(parent);
        }
    }

    pub(crate) fn rollback(self) -> Result<()> {
        std::fs::rename(&self.backup, &self.target).with_context(|| {
            format!(
                "restoring previous executable from {} to {}",
                self.backup.display(),
                self.target.display()
            )
        })?;
        if let Some(parent) = self.target.parent() {
            let _ = sync_dir(parent);
        }
        Ok(())
    }
}

/// Copy the candidate beside the target and atomically rename it into place.
/// The previous binary is copied to a hidden sibling first.
pub(crate) fn activate(candidate: &Path, target: &Path) -> Result<Activation> {
    let target = canonical_existing(target)?;
    let parent = target
        .parent()
        .with_context(|| format!("destination {} has no parent", target.display()))?;
    let file_name = target
        .file_name()
        .with_context(|| format!("destination {} has no file name", target.display()))?;
    let metadata = std::fs::metadata(&target)
        .with_context(|| format!("reading destination {}", target.display()))?;
    if !metadata.is_file() {
        bail!("destination {} is not a regular file", target.display());
    }
    let old_mode = metadata.permissions().mode() & 0o777;
    let mode = if old_mode & 0o111 != 0 {
        old_mode
    } else {
        0o755
    };

    // Preserve the working binary before touching the destination.
    let backup = parent.join(format!(
        ".{}.updatium-previous",
        file_name.to_string_lossy()
    ));
    let backup_result = (|| -> Result<()> {
        let _ = std::fs::remove_file(&backup);
        let mut backup_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&backup)
            .with_context(|| format!("creating {}", backup.display()))?;
        copy_into(&target, &mut backup_file)
            .with_context(|| format!("preserving previous executable at {}", backup.display()))?;
        backup_file
            .sync_all()
            .with_context(|| format!("syncing {}", backup.display()))?;
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", backup.display()))?;
        Ok(())
    })();
    if let Err(error) = backup_result {
        let _ = std::fs::remove_file(&backup);
        return Err(error);
    }

    let staged = (|| -> Result<tempfile::NamedTempFile> {
        let mut staged = tempfile::Builder::new()
            .prefix(".updatium-new-")
            .tempfile_in(parent)
            .with_context(|| format!("staging candidate next to {}", target.display()))?;
        copy_into(candidate, staged.as_file_mut())
            .with_context(|| format!("copying candidate {}", candidate.display()))?;
        staged
            .as_file()
            .sync_all()
            .with_context(|| format!("syncing candidate for {}", target.display()))?;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting candidate permissions for {}", target.display()))?;
        staged
            .as_file()
            .sync_all()
            .with_context(|| format!("syncing candidate metadata for {}", target.display()))?;
        Ok(staged)
    })();
    let staged = match staged {
        Ok(staged) => staged,
        Err(error) => {
            // The old executable was already copied, but it was never
            // replaced. Remove the temporary backup so a failed preparation
            // leaves no lasting artifact.
            let _ = std::fs::remove_file(&backup);
            return Err(error);
        }
    };

    let persisted = match staged.persist(&target) {
        Ok(file) => file,
        Err(error) => {
            let _ = std::fs::remove_file(&backup);
            return Err(error.error)
                .with_context(|| format!("atomically replacing {}", target.display()));
        }
    };
    drop(persisted);
    let _ = sync_dir(parent);
    Ok(Activation { target, backup })
}

fn copy_into(source: &Path, destination: &mut File) -> Result<()> {
    let mut source_file =
        File::open(source).with_context(|| format!("opening {}", source.display()))?;
    std::io::copy(&mut source_file, destination)
        .with_context(|| format!("copying {}", source.display()))?;
    Ok(())
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("opening directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing directory {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        let mut file = File::create(&path).unwrap();
        writeln!(file, "#!/bin/sh\n{body}").unwrap();
        file.sync_all().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn activation_commits_and_removes_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "updatium", "echo 'updatium old'");
        let candidate = script(dir.path(), "candidate", "echo 'updatium new'");
        let activation = activate(&candidate, &target).unwrap();
        activation.commit();
        let output = std::process::Command::new(&target)
            .arg("--version")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("updatium new"));
        assert!(!dir.path().join(".updatium.updatium-previous").exists());
    }

    #[test]
    fn activation_restores_previous_when_post_check_fails() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "updatium", "echo 'updatium old'");
        let candidate = script(dir.path(), "candidate", "echo 'updatium new'");
        let activation = activate(&candidate, &target).unwrap();
        assert!(executable_version_sync(&target).contains("updatium new"));
        activation.rollback().unwrap();
        assert!(executable_version_sync(&target).contains("updatium old"));
        assert!(!dir.path().join(".updatium.updatium-previous").exists());
    }

    #[test]
    fn invalid_candidate_is_rejected_before_activation() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "updatium", "echo 'updatium old'");
        let candidate = script(dir.path(), "candidate", "exit 9");
        assert!(validate_executable_file(&target).is_ok());
        let err = executable_version_blocking(&candidate).unwrap_err();
        assert!(format!("{err:#}").contains("--version failed"), "{err:#}");
        assert!(executable_version_sync(&target).contains("updatium old"));
    }

    #[test]
    fn candidate_version_must_identify_updatium() {
        let dir = tempfile::tempdir().unwrap();
        let candidate = script(dir.path(), "candidate", "echo 'other 1.0'");
        let err = executable_version_blocking(&candidate).unwrap_err();
        assert!(
            format!("{err:#}").contains("did not identify as Updatium"),
            "{err:#}"
        );
    }

    #[test]
    fn missing_candidate_does_not_touch_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "updatium", "echo 'updatium old'");
        let err = validate_executable_file(&dir.path().join("missing")).unwrap_err();
        assert!(format!("{err:#}").contains("missing"), "{err:#}");
        assert!(executable_version_sync(&target).contains("updatium old"));
    }

    #[test]
    fn parses_rustc_versions() {
        assert_eq!(
            parse_rust_version("rustc 1.90.0 (abc 2025-01-01)"),
            Some((1, 90, 0))
        );
        assert_eq!(
            parse_rust_version("rustc 1.91.0-nightly (abc)"),
            Some((1, 91, 0))
        );
        assert_eq!(parse_rust_version("nonsense"), None);
    }

    #[test]
    fn ref_validation_rejects_option_injection() {
        assert!(validate_ref("--upload-pack=evil").is_err());
        assert!(validate_ref("refs/heads/master").is_ok());
        assert!(validate_ref("v1.2.3").is_ok());
        assert!(validate_ref("HEAD").is_ok());
        assert!(validate_ref("a b").is_err());
    }

    #[test]
    fn source_validation_rejects_plain_http() {
        assert!(validate_source("http://example.com/x.git").is_err());
        assert!(validate_source("git://example.com/x.git").is_err());
        assert!(validate_source("https://example.com/x.git").is_ok());
        assert!(validate_source("/tmp/repo").is_ok());
    }

    #[test]
    fn parses_peeled_remote_tags() {
        let text = "abc\trefs/tags/v1\n\
                    def\trefs/tags/v1^{}\n\
                    aaa\trefs/heads/master\n";
        let (direct, peeled) = parse_remote_refs(text);
        assert_eq!(direct.get("refs/tags/v1").unwrap(), "abc");
        assert_eq!(peeled.get("refs/tags/v1").unwrap(), "def");
        assert_eq!(direct.get("refs/heads/master").unwrap(), "aaa");
    }

    fn executable_version_sync(path: &Path) -> String {
        let output = std::process::Command::new(path)
            .arg("--version")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn executable_version_blocking(path: &Path) -> Result<String> {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(executable_version(path))
    }
}
