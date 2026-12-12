//! Persisted removal identity for an installed app.
//!
//! A record captures the shape and provider identity that produced the current
//! installation, plus the explicitly configured removal hook (if any). The
//! engine writes it after a successful installation so `uninstall` can keep
//! working after the app configuration is removed with `untrack`.
//!
//! This is not ownership evidence. Managed-file deletion still relies on the
//! separate fingerprint manifest; this record only supplies identity and an
//! explicit, user-selected provider/installer removal operation.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRecord {
    pub format: u32,
    pub provider: String,
    /// `InstallType::key()` at installation time.
    pub install_kind: String,
    /// Version recorded with this installation. Used for removal hooks after
    /// managed cleanup has cleared live installed state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<RecordedTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_checkout: Option<RecordedCheckout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apt: Option<AptIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flatpak: Option<FlatpakIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deb: Option<DebIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalIdentity>,
    /// Explicitly configured provider/installer removal hook, persisted as an
    /// unrendered spec so the recorded installed version is used at preview
    /// time. Never inferred from the presence of a package or plugin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_hook: Option<StoredRemovalHook>,
}

impl RemovalRecord {
    pub fn parse(raw: &str) -> Result<Self> {
        let record: RemovalRecord =
            serde_json::from_str(raw).context("invalid persisted removal record")?;
        if record.format != FORMAT {
            bail!(
                "unsupported persisted removal record format {} (this build reads {FORMAT})",
                record.format
            );
        }
        Ok(record)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedTarget {
    pub path: PathBuf,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedCheckout {
    pub path: PathBuf,
    /// True only for Updatium's managed `state/src/<id>` checkout. A
    /// configured `source_dir` is preserved.
    pub managed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptIdentity {
    pub package: String,
    /// Explicit remove-versus-purge choice, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<crate::config::AptRemoveAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakIdentity {
    pub app_id: String,
    pub remote: String,
    pub user: bool,
    pub version_field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_regex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebIdentity {
    /// Package name read from the installed `.deb`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalIdentity {
    /// External installer basename (`external:<name>` in config).
    pub installer: String,
    /// Paths the plugin claimed it installed. Recorded for identity and for the
    /// uninstall payload; never removed by managed scope.
    #[serde(default)]
    pub installed: Vec<PathBuf>,
    /// Remaining `[install]` config handed to the plugin's `uninstall` verb.
    pub config: serde_json::Value,
}

/// Unrendered removal command. Dynamic values are inserted when a preview is
/// produced, so a rollback or changed recorded version cannot silently leave a
/// stale argv in the removal flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRemovalHook {
    pub source: String,
    pub template: Vec<String>,
    /// Identity values fixed at installation time (`package`, `app_id`,
    /// `remote`, `scope`, ...). Dynamic `{version}`, `{target}`, `{current}`,
    /// `{app}`, and `{package}` are inserted during rendering.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    pub timeout_secs: u64,
    /// Set for an external installer plugin's declared `uninstall` verb.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<crate::installer::ExternalInstaller>,
}

impl StoredRemovalHook {
    /// Render the persisted spec against the current installation record.
    pub fn render(
        &self,
        app_id: &str,
        version: Option<&str>,
        target: Option<&std::path::Path>,
        package: Option<&str>,
        current: &std::path::Path,
    ) -> Result<crate::installer::RemovalHook> {
        if let Some(plugin) = &self.plugin {
            return Ok(crate::installer::RemovalHook {
                source: self.source.clone(),
                argv: vec![
                    plugin.path.to_string_lossy().into_owned(),
                    "uninstall".to_string(),
                ],
                timeout_secs: self.timeout_secs,
                plugin: Some(plugin.clone()),
            });
        }
        if self.template.is_empty() {
            bail!(
                "{} has no runnable argv; the configured external installer is unavailable",
                self.source
            );
        }
        let mut vars = self.vars.clone();
        vars.insert("app".into(), app_id.to_string());
        if let Some(version) = version {
            vars.insert("version".into(), version.to_string());
        }
        if let Some(target) = target {
            vars.insert("target".into(), target.to_string_lossy().into_owned());
        }
        if let Some(package) = package {
            vars.insert("package".into(), package.to_string());
        }
        vars.insert("current".into(), current.to_string_lossy().into_owned());
        let refs: BTreeMap<&str, &str> = vars
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let argv = crate::exec::substitute(&self.template, &refs)
            .with_context(|| format!("rendering {}", self.source))?;
        Ok(crate::installer::RemovalHook {
            source: self.source.clone(),
            argv,
            timeout_secs: self.timeout_secs,
            plugin: None,
        })
    }
}
