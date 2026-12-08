//! Configuration: global `config.{toml,yaml,yml,json}`, per-app
//! `apps.d/<id>.{toml,yaml,yml,json}`, home-path resolution.
//!
//! Load-bearing: app files are parsed in TWO passes because serde's
//! `deny_unknown_fields` does not work on internally-tagged enums. Pass 1
//! parses the file via [`ConfigFormat`] into a canonical `serde_json::Value`
//! table and pops `"provider"`; pass 2 deserializes the remainder into the
//! concrete per-provider struct which DOES declare
//! `#[serde(deny_unknown_fields)]`. Typo'd keys are therefore startup errors.

pub mod format;

pub use self::format::ConfigFormat;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Home layout
// ---------------------------------------------------------------------------

/// All runtime locations. With no override each root follows XDG; with
/// `UPDATIUM_HOME` or `--home`, everything is relocated under that directory so
/// tests never touch real user data.
#[derive(Debug, Clone)]
pub struct HomePaths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub desktop_dir: PathBuf,
    /// ~/.local/bin equivalent (relocated under UPDATIUM_HOME for tests).
    pub local_bin: PathBuf,
    /// true when UPDATIUM_HOME/--home relocated everything under one root.
    pub relocated: bool,
}

impl HomePaths {
    /// Default AppImage install target: ~/Applications normally; under the data
    /// root when relocated so tests never touch the user's real Applications.
    pub fn default_appimage_target(&self) -> PathBuf {
        if self.relocated {
            self.state_dir.join("Applications")
        } else {
            expand_tilde("~/Applications")
        }
    }
}

impl HomePaths {
    /// Precedence: `--home` flag > `UPDATIUM_HOME` env > XDG defaults.
    pub fn resolve(home_override: Option<&Path>) -> Result<HomePaths> {
        if let Some(h) = home_override {
            return Ok(Self::under(h));
        }
        if let Some(h) = std::env::var_os("UPDATIUM_HOME") {
            let h = PathBuf::from(h);
            if h.as_os_str().is_empty() {
                bail!("UPDATIUM_HOME is set but empty");
            }
            return Ok(Self::under(&h));
        }
        let cfg = dirs::config_dir()
            .context("cannot determine XDG config dir ($XDG_CONFIG_HOME)")?
            .join("updatium");
        let state = dirs::data_dir()
            .context("cannot determine XDG data dir ($XDG_DATA_HOME)")?
            .join("updatium");
        let cache = dirs::cache_dir()
            .context("cannot determine XDG cache dir ($XDG_CACHE_HOME)")?
            .join("updatium");
        let local_bin = dirs::executable_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join(".local").join("bin")))
            .context("cannot determine ~/.local/bin")?;
        Ok(HomePaths {
            desktop_dir: desktop_dir_default(),
            local_bin,
            config_dir: cfg,
            state_dir: state,
            cache_dir: cache,
            relocated: false,
        })
    }

    /// Last-resort layout when XDG dirs cannot be determined (headless CI).
    pub fn fallback() -> HomePaths {
        let base = std::env::temp_dir().join("updatium-fallback-home");
        Self::under(&base)
    }

    fn under(home: &Path) -> HomePaths {
        let state = home.join("state");
        HomePaths {
            config_dir: home.join("config"),
            local_bin: state.join("bin"),
            desktop_dir: state.join("applications"),
            state_dir: state,
            cache_dir: home.join("cache"),
            relocated: true,
        }
    }

    pub fn config_file(&self) -> PathBuf {
        // Fixed precedence; an existing config.toml always keeps winning so
        // existing setups are unaffected.
        const CANDIDATES: [&str; 4] = ["config.toml", "config.yaml", "config.yml", "config.json"];
        for name in CANDIDATES {
            let p = self.config_dir.join(name);
            if p.exists() {
                return p;
            }
        }
        self.config_dir.join("config.toml")
    }
    pub fn apps_d(&self) -> PathBuf {
        self.config_dir.join("apps.d")
    }
    pub fn providers_d(&self) -> PathBuf {
        self.config_dir.join("providers.d")
    }
    pub fn installers_d(&self) -> PathBuf {
        self.config_dir.join("installers.d")
    }
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join("state.db")
    }
    pub fn downloads(&self) -> PathBuf {
        self.cache_dir.join("downloads")
    }
    pub fn installs(&self) -> PathBuf {
        self.state_dir.join("installs")
    }
    pub fn install_current(&self, id: &str) -> PathBuf {
        self.installs().join(id).join("current")
    }
    pub fn src(&self) -> PathBuf {
        self.state_dir.join("src")
    }
    pub fn script_snapshots(&self) -> PathBuf {
        self.state_dir.join("script-snapshots")
    }
}

fn desktop_dir_default() -> PathBuf {
    // ~/.local/share/applications per freedesktop spec.
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("~/.local/share"))
        .join("applications")
}

/// Expand a leading `~/` (or bare `~`) using the user's home directory.
pub fn expand_tilde(p: &str) -> PathBuf {
    if p == "~" {
        if let Some(h) = dirs::home_dir() {
            return h;
        }
    } else if let Some(rest) = p.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(p)
}

// ---------------------------------------------------------------------------
// Global config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubGlobalCfg {
    /// argv whose stdout line 1 is a GitHub PAT; falls back to env GITHUB_TOKEN.
    /// Never stored plaintext anywhere.
    #[serde(default)]
    pub token_cmd: Vec<String>,
}

impl Default for GithubGlobalCfg {
    fn default() -> Self {
        GithubGlobalCfg {
            token_cmd: Vec::new(),
        }
    }
}

/// Trusted upstream for `updatium self-update`; CLI flags override it for
/// deliberate custom builds. The default tracks the repository's default branch.
pub const DEFAULT_SELF_UPDATE_REPO: &str = "https://github.com/MasterLegoYoda/updatium.git";
pub const DEFAULT_SELF_UPDATE_REF: &str = "HEAD";
pub const DEFAULT_SELF_UPDATE_API: &str = "https://api.github.com";
pub const DEFAULT_SELF_UPDATE_ASSET: &str = "updatium-linux-{arch}.tar.gz";

/// How `self-update` obtains the replacement binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum SelfUpdateSource {
    /// Prefer a verified GitHub release asset; fall back to source only when no
    /// release exists. Never silently install an older release.
    Auto,
    /// Build the selected Git revision.
    Git,
    /// Require a verified GitHub release asset.
    Binary,
}

impl Default for SelfUpdateSource {
    fn default() -> Self {
        SelfUpdateSource::Auto
    }
}

impl SelfUpdateSource {
    pub fn label(self) -> &'static str {
        match self {
            SelfUpdateSource::Auto => "auto",
            SelfUpdateSource::Git => "git",
            SelfUpdateSource::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfUpdateCfg {
    #[serde(default)]
    pub source: SelfUpdateSource,
    #[serde(default = "d_self_update_repo")]
    pub repo_url: String,
    /// Branch, tag, `HEAD`, or full commit used to select the build revision.
    #[serde(rename = "ref", default = "d_self_update_ref")]
    pub git_ref: String,
    /// GitHub API base for release-asset mode (GitHub.com or GHES).
    #[serde(default = "d_self_update_api")]
    pub api_base: String,
    /// `owner/name`; derived from a GitHub `repo_url` when omitted.
    #[serde(default)]
    pub github_repo: Option<String>,
    /// Release asset name template. Supports `{arch}` and `{os}`.
    #[serde(default = "d_self_update_asset")]
    pub asset: String,
    #[serde(default)]
    pub include_prereleases: bool,
    /// Permit plain HTTP for a local GHES/test endpoint. Never enabled by default.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Deadline for the isolated `cargo build --release --locked` step.
    #[serde(default = "d_self_update_timeout")]
    pub timeout_secs: u64,
}

fn d_self_update_repo() -> String {
    DEFAULT_SELF_UPDATE_REPO.into()
}

fn d_self_update_ref() -> String {
    DEFAULT_SELF_UPDATE_REF.into()
}

fn d_self_update_api() -> String {
    DEFAULT_SELF_UPDATE_API.into()
}

fn d_self_update_asset() -> String {
    DEFAULT_SELF_UPDATE_ASSET.into()
}

fn d_self_update_timeout() -> u64 {
    3600
}

impl Default for SelfUpdateCfg {
    fn default() -> Self {
        SelfUpdateCfg {
            source: SelfUpdateSource::default(),
            repo_url: d_self_update_repo(),
            git_ref: d_self_update_ref(),
            api_base: d_self_update_api(),
            github_repo: None,
            asset: d_self_update_asset(),
            include_prereleases: false,
            allow_insecure_http: false,
            timeout_secs: d_self_update_timeout(),
        }
    }
}

impl SelfUpdateCfg {
    fn validate(&self) -> Result<()> {
        if self.repo_url.trim().is_empty() {
            bail!("self_update.repo_url must not be empty");
        }
        if self.git_ref.trim().is_empty() {
            bail!("self_update.ref must not be empty");
        }
        let api = url::Url::parse(self.api_base.trim())
            .with_context(|| format!("self_update.api_base {:?} is not a URL", self.api_base))?;
        if !matches!(api.scheme(), "http" | "https") {
            bail!("self_update.api_base must use http or https");
        }
        if api.scheme() == "http" && !self.allow_insecure_http {
            bail!(
                "self_update.api_base uses plain http; set allow_insecure_http = true only for a trusted local endpoint"
            );
        }
        if self.asset.trim().is_empty()
            || self.asset.contains('/')
            || self.asset.contains('\\')
            || self.asset.bytes().any(|byte| byte.is_ascii_control())
        {
            bail!(
                "self_update.asset must be a non-empty release asset name without path separators"
            );
        }
        if let Some(repo) = &self.github_repo {
            let mut parts = repo.split('/');
            let owner = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("");
            if owner.is_empty()
                || name.is_empty()
                || parts.next().is_some()
                || !owner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                bail!("self_update.github_repo must be 'owner/name' with safe characters");
            }
        }
        if self.timeout_secs == 0 || self.timeout_secs > 86_400 {
            bail!("self_update.timeout_secs must be between 1 and 86400");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalConfig {
    #[serde(default = "d_max_parallel_checks")]
    pub max_parallel_checks: u32,
    /// argv template receiving a JSON summary {"updates":[...],"failures":[...]}
    /// on stdin after check --all / update --all. Empty = disabled.
    #[serde(default)]
    pub notify_cmd: Vec<String>,
    #[serde(default = "d_download_timeout_secs")]
    pub download_timeout_secs: u64,
    #[serde(default = "d_max_download_mb")]
    pub max_download_mb: u64,
    /// Proxy URL for network operations unless overridden by an app.
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub github: GithubGlobalCfg,
    #[serde(default)]
    pub self_update: SelfUpdateCfg,
    /// Resolved runtime paths, injected by the engine after HomePaths::resolve.
    /// Not serialized; defaults to XDG locations.
    #[serde(skip, default = "default_home_paths")]
    pub home: HomePaths,
}

fn default_home_paths() -> HomePaths {
    HomePaths::resolve(None).unwrap_or_else(|_| HomePaths::fallback())
}

fn d_max_parallel_checks() -> u32 {
    4
}
fn d_download_timeout_secs() -> u64 {
    600
}
fn d_max_download_mb() -> u64 {
    2048
}

impl Default for GlobalConfig {
    fn default() -> Self {
        serde_json::from_str("{}").expect("static defaults parse")
    }
}

impl GlobalConfig {
    /// Missing file is fine (all defaults); malformed file names the path.
    pub fn load(path: &Path) -> Result<GlobalConfig> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(GlobalConfig::default());
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let ir = ConfigFormat::from_path(path)?
            .parse(&text)
            .with_context(|| format!("parsing {}", path.display()))?;
        let config: GlobalConfig =
            serde_json::from_value(ir).with_context(|| format!("parsing {}", path.display()))?;
        config
            .self_update
            .validate()
            .with_context(|| format!("validating {}", path.display()))?;
        Ok(config)
    }
}

// ---------------------------------------------------------------------------
// Per-app configs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DigestPolicy {
    Required,
    Prefer,
    Off,
}

impl Default for DigestPolicy {
    fn default() -> Self {
        DigestPolicy::Prefer
    }
}

/// How the engine installs a release. Builtins cover the native shapes;
/// `External(name)` delegates installation to an installer plugin (registry key
/// `external:<name>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallType {
    Appimage,
    Archive,
    Dir,
    Deb,
    None,
    External(String),
}

impl InstallType {
    /// Registry key: `"appimage"` | `"archive"` | `"dir"` | `"deb"` |
    /// `"external:<name>"`. `None` never reaches registries.
    pub fn key(&self) -> String {
        match self {
            InstallType::Appimage => "appimage".into(),
            InstallType::Archive => "archive".into(),
            InstallType::Dir => "dir".into(),
            InstallType::Deb => "deb".into(),
            InstallType::None => "none".into(),
            InstallType::External(n) => format!("external:{n}"),
        }
    }
}

impl<'de> serde::Deserialize<'de> for InstallType {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "appimage" => Ok(InstallType::Appimage),
            "archive" => Ok(InstallType::Archive),
            "dir" => Ok(InstallType::Dir),
            "deb" => Ok(InstallType::Deb),
            "none" => Ok(InstallType::None),
            _ if s.starts_with("external:") => {
                let name = &s["external:".len()..];
                if name.is_empty() {
                    Err(serde::de::Error::custom(
                        "install.type \"external:\" requires a non-empty plugin name",
                    ))
                } else {
                    Ok(InstallType::External(name.to_string()))
                }
            }
            other => Err(serde::de::Error::custom(format!(
                "invalid install.type {other:?} (expected \"appimage\", \"archive\", \
                 \"dir\", \"deb\", \"none\" or \"external:<name>\")"
            ))),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopCfg {
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub terminal: bool,
}

#[derive(Debug, Clone)]
pub struct InstallCfg {
    pub kind: InstallType,
    /// appimage only; default ~/Applications
    pub target: Option<String>,
    /// archive: staged paths published into current/
    pub bin_glob: Vec<String>,
    /// names symlinked into ~/.local/bin
    pub link_bins: Vec<String>,
    pub desktop: Option<DesktopCfg>,
    /// deb and external installers: per-invocation timeout
    pub timeout_secs: Option<u64>,
    /// deb only: argv template for the package installation command. Every
    /// `{download}` token is replaced with the verified .deb path; when no
    /// token is present the path is appended. Defaults to
    /// `sudo apt-get install -y --allow-downgrades {download}` (sudo prompts
    /// on the controlling terminal when needed).
    pub install_cmd: Option<Vec<String>>,
    /// Builtin install shapes only: optional argv template for a deliberate
    /// provider-level removal (`uninstall --provider`). Never runs implicitly
    /// and never adds privilege escalation. Supported placeholders: `{app}`,
    /// `{version}` (recorded installed version), `{target}` (recorded install
    /// target), and `{current}` (managed install directory).
    pub uninstall_cmd: Option<Vec<String>>,
    /// Remaining `[install]` keys; only populated when `kind` is
    /// [`InstallType::External`] (passed through to the plugin as its config).
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl InstallCfg {
    /// The remaining `[install]` keys as a table value (empty table for
    /// builtins); handed to external installer plugins verbatim.
    pub fn extra_table(&self) -> serde_json::Value {
        serde_json::Value::Object(
            self.extra
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    }
}

impl<'de> serde::Deserialize<'de> for InstallCfg {
    // Manual impl instead of `deny_unknown_fields`: builtin installers keep the
    // strict behavior (unknown keys are errors), while `type = "external:<name>"`
    // collects every unknown key into `extra` for pass-through to the plugin.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct InstallVisitor;
        impl<'de> serde::de::Visitor<'de> for InstallVisitor {
            type Value = InstallCfg;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an [install] table")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<InstallCfg, A::Error> {
                let mut kind: Option<InstallType> = None;
                let mut target = None;
                let mut bin_glob = Vec::new();
                let mut link_bins = Vec::new();
                let mut desktop = None;
                let mut timeout_secs = None;
                let mut install_cmd = None;
                let mut uninstall_cmd = None;
                let mut extra = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "type" => kind = Some(map.next_value()?),
                        "target" => target = map.next_value()?,
                        "bin_glob" => bin_glob = map.next_value()?,
                        "link_bins" => link_bins = map.next_value()?,
                        "desktop" => desktop = map.next_value()?,
                        "timeout_secs" => timeout_secs = map.next_value()?,
                        "install_cmd" => install_cmd = map.next_value()?,
                        "uninstall_cmd" => uninstall_cmd = map.next_value()?,
                        other => {
                            extra.insert(other.to_string(), map.next_value::<serde_json::Value>()?);
                        }
                    }
                }
                let kind = kind.ok_or_else(|| serde::de::Error::missing_field("type"))?;
                if !extra.is_empty() && !matches!(kind, InstallType::External(_)) {
                    return Err(serde::de::Error::custom(format!(
                        "unknown [install] key(s) {}; extra [install] keys are only allowed \
                         with type = \"external:<name>\"",
                        extra.keys().cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
                let mut install_cmd = install_cmd;
                let mut uninstall_cmd = uninstall_cmd;
                match &kind {
                    InstallType::Deb => {}
                    // Keep pass-through config for external plugins unchanged.
                    InstallType::External(_) => {
                        if let Some(cmd) = install_cmd.take() {
                            extra.insert(
                                "install_cmd".into(),
                                serde_json::to_value(cmd).map_err(serde::de::Error::custom)?,
                            );
                        }
                        if let Some(cmd) = uninstall_cmd.take() {
                            extra.insert(
                                "uninstall_cmd".into(),
                                serde_json::to_value(cmd).map_err(serde::de::Error::custom)?,
                            );
                        }
                    }
                    InstallType::Appimage | InstallType::Archive | InstallType::Dir => {
                        if install_cmd.is_some() {
                            return Err(serde::de::Error::custom(
                                "[install] install_cmd is only allowed with type = \"deb\"",
                            ));
                        }
                    }
                    _ if install_cmd.is_some() => {
                        return Err(serde::de::Error::custom(
                            "[install] install_cmd is only allowed with type = \"deb\"",
                        ));
                    }
                    _ if uninstall_cmd.is_some() => {
                        return Err(serde::de::Error::custom(
                            "[install] uninstall_cmd is only allowed with a builtin install type \
                             (appimage, archive, dir, deb)",
                        ));
                    }
                    _ => {}
                }
                Ok(InstallCfg {
                    kind,
                    target,
                    bin_glob,
                    link_bins,
                    desktop,
                    timeout_secs,
                    install_cmd,
                    uninstall_cmd,
                    extra,
                })
            }
        }
        d.deserialize_map(InstallVisitor)
    }
}

impl Default for InstallCfg {
    fn default() -> Self {
        InstallCfg {
            kind: InstallType::None,
            target: None,
            bin_glob: Vec::new(),
            link_bins: Vec::new(),
            desktop: None,
            timeout_secs: None,
            install_cmd: None,
            uninstall_cmd: None,
            extra: BTreeMap::new(),
        }
    }
}

// --- provider = "github-releases" ------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubReleasesCfg {
    pub repo: String, // owner/name
    #[serde(default)]
    pub tag_regex: Option<String>,
    /// GitHub-only, filename-only hand-authored filter. Cannot be combined
    /// with the app-level `asset_selector`.
    #[serde(default)]
    pub asset_regex: Option<String>,
    #[serde(default)]
    pub include_prereleases: bool,
    #[serde(default = "d_gh_api_base")]
    pub api_base: String,
}

fn d_gh_api_base() -> String {
    "https://api.github.com".into()
}

// --- provider = "html-links" ------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HtmlLinksCfg {
    pub url: String,
    pub link_regex: String,      // named group "href" required
    pub version_capture: String, // named group "version" required
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub digest_suffix: Option<String>,
}

// --- provider = "command" ---------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandCfg {
    pub check_cmd: Vec<String>,
    #[serde(default)]
    pub apply_cmd: Option<Vec<String>>,
    /// Optional argv template for deliberate provider-level removal
    /// (`uninstall --provider`). Placeholders: `{app}`, `{version}`.
    #[serde(default)]
    pub remove_cmd: Option<Vec<String>>,
}

// --- provider = "source-build" ----------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildCfg {
    pub steps: Vec<Vec<String>>,
    pub tracked_files: Vec<String>,
    pub artifacts: Vec<String>,
    /// Optional post-build commands; `{install_dir}` is replaced with a staging path.
    #[serde(default)]
    pub install_steps: Vec<Vec<String>>,
    #[serde(default = "d_build_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

fn d_build_timeout() -> u64 {
    3600
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBuildCfg {
    pub repo_url: String,
    pub ref_regex: String,
    /// If set, ALSO query GitHub releases for faster metadata.
    #[serde(default)]
    pub api_base: Option<String>,
    /// Existing checkout to fetch and build instead of the managed source root.
    #[serde(default)]
    pub source_dir: Option<String>,
    /// Directory replaced with the selected build artifacts after a successful build.
    #[serde(default)]
    pub install_dir: Option<String>,
    pub build: BuildCfg,
}

// --- provider = "docker-registry" -------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerRegistryCfg {
    pub image: String,
    #[serde(default)]
    pub tag_regex: Option<String>,
    pub pull_cmd: Vec<String>,
    #[serde(default)]
    pub redeploy_cmd: Option<Vec<String>>,
    /// Optional argv template for deliberate provider-level removal
    /// (`uninstall --provider`). Placeholders: `{app}`, `{version}`, `{image}`,
    /// `{registry}`, `{repo}`.
    #[serde(default)]
    pub remove_cmd: Option<Vec<String>>,
    #[serde(default = "d_docker_api_base")]
    pub api_base: String,
}

fn d_docker_api_base() -> String {
    "https://registry.hub.docker.com".into()
}

// --- provider = "apt" ------------------------------------------------------

/// Explicit apt removal operation. Persisted with the installation so a later
/// configuration-free removal uses the same remove-versus-purge decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AptRemoveAction {
    Remove,
    Purge,
}

impl AptRemoveAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::Purge => "purge",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptCfg {
    pub package: String,
    #[serde(default)]
    pub apply_cmd: Option<Vec<String>>,
    /// Optional argv template for deliberate provider-level removal
    /// (`uninstall --provider`). Placeholders: `{app}`, `{package}`,
    /// `{version}`. No default command or privilege escalation is added.
    #[serde(default)]
    pub remove_cmd: Option<Vec<String>>,
    /// Opt-in built-in removal using `apt-get <remove|purge> -y <package>`.
    /// Cannot be combined with `remove_cmd`; no privilege escalation is added.
    #[serde(default)]
    pub remove_action: Option<AptRemoveAction>,
}

// --- provider = "flatpak" --------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlatpakCfg {
    pub app_id: String,
    pub remote: String,
    #[serde(default = "d_flatpak_user")]
    pub user: bool,
    #[serde(default = "d_flatpak_version_field")]
    pub version_field: String,
    #[serde(default)]
    pub branch_regex: Option<String>,
    #[serde(default)]
    pub apply_cmd: Option<Vec<String>>,
    /// Optional argv template for deliberate provider-level removal
    /// (`uninstall --provider`). Placeholders: `{app}`, `{app_id}`,
    /// `{remote}`, `{version}`. No default command or privilege escalation
    /// is added; select the system/user scope explicitly in the command.
    #[serde(default)]
    pub remove_cmd: Option<Vec<String>>,
}

fn d_flatpak_user() -> bool {
    true
}

fn d_flatpak_version_field() -> String {
    "auto".into()
}

// ---------------------------------------------------------------------------
// AppSource: what a Provider receives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum SourceKind {
    GithubReleases(GithubReleasesCfg),
    HtmlLinks(HtmlLinksCfg),
    Command(CommandCfg),
    SourceBuild(SourceBuildCfg),
    DockerRegistry(DockerRegistryCfg),
    Apt(AptCfg),
    Flatpak(FlatpakCfg),
    /// External plugin; raw remaining config passed as JSON on stdin.
    External {
        id: String,
        raw: serde_json::Value,
    },
}

/// The type handed to `Provider::check`.
#[derive(Debug, Clone)]
pub struct AppSource {
    pub allow_insecure_http: bool,
    /// Effective configured proxy for provider subprocesses.
    pub proxy: Option<String>,
    pub kind: SourceKind,
}

// ---------------------------------------------------------------------------
// AppFile: parsed apps.d/<id>.toml
// ---------------------------------------------------------------------------

/// Update restrictions shared by all providers.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatePolicy {
    pub hold: bool,
    pub pin: Option<String>,
    pub range: Option<String>,
    pub skip: Vec<String>,
    pub manual: bool,
}

impl UpdatePolicy {
    fn validate(&self, provider: &str) -> Result<()> {
        if self.pin.as_ref().is_some_and(|s| s.trim().is_empty()) {
            bail!("policy.pin must not be empty");
        }
        if self.skip.iter().any(|s| s.trim().is_empty()) {
            bail!("policy.skip must not contain empty versions");
        }
        if self.pin.is_some() && self.range.is_some() {
            bail!("policy.pin and policy.range cannot be combined");
        }
        if self.pin.as_ref().is_some_and(|pin| self.skip.contains(pin)) {
            bail!("policy.pin cannot also appear in policy.skip");
        }
        if let Some(range) = &self.range {
            if range.trim().is_empty() {
                bail!("policy.range must not be empty");
            }
            if !matches!(provider, "github-releases" | "html-links") {
                bail!("policy.range is unsupported for provider '{provider}'");
            }
            semver::VersionReq::parse(range)
                .map_err(|e| anyhow::anyhow!("invalid policy.range '{range}': {e}"))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AppFile {
    pub id: String,
    pub provider: String,
    pub enabled: bool,
    pub digest_policy: DigestPolicy,
    pub policy: UpdatePolicy,
    pub allow_insecure_http: bool,
    pub proxy: Option<String>,
    /// Reusable, anchored asset rule. Applies to providers that expose
    /// downloadable assets: GitHub releases, scraped HTML links, and external
    /// asset providers. Mutually exclusive with GitHub's `asset_regex`.
    pub asset_selector: Option<String>,
    /// Optional authoritative version probe, consulted even after an update.
    /// A failed or empty probe means the installed version is unknown.
    pub installed_version_cmd: Option<Vec<String>>,
    /// Optional direct argv health check run after installation.
    pub post_install_check_cmd: Option<Vec<String>>,
    pub install: InstallCfg,
    pub source_kind: SourceKind,
}

impl AppFile {
    /// Build the `AppSource` handed to providers.
    pub fn app_source(&self) -> AppSource {
        AppSource {
            allow_insecure_http: self.allow_insecure_http,
            proxy: self.proxy.clone(),
            kind: self.source_kind.clone(),
        }
    }

    /// The configured artifact selection rule, if any. Any asset-emitting
    /// source may use the app-level `asset_selector`; GitHub additionally
    /// supports a hand-authored `asset_regex`.
    pub fn asset_rule(&self) -> Result<Option<crate::asset_selector::AssetRule>> {
        if let Some(selector) = &self.asset_selector {
            return Ok(Some(crate::asset_selector::AssetRule::selector(selector)?));
        }
        if let SourceKind::GithubReleases(cfg) = &self.source_kind {
            if let Some(regex) = &cfg.asset_regex {
                return Ok(Some(crate::asset_selector::AssetRule::regex(regex)?));
            }
        }
        Ok(None)
    }

    /// Select the asset for `release` with the same policy used by onboarding
    /// validation and updates. Linked HTML pages keep their historical
    /// largest-URL choice when no rule is configured; external plugins keep
    /// their first-asset contract. A configured rule always requires one
    /// unique match.
    pub fn select_asset<'a>(
        &self,
        release: &'a crate::provider::Release,
    ) -> Result<crate::asset_selector::AssetSelection<'a>> {
        let rule = self.asset_rule()?;
        let fallback = if rule.is_none() {
            match &self.source_kind {
                SourceKind::HtmlLinks(_) => Some(crate::asset_selector::AssetFallback::LargestUrl),
                SourceKind::External { .. } => Some(crate::asset_selector::AssetFallback::First),
                _ => None,
            }
        } else {
            None
        };
        Ok(crate::asset_selector::select(
            rule,
            &release.assets,
            &release.version,
            fallback,
        ))
    }

    /// Two-pass parse of one app definition file. The format is inferred from
    /// the extension of `path_for_errors`, which is otherwise used only for
    /// error messages; the caller enforces filename/id.
    pub fn parse(text: &str, path_for_errors: &str) -> Result<AppFile> {
        let value = ConfigFormat::from_path(Path::new(path_for_errors))
            .and_then(|fmt| fmt.parse(text))
            .with_context(|| format!("parsing {path_for_errors}"))?;
        Self::parse_value(value, path_for_errors)
    }

    /// Two-pass parse from the canonical IR (`serde_json::Value`); exposed so
    /// app definitions can be built without going through a file format.
    pub fn parse_value(value: serde_json::Value, path_for_errors: &str) -> Result<AppFile> {
        let mut table = value
            .as_object()
            .cloned()
            .with_context(|| format!("{path_for_errors}: not a table"))?;

        let provider = match table.remove("provider") {
            Some(serde_json::Value::String(s)) => s,
            Some(_) => bail!("{path_for_errors}: key 'provider' must be a string"),
            None => bail!("{path_for_errors}: missing required key 'provider'"),
        };

        let id = match table.remove("id") {
            Some(serde_json::Value::String(s)) => s,
            Some(_) => bail!("{path_for_errors}: key 'id' must be a string"),
            None => bail!("{path_for_errors}: missing required key 'id'"),
        };
        let enabled = opt_field::<bool>(&mut table, "enabled", path_for_errors)?.unwrap_or(true);
        let digest_policy =
            opt_field::<DigestPolicy>(&mut table, "digest_policy", path_for_errors)?
                .unwrap_or_default();
        let allow_insecure_http =
            opt_field::<bool>(&mut table, "allow_insecure_http", path_for_errors)?.unwrap_or(false);
        let proxy = opt_field::<String>(&mut table, "proxy", path_for_errors)?;
        let asset_selector = opt_field::<String>(&mut table, "asset_selector", path_for_errors)?;
        let installed_version_cmd =
            opt_field::<Vec<String>>(&mut table, "installed_version_cmd", path_for_errors)?;
        let post_install_check_cmd =
            opt_field::<Vec<String>>(&mut table, "post_install_check_cmd", path_for_errors)?;
        if post_install_check_cmd.as_ref().is_some_and(|cmd| {
            cmd.first()
                .is_none_or(|executable| executable.trim().is_empty())
        }) {
            bail!("{path_for_errors}: post_install_check_cmd must contain a nonempty executable");
        }
        let install =
            opt_field::<InstallCfg>(&mut table, "install", path_for_errors)?.unwrap_or_default();
        let policy =
            opt_field::<UpdatePolicy>(&mut table, "policy", path_for_errors)?.unwrap_or_default();
        policy
            .validate(&provider)
            .map_err(|e| anyhow::anyhow!("{path_for_errors}: invalid policy: {e}"))?;

        // Pass 2: everything left belongs to the provider-specific struct
        // (or the external plugin), which enforces its own unknown-field denial.
        let rest = serde_json::Value::Object(table);

        let source_kind = match provider.as_str() {
            "github-releases" => SourceKind::GithubReleases(deserialize_strict(
                &rest,
                path_for_errors,
                "github-releases",
            )?),
            "html-links" => {
                SourceKind::HtmlLinks(deserialize_strict(&rest, path_for_errors, "html-links")?)
            }
            "command" => {
                SourceKind::Command(deserialize_strict(&rest, path_for_errors, "command")?)
            }
            "source-build" => {
                SourceKind::SourceBuild(deserialize_strict(&rest, path_for_errors, "source-build")?)
            }
            "docker-registry" => SourceKind::DockerRegistry(deserialize_strict(
                &rest,
                path_for_errors,
                "docker-registry",
            )?),
            "apt" => SourceKind::Apt(deserialize_strict(&rest, path_for_errors, "apt")?),
            "flatpak" => {
                SourceKind::Flatpak(deserialize_strict(&rest, path_for_errors, "flatpak")?)
            }
            other if other.starts_with("external:") => SourceKind::External {
                id: other["external:".len()..].to_string(),
                raw: rest,
            },
            _ => {
                bail!(
                    "{path_for_errors}: unknown provider '{provider}' (valid: github-releases, \
                     html-links, command, source-build, docker-registry, apt, flatpak, \
                     external:<name>)"
                )
            }
        };

        if let Some(selector) = &asset_selector {
            crate::asset_selector::Selector::parse(selector)
                .map_err(|e| anyhow::anyhow!("{path_for_errors}: invalid asset_selector: {e:#}"))?;
            if !matches!(
                source_kind,
                SourceKind::GithubReleases(_)
                    | SourceKind::HtmlLinks(_)
                    | SourceKind::External { .. }
            ) {
                let hint = match provider.as_str() {
                    "docker-registry" => "; use tag_regex to filter version tags",
                    "source-build" => "; use ref_regex to filter Git tags",
                    "flatpak" => "; use branch_regex or version_field to choose a ref",
                    _ => "",
                };
                bail!(
                    "{path_for_errors}: asset_selector applies only to providers with \
                     downloadable assets (github-releases, html-links, external:<name>); \
                     provider '{provider}' selects version names, not assets{hint}"
                );
            }
        }
        if let SourceKind::GithubReleases(cfg) = &source_kind {
            if asset_selector.is_some() && cfg.asset_regex.is_some() {
                bail!(
                    "{path_for_errors}: asset_regex and asset_selector cannot both be set; \
                     remove asset_regex to use the reusable selector, or remove asset_selector \
                     to keep the hand-authored filter"
                );
            }
        }

        validate_hook(
            &format!("{path_for_errors}: [install] uninstall_cmd"),
            &install.uninstall_cmd,
        )?;
        let provider_remove = match &source_kind {
            SourceKind::Command(c) => {
                validate_hook(
                    &format!("{path_for_errors}: [command] remove_cmd"),
                    &c.remove_cmd,
                )?;
                c.remove_cmd.as_ref()
            }
            SourceKind::DockerRegistry(d) => {
                validate_hook(
                    &format!("{path_for_errors}: [docker-registry] remove_cmd"),
                    &d.remove_cmd,
                )?;
                d.remove_cmd.as_ref()
            }
            SourceKind::Apt(a) => {
                validate_hook(
                    &format!("{path_for_errors}: [apt] remove_cmd"),
                    &a.remove_cmd,
                )?;
                if a.remove_cmd.is_some() && a.remove_action.is_some() {
                    bail!(
                        "{path_for_errors}: configure only one apt removal operation; \
                         remove either [apt] remove_cmd or [apt] remove_action"
                    );
                }
                a.remove_cmd.as_ref()
            }
            SourceKind::Flatpak(f) => {
                validate_hook(
                    &format!("{path_for_errors}: [flatpak] remove_cmd"),
                    &f.remove_cmd,
                )?;
                f.remove_cmd.as_ref()
            }
            SourceKind::GithubReleases(_)
            | SourceKind::HtmlLinks(_)
            | SourceKind::SourceBuild(_)
            | SourceKind::External { .. } => None,
        };
        let apt_action = matches!(&source_kind, SourceKind::Apt(a) if a.remove_action.is_some());
        if (provider_remove.is_some() || apt_action) && install.uninstall_cmd.is_some() {
            bail!(
                "{path_for_errors}: configure only one provider-level removal hook; \
                 remove either [install] uninstall_cmd or the provider's remove_cmd/remove_action"
            );
        }

        Ok(AppFile {
            id,
            provider,
            enabled,
            digest_policy,
            policy,
            allow_insecure_http,
            proxy,
            asset_selector,
            installed_version_cmd,
            post_install_check_cmd,
            install,
            source_kind,
        })
    }
}

fn deserialize_strict<T: for<'de> Deserialize<'de>>(
    v: &serde_json::Value,
    file: &str,
    provider: &str,
) -> Result<T> {
    T::deserialize(v.clone()).map_err(|e| anyhow::Error::msg(format!("{file} [{provider}]: {e}")))
}

fn validate_hook(name: &str, cmd: &Option<Vec<String>>) -> Result<()> {
    if let Some(cmd) = cmd {
        if cmd.is_empty() || cmd[0].trim().is_empty() {
            bail!("{name} must contain a nonempty executable");
        }
    }
    Ok(())
}

/// Pop and deserialize one optional key, naming file + key on type errors.
fn opt_field<T: serde::de::DeserializeOwned>(
    table: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    file: &str,
) -> Result<Option<T>> {
    match table.remove(key) {
        None => Ok(None),
        Some(v) => T::deserialize(v)
            .map(Some)
            .map_err(|e| anyhow::Error::msg(format!("{file}: invalid key '{key}': {e}"))),
    }
}

/// Load every app file under `<config>/apps.d/`. Sorted by filename for
/// deterministic ordering. Filename stem MUST equal `id`.
pub fn load_apps(apps_dir: &Path) -> Result<Vec<AppFile>> {
    let mut out = Vec::new();
    if !apps_dir.exists() {
        return Ok(out);
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(apps_dir)
        .with_context(|| format!("reading {}", apps_dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| ConfigFormat::from_extension(e).is_some())
        })
        .collect();
    entries.sort();
    for path in entries {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .with_context(|| format!("{}: non-UTF8 filename", path.display()))?;
        let display = path.display().to_string();
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {display}"))?;
        let app = AppFile::parse(&text, &display)?;
        if app.id != stem {
            bail!(
                "{display}: id '{}' must equal filename stem '{stem}'",
                app.id
            );
        }
        out.push(app);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GH_OK: &str = r#"
        id = "freecad"
        provider = "github-releases"
        repo = "FreeCAD/FreeCAD"
        tag_regex = '^v?\d'
        asset_regex = '\.AppImage$'

        [install]
        type = "appimage"

        [install.desktop]
        name = "FreeCAD"
        categories = ["Graphics"]
        terminal = false
    "#;

    #[test]
    fn github_app_parses_with_defaults() {
        let app = AppFile::parse(GH_OK, "apps.d/freecad.toml").unwrap();
        assert_eq!(app.id, "freecad");
        assert_eq!(app.enabled, true);
        assert_eq!(app.digest_policy, DigestPolicy::Prefer);
        match &app.source_kind {
            SourceKind::GithubReleases(c) => {
                assert_eq!(c.repo, "FreeCAD/FreeCAD");
                assert_eq!(c.include_prereleases, false);
                assert_eq!(c.api_base, "https://api.github.com");
            }
            other => panic!("wrong kind {other:?}"),
        }
        assert_eq!(app.install.kind, InstallType::Appimage);
        assert_eq!(app.install.desktop.as_ref().unwrap().name, "FreeCAD");
    }

    #[test]
    fn github_asset_selector_parses_and_conflicts_with_regex() {
        let selector = r#"
            id = "demo"
            provider = "github-releases"
            repo = "demo/app"
            asset_selector = 'Example-{version}-{os:linux}-{arch:x86_64}.AppImage'

            [install]
            type = "appimage"
        "#;
        let app = AppFile::parse(selector, "apps.d/demo.toml").unwrap();
        let rule = app.asset_rule().unwrap().unwrap();
        assert_eq!(rule.kind_label(), "asset_selector");
        assert!(rule.matches("Example-1.2.4-linux-amd64.AppImage", "1.2.4"));
        assert!(!rule.matches("Example-1.2.4-linux-aarch64.AppImage", "1.2.4"));

        let both = r#"
            id = "demo"
            provider = "github-releases"
            repo = "demo/app"
            asset_regex = 'x'
            asset_selector = 'x-{version}.AppImage'

            [install]
            type = "appimage"
        "#;
        let err = AppFile::parse(both, "apps.d/demo.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot both be set"), "{err}");

        let bad = selector.replace("{arch:x86_64}", "{arch:sparc}");
        let err = AppFile::parse(&bad, "apps.d/demo.toml")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("invalid asset_selector") && err.contains("sparc"),
            "{err}"
        );
    }

    #[test]
    fn asset_selector_supports_asset_providers_and_rejects_version_channels() {
        let html = r#"
            id = "site"
            provider = "html-links"
            url = "https://example.com/downloads/"
            link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
            version_capture = '(?P<version>\d+\.\d+\.\d+)'
            asset_selector = "Example-{version}-{os:linux}-{arch:x86_64}.AppImage"

            [install]
            type = "appimage"
        "#;
        let app = AppFile::parse(html, "apps.d/site.toml").unwrap();
        assert_eq!(
            app.asset_rule().unwrap().unwrap().kind_label(),
            "asset_selector"
        );
        assert!(matches!(app.source_kind, SourceKind::HtmlLinks(_)));

        let external = r#"
            id = "plug"
            provider = "external:stub"
            asset_selector = "tool-{version}.AppImage"

            [install]
            type = "appimage"
        "#;
        assert!(AppFile::parse(external, "apps.d/plug.toml").is_ok());

        let cases = [
            (
                "docker-registry",
                "image = 'owner/app'\npull_cmd = ['docker']\n",
            ),
            (
                "source-build",
                "repo_url = 'https://example.com/repo.git'\nref_regex = '^refs/tags/'\n[build]\nsteps = []\ntracked_files = []\nartifacts = []\n",
            ),
            (
                "flatpak",
                "app_id = 'org.example.App'\nremote = 'flathub'\n",
            ),
            ("command", "check_cmd = ['true']\n"),
            ("apt", "package = 'htop'\n"),
        ];
        for (provider, fields) in cases {
            let text = format!(
                "id = 'x'\nprovider = '{provider}'\n\
                 asset_selector = 'tool-{{version}}'\n{fields}"
            );
            let err = AppFile::parse(&text, "apps.d/x.toml")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("asset_selector applies only") && err.contains(provider),
                "{provider}: {err}"
            );
        }
    }

    #[test]
    fn selection_keeps_legacy_fallbacks_only_without_a_rule() {
        let release = crate::provider::Release {
            version: "1.2.3".into(),
            published_at: None,
            release_url: None,
            assets: ["a", "z"]
                .iter()
                .map(|name| crate::provider::Asset {
                    name: format!("tool-{name}.AppImage"),
                    url: url::Url::parse(&format!("https://example.com/{name}/tool.AppImage"))
                        .unwrap(),
                    size: None,
                    digest: None,
                    digest_source: None,
                })
                .collect(),
        };

        let html = AppFile::parse(
            "id = 'site'\nprovider = 'html-links'\nurl = 'https://example.com/'\n\
             link_regex = 'href=\"(?P<href>[^\"]+\\.AppImage)\"'\n\
             version_capture = '(?P<version>\\d+\\.\\d+\\.\\d+)'\n\
             [install]\ntype = 'appimage'\n",
            "apps.d/site.toml",
        )
        .unwrap();
        let selection = html.select_asset(&release).unwrap();
        assert_eq!(selection.matching.len(), 2);
        assert_eq!(
            selection.fallback,
            Some(crate::asset_selector::AssetFallback::LargestUrl)
        );
        assert_eq!(
            selection.selected.unwrap().url.as_str(),
            "https://example.com/z/tool.AppImage"
        );

        let github = AppFile::parse(
            "id = 'gh'\nprovider = 'github-releases'\nrepo = 'o/r'\n[install]\ntype = 'appimage'\n",
            "apps.d/gh.toml",
        )
        .unwrap();
        let selection = github.select_asset(&release).unwrap();
        assert_eq!(selection.matching.len(), 2);
        assert!(selection.selected.is_none());
        assert_eq!(selection.fallback, None);

        let external = AppFile::parse(
            "id = 'plug'\nprovider = 'external:stub'\n[install]\ntype = 'appimage'\n",
            "apps.d/plug.toml",
        )
        .unwrap();
        let selection = external.select_asset(&release).unwrap();
        assert_eq!(selection.selected.unwrap().name, "tool-a.AppImage");

        let external_rule = AppFile::parse(
            "id = 'plug'\nprovider = 'external:stub'\n\
             asset_selector = 'tool-{version}-{arch:x86_64}.AppImage'\n\
             [install]\ntype = 'appimage'\n",
            "apps.d/plug.toml",
        )
        .unwrap();
        let variants = crate::provider::Release {
            version: "1.2.3".into(),
            published_at: None,
            release_url: None,
            assets: ["x86_64", "aarch64"]
                .iter()
                .map(|arch| crate::provider::Asset {
                    name: format!("tool-1.2.3-{arch}.AppImage"),
                    url: url::Url::parse(&format!("https://example.com/{arch}/tool.AppImage"))
                        .unwrap(),
                    size: None,
                    digest: None,
                    digest_source: None,
                })
                .collect(),
        };
        let selection = external_rule.select_asset(&variants).unwrap();
        assert_eq!(selection.matching.len(), 1);
        assert_eq!(
            selection.selected.unwrap().name,
            "tool-1.2.3-x86_64.AppImage"
        );
        assert_eq!(selection.fallback, None);
    }

    #[test]
    fn typo_key_rejected_and_named() {
        let bad = GH_OK.replace("tag_regex", "tag_regexx");
        let err = AppFile::parse(&bad, "apps.d/freecad.toml")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("tag_regexx") && err.contains("freecad.toml"),
            "error must name key and file: {err}"
        );
    }

    #[test]
    fn unknown_provider_rejected_listing_valid() {
        let bad = "id = \"x\"\nprovider = \"gitlab\"\n";
        let err = AppFile::parse(bad, "apps.d/x.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("github-releases"), "{err}");
    }

    #[test]
    fn external_provider_keeps_raw_config() {
        let toml_text = r#"
            id = "stub"
            provider = "external:myplug"
            url = "https://example.com/"
            depth = 3
        "#;
        let app = AppFile::parse(toml_text, "apps.d/stub.toml").unwrap();
        match app.source_kind {
            SourceKind::External { id, raw } => {
                assert_eq!(id, "myplug");
                assert_eq!(raw.get("depth").and_then(|v| v.as_i64()), Some(3));
            }
            other => panic!("wrong kind {other:?}"),
        }
    }

    #[test]
    fn source_build_parses() {
        let t = r#"
            id = "llamacpp"
            provider = "source-build"
            repo_url = "https://github.com/ggml-org/llama.cpp"
            ref_regex = '^refs/tags/b\d+$'
            [build]
            steps = [["cmake", "-B", "build"], ["cmake", "--build", "build"]]
            tracked_files = ["CMakeLists.txt"]
            artifacts = ["build/bin/*"]
            timeout_secs = 3600
            env = { CMAKE_BUILD_TYPE = "Release" }
            [install]
            type = "dir"
            link_bins = ["llama-cli"]
        "#;
        let app = AppFile::parse(t, "apps.d/llamacpp.toml").unwrap();
        match &app.source_kind {
            SourceKind::SourceBuild(c) => {
                assert_eq!(c.build.steps.len(), 2);
                assert_eq!(c.build.env["CMAKE_BUILD_TYPE"], "Release");
            }
            other => panic!("wrong kind {other:?}"),
        }
        assert_eq!(app.install.kind, InstallType::Dir);
    }

    #[test]
    fn installed_version_cmd_parses_as_common_key() {
        let t = r#"
            id = "llamacpp"
            provider = "source-build"
            repo_url = "https://github.com/ggml-org/llama.cpp"
            ref_regex = '^refs/tags/b\d+$'
            installed_version_cmd = ["sh", "-c", "llama-cli --version 2>&1 | sed -n 's/.*build \\([0-9]*\\).*/b\\1/p'"]
            [build]
            steps = [["true"]]
            tracked_files = ["CMakeLists.txt"]
            artifacts = []
        "#;
        let app = AppFile::parse(t, "apps.d/llamacpp.toml").unwrap();
        let cmd = app.installed_version_cmd.as_ref().unwrap();
        assert_eq!(cmd[0], "sh");
        assert_eq!(cmd[1], "-c");
        assert!(cmd[2].contains("build"));
    }

    #[test]
    fn post_install_check_is_common_and_requires_an_executable() {
        let base = serde_json::json!({"id": "x", "provider": "external:plugin", "custom": 1});
        let app = AppFile::parse_value(base.clone(), "x.json").unwrap();
        assert!(app.post_install_check_cmd.is_none());
        let mut value = base.clone();
        value["post_install_check_cmd"] = serde_json::json!(["check", "--ready"]);
        let app = AppFile::parse_value(value, "x.json").unwrap();
        assert_eq!(app.post_install_check_cmd.unwrap(), ["check", "--ready"]);
        if let SourceKind::External { raw, .. } = app.source_kind {
            assert!(raw.get("post_install_check_cmd").is_none());
        } else {
            panic!("expected external provider");
        }
        for cmd in [
            serde_json::json!([]),
            serde_json::json!([""]),
            serde_json::json!(["  "]),
        ] {
            let mut value = base.clone();
            value["post_install_check_cmd"] = cmd;
            let err = AppFile::parse_value(value, "x.json")
                .unwrap_err()
                .to_string();
            assert!(err.contains("post_install_check_cmd") && err.contains("x.json"));
        }
    }

    #[test]
    fn docker_parses_defaults() {
        let t = r#"
            id = "openwebui"
            provider = "docker-registry"
            image = "ghcr.io/open-webui/open-webui"
            pull_cmd = ["docker", "pull", "{image}:{version}"]
            [install]
            type = "none"
        "#;
        let app = AppFile::parse(t, "apps.d/openwebui.toml").unwrap();
        match &app.source_kind {
            SourceKind::DockerRegistry(c) => {
                assert_eq!(c.api_base, "https://registry.hub.docker.com");
            }
            other => panic!("wrong kind {other:?}"),
        }
    }

    #[test]
    fn removal_hooks_parse_for_provider_and_install_shapes() {
        let t = r#"
            id = "pkg"
            provider = "apt"
            package = "demo"
            apply_cmd = ["apt-get", "install", "-y", "{package}={version}"]
            remove_cmd = ["apt-get", "remove", "-y", "{package}"]
        "#;
        let app = AppFile::parse(t, "apps.d/pkg.toml").unwrap();
        match &app.source_kind {
            SourceKind::Apt(cfg) => assert_eq!(
                cfg.remove_cmd.as_ref().unwrap(),
                &vec![
                    "apt-get".to_string(),
                    "remove".to_string(),
                    "-y".to_string(),
                    "{package}".to_string()
                ]
            ),
            other => panic!("wrong kind {other:?}"),
        }

        let t = r#"
            id = "img"
            provider = "html-links"
            url = "https://example.com/"
            link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
            version_capture = '(?P<version>\d+\.\d+\.\d+)'
            [install]
            type = "appimage"
            uninstall_cmd = ["sh", "-c", "rm -f \"$1\"", "sh", "{current}/app.AppImage"]
        "#;
        let app = AppFile::parse(t, "apps.d/img.toml").unwrap();
        assert!(app.install.uninstall_cmd.is_some());
    }

    #[test]
    fn apt_remove_action_is_explicit_and_exclusive() {
        let t = r#"
            id = "pkg"
            provider = "apt"
            package = "demo"
            remove_action = "purge"
        "#;
        let app = AppFile::parse(t, "apps.d/pkg.toml").unwrap();
        match &app.source_kind {
            SourceKind::Apt(cfg) => assert_eq!(cfg.remove_action, Some(AptRemoveAction::Purge)),
            other => panic!("wrong kind {other:?}"),
        }

        let both = r#"
            id = "pkg"
            provider = "apt"
            package = "demo"
            remove_cmd = ["apt-get", "remove", "-y", "{package}"]
            remove_action = "remove"
        "#;
        let err = AppFile::parse(both, "apps.d/pkg.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("only one apt removal operation"), "{err}");
    }

    #[test]
    fn removal_hooks_reject_ambiguity_and_empty_commands() {
        let both = r#"
            id = "pkg"
            provider = "apt"
            package = "demo"
            remove_cmd = ["apt-get", "remove", "-y", "{package}"]
            [install]
            type = "deb"
            uninstall_cmd = ["dpkg", "--remove", "demo"]
        "#;
        let err = AppFile::parse(both, "apps.d/pkg.toml")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("only one provider-level removal hook"),
            "{err}"
        );

        let empty = r#"
            id = "pkg"
            provider = "apt"
            package = "demo"
            remove_cmd = []
        "#;
        let err = AppFile::parse(empty, "apps.d/pkg.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("must contain a nonempty executable"), "{err}");

        let none = r#"
            id = "pkg"
            provider = "command"
            check_cmd = ["true"]
            [install]
            type = "none"
            uninstall_cmd = ["true"]
        "#;
        let err = AppFile::parse(none, "apps.d/pkg.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("uninstall_cmd is only allowed"), "{err}");
    }

    #[test]
    fn load_apps_enforces_filename_id_match() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("mismatch.toml");
        std::fs::write(&p, GH_OK).unwrap();
        let err = load_apps(dir.path()).unwrap_err().to_string();
        assert!(err.contains("must equal filename stem 'mismatch'"), "{err}");
    }

    #[test]
    fn load_apps_sorted_and_missing_dir_ok() {
        assert!(
            load_apps(Path::new("/nonexistent/apps.d"))
                .unwrap()
                .is_empty()
        );
        let dir = tempfile::tempdir().unwrap();
        for name in ["bbb.toml", "aaa.toml"] {
            std::fs::write(dir.path().join(name), GH_OK.replace("freecad", &name[..3])).unwrap();
        }
        let apps = load_apps(dir.path()).unwrap();
        let ids: Vec<_> = apps.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["aaa", "bbb"]);
    }

    #[test]
    fn global_config_defaults_and_reject() {
        let g = GlobalConfig::load(Path::new("/nonexistent/config.toml")).unwrap();
        assert_eq!(g.max_parallel_checks, 4);
        assert_eq!(g.download_timeout_secs, 600);
        assert_eq!(g.max_download_mb, 2048);
        assert_eq!(g.self_update.repo_url, DEFAULT_SELF_UPDATE_REPO);
        assert_eq!(g.self_update.git_ref, "HEAD");
        assert_eq!(g.self_update.source, SelfUpdateSource::Auto);
        assert_eq!(g.self_update.api_base, DEFAULT_SELF_UPDATE_API);
        assert_eq!(g.self_update.asset, DEFAULT_SELF_UPDATE_ASSET);
        assert_eq!(g.self_update.timeout_secs, 3600);

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        std::fs::write(
            &p,
            "[self_update]\nsource = 'binary'\nrepo_url = 'https://example.com/fork.git'\nref = 'v1.2.3'\napi_base = 'https://ghe.example.com/api/v3'\ngithub_repo = 'owner/fork'\nasset = 'updatium-{os}-{arch}.tar.gz'\ninclude_prereleases = true\nallow_insecure_http = true\ntimeout_secs = 120\n",
        )
        .unwrap();
        let g = GlobalConfig::load(&p).unwrap();
        assert_eq!(g.self_update.source, SelfUpdateSource::Binary);
        assert_eq!(g.self_update.repo_url, "https://example.com/fork.git");
        assert_eq!(g.self_update.git_ref, "v1.2.3");
        assert_eq!(g.self_update.api_base, "https://ghe.example.com/api/v3");
        assert_eq!(g.self_update.github_repo.as_deref(), Some("owner/fork"));
        assert_eq!(g.self_update.asset, "updatium-{os}-{arch}.tar.gz");
        assert!(g.self_update.include_prereleases);
        assert!(g.self_update.allow_insecure_http);
        assert_eq!(g.self_update.timeout_secs, 120);

        std::fs::write(&p, "max_paralel_checks = 4\n").unwrap();
        let err = GlobalConfig::load(&p).unwrap_err();
        assert!(format!("{err:#}").contains("max_paralel_checks"), "{err:#}");

        std::fs::write(&p, "[self_update]\ntimeout_secs = 0\n").unwrap();
        let err = GlobalConfig::load(&p).unwrap_err();
        assert!(format!("{err:#}").contains("timeout_secs"), "{err:#}");

        for (setting, needle) in [
            ("api_base = 'http://127.0.0.1:9'", "plain http"),
            ("api_base = 'ftp://example.com'", "http or https"),
            ("asset = 'nested/updatium.tar.gz'", "asset"),
            ("github_repo = 'owner/repo/extra'", "github_repo"),
        ] {
            std::fs::write(&p, format!("[self_update]\n{setting}\n")).unwrap();
            let err = GlobalConfig::load(&p).unwrap_err();
            assert!(
                format!("{err:#}").contains(needle),
                "setting {setting:?} produced {err:#}"
            );
        }
    }

    #[test]
    fn home_paths_xdg_and_override() {
        // Override wins over env.
        let hp = HomePaths::resolve(Some(Path::new("/tmp/h1"))).unwrap();
        assert_eq!(
            hp.config_file(),
            PathBuf::from("/tmp/h1/config/config.toml")
        );
        assert_eq!(hp.db_path(), PathBuf::from("/tmp/h1/state/state.db"));
        assert_eq!(hp.downloads(), PathBuf::from("/tmp/h1/cache/downloads"));
        assert_eq!(hp.desktop_dir, PathBuf::from("/tmp/h1/state/applications"));
    }

    #[test]
    fn tilde_expansion() {
        let h = dirs::home_dir().unwrap();
        assert_eq!(expand_tilde("~/Applications"), h.join("Applications"));
        assert_eq!(expand_tilde("~"), h);
        assert_eq!(expand_tilde("/plain/path"), PathBuf::from("/plain/path"));
    }

    #[test]
    fn external_install_type_parses() {
        let t = r#"
            id = "tool"
            provider = "html-links"
            url = "https://example.com/"
            link_regex = 'href="([^"]+\.AppImage)"'
            version_capture = "1"
            [install]
            type = "external:copytool"
        "#;
        let app = AppFile::parse(t, "apps.d/tool.toml").unwrap();
        assert_eq!(app.install.kind, InstallType::External("copytool".into()));
        assert_eq!(app.install.kind.key(), "external:copytool");
    }

    #[test]
    fn deb_install_type_parses_with_default_and_custom_cmd() {
        let t = r#"
            id = "tool"
            provider = "github-releases"
            repo = "a/b"
            [install]
            type = "deb"
        "#;
        let app = AppFile::parse(t, "apps.d/tool.toml").unwrap();
        assert_eq!(app.install.kind, InstallType::Deb);
        assert_eq!(app.install.kind.key(), "deb");
        assert_eq!(app.install.install_cmd, None);

        let t = t.replace(
            "type = \"deb\"",
            "type = \"deb\"\ninstall_cmd = [\"dpkg\", \"-i\", \"{download}\"]\ntimeout_secs = 120",
        );
        let app = AppFile::parse(&t, "apps.d/tool.toml").unwrap();
        assert_eq!(
            app.install.install_cmd.as_deref(),
            Some(
                &[
                    "dpkg".to_string(),
                    "-i".to_string(),
                    "{download}".to_string()
                ][..]
            )
        );
        assert_eq!(app.install.timeout_secs, Some(120));
    }

    #[test]
    fn install_cmd_passes_through_to_external_plugin() {
        let t = r#"
            id = "tool"
            provider = "github-releases"
            repo = "a/b"
            [install]
            type = "external:copytool"
            install_cmd = ["dpkg", "-i", "{download}"]
        "#;
        let app = AppFile::parse(t, "apps.d/tool.toml").unwrap();
        assert_eq!(app.install.install_cmd, None);
        assert_eq!(
            app.install.extra["install_cmd"],
            serde_json::json!(["dpkg", "-i", "{download}"])
        );
    }

    #[test]
    fn install_cmd_rejected_for_non_deb_builtins() {
        let t = r#"
            id = "tool"
            provider = "github-releases"
            repo = "a/b"
            [install]
            type = "appimage"
            install_cmd = ["true"]
        "#;
        let err = AppFile::parse(t, "apps.d/tool.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("install_cmd"), "{err}");
        assert!(err.contains("type = \"deb\""), "{err}");
    }

    #[test]
    fn install_extra_keys_rejected_for_builtins() {
        let t = r#"
            id = "tool"
            provider = "github-releases"
            repo = "a/b"
            [install]
            type = "appimage"
            dest = "/opt/tool"
        "#;
        let err = AppFile::parse(t, "apps.d/tool.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("dest"), "{err}");
        assert!(err.contains("only allowed"), "{err}");
    }

    #[test]
    fn install_extra_keys_captured_for_external() {
        let t = r#"
            id = "tool"
            provider = "html-links"
            url = "https://example.com/"
            link_regex = 'href="([^"]+\.AppImage)"'
            version_capture = "1"
            [install]
            type = "external:copytool"
            dest = "/opt/tool"
            mode = 493
        "#;
        let app = AppFile::parse(t, "apps.d/tool.toml").unwrap();
        assert_eq!(app.install.kind.key(), "external:copytool");
        assert_eq!(app.install.extra.len(), 2);
        assert_eq!(app.install.extra["dest"].as_str(), Some("/opt/tool"));
        assert_eq!(app.install.extra["mode"].as_i64(), Some(493));
        // extra_table round-trips the same content.
        match app.install.extra_table() {
            serde_json::Value::Object(m) => assert_eq!(m.len(), 2),
            other => panic!("expected table, got {other:?}"),
        }
    }

    #[test]
    fn install_timeout_secs_parses() {
        let t = r#"
            id = "tool"
            provider = "html-links"
            url = "https://example.com/"
            link_regex = 'href="([^"]+\.AppImage)"'
            version_capture = "1"
            [install]
            type = "external:slow"
            timeout_secs = 30
        "#;
        let app = AppFile::parse(t, "apps.d/tool.toml").unwrap();
        assert_eq!(app.install.timeout_secs, Some(30));
    }

    #[test]
    fn empty_external_name_rejected() {
        let t = GH_OK.replace("type = \"appimage\"", "type = \"external:\"");
        let err = AppFile::parse(&t, "apps.d/freecad.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-empty"), "{err}");
    }

    #[test]
    fn yaml_and_json_apps_parse_like_toml() {
        let yaml = r#"
id: freecad
provider: github-releases
repo: FreeCAD/FreeCAD
tag_regex: '^v?\d'
asset_regex: '\.AppImage$'

install:
  type: appimage
"#;
        let app_yaml = AppFile::parse(yaml, "apps.d/freecad.yaml").unwrap();
        assert_eq!(app_yaml.id, "freecad");
        assert_eq!(app_yaml.provider, "github-releases");
        assert_eq!(app_yaml.enabled, true);
        assert_eq!(app_yaml.digest_policy, DigestPolicy::Prefer);
        assert_eq!(app_yaml.install.kind, InstallType::Appimage);

        let json = r#"{
            "id": "freecad",
            "provider": "github-releases",
            "repo": "FreeCAD/FreeCAD",
            "tag_regex": "^v?\\d",
            "asset_regex": "\\.AppImage$",
            "install": { "type": "appimage" }
        }"#;
        let app_json = AppFile::parse(json, "apps.d/freecad.json").unwrap();
        assert_eq!(app_json.id, "freecad");
        assert_eq!(app_json.provider, "github-releases");
        match (&app_json.source_kind, &app_yaml.source_kind) {
            (SourceKind::GithubReleases(a), SourceKind::GithubReleases(b)) => {
                assert_eq!(a.repo, b.repo);
                assert_eq!(a.tag_regex, b.tag_regex);
                assert_eq!(a.asset_regex, b.asset_regex);
            }
            other => panic!("wrong kinds {other:?}"),
        }
    }

    #[test]
    fn unknown_app_extension_rejected() {
        let err = AppFile::parse(GH_OK, "apps.d/freecad.ini").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("unsupported config extension"), "{msg}");
        assert!(msg.contains(".toml"), "{msg}");
    }
    #[test]
    fn global_config_loads_yaml_and_denies_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.yaml");
        std::fs::write(&p, "max_parallel_checks: 7\n").unwrap();
        let g = GlobalConfig::load(&p).unwrap();
        assert_eq!(g.max_parallel_checks, 7);

        std::fs::write(&p, "bogus_key: 1\n").unwrap();
        let err = GlobalConfig::load(&p).unwrap_err();
        assert!(format!("{err:#}").contains("bogus_key"), "{err:#}");
    }

    #[test]
    fn config_file_probes_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let hp = HomePaths {
            config_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
            cache_dir: dir.path().to_path_buf(),
            desktop_dir: dir.path().to_path_buf(),
            local_bin: dir.path().to_path_buf(),
            relocated: true,
        };
        std::fs::write(dir.path().join("config.yaml"), "").unwrap();
        assert_eq!(hp.config_file(), dir.path().join("config.yaml"));
        std::fs::write(dir.path().join("config.toml"), "").unwrap();
        assert_eq!(hp.config_file(), dir.path().join("config.toml"));
    }
}
