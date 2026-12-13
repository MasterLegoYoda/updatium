//! Provider abstraction: pluggable sources of release/version information.

pub mod apt;
pub mod command;
pub mod docker_registry;
pub mod flatpak;
pub mod github_releases;
pub mod html_links;
pub mod source_build;

use crate::config::{AppSource, GlobalConfig, SignaturePolicy};
use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;

#[async_trait]
pub trait Provider: Send + Sync {
    fn id(&self) -> &'static str;
    /// Return all known releases/versions for the app described by `app`.
    async fn check(&self, app: &AppSource, http: &reqwest::Client) -> Result<Vec<Release>>;
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Release {
    pub version: String,
    #[serde(default)]
    pub published_at: Option<DateTime<Utc>>,
    /// Upstream release notes or changelog URL, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<url::Url>,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

/// Where a normalized digest came from, recorded with verification history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestSource {
    ProviderApi,
    Sidecar,
    ExternalPlugin,
}

impl DigestSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderApi => "provider_api",
            Self::Sidecar => "sidecar",
            Self::ExternalPlugin => "external_plugin",
        }
    }
}

/// Where a resolved detached signature came from, recorded with
/// verification history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureSource {
    GithubSibling,
    HtmlSuffix,
    ExternalPlugin,
}

impl SignatureSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubSibling => "github_sibling",
            Self::HtmlSuffix => "html_suffix",
            Self::ExternalPlugin => "external_plugin",
        }
    }
}

/// How a selected asset's detached signature resolved at discovery time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureResolution {
    /// No candidate: no GitHub sibling, no plugin `signature_url`, or no
    /// HTML suffix configured.
    Missing,
    /// Exactly one candidate URL.
    Resolved {
        url: url::Url,
        source: SignatureSource,
    },
    /// More than one candidate matched; never try candidates until one works.
    Ambiguous {
        names: Vec<String>,
        source: SignatureSource,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Asset {
    pub name: String,
    pub url: url::Url,
    #[serde(default)]
    pub size: Option<u64>,
    /// `"<algorithm>:<lowercase hex>"` for sha256 or sha512 when known.
    #[serde(default)]
    pub digest: Option<String>,
    /// Provider metadata that supplied `digest`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_source: Option<DigestSource>,
    /// The single resolved detached-signature URL for this asset (a unique
    /// GitHub sibling or a plugin-supplied `signature_url`), when known.
    /// Withheld when `signature_ambiguous` is non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_url: Option<url::Url>,
    /// Where `signature_url` came from, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_source: Option<SignatureSource>,
    /// Names of multiple matching GitHub signature siblings, when discovery
    /// was ambiguous for this asset. Fetching must fail closed, never
    /// try-each-until-valid.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_ambiguous: Vec<String>,
}

impl Asset {
    /// Lowercase hex part of a normalized digest, regardless of algorithm.
    pub fn digest_hex(&self) -> Option<&str> {
        self.digest
            .as_deref()
            .and_then(|digest| digest.split_once(':'))
            .map(|(_, hex)| hex)
    }

    /// The detached-signature resolution recorded by the provider, if any.
    pub fn signature_resolution(&self) -> SignatureResolution {
        if !self.signature_ambiguous.is_empty() {
            match self.signature_source {
                Some(source) => SignatureResolution::Ambiguous {
                    names: self.signature_ambiguous.clone(),
                    source,
                },
                None => SignatureResolution::Missing,
            }
        } else {
            match (&self.signature_url, &self.signature_source) {
                (Some(url), Some(source)) => SignatureResolution::Resolved {
                    url: url.clone(),
                    source: *source,
                },
                _ => SignatureResolution::Missing,
            }
        }
    }
}

/// All registry keys a config may reference.
pub const BUILTIN_PROVIDERS: &[&str] = &[
    "github-releases",
    "html-links",
    "command",
    "source-build",
    "docker-registry",
    "apt",
    "flatpak",
];

/// Build the provider registry: builtins plus discovered external plugins
/// (`updatium-provider-*` on PATH and executables under `<config>/providers.d/`,
/// registered as `external:<basename>`).
pub fn registry(global: &GlobalConfig) -> HashMap<String, Arc<dyn Provider>> {
    let mut map: HashMap<String, Arc<dyn Provider>> = HashMap::new();
    map.insert(
        "github-releases".into(),
        Arc::new(github_releases::GithubReleases::new(
            global.github.token_cmd.clone(),
        )),
    );
    map.insert("html-links".into(), Arc::new(html_links::HtmlLinks));
    map.insert("command".into(), Arc::new(command::Command));
    map.insert("source-build".into(), Arc::new(source_build::SourceBuild));
    map.insert(
        "docker-registry".into(),
        Arc::new(docker_registry::DockerRegistry),
    );
    map.insert("apt".into(), Arc::new(apt::Apt));
    map.insert("flatpak".into(), Arc::new(flatpak::Flatpak));

    for ext in discover_external(global) {
        map.insert(format!("external:{}", ext.basename), Arc::new(ext));
    }
    map
}

/// Resolve a provider id against the registry, listing valid ids on miss.
pub fn lookup(reg: &HashMap<String, Arc<dyn Provider>>, id: &str) -> Result<Arc<dyn Provider>> {
    find(reg, id)
}

/// Same as [`lookup`] for the engine's ordered map.
pub fn lookup_btree(
    reg: &std::collections::BTreeMap<String, Arc<dyn Provider>>,
    id: &str,
) -> Result<Arc<dyn Provider>> {
    find(reg, id)
}

trait ProviderMap {
    fn get_p(&self, id: &str) -> Option<&Arc<dyn Provider>>;
    fn sorted_ids(&self) -> Vec<String>;
}

impl ProviderMap for HashMap<String, Arc<dyn Provider>> {
    fn get_p(&self, id: &str) -> Option<&Arc<dyn Provider>> {
        self.get(id)
    }
    fn sorted_ids(&self) -> Vec<String> {
        let mut v: Vec<_> = self.keys().cloned().collect();
        v.sort();
        v
    }
}

impl ProviderMap for std::collections::BTreeMap<String, Arc<dyn Provider>> {
    fn get_p(&self, id: &str) -> Option<&Arc<dyn Provider>> {
        self.get(id)
    }
    fn sorted_ids(&self) -> Vec<String> {
        self.keys().cloned().collect()
    }
}

fn find<M: ProviderMap>(reg: &M, id: &str) -> Result<Arc<dyn Provider>> {
    reg.get_p(id).map(Arc::clone).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown provider '{id}' (valid: {})",
            reg.sorted_ids().join(", ")
        )
    })
}

// ---------------------------------------------------------------------------
// External plugin discovery (protocol implemented in step 8)
// ---------------------------------------------------------------------------

pub struct ExternalProvider {
    pub basename: String,
    pub path: std::path::PathBuf,
}

/// Wire format of a plugin's `check` response.
#[derive(serde::Deserialize)]
struct PluginCheckOut {
    #[serde(default)]
    releases: Vec<Release>,
}

#[derive(serde::Deserialize)]
struct PluginDescribe {
    protocol: i64,
    id: String,
    /// v2 plugins declare the verbs they implement ("check"). Absent in v1;
    /// install-capable plugins are a separate executable class.
    #[serde(default)]
    #[allow(dead_code)]
    verbs: Vec<String>,
}

impl ExternalProvider {
    /// Run one plugin invocation and return its stdout (Err on nonzero exit or timeout).
    async fn invoke(
        &self,
        subcommand: &str,
        stdin_json: Option<&str>,
        proxy: Option<&str>,
    ) -> Result<String> {
        let argv = vec![
            self.path.to_string_lossy().into_owned(),
            subcommand.to_string(),
        ];
        let out = crate::exec::run_with_stdin_proxy(
            &argv,
            None,
            std::time::Duration::from_secs(60),
            true,
            stdin_json.map(|s| s.as_bytes()),
            &[],
            proxy,
        )
        .await?;
        anyhow::ensure!(
            out.status,
            "external provider '{}' {} failed:\n{}",
            self.basename,
            subcommand,
            out.stderr_tail
        );
        Ok(out.stdout_tail)
    }

    async fn describe(&self, proxy: Option<&str>) -> Result<()> {
        let stdout = self.invoke("describe", None, proxy).await?;
        let d: PluginDescribe = serde_json::from_str(stdout.trim())
            .with_context(|| format!("external provider {}: bad describe JSON", self.basename))?;
        if d.protocol != 1 && d.protocol != 2 {
            bail!(
                "external provider '{}': unsupported protocol {} (this build speaks v2; v1 \
                 check-only accepted)",
                self.basename,
                d.protocol
            );
        }
        if d.id != self.basename {
            bail!(
                "external provider '{}': describe id {:?} does not match filename",
                self.basename,
                d.id
            );
        }
        Ok(())
    }
}

#[async_trait]
impl Provider for ExternalProvider {
    fn id(&self) -> &'static str {
        "external"
    }

    async fn check(&self, app: &AppSource, _http: &reqwest::Client) -> Result<Vec<Release>> {
        self.describe_cached(app).await
    }
}

impl ExternalProvider {
    async fn describe_cached(&self, app: &AppSource) -> Result<Vec<Release>> {
        // Validate the handshake once per instance per call site; cheap enough
        // to simply re-run for clarity in an MVP.
        self.describe(app.proxy.as_deref()).await?;

        let raw = match &app.kind {
            crate::config::SourceKind::External { raw, .. } => raw,
            _ => bail!("provider mismatch: external got another app kind"),
        };
        let stdout = self
            .invoke("check", Some(&raw.to_string()), app.proxy.as_deref())
            .await?;
        let mut parsed: PluginCheckOut = serde_json::from_str(stdout.trim())
            .with_context(|| format!("external provider {}: bad check JSON", self.basename))?;
        for release in &mut parsed.releases {
            for asset in &mut release.assets {
                if let Some(raw) = asset.digest.take() {
                    let digest = crate::hash::Digest::parse(&raw).with_context(|| {
                        format!(
                            "external provider '{}' asset {:?} has an invalid digest",
                            self.basename, asset.name
                        )
                    })?;
                    asset.digest = Some(digest.to_string());
                    asset.digest_source = Some(DigestSource::ExternalPlugin);
                } else {
                    asset.digest_source = None;
                }
                tag_external_signature(asset);
            }
            if app.signature_policy != SignaturePolicy::Off {
                let names: Vec<String> = release
                    .assets
                    .iter()
                    .map(|asset| asset.name.clone())
                    .collect();
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                let pin = app.signature_suffix.as_deref();
                release
                    .assets
                    .retain(|asset| !is_signature_sidecar_of_any(&asset.name, &refs, pin));
            }
        }
        Ok(parsed.releases)
    }
}

/// Find external plugin executables: PATH entries named `updatium-provider-*`
/// plus regular executable files directly inside `<config>/providers.d/`.
pub fn discover_external(global: &GlobalConfig) -> Vec<ExternalProvider> {
    let mut found: HashMap<String, PathBufOrdered> = HashMap::new();
    struct PathBufOrdered(std::path::PathBuf);

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if let Some(base) = name.strip_prefix("updatium-provider-") {
                        if is_executable_file(&e.path()) {
                            found
                                .entry(base.to_string())
                                .or_insert(PathBufOrdered(e.path()));
                        }
                    }
                }
            }
        }
    }

    let pdir = global.home.providers_d();
    if let Ok(entries) = std::fs::read_dir(&pdir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if is_executable_file(&e.path()) {
                // providers.d entries register under their exact file name.
                found.insert(name, PathBufOrdered(e.path()));
            }
        }
    }

    let mut out: Vec<ExternalProvider> = found
        .into_iter()
        .map(|(basename, PathBufOrdered(path))| ExternalProvider { basename, path })
        .collect();
    out.sort_by(|a, b| a.basename.cmp(&b.basename));
    out
}

/// One row of [`describe_registry`].
pub struct PluginInfo {
    pub key: String,
    /// `"builtin"` or `"external"`.
    pub kind: &'static str,
    /// Executable path for externals; None for builtins.
    pub path: Option<std::path::PathBuf>,
}

/// Registry contents for `updatium plugins`: builtins first, externals after.
pub fn describe_registry(global: &GlobalConfig) -> Vec<PluginInfo> {
    let mut out: Vec<PluginInfo> = BUILTIN_PROVIDERS
        .iter()
        .map(|k| PluginInfo {
            key: (*k).to_string(),
            kind: "builtin",
            path: None,
        })
        .collect();
    let mut ext: Vec<_> = discover_external(global)
        .into_iter()
        .map(|e| PluginInfo {
            key: format!("external:{}", e.basename),
            kind: "external",
            path: Some(e.path),
        })
        .collect();
    ext.sort_by(|a, b| a.key.cmp(&b.key));
    out.extend(ext);
    out
}

pub(crate) fn is_executable_file(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(p) {
        Ok(m) => m.is_file() && (m.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Shared helpers used by multiple providers
// ---------------------------------------------------------------------------

/// Checksum sibling filenames to probe for a release asset, most specific
/// first. Callers match these case-insensitively against their asset list.
pub fn checksum_sibling_names(asset_name: &str) -> Vec<String> {
    let mut names = vec![
        format!("{asset_name}.sha256"),
        format!("{asset_name}.sha512"),
        format!("{asset_name}.sha256sum"),
        format!("{asset_name}.sha512sum"),
    ];
    for generic in [
        "SHA256SUMS",
        "SHA256SUMS.txt",
        "SHA512SUMS",
        "SHA512SUMS.txt",
        "checksums",
        "checksums.txt",
        "checksums.sha256",
        "checksums.sha512",
    ] {
        names.push(generic.to_string());
    }
    names
}

/// Detached-signature suffixes matched when no `signature_suffix` pin is
/// configured. SBOM suffixes are deliberately not signatures.
pub const DEFAULT_SIGNATURE_SUFFIXES: &[&str] = &[".minisig", ".asc", ".sig", ".sigstore"];

/// Signature sibling filenames for a release asset: only the configured pin
/// when one is set, otherwise every default suffix. Callers match these
/// case-insensitively against their asset list.
pub fn signature_sibling_names(asset_name: &str, pin: Option<&str>) -> Vec<String> {
    match pin {
        Some(pin) => vec![format!("{asset_name}{pin}")],
        None => DEFAULT_SIGNATURE_SUFFIXES
            .iter()
            .map(|suffix| format!("{asset_name}{suffix}"))
            .collect(),
    }
}

/// True when `name` is the detached-signature sibling of any name in
/// `others` (exact `<other><suffix>` match, case-insensitive). A sibling
/// name is strictly longer than the asset it signs, so an asset can never
/// be its own sidecar by this check.
pub fn is_signature_sidecar_of_any(name: &str, others: &[&str], pin: Option<&str>) -> bool {
    others.iter().any(|other| {
        signature_sibling_names(other, pin)
            .iter()
            .any(|sibling| sibling.eq_ignore_ascii_case(name))
    })
}

/// Tag a plugin-supplied `signature_url` with its source, mirroring digest
/// normalization for external providers.
fn tag_external_signature(asset: &mut Asset) {
    if asset.signature_url.is_some() {
        asset.signature_source = Some(SignatureSource::ExternalPlugin);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_sibling_candidates_are_ordered_and_cover_common_names() {
        let names = checksum_sibling_names("app-1.0.0.AppImage");
        assert_eq!(names[0], "app-1.0.0.AppImage.sha256");
        assert!(
            names
                .iter()
                .any(|name| name == "app-1.0.0.AppImage.sha512sum")
        );
        assert!(names.iter().any(|name| name == "SHA256SUMS.txt"));
        assert!(names.iter().any(|name| name == "checksums.txt"));
    }

    #[test]
    fn asset_digest_hex_ignores_the_algorithm_tag() {
        let asset = |digest: &str| Asset {
            name: "app".into(),
            url: url::Url::parse("https://example.invalid/app").unwrap(),
            size: None,
            digest: Some(digest.into()),
            digest_source: None,
            signature_url: None,
            signature_source: None,
            signature_ambiguous: Vec::new(),
        };
        let hex = "a".repeat(64);
        assert_eq!(
            asset(&format!("sha256:{hex}")).digest_hex(),
            Some(hex.as_str())
        );
        assert_eq!(asset("malformed").digest_hex(), None);
        assert_eq!(asset("unused").digest_hex(), None);
    }

    #[test]
    fn signature_sibling_names_honor_pin_and_defaults() {
        assert_eq!(
            signature_sibling_names("app.AppImage", None),
            vec![
                "app.AppImage.minisig",
                "app.AppImage.asc",
                "app.AppImage.sig",
                "app.AppImage.sigstore",
            ]
        );
        assert_eq!(
            signature_sibling_names("app.AppImage", Some(".asc")),
            vec!["app.AppImage.asc"]
        );
    }

    #[test]
    fn signature_sidecar_detection_is_exact_and_case_insensitive() {
        let others = ["app.AppImage", "other.bin"];
        assert!(is_signature_sidecar_of_any(
            "app.AppImage.MINISIG",
            &others,
            None
        ));
        assert!(!is_signature_sidecar_of_any("app.AppImage", &others, None));
        assert!(!is_signature_sidecar_of_any(
            "other.bin.minisig",
            &others,
            Some(".asc")
        ));
        // An asset is never its own sidecar.
        assert!(!is_signature_sidecar_of_any(
            "app.AppImage.minisig",
            &["app.AppImage.minisig"],
            None
        ));
    }

    #[test]
    fn external_signature_url_resolves_after_tagging_and_legacy_stays_missing() {
        let mut asset: Asset = serde_json::from_str(
            r#"{"name":"app","url":"https://example.com/app","signature_url":"https://example.com/app.sig"}"#,
        )
        .unwrap();
        assert_eq!(asset.signature_resolution(), SignatureResolution::Missing);
        tag_external_signature(&mut asset);
        assert_eq!(
            asset.signature_resolution(),
            SignatureResolution::Resolved {
                url: url::Url::parse("https://example.com/app.sig").unwrap(),
                source: SignatureSource::ExternalPlugin,
            }
        );

        let legacy: Asset =
            serde_json::from_str(r#"{"name":"app","url":"https://example.com/app"}"#).unwrap();
        assert_eq!(legacy.signature_resolution(), SignatureResolution::Missing);
    }

    #[test]
    fn ambiguous_github_resolution_names_all_candidates() {
        let asset: Asset = serde_json::from_str(
            r#"{"name":"app","url":"https://example.com/app","signature_source":"github_sibling","signature_ambiguous":["app.minisig","app.asc"]}"#,
        )
        .unwrap();
        assert_eq!(
            asset.signature_resolution(),
            SignatureResolution::Ambiguous {
                names: vec!["app.minisig".into(), "app.asc".into()],
                source: SignatureSource::GithubSibling,
            }
        );
    }
}
