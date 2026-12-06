//! Interactive GitHub release onboarding. No artifacts are downloaded or installed.

use crate::asset_selector::{
    AssetKind, AssetRule, Classification, Suitability, appimage_suitability, candidates, classify,
    generate_selector,
};
use crate::config::{AppFile, ConfigFormat, GlobalConfig, HomePaths, InstallType, SourceKind};
use crate::provider::{Provider, github_releases::GithubReleases};
use anyhow::{Context, Result, bail, ensure};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

fn prompt(message: &str) -> Result<String> {
    print!("{message}");
    io::stdout().flush()?;
    let mut line = String::new();
    ensure!(
        io::stdin().read_line(&mut line)? != 0,
        "input ended; no configuration was written"
    );
    Ok(line.trim().to_owned())
}

fn repository(input: &str) -> Result<String> {
    let url = url::Url::parse(input).context("expected a GitHub repository URL")?;
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("github.com")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "expected an HTTPS github.com repository URL without credentials, query, or fragment"
    );
    let parts: Vec<_> = url.path().trim_matches('/').split('/').collect();
    ensure!(
        parts.len() == 2
            && parts.iter().all(|s| !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
        "expected https://github.com/owner/repository"
    );
    let name = parts[1].strip_suffix(".git").unwrap_or(parts[1]);
    ensure!(
        !name.is_empty() && name != "." && name != ".." && parts[0] != "." && parts[0] != "..",
        "invalid repository URL"
    );
    Ok(format!("{}/{}", parts[0], name))
}

fn existing_app_path(dir: &Path, id: &str) -> Option<PathBuf> {
    ["toml", "yaml", "yml", "json"]
        .into_iter()
        .map(|ext| dir.join(format!("{id}.{ext}")))
        .find(|path| path.exists())
}

/// Swap only the selection rule in an existing app table, leaving every other
/// setting untouched.
fn replace_rule_value(value: &mut serde_json::Value, selector: &str) -> Result<()> {
    let table = value
        .as_object_mut()
        .context("existing configuration is not a table")?;
    table.remove("asset_regex");
    table.insert(
        "asset_selector".into(),
        serde_json::Value::String(selector.to_owned()),
    );
    Ok(())
}

fn write_replacement(path: &Path, body: &str) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    let permissions = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions();
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temporary file in {}", parent.display()))?;
    temp.as_file_mut().write_all(body.as_bytes())?;
    temp.as_file().set_permissions(permissions)?;
    temp.persist(path)
        .map_err(|error| anyhow::anyhow!("replacing {}: {}", path.display(), error.error))?;
    Ok(())
}

/// Existing exact-filename pin selected for replacement.
struct Replacement {
    path: PathBuf,
    format: ConfigFormat,
    value: serde_json::Value,
    literal: String,
}

fn print_rule(selector: &str, classification: &Classification) {
    println!("\nSelection rule: {selector}");
    if selector.contains("{version}") {
        println!(
            "  {{version}} matches only this app's release version, with or without a leading 'v' and with '.', '-' or '_' separators."
        );
    } else {
        println!(
            "  The release version does not appear as a distinct token in this filename; the rule pins the stable name as-is."
        );
    }
    if selector.contains("{os:") {
        println!(
            "  Platform placeholders accept only aliases of that platform; Linux, Windows and macOS builds do not match each other."
        );
    }
    if selector.contains("{arch:") {
        println!(
            "  Architecture placeholders accept only aliases of that architecture (for example x86_64/amd64/x64); other architectures do not match."
        );
    }
    if selector.contains("{abi:") {
        println!("  ABI placeholders keep gnu and musl builds distinct.");
    }
    println!(
        "  Application name, flavors (CPU/GPU, CUDA, AVX, debug/release, portable/installer) and extension stay literal."
    );
    if classification.version_spans.is_empty() {
        println!(
            "  Warning: a later upstream filename change that adds a version token will stop selection instead of guessing."
        );
    }
}

/// Configure an AppImage from a GitHub repository. The generated
/// `asset_selector` survives version-only filename changes. With
/// `replace_asset_rule`, only an existing exact-filename pin is upgraded;
/// general hand-authored filters are refused.
pub(crate) async fn github(
    home: Option<&Path>,
    id: &str,
    url: &str,
    replace_asset_rule: bool,
) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "app id must be [a-zA-Z0-9_-]"
    );
    let recipe = url
        .strip_prefix("recipe:")
        .map(|name| crate::recipes::find(name).with_context(|| format!("unknown recipe {name:?}")))
        .transpose()?;
    if recipe.is_some() {
        ensure!(
            std::env::consts::OS == "linux",
            "recipes support Linux only"
        );
        ensure!(
            !replace_asset_rule,
            "--replace-asset-rule upgrades generic AppImage pins only; recipes keep their maintained filters"
        );
    }
    let repo = match recipe {
        Some(r) => r.repo.to_owned(),
        None => repository(url)?,
    };
    let paths = HomePaths::resolve(home)?;
    let dir = paths.apps_d();

    let replacement = if replace_asset_rule {
        let path = existing_app_path(&dir, id).with_context(|| {
            format!(
                "no existing configuration for {id}; run onboarding without --replace-asset-rule"
            )
        })?;
        ensure!(
            !std::fs::symlink_metadata(&path)
                .with_context(|| format!("inspecting {}", path.display()))?
                .file_type()
                .is_symlink(),
            "{} is a symlink; refusing to replace it automatically",
            path.display()
        );
        let format = ConfigFormat::from_path(&path)?;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let value = format
            .parse(&text)
            .with_context(|| format!("parsing {}", path.display()))?;
        let existing = AppFile::parse_value(value.clone(), &path.display().to_string())?;
        let SourceKind::GithubReleases(cfg) = &existing.source_kind else {
            bail!(
                "{}: --replace-asset-rule only applies to provider = \"github-releases\"",
                path.display()
            );
        };
        ensure!(
            cfg.repo == repo,
            "{} targets '{}', not '{repo}'; edit the repository manually instead",
            path.display(),
            cfg.repo
        );
        ensure!(
            existing.install.kind == InstallType::Appimage,
            "{} does not use install.type = \"appimage\"; edit its selection manually",
            path.display()
        );
        ensure!(
            existing.asset_selector.is_none(),
            "{} already uses asset_selector; nothing to replace",
            path.display()
        );
        let pin = cfg.asset_regex.as_deref().with_context(|| {
            format!(
                "{} has no asset_regex exact pin to replace; add asset_selector manually",
                path.display()
            )
        })?;
        let literal = crate::asset_selector::exact_pin_literal(pin).with_context(|| {
            format!(
                "{} uses hand-authored asset_regex {pin:?}, which is not an exact-filename pin; refusing to rewrite it",
                path.display()
            )
        })?;
        ensure!(
            literal.to_ascii_lowercase().ends_with(".appimage"),
            "{} pins {literal:?}, which is not an AppImage; refusing to rewrite it",
            path.display()
        );
        Some(Replacement {
            path,
            format,
            value,
            literal,
        })
    } else {
        ensure!(
            std::env::consts::OS == "linux",
            "generic AppImage onboarding supports Linux only"
        );
        for ext in ["toml", "yaml", "yml", "json"] {
            ensure!(
                !dir.join(format!("{id}.{ext}")).exists(),
                "configuration already exists for {id}"
            );
        }
        None
    };

    let global = GlobalConfig::load(&paths.config_file())?;
    let mut config = if let Some(recipe) = recipe {
        let target = recipe
            .target(std::env::consts::ARCH)
            .context("recipe does not support this architecture")?;
        serde_json::json!({"id": id, "provider": "github-releases", "repo": repo, "tag_regex": r"^v?[0-9]+\.[0-9]+\.[0-9]+$", "asset_regex": target.asset_regex, "install": {"type":"archive", "bin_glob":[recipe.executable], "link_bins":[recipe.executable]}})
    } else if let Some(replacement) = &replacement {
        replacement.value.clone()
    } else {
        serde_json::json!({"id": id, "provider": "github-releases", "repo": repo, "install": {"type": "appimage"}})
    };
    let mut preview = config.clone();
    // Discovery must see every asset: the existing rule (including a legacy
    // exact pin) is replaced and the recipe filter is applied manually below.
    preview.as_object_mut().unwrap().remove("asset_selector");
    preview.as_object_mut().unwrap().remove("asset_regex");
    let discovery_app = AppFile::parse_value(preview, "onboarding.toml")?;
    let http = crate::net::build_client_with_proxy(
        discovery_app.proxy.as_deref().or(global.proxy.as_deref()),
    )?;
    let mut source = discovery_app.app_source();
    source.proxy = discovery_app.proxy.clone().or_else(|| global.proxy.clone());
    let provider = GithubReleases::new(global.github.token_cmd.clone());
    let mut releases = provider
        .check(&source, &http)
        .await
        .context("discovering releases")?;
    releases.sort_by(|a, b| crate::version::cmp_version(&b.version, &a.version));
    ensure!(!releases.is_empty(), "no stable releases found");
    println!("Stable releases (newest first):");
    for release in releases.iter().take(5) {
        println!("  {}", release.version);
        for asset in &release.assets {
            println!(
                "    {} ({})",
                asset.name,
                asset
                    .size
                    .map(|s| format!("{s} bytes"))
                    .unwrap_or_else(|| "size unknown".into())
            );
        }
    }
    let latest = &releases[0];
    ensure!(
        !latest.assets.is_empty(),
        "latest release {} has no assets",
        latest.version
    );
    println!(
        "\nSelect an artifact from latest release {}:",
        latest.version
    );
    let host_arch = crate::asset_selector::Arch::from_host();
    let recipe_filter = recipe
        .map(|recipe| -> Result<regex::Regex> {
            let target = recipe
                .target(std::env::consts::ARCH)
                .context("recipe does not support this architecture")?;
            Ok(regex::Regex::new(target.asset_regex)?)
        })
        .transpose()?;
    for (i, asset) in latest.assets.iter().enumerate() {
        let classification = classify(&asset.name, &latest.version);
        if let Some(filter) = &recipe_filter {
            println!(
                "  {}. {}{} — {}",
                i + 1,
                asset.name,
                if filter.is_match(&asset.name) {
                    " (matches this recipe's target)"
                } else {
                    ""
                },
                classification.summary()
            );
        } else {
            let suitability = appimage_suitability(&classification, host_arch);
            let marker = match &suitability {
                Suitability::Suggested => " (suggested)",
                Suitability::Uncertain(_) => " (verify)",
                Suitability::Incompatible(_) | Suitability::Excluded(_) => "",
            };
            println!(
                "  {}. {}{} — {}",
                i + 1,
                asset.name,
                marker,
                classification.summary()
            );
            if let Some(reason) = suitability.reason() {
                println!("       {reason}");
            }
        }
    }
    let choice: usize = prompt("Artifact number: ")?
        .parse()
        .context("enter an artifact number")?;
    let asset = latest
        .assets
        .get(
            choice
                .checked_sub(1)
                .context("artifact number starts at 1")?,
        )
        .context("invalid artifact number")?;
    ensure!(
        asset.url.scheme() == "https"
            || (discovery_app.allow_insecure_http && asset.url.scheme() == "http"),
        "artifact URL must use HTTPS unless allow_insecure_http is set"
    );
    ensure!(
        std::path::Path::new(&asset.name)
            .file_name()
            .and_then(|s| s.to_str())
            == Some(asset.name.as_str())
            && !asset.name.contains('\0'),
        "artifact name is not a safe filename"
    );

    let selector = if let Some(filter) = &recipe_filter {
        let matches: Vec<_> = latest
            .assets
            .iter()
            .filter(|a| filter.is_match(&a.name))
            .collect();
        ensure!(
            matches.len() == 1 && matches[0].name == asset.name,
            "selected artifact must be the recipe's unique matching asset"
        );
        None
    } else {
        let classification = classify(&asset.name, &latest.version);
        match appimage_suitability(&classification, host_arch) {
            Suitability::Suggested => {}
            Suitability::Uncertain(notes) => {
                println!("Warning: the selected artifact is not an unqualified host match:");
                for note in &notes {
                    println!("  - {note}");
                }
            }
            Suitability::Incompatible(notes) => bail!(
                "selected artifact is not compatible with this Linux/{} host: {}. \
                 Choose another artifact or configure an asset_regex manually.",
                host_arch.map_or("unknown", |arch| arch.canonical()),
                notes.join("; ")
            ),
            Suitability::Excluded(reason) => {
                bail!("selected artifact cannot be installed as an AppImage: {reason}")
            }
        }
        ensure!(
            classification.kind == AssetKind::AppImage,
            "only AppImage installation is supported without a recipe"
        );
        let selector = generate_selector(&asset.name, &latest.version)
            .context("deriving a reusable artifact selector")?;
        let rule = AssetRule::selector(&selector)?;
        let matched = candidates(Some(&rule), &latest.assets, &latest.version);
        ensure!(
            matched.len() == 1 && matched[0].name == asset.name,
            "generated selector {selector:?} does not uniquely select the confirmed artifact; \
             choose another artifact or configure asset_regex manually"
        );
        print_rule(&selector, &classification);
        Some(selector)
    };

    if let Some(replacement) = replacement {
        let selector = selector
            .as_deref()
            .expect("replacement is never used with a recipe");
        println!(
            "\nExisting exact filename pin: {}\nNew reusable selector:      {selector}",
            replacement.literal
        );
        ensure!(
            prompt(
                "Replace this rule? The file will be rewritten in its current format; \
                 comments and key order may change. Other settings are preserved. [y/N] "
            )?
            .eq_ignore_ascii_case("y"),
            "cancelled; no configuration was written"
        );
        let mut value = replacement.value;
        replace_rule_value(&mut value, selector)?;
        let app = AppFile::parse_value(value.clone(), &replacement.path.display().to_string())?;
        let validation =
            crate::onboarding_validation::validate(&app, &paths, &provider, &http).await?;
        ensure!(
            validation.selected_release.version == latest.version
                && validation.matching_assets.len() == 1
                && validation.selected_asset.as_ref().map(|a| &a.name) == Some(&asset.name),
            "release or artifact selection changed during validation; restart onboarding"
        );
        for warning in &validation.warnings {
            println!("Warning: {warning}");
        }
        ensure!(
            prompt("Write configuration? No installation will run. [y/N] ")?
                .eq_ignore_ascii_case("y"),
            "cancelled; no configuration was written"
        );
        let body = replacement.format.serialize(&value)?;
        write_replacement(&replacement.path, &body)?;
        println!(
            "Updated {}. Replaced the exact filename pin with a reusable selector. \
             No build, apply, download, or installation was executed.",
            replacement.path.display()
        );
        return Ok(());
    }

    if let Some(selector) = &selector {
        config["asset_selector"] = serde_json::Value::String(selector.clone());
    }
    let destination = if let Some(recipe) = recipe {
        paths.install_current(id).join(recipe.executable)
    } else {
        paths.default_appimage_target().join(&asset.name)
    };
    println!(
        "Selected: {}\nURL: {}\nDestination: {}",
        asset.name,
        asset.url,
        destination.display()
    );
    let probe =
        prompt("Existing executable path to adopt (blank for none; runs PATH --version): ")?;
    if !probe.is_empty() {
        let argv = vec![probe, "--version".to_string()];
        println!("Running installed-version probe: {:?}", argv);
        let output = crate::exec::run_probe(&argv)
            .await
            .context("installed-version probe failed; no configuration was written")?;
        let version = output
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .context("probe returned no version")?;
        println!(
            "Observed version: {version:?}; latest release: {:?}",
            latest.version
        );
        ensure!(
            crate::version::same_version_class(version, &latest.version),
            "probe output is incompatible with the release version format; configure a suitable probe manually"
        );
        ensure!(
            prompt("Use this exact probe output as the installed version? [y/N] ")?
                .eq_ignore_ascii_case("y"),
            "cancelled; no configuration was written"
        );
        config["installed_version_cmd"] = serde_json::json!(argv);
    }
    let app = AppFile::parse_value(config.clone(), "onboarding.toml")?;
    let validation = crate::onboarding_validation::validate(&app, &paths, &provider, &http).await?;
    ensure!(
        validation.selected_release.version == latest.version
            && validation.matching_assets.len() == 1
            && validation.selected_asset.as_ref().map(|a| &a.name) == Some(&asset.name),
        "release or artifact selection changed during validation; restart onboarding"
    );
    for warning in &validation.warnings {
        println!("Warning: {warning}");
    }
    println!(
        "Configuration validated against release {}. Build, apply, and installation were not executed.",
        validation.selected_release.version
    );
    ensure!(
        prompt("Write configuration? No installation will run. [y/N] ")?.eq_ignore_ascii_case("y"),
        "cancelled; no configuration was written"
    );
    let body = ConfigFormat::Toml.serialize(&config)?;
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{id}.toml"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(body.as_bytes())?;
    println!(
        "Wrote {}. No build, apply, download, or installation was executed.",
        path.display()
    );
    Ok(())
}

pub(crate) async fn validate_config(home: Option<&Path>, id: &str) -> Result<()> {
    let paths = HomePaths::resolve(home)?;
    let mut global = GlobalConfig::load(&paths.config_file())?;
    global.home = paths.clone();
    let app = crate::config::load_apps(&paths.apps_d())?
        .into_iter()
        .find(|app| app.id == id)
        .with_context(|| format!("unknown app {id:?}"))?;
    let providers = crate::provider::registry(&global);
    let provider = crate::provider::lookup(&providers, &app.provider)?;
    let http =
        crate::net::build_client_with_proxy(app.proxy.as_deref().or(global.proxy.as_deref()))?;
    println!(
        "Validating trusted configuration: provider checks and the installed-version probe may execute commands; build, apply and installation commands will not run."
    );
    let report =
        crate::onboarding_validation::validate(&app, &paths, provider.as_ref(), &http).await?;
    println!("Release: {}", report.selected_release.version);
    if let Some(asset) = &report.selected_asset {
        println!("Artifact: {} ({})", asset.name, asset.url);
    }
    if let Some(dest) = &report.destination {
        println!("Destination: {}", dest.display());
    }
    if let Some(version) = &report.installed_version {
        println!("Observed installed version: {version}");
    }
    for warning in &report.warnings {
        println!("Warning: {warning}");
    }
    println!(
        "Configuration validation complete; no build, apply or installation was executed. Actual installation behavior is not verified."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{replace_rule_value, repository};

    #[test]
    fn accepts_only_repository_urls() {
        assert_eq!(
            repository("https://github.com/owner/project.git").unwrap(),
            "owner/project"
        );
        assert!(repository("https://github.com/owner/project/releases").is_err());
        assert!(repository("https://github.com.evil.example/owner/project").is_err());
        assert!(repository("https://github.com/owner/project?x=1").is_err());
        assert!(repository("http://github.com/owner/project").is_err());
    }

    #[test]
    fn rule_replacement_preserves_every_other_setting() {
        let mut value = serde_json::json!({
            "id": "demo",
            "provider": "github-releases",
            "repo": "demo/app",
            "asset_regex": r"^Example\-1\.2\.3\.AppImage$",
            "digest_policy": "required",
            "installed_version_cmd": ["demo", "--version"],
            "install": {"type": "appimage", "target": "~/Applications", "desktop": {"name": "Demo"}}
        });
        replace_rule_value(&mut value, "Example-{version}-linux-{arch:x86_64}.AppImage").unwrap();
        assert!(value.get("asset_regex").is_none());
        assert_eq!(
            value["asset_selector"],
            "Example-{version}-linux-{arch:x86_64}.AppImage"
        );
        assert_eq!(value["digest_policy"], "required");
        assert_eq!(value["installed_version_cmd"][1], "--version");
        assert_eq!(value["install"]["desktop"]["name"], "Demo");
        assert_eq!(value["install"]["target"], "~/Applications");
    }
}
