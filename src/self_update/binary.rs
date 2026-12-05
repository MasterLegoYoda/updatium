//! Verified GitHub release assets for `updatium self-update`.
//!
//! Release selection is intentionally narrow: latest non-draft (and optionally
//! non-prerelease) GitHub release, one exact host/OS asset, a SHA-256 digest,
//! and a root-level `updatium` member in a gzip tar archive. Anything else is
//! rejected before activation.

use super::{RevisionRelation, sha256_file, validate_executable_file};
use crate::config::{GlobalConfig, SelfUpdateCfg};
use crate::net::{self, DownloadOpts};
use crate::provider::{normalize_digest, parse_sums_line};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const MAX_PAGES: usize = 5;
const MAX_SIDECAR_BYTES: usize = 1024 * 1024;
const MAX_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct GithubContext {
    pub owner: String,
    pub repo: String,
    pub api_base: String,
    pub allow_insecure_http: bool,
    pub token: Option<String>,
    pub http: reqwest::Client,
}

#[derive(Debug, Clone)]
pub(crate) struct Release {
    pub tag: String,
    pub revision: Option<String>,
    pub release_url: Option<String>,
    pub asset_name: String,
    pub asset_url: url::Url,
    pub asset_size: Option<u64>,
    pub asset_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct CandidateInfo {
    pub version: String,
    pub revision: Option<String>,
    #[serde(default)]
    pub dirty: bool,
}

#[derive(Deserialize)]
struct GhRelease {
    #[serde(default)]
    tag_name: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    target_commitish: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    digest: Option<String>,
}

pub(crate) async fn context(
    settings: &SelfUpdateCfg,
    global: &GlobalConfig,
    repo_override: Option<&str>,
) -> Result<GithubContext> {
    let source = repo_override.unwrap_or(&settings.repo_url);
    // A GitHub URL passed via --repo-url selects that repository. Otherwise an
    // explicit github_repo wins, because repo_url is also the source-build
    // location and may be a non-GitHub host.
    let slug = match repo_override {
        Some(source) => match github_slug_from_source(source) {
            Some(slug) => slug,
            None => settings.github_repo.clone().with_context(|| {
                format!(
                    "cannot derive a GitHub repository from {source:?}; set self_update.github_repo"
                )
            })?,
        },
        None => match &settings.github_repo {
            Some(slug) => slug.clone(),
            None => github_slug_from_source(source).with_context(|| {
                format!(
                    "cannot derive a GitHub repository from {source:?}; set self_update.github_repo"
                )
            })?,
        },
    };
    let (owner, repo) = crate::provider::github_releases::validate_repo(&slug)?;
    let api_base = settings.api_base.trim().trim_end_matches('/').to_owned();
    if api_base.is_empty() {
        bail!("self_update.api_base must not be empty");
    }
    let api_url = url::Url::parse(&api_base)
        .with_context(|| format!("self_update.api_base {:?} is not a URL", settings.api_base))?;
    match api_url.scheme() {
        "https" => {}
        "http" if settings.allow_insecure_http => {}
        "http" => bail!(
            "self_update.api_base uses plain http; set allow_insecure_http = true only for a trusted local endpoint"
        ),
        other => bail!("self_update.api_base uses unsupported scheme {other:?}"),
    }
    let token = crate::provider::github_releases::resolve_token(&global.github.token_cmd).await;
    let http = net::build_client_with_proxy(global.proxy.as_deref())?;
    Ok(GithubContext {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        api_base,
        allow_insecure_http: settings.allow_insecure_http,
        token,
        http,
    })
}

/// Derive `owner/name` from a GitHub HTTPS/SSH Git URL. Non-GitHub hosts need
/// an explicit `github_repo`.
fn github_slug_from_source(source: &str) -> Option<String> {
    if let Ok(url) = url::Url::parse(source) {
        if url.host_str()? != "github.com" {
            return None;
        }
        return slug_from_path(url.path());
    }
    if let Some(rest) = source.strip_prefix("git@github.com:") {
        return slug_from_path(rest);
    }
    None
}

fn slug_from_path(path: &str) -> Option<String> {
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let (owner, repo) = path.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

/// Select the newest eligible release and its exact host/OS asset.
pub(crate) async fn select_release(
    ctx: &GithubContext,
    settings: &SelfUpdateCfg,
) -> Result<Option<Release>> {
    let asset_name = asset_name(settings)?;
    for page in 1..=MAX_PAGES {
        let url = format!(
            "{}/repos/{}/{}/releases?per_page=100&page={page}",
            ctx.api_base, ctx.owner, ctx.repo
        );
        let body = github_get(ctx, &url).await?;
        let releases: Vec<GhRelease> = serde_json::from_str(&body)
            .with_context(|| format!("decoding GitHub releases JSON from {url}"))?;
        if releases.is_empty() {
            break;
        }
        let page_full = releases.len() >= PAGE_SIZE;
        for release in releases {
            if release.draft || (release.prerelease && !settings.include_prereleases) {
                continue;
            }
            let tag = release.tag_name.clone().unwrap_or_default();
            if tag.is_empty() {
                continue;
            }
            // The newest eligible release is authoritative. Do not silently
            // walk back to an older release with a matching asset.
            return select_asset(ctx, settings, release, &tag, &asset_name)
                .await
                .map(Some);
        }
        if page_full {
            continue;
        }
        break;
    }
    Ok(None)
}

const PAGE_SIZE: usize = 100;

async fn select_asset(
    ctx: &GithubContext,
    _settings: &SelfUpdateCfg,
    release: GhRelease,
    tag: &str,
    asset_name: &str,
) -> Result<Release> {
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == asset_name)
        .with_context(|| {
            format!(
                "release {tag} has no asset named {asset_name:?} (available: {})",
                release
                    .assets
                    .iter()
                    .map(|asset| asset.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let asset_url = url::Url::parse(&asset.browser_download_url)
        .with_context(|| format!("bad asset URL {:?}", asset.browser_download_url))?;
    let asset_size = asset.size;
    match asset_url.scheme() {
        "https" => {}
        "http" if ctx.allow_insecure_http => {}
        "http" => bail!(
            "release asset uses plain http; set allow_insecure_http = true only for a trusted local endpoint"
        ),
        other => bail!("release asset uses unsupported scheme {other:?}"),
    }
    let digest = match asset.digest.as_deref().and_then(normalize_digest) {
        Some(digest) => digest,
        None => {
            let sidecar = format!("{asset_name}.sha256");
            match sidecar_digest(ctx, &release.assets, &sidecar, asset_name).await? {
                Some(digest) => format!("sha256:{digest}"),
                None => bail!(
                    "release {tag} asset {asset_name:?} has no GitHub digest and no usable {sidecar:?} sidecar; refusing an unverified binary"
                ),
            }
        }
    };
    let sha256 = digest
        .strip_prefix("sha256:")
        .context("normalized digest lost its sha256 prefix")?
        .to_owned();
    let revision = release_revision(tag, release.target_commitish.as_deref());
    let release_url = release
        .html_url
        .as_deref()
        .and_then(|raw| url::Url::parse(raw).ok())
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| url.to_string());
    Ok(Release {
        tag: tag.to_owned(),
        revision,
        release_url,
        asset_name: asset_name.to_owned(),
        asset_url,
        asset_size,
        asset_sha256: sha256,
    })
}

async fn sidecar_digest(
    ctx: &GithubContext,
    siblings: &[GhAsset],
    sidecar_name: &str,
    asset_name: &str,
) -> Result<Option<String>> {
    let Some(sidecar) = siblings.iter().find(|asset| asset.name == sidecar_name) else {
        return Ok(None);
    };
    let url = url::Url::parse(&sidecar.browser_download_url)
        .with_context(|| format!("bad sidecar URL {:?}", sidecar.browser_download_url))?;
    match url.scheme() {
        "https" => {}
        "http" if ctx.allow_insecure_http => {}
        "http" => bail!("release sidecar uses plain http without allow_insecure_http"),
        other => bail!("release sidecar uses unsupported scheme {other:?}"),
    }
    // Do not attach the GitHub token to a browser download URL: that URL may
    // redirect to a storage host, and the digest sidecar is public metadata.
    let mut response = ctx
        .http
        .get(url)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .context("fetching release digest sidecar")?;
    let status = response.status();
    if !status.is_success() {
        bail!("fetching release digest sidecar failed: HTTP {status}");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("reading release digest sidecar")?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_SIDECAR_BYTES {
            bail!("release digest sidecar exceeds {MAX_SIDECAR_BYTES} bytes");
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        if let Some((hex, file)) = parse_sums_line(line)
            && file == asset_name
        {
            return Ok(Some(hex));
        }
    }
    Ok(None)
}

fn asset_name(settings: &SelfUpdateCfg) -> Result<String> {
    if std::env::consts::OS != "linux" {
        bail!(
            "prebuilt self-update assets are available only for Linux (running {})",
            std::env::consts::OS
        );
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => bail!("no prebuilt self-update asset is defined for architecture {other:?}"),
    };
    let name = settings
        .asset
        .replace("{arch}", arch)
        .replace("{os}", std::env::consts::OS);
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        bail!("self_update.asset produced an invalid asset name {name:?}");
    }
    Ok(name)
}

fn release_revision(tag: &str, target: Option<&str>) -> Option<String> {
    if let Some(target) = target
        && is_full_commit(target)
    {
        return Some(target.to_ascii_lowercase());
    }
    let (_, suffix) = tag.rsplit_once('-')?;
    if is_full_commit(suffix) {
        Some(suffix.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_full_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

async fn github_get(ctx: &GithubContext, url: &str) -> Result<String> {
    let mut request = ctx
        .http
        .get(url)
        .header("Accept", "application/vnd.github+json");
    if let Some(token) = &ctx.token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    let response = request.send().await.with_context(|| format!("GET {url}"))?;
    let status = response.status();
    let body = response.text().await.context("reading GitHub response")?;
    if !status.is_success() {
        bail!(
            "GET {url} failed: HTTP {status}: {}",
            body.chars().take(300).collect::<String>()
        );
    }
    Ok(body)
}

pub(crate) async fn revision_relation(
    ctx: &GithubContext,
    current: &str,
    candidate: &str,
) -> Result<RevisionRelation> {
    if current.eq_ignore_ascii_case(candidate) {
        return Ok(RevisionRelation::Same);
    }
    let url = format!(
        "{}/repos/{}/{}/compare/{current}...{candidate}",
        ctx.api_base, ctx.owner, ctx.repo
    );
    let mut request = ctx
        .http
        .get(&url)
        .header("Accept", "application/vnd.github+json");
    if let Some(token) = &ctx.token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    let response = request.send().await.with_context(|| format!("GET {url}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(RevisionRelation::Unknown);
    }
    let body = response.text().await.context("reading compare response")?;
    if !status.is_success() {
        bail!(
            "GET {url} failed: HTTP {status}: {}",
            body.chars().take(300).collect::<String>()
        );
    }
    let value: serde_json::Value =
        serde_json::from_str(&body).with_context(|| format!("decoding compare JSON from {url}"))?;
    Ok(
        match value.get("status").and_then(|status| status.as_str()) {
            Some("ahead") => RevisionRelation::Ahead,
            Some("behind") => RevisionRelation::Behind,
            Some("identical") => RevisionRelation::Same,
            Some("diverged") => RevisionRelation::Diverged,
            _ => RevisionRelation::Unknown,
        },
    )
}

pub(crate) async fn download_archive(
    ctx: &GithubContext,
    release: &Release,
    downloads_dir: &Path,
    max_bytes: u64,
    timeout: Duration,
) -> Result<PathBuf> {
    let opts = DownloadOpts {
        max_bytes,
        timeout,
        allow_insecure_http: ctx.allow_insecure_http,
    };
    let archive = net::download(&ctx.http, &release.asset_url, downloads_dir, &opts)
        .await
        .with_context(|| format!("downloading {}", release.asset_url))?;
    let metadata = std::fs::metadata(&archive)
        .with_context(|| format!("reading downloaded {}", archive.display()))?;
    if let Some(expected) = release.asset_size
        && metadata.len() != expected
    {
        bail!(
            "downloaded asset size {} does not match release metadata {expected}",
            metadata.len()
        );
    }
    let actual = sha256_file(&archive)?;
    if !actual.eq_ignore_ascii_case(&release.asset_sha256) {
        bail!(
            "release asset digest mismatch: expected sha256:{}, got sha256:{actual}",
            release.asset_sha256
        );
    }
    Ok(archive)
}

pub(crate) fn extract_updatium(archive: &Path, destination: &Path) -> Result<()> {
    let file = File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(decoder);
    let parent = destination.parent().with_context(|| {
        format!(
            "candidate destination {} has no parent",
            destination.display()
        )
    })?;
    let mut staged = tempfile::Builder::new()
        .prefix(".updatium-candidate-")
        .tempfile_in(parent)
        .with_context(|| format!("staging candidate under {}", parent.display()))?;
    let mut found = false;
    for entry in tar
        .entries()
        .with_context(|| format!("reading archive {}", archive.display()))?
    {
        let mut entry = entry.context("reading archive entry")?;
        let path = entry.path().context("reading archive entry path")?;
        let normalized: Vec<Component<'_>> = path
            .components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect();
        let is_updatium =
            normalized.len() == 1 && normalized[0].as_os_str() == OsStr::new("updatium");
        if !is_updatium {
            continue;
        }
        if found {
            bail!("archive contains more than one root-level updatium member");
        }
        if !entry.header().entry_type().is_file() {
            bail!("archive updatium member is not a regular file");
        }
        let size = entry.size();
        if size > MAX_DECOMPRESSED_BYTES {
            bail!(
                "archive updatium member is {size} bytes, above the {MAX_DECOMPRESSED_BYTES}-byte limit"
            );
        }
        let copied = std::io::copy(&mut entry, staged.as_file_mut())
            .context("extracting archive updatium member")?;
        if copied != size {
            bail!("archive updatium member declared {size} bytes but yielded {copied}");
        }
        staged
            .as_file()
            .sync_all()
            .context("syncing extracted candidate")?;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o755))
            .context("setting extracted candidate permissions")?;
        found = true;
    }
    if !found {
        bail!("archive does not contain a root-level updatium executable");
    }
    let persisted = staged
        .persist(destination)
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "publishing extracted candidate to {}",
                destination.display()
            )
        })?;
    drop(persisted);
    Ok(())
}

pub(crate) async fn candidate_info(path: &Path) -> Result<Option<CandidateInfo>> {
    validate_executable_file(path)?;
    let path_text = path
        .to_str()
        .with_context(|| format!("candidate path {} is not valid UTF-8", path.display()))?;
    let argv = vec![
        path_text.to_string(),
        "build-info".to_string(),
        "--json".to_string(),
    ];
    let output = super::run_executable_with_retry(&argv, Duration::from_secs(15))
        .await
        .with_context(|| format!("running {} build-info --json", path.display()))?;
    if !output.status {
        return Ok(None);
    }
    Ok(serde_json::from_str(output.stdout_tail.trim()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_github_slugs() {
        assert_eq!(
            github_slug_from_source("https://github.com/MasterLegoYoda/updatium.git"),
            Some("MasterLegoYoda/updatium".into())
        );
        assert_eq!(
            github_slug_from_source("git@github.com:owner/repo.git"),
            Some("owner/repo".into())
        );
        assert_eq!(
            github_slug_from_source("https://github.com/owner/repo/tree/main"),
            None
        );
        assert_eq!(github_slug_from_source("https://example.com/a/b"), None);
    }

    #[test]
    fn release_revision_prefers_target_then_tag() {
        let sha = "a".repeat(40);
        assert_eq!(
            release_revision("master-old", Some(&sha)),
            Some(sha.clone())
        );
        assert_eq!(
            release_revision(&format!("feature-x-{sha}"), Some("master")),
            Some(sha)
        );
        assert_eq!(release_revision("v1.2.3", None), None);
    }

    #[test]
    fn asset_names_are_arch_specific() {
        let cfg = SelfUpdateCfg::default();
        let name = asset_name(&cfg).unwrap();
        assert!(name.starts_with("updatium-linux-"));
        assert!(name.ends_with(".tar.gz"));
    }

    #[test]
    fn archive_extracts_only_root_updatium() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("asset.tar.gz");
        let file = File::create(&archive).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        let body = b"#!/bin/sh\necho ok\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "updatium", body.as_slice())
            .unwrap();
        let mut license = tar::Header::new_gnu();
        license.set_size(7);
        license.set_mode(0o644);
        license.set_cksum();
        builder
            .append_data(&mut license, "LICENSE", b"license".as_slice())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let destination = dir.path().join("candidate");
        extract_updatium(&archive, &destination).unwrap();
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"#!/bin/sh\necho ok\n"
        );
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0o111
        );
    }

    #[test]
    fn archive_rejects_symlink_updatium_and_traversal() {
        for (name, body, link) in [
            ("symlink", Vec::new(), true),
            ("nested", b"data".to_vec(), false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join(format!("{name}.tar.gz"));
            let file = File::create(&archive).unwrap();
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            if link {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_link_name("updatium").unwrap();
                header.set_size(0);
            }
            header.set_cksum();
            let path = if name == "nested" {
                "root/updatium"
            } else {
                "updatium"
            };
            builder
                .append_data(&mut header, path, body.as_slice())
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
            let destination = dir.path().join("candidate");
            assert!(
                extract_updatium(&archive, &destination).is_err(),
                "archive {name} should be rejected"
            );
            assert!(!destination.exists());
        }
    }
}
