//! Content hashing, checksum metadata, and build-script snapshots.

use anyhow::{Context, Result, bail};
use std::path::Path;

/// Largest checksum/sidecar body Updatium reads from any provider.
pub const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;

/// Checksum algorithms accepted for artifact verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestAlgorithm {
    Sha256,
    Sha512,
}

impl DigestAlgorithm {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => bail!(
                "unsupported or weak checksum algorithm {other:?} (supported: sha256, sha512)"
            ),
        }
    }
}

/// A tagged digest in canonical `algorithm:lowercase-hex` form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    pub algorithm: DigestAlgorithm,
    pub hex: String,
}

impl Digest {
    /// Parse `sha256:<hex>` or `sha512:<hex>`; the algorithm tag is required.
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let (algorithm, hex) = raw.split_once(':').with_context(|| {
            format!("checksum {raw:?} has no algorithm tag (expected e.g. sha256:<hex>)")
        })?;
        let algorithm = DigestAlgorithm::parse(algorithm)?;
        Self::from_hex(algorithm, hex)
    }

    fn from_hex(algorithm: DigestAlgorithm, hex: &str) -> Result<Self> {
        let hex = hex.trim();
        if hex.len() != algorithm.hex_len() {
            bail!(
                "{} checksum must have {} hex characters, got {}",
                algorithm.tag(),
                algorithm.hex_len(),
                hex.len()
            );
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("{} checksum is not hexadecimal", algorithm.tag());
        }
        Ok(Self {
            algorithm,
            hex: hex.to_ascii_lowercase(),
        })
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.algorithm.tag(), self.hex)
    }
}

/// Hash a file with the digest's algorithm, returning lowercase hex.
pub fn digest_file(path: &Path, algorithm: DigestAlgorithm) -> Result<String> {
    use sha2::Digest as _;
    use std::io::Read as _;

    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buffer = [0u8; 64 * 1024];
    match algorithm {
        DigestAlgorithm::Sha256 => {
            let mut hasher = sha2::Sha256::new();
            loop {
                let n = file
                    .read(&mut buffer)
                    .with_context(|| format!("reading {}", path.display()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buffer[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        DigestAlgorithm::Sha512 => {
            let mut hasher = sha2::Sha512::new();
            loop {
                let n = file
                    .read(&mut buffer)
                    .with_context(|| format!("reading {}", path.display()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buffer[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
    }
}

/// Async variant of [`digest_file`] for callers that cannot hash while
/// producing the bytes.
pub async fn digest_file_async(path: &Path, algorithm: DigestAlgorithm) -> Result<String> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || digest_file(&path, algorithm))
        .await
        .context("hashing task failed")?
}

// ---------------------------------------------------------------------------
// Checksum files: GNU/BSD/bare entries, duplicate detection, name matching.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChecksumRecord {
    digest: Digest,
    /// `None` for a bare digest line.
    file: Option<String>,
}

fn basename(name: &str) -> &str {
    name.rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(name)
}

fn normalized_checksum_path(raw: &str) -> String {
    let mut path = raw.trim();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path.replace('\\', "/")
}

/// Algorithm implied by a checksum file's own name, if any.
fn sidecar_algorithm(name: &str) -> Option<DigestAlgorithm> {
    let base = basename(name).to_ascii_lowercase();
    if matches!(base.as_str(), "sha512sum" | "sha512sums" | "sha512sums.txt")
        || base.ends_with(".sha512")
        || base.ends_with(".sha512sum")
    {
        return Some(DigestAlgorithm::Sha512);
    }
    if matches!(base.as_str(), "sha256sum" | "sha256sums" | "sha256sums.txt")
        || base.ends_with(".sha256")
        || base.ends_with(".sha256sum")
    {
        return Some(DigestAlgorithm::Sha256);
    }
    None
}

/// True when the sidecar's filename itself names the asset, e.g.
/// `App.AppImage.sha256` (bare digests are attributable only in that case).
fn sidecar_identifies_asset(sidecar_name: &str, asset_name: &str) -> bool {
    let base = basename(sidecar_name).to_ascii_lowercase();
    let asset = basename(asset_name);
    [".sha512sum", ".sha256sum", ".sha512", ".sha256"]
        .iter()
        .any(|suffix| {
            base.strip_suffix(suffix)
                .is_some_and(|stem| stem.eq_ignore_ascii_case(asset))
        })
}

fn parse_checksum_line(line: &str, hint: Option<DigestAlgorithm>) -> Result<ChecksumRecord> {
    // BSD: `SHA256 (name) = <hex>` with optional whitespace.
    if let Some(open) = line.find('(') {
        let prefix = line[..open].trim();
        let algorithm_like = !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if algorithm_like && let Some(close_rel) = line[open + 1..].find(')') {
            let close = open + 1 + close_rel;
            if let Some(hex) = line[close + 1..].trim_start().strip_prefix('=') {
                let algorithm = DigestAlgorithm::parse(prefix)?;
                if let Some(hint) = hint
                    && hint != algorithm
                {
                    bail!(
                        "checksum line declares {} but the sidecar name implies {}",
                        algorithm.tag(),
                        hint.tag()
                    );
                }
                let file = line[open + 1..close].trim();
                if file.is_empty() {
                    bail!("BSD-style checksum line has an empty filename");
                }
                return Ok(ChecksumRecord {
                    digest: Digest::from_hex(algorithm, hex.trim())?,
                    file: Some(file.to_string()),
                });
            }
        }
    }

    // GNU: `<hex>  <name>` / `<hex> *<name>`, or a bare digest.
    let (token, rest) = match line.split_once(char::is_whitespace) {
        Some((token, rest)) => (token, Some(rest.trim_start())),
        None => (line, None),
    };
    let digest = if token.contains(':') {
        Digest::parse(token)?
    } else {
        let algorithm = match hint {
            Some(algorithm) => {
                if token.len() != algorithm.hex_len() {
                    bail!(
                        "expected a {} digest ({} hex characters) in this sidecar, got {} characters",
                        algorithm.tag(),
                        algorithm.hex_len(),
                        token.len()
                    );
                }
                algorithm
            }
            None => match token.len() {
                64 => DigestAlgorithm::Sha256,
                128 => DigestAlgorithm::Sha512,
                len => bail!(
                    "unrecognized checksum digest length {len} (expected 64 for sha256 or 128 for sha512)"
                ),
            },
        };
        Digest::from_hex(algorithm, token)?
    };
    let file = rest
        .filter(|rest| !rest.is_empty())
        .map(|rest| rest.strip_prefix('*').unwrap_or(rest).trim().to_string())
        .filter(|file| !file.is_empty());
    Ok(ChecksumRecord { digest, file })
}

fn parse_checksum_file(text: &str, sidecar_name: &str) -> Result<Vec<ChecksumRecord>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let hint = sidecar_algorithm(sidecar_name);
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("-----")
            || line
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("hash:"))
        {
            continue;
        }
        records.push(
            parse_checksum_line(line, hint)
                .with_context(|| format!("checksum file {sidecar_name:?} line {}", index + 1))?,
        );
    }
    Ok(records)
}

fn select_digest(
    records: &[&ChecksumRecord],
    asset_name: &str,
    sidecar_name: &str,
) -> Result<Digest> {
    let mut seen: std::collections::BTreeMap<DigestAlgorithm, String> =
        std::collections::BTreeMap::new();
    for record in records {
        match seen.get(&record.digest.algorithm) {
            Some(existing) if existing != &record.digest.hex => bail!(
                "checksum file {sidecar_name:?} contains conflicting {} digests for {asset_name:?}",
                record.digest.algorithm.tag()
            ),
            Some(_) => {}
            None => {
                seen.insert(record.digest.algorithm, record.digest.hex.clone());
            }
        }
    }
    // Strongest available algorithm wins; records with the same algorithm
    // were proven consistent above.
    Ok(seen
        .into_iter()
        .next_back()
        .map(|(algorithm, hex)| Digest { algorithm, hex })
        .expect("select_digest requires at least one record"))
}

/// Resolve `asset_name` from one checksum file's text.
///
/// Full asset names beat basename matches; directory prefixes and `./` are
/// disposable. Conflicting duplicate digests and ambiguous basenames fail
/// closed. A bare digest is accepted only when the sidecar filename names the
/// asset. `Ok(None)` means the file simply has no entry for this asset.
pub fn resolve_checksum(
    text: &str,
    sidecar_name: &str,
    asset_name: &str,
) -> Result<Option<Digest>> {
    let records = parse_checksum_file(text, sidecar_name)?;
    let asset_path = normalized_checksum_path(asset_name);
    let asset_base = basename(&asset_path).to_ascii_lowercase();

    let mut full = Vec::new();
    let mut base = Vec::new();
    for record in &records {
        let Some(file) = &record.file else {
            continue;
        };
        let file = normalized_checksum_path(file);
        if file.eq_ignore_ascii_case(&asset_path) {
            full.push(record);
        } else if basename(&file).eq_ignore_ascii_case(&asset_base) {
            base.push(record);
        }
    }

    let bare: Vec<&ChecksumRecord> = records.iter().filter(|r| r.file.is_none()).collect();
    let names_asset = sidecar_identifies_asset(sidecar_name, asset_name);

    if !full.is_empty() {
        if names_asset {
            full.extend(bare.iter().copied());
        }
        return Ok(Some(select_digest(&full, asset_name, sidecar_name)?));
    }

    if !base.is_empty() {
        let mut distinct: Vec<String> = base.iter().map(|r| r.digest.to_string()).collect();
        distinct.sort();
        distinct.dedup();
        if distinct.len() > 1 {
            bail!(
                "checksum file {sidecar_name:?} has ambiguous basename matches with different digests for {asset_name:?}"
            );
        }
        return Ok(Some(select_digest(&base, asset_name, sidecar_name)?));
    }

    if !bare.is_empty() {
        if !names_asset {
            bail!(
                "checksum file {sidecar_name:?} contains a bare digest that does not identify {asset_name:?}"
            );
        }
        return Ok(Some(select_digest(&bare, asset_name, sidecar_name)?));
    }

    Ok(None)
}

/// Hash a set of files as `sha256(concat(sorted(rel \0 len \0 bytes)))`, hex.
/// Order of the input is irrelevant; any byte difference changes the hash.
pub fn bundle_hash(files: &[(String, Vec<u8>)]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    for (rel, bytes) in sorted {
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update(bytes.len().to_string().as_bytes());
        h.update([0u8]);
        h.update(bytes);
    }
    hex::encode(h.finalize())
}

/// Walk matching regular files once, preserving their original filesystem paths.
fn matching_files<'a>(
    root: &'a Path,
    patterns: &'a [String],
) -> impl Iterator<Item = (String, walkdir::DirEntry)> + 'a {
    walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .filter_map(|e| e.ok())
        .filter(|entry| entry.file_type().is_file())
        .filter_map(move |entry| {
            let rel = entry
                .path()
                .strip_prefix(root)
                .expect("walkdir yields paths under root")
                .to_string_lossy()
                .into_owned();
            patterns
                .iter()
                .any(|p| glob_match(p, &rel))
                .then_some((rel, entry))
        })
}

/// Collect matching paths for publication without loading their contents.
pub(crate) fn collect_paths(root: &Path, patterns: &[String]) -> Vec<String> {
    let mut paths: Vec<_> = matching_files(root, patterns).map(|(rel, _)| rel).collect();
    paths.sort();
    paths
}

/// Collect matching relative paths and contents for script hashing and snapshots.
pub fn collect_files(root: &Path, patterns: &[String]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for (rel, entry) in matching_files(root, patterns) {
        let bytes = std::fs::read(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        out.push((rel, bytes));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Save matched files as `<snap_dir>/<hash[..12]>.tar`, then prune older
/// snapshots keeping the newest 3. Returns the snapshot path.
pub fn save_snapshot(
    snap_dir: &Path,
    hash: &str,
    files: &[(String, Vec<u8>)],
) -> Result<std::path::PathBuf> {
    std::fs::create_dir_all(snap_dir)
        .with_context(|| format!("creating {}", snap_dir.display()))?;
    let short = &hash[..hash.len().min(12)];
    let dest = snap_dir.join(format!("{short}.tar"));
    let f = std::fs::File::create(&dest).with_context(|| format!("creating {}", dest.display()))?;
    let mut builder = tar::Builder::new(f);
    for (rel, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, rel, bytes.as_slice())
            .with_context(|| format!("archiving {rel}"))?;
    }
    builder.into_inner()?;
    prune_snapshots(snap_dir, 3)?;
    Ok(dest)
}

/// Keep only the `keep` newest `*.tar` files (by modification time).
pub fn prune_snapshots(snap_dir: &Path, keep: usize) -> Result<()> {
    let mut snaps: Vec<(std::time::SystemTime, std::path::PathBuf)> = std::fs::read_dir(snap_dir)?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "tar") {
                let mtime = e.metadata().ok()?.modified().ok()?;
                Some((mtime, p))
            } else {
                None
            }
        })
        .collect();
    snaps.sort_by(|a, b| b.0.cmp(&a.0)); // newest first
    for (_, stale) in snaps.into_iter().skip(keep) {
        std::fs::remove_file(stale).ok();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Glob matching: `*` within one segment, `**` across segments, `?` single char.
// ---------------------------------------------------------------------------

/// Match a path (slash-separated) against a glob pattern.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    match_segs(&p, &s)
}

fn match_segs(p: &[&str], s: &[&str]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some(&"**") => {
            if p.len() == 1 {
                return true;
            }
            (0..=s.len()).any(|i| match_segs(&p[1..], &s[i..]))
        }
        Some(seg) => !s.is_empty() && match_segment(seg, s[0]) && match_segs(&p[1..], &s[1..]),
    }
}

/// Single-segment wildcard match (`*` and `?`; no braces/brackets).
pub fn match_segment(pat: &str, text: &str) -> bool {
    let (pc, tc): (Vec<char>, Vec<char>) = (pat.chars().collect(), text.chars().collect());
    fn go(p: &[char], t: &[char]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some('*'), _) => (0..=t.len()).any(|i| go(&p[1..], &t[i..])),
            (Some('?'), Some(_)) => go(&p[1..], &t[1..]),
            (Some(a), Some(b)) => a == b && go(&p[1..], &t[1..]),
            _ => false,
        }
    }
    go(&pc, &tc)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: (&str, &[u8]) = ("a.txt", b"hello");
    const B: (&str, &[u8]) = ("scripts/build.sh", b"#!/bin/sh\n");

    #[test]
    fn digest_parser_requires_tags_and_normalizes_hex() {
        let hex = "AB".repeat(32);
        let digest = Digest::parse(&format!("SHA256:{hex}")).unwrap();
        assert_eq!(digest.algorithm, DigestAlgorithm::Sha256);
        assert_eq!(digest.hex, "ab".repeat(32));
        assert_eq!(digest.to_string(), format!("sha256:{}", "ab".repeat(32)));

        let sha512 = Digest::parse(&format!("sha512:{}", "CD".repeat(64))).unwrap();
        assert_eq!(sha512.algorithm, DigestAlgorithm::Sha512);
        assert_eq!(sha512.hex, "cd".repeat(64));

        assert!(Digest::parse(&"a".repeat(64)).is_err(), "tag required");
        assert!(Digest::parse(&format!("md5:{}", "a".repeat(32))).is_err());
        assert!(Digest::parse(&format!("sha1:{}", "a".repeat(40))).is_err());
        assert!(Digest::parse(&format!("sha384:{}", "a".repeat(96))).is_err());
        assert!(Digest::parse(&format!("sha256:{}", "z".repeat(64))).is_err());
        assert!(Digest::parse(&format!("sha256:{}", "a".repeat(63))).is_err());
        assert!(Digest::parse(&format!("sha512:{}", "a".repeat(64))).is_err());
    }

    #[test]
    fn digest_file_matches_known_vectors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("abc");
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            digest_file(&path, DigestAlgorithm::Sha256).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest_file(&path, DigestAlgorithm::Sha512).unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
                .replace(' ', "")
        );
    }

    #[test]
    fn checksum_shapes_and_name_matching() {
        let hex = "a".repeat(64);
        let expected = format!("sha256:{hex}");
        let resolve = |text: &str, sidecar: &str, asset: &str| {
            resolve_checksum(text, sidecar, asset)
                .unwrap()
                .unwrap()
                .to_string()
        };

        // GNU, binary marker, BSD, CRLF, BOM, ./ and directory prefixes.
        assert_eq!(
            resolve(
                &format!("{hex}  app.AppImage\n"),
                "SHA256SUMS",
                "app.AppImage"
            ),
            expected
        );
        assert_eq!(
            resolve(
                &format!("{hex} *app.AppImage\n"),
                "SHA256SUMS",
                "app.AppImage"
            ),
            expected
        );
        assert_eq!(
            resolve(
                &format!("SHA256 (app.AppImage) = {hex}\r\n"),
                "checksums.txt",
                "app.AppImage"
            ),
            expected
        );
        assert_eq!(
            resolve(
                &format!("\u{feff}{hex}  ./linux/APP.APPIMAGE\r\n"),
                "SHA256SUMS.TXT",
                "app.AppImage"
            ),
            expected
        );

        // A bare digest is attributable when the sidecar names the asset.
        assert_eq!(
            resolve(&hex, "app.AppImage.sha256", "app.AppImage"),
            expected
        );

        // Generic checksum files infer the algorithm from the hex length.
        let sha512 = "b".repeat(128);
        assert_eq!(
            resolve(
                &format!("{sha512}  app.AppImage\n"),
                "checksums.txt",
                "app.AppImage"
            ),
            format!("sha512:{sha512}")
        );

        // A valid file without a matching entry is not an error.
        assert!(
            resolve_checksum(
                &format!("{hex}  other.AppImage\n"),
                "SHA256SUMS",
                "app.AppImage"
            )
            .unwrap()
            .is_none()
        );
        assert!(
            resolve_checksum("", "SHA256SUMS", "app.AppImage")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn checksum_conflicts_and_ambiguous_basenames_fail_closed() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);

        let err = resolve_checksum(
            &format!("{a}  app.AppImage\n{b}  app.AppImage\n"),
            "SHA256SUMS",
            "app.AppImage",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("conflicting"), "{err:#}");

        let err = resolve_checksum(
            &format!("{a}  linux/app.AppImage\n{b}  macos/app.AppImage\n"),
            "checksums.txt",
            "app.AppImage",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("ambiguous"), "{err:#}");

        let err = resolve_checksum(&a, "checksums.txt", "app.AppImage").unwrap_err();
        assert!(format!("{err:#}").contains("bare digest"), "{err:#}");

        // Same digest repeated is not a conflict.
        assert_eq!(
            resolve_checksum(
                &format!("{a}  app.AppImage\n{a}  ./app.AppImage\n"),
                "SHA256SUMS",
                "app.AppImage"
            )
            .unwrap()
            .unwrap()
            .to_string(),
            format!("sha256:{a}")
        );

        // A sidecar name implying sha256 rejects 128-hex entries instead of
        // guessing or falling through to a mismatch.
        let err = resolve_checksum(
            &format!("{}  app.AppImage\n", "c".repeat(128)),
            "SHA256SUMS",
            "app.AppImage",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("sha256"), "{err:#}");

        let err = resolve_checksum("sidecar", "app.AppImage.sha256", "app.AppImage").unwrap_err();
        assert!(format!("{err:#}").contains("line 1"), "{err:#}");
    }

    #[test]
    fn hash_order_independent_and_change_sensitive() {
        let h1 = bundle_hash(&[
            (A.0.to_string(), A.1.to_vec()),
            (B.0.to_string(), B.1.to_vec()),
        ]);
        let h2 = bundle_hash(&[
            (B.0.to_string(), B.1.to_vec()),
            (A.0.to_string(), A.1.to_vec()),
        ]);
        assert_eq!(h1, h2);

        let changed = bundle_hash(&[
            (A.0.to_string(), b"hellO".to_vec()),
            (B.0.to_string(), B.1.to_vec()),
        ]);
        assert_ne!(h1, changed);
    }

    #[test]
    fn glob_patterns() {
        assert!(glob_match("CMakeLists.txt", "CMakeLists.txt"));
        assert!(glob_match("cmake/**", "cmake/modules/x.cmake"));
        assert!(glob_match("scripts/*.sh", "scripts/build.sh"));
        assert!(!glob_match("scripts/*.sh", "scripts/sub/build.sh"));
        assert!(glob_match("scripts/**/*.sh", "scripts/sub/build.sh"));
        assert!(glob_match("**/*.sh", "deep/a/b/c.sh"));
        assert!(glob_match("b?t", "bat"));
        assert!(!glob_match("*.txt", "dir/a.txt"), "* must not cross '/'");
    }

    #[test]
    fn collect_matches_and_skips_git() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::create_dir_all(dir.path().join("cmake/mods")).unwrap();
        std::fs::create_dir_all(dir.path().join("scripts")).unwrap();
        std::fs::write(dir.path().join(".git/config"), b"secret").unwrap();
        std::fs::write(dir.path().join("CMakeLists.txt"), b"top").unwrap();
        std::fs::write(dir.path().join("cmake/mods/util.cmake"), b"x").unwrap();
        std::fs::write(dir.path().join("scripts/run.sh"), b"#sh").unwrap();

        let files = collect_files(
            dir.path(),
            &[
                "CMakeLists.txt".into(),
                "cmake/**".into(),
                "scripts/*.sh".into(),
            ],
        )
        .unwrap();
        let names: Vec<&str> = files.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(
            names,
            vec!["CMakeLists.txt", "cmake/mods/util.cmake", "scripts/run.sh"]
        );
    }

    #[test]
    fn snapshot_prune_keeps_three() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path().join("snap");
        for i in 0..5 {
            let files = vec![("f.txt".to_string(), vec![b'a' + i as u8])];
            let h = bundle_hash(&files);
            save_snapshot(&snap, &h, &files).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        let mut left: Vec<_> = std::fs::read_dir(&snap)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left.len(), 3, "{left:?}");
    }

    #[test]
    fn snapshot_tar_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path().join("snap");
        let files = vec![("sub/dir/f.txt".to_string(), b"data".to_vec())];
        let h = bundle_hash(&files);
        let p = save_snapshot(&snap, &h, &files).unwrap();
        assert!(p.exists());

        let f = std::fs::File::open(&p).unwrap();
        let mut ar = tar::Archive::new(f);
        let entries: Vec<String> = ar
            .entries()
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["sub/dir/f.txt"]);
    }
}
