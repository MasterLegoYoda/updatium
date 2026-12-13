//! Reusable release-artifact selection.
//!
//! Generic GitHub onboarding used to pin one exact filename, so any version
//! bump required editing configuration. This module replaces that with a
//! reviewed, anchored rule stored as `asset_selector`:
//!
//! ```toml
//! asset_selector = "Example-{version}-{os:linux}-{arch:x86_64}.AppImage"
//! ```
//!
//! `{version}` matches only the selected release's version (optional `v`
//! prefix; `.`, `-`, and `_` are interchangeable separators). The platform
//! placeholders match documented aliases for one canonical class and refuse
//! contradictory markers. Everything else is literal, so application names,
//! flavors (`cuda`, `avx`, `portable`, `debug`, ...) and extensions cannot
//! drift silently.
//!
//! Matching is anchored and case-insensitive. Selectors are matched against
//! the asset filename, its URL path, and the full URL, so link-scraped sources
//! can pin a version directory or URL shape as well as a filename. A
//! configured `asset_regex` remains a GitHub-only hand-authored override with
//! the same unique-match policy; both keys on one app is a configuration
//! error. Asset selectors are supported by `github-releases`, `html-links`,
//! and external asset providers; tag/ref/branch channels keep their existing
//! regex filters because their release version *is* the selected name.

use crate::provider::Asset;
use anyhow::{Context, Result, bail, ensure};
use std::fmt;
use std::ops::Range;

// ---------------------------------------------------------------------------
// CPU architecture
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    X86,
    Aarch64,
    Arm,
    Riscv64,
    Ppc64le,
    S390x,
    Universal,
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical())
    }
}

impl Arch {
    pub const fn canonical(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::X86 => "x86",
            Arch::Aarch64 => "aarch64",
            Arch::Arm => "arm",
            Arch::Riscv64 => "riscv64",
            Arch::Ppc64le => "ppc64le",
            Arch::S390x => "s390x",
            Arch::Universal => "universal",
        }
    }

    pub const fn aliases(self) -> &'static [&'static str] {
        match self {
            // `x86` is deliberately absent: it is 32-bit x86.
            Arch::X86_64 => &["x86_64", "x86-64", "amd64", "x64"],
            Arch::X86 => &["i386", "i486", "i586", "i686", "x86", "ia32"],
            Arch::Aarch64 => &["aarch64", "arm64"],
            // `arm` alone is 32-bit ARM; `arm64` belongs to Aarch64.
            Arch::Arm => &[
                "armv8l", "armv7l", "armv7a", "armv7", "armv6l", "armv6", "armhf", "armel",
                "arm32", "arm",
            ],
            Arch::Riscv64 => &["riscv64gc", "riscv64", "rv64"],
            Arch::Ppc64le => &["powerpc64le", "ppc64le"],
            Arch::S390x => &["s390x"],
            Arch::Universal => &["universal2", "universal"],
        }
    }

    /// Host architecture for onboarding suggestions; `None` when unknown.
    pub fn from_host() -> Option<Arch> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Arch::X86_64),
            "x86" | "i686" => Some(Arch::X86),
            "aarch64" => Some(Arch::Aarch64),
            "arm" | "armv7l" => Some(Arch::Arm),
            "riscv64" => Some(Arch::Riscv64),
            "s390x" => Some(Arch::S390x),
            _ => None,
        }
    }

    pub fn parse(name: &str) -> Option<Arch> {
        [
            Arch::X86_64,
            Arch::X86,
            Arch::Aarch64,
            Arch::Arm,
            Arch::Riscv64,
            Arch::Ppc64le,
            Arch::S390x,
            Arch::Universal,
        ]
        .into_iter()
        .find(|arch| arch.canonical() == name)
    }
}

// ---------------------------------------------------------------------------
// OS and ABI
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
    Macos,
}

impl fmt::Display for Os {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical())
    }
}

impl Os {
    pub const fn canonical(self) -> &'static str {
        match self {
            Os::Linux => "linux",
            Os::Windows => "windows",
            Os::Macos => "macos",
        }
    }

    pub const fn aliases(self) -> &'static [&'static str] {
        match self {
            Os::Linux => &["linux"],
            // `win64`/`win32` are architecture hints too, but at minimum they
            // are unambiguous Windows markers.
            Os::Windows => &["windows", "win64", "win32", "win"],
            Os::Macos => &["macosx", "macos", "darwin", "osx", "mac"],
        }
    }

    pub fn parse(name: &str) -> Option<Os> {
        [Os::Linux, Os::Windows, Os::Macos]
            .into_iter()
            .find(|os| os.canonical() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    Gnu,
    Musl,
    Msvc,
    Mingw,
}

impl fmt::Display for Abi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl Abi {
    /// ABI classes supported by `asset_selector`. Windows ABI markers are
    /// recognized for diagnostics but kept literal in generated rules.
    pub const fn selector_name(self) -> Option<&'static str> {
        match self {
            Abi::Gnu => Some("gnu"),
            Abi::Musl => Some("musl"),
            Abi::Msvc | Abi::Mingw => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Abi::Gnu => "gnu",
            Abi::Musl => "musl",
            Abi::Msvc => "msvc",
            Abi::Mingw => "mingw",
        }
    }

    pub const fn aliases(self) -> &'static [&'static str] {
        match self {
            Abi::Gnu => &["glibc", "gnu"],
            Abi::Musl => &["musl"],
            Abi::Msvc => &["msvc"],
            Abi::Mingw => &["mingw"],
        }
    }

    pub fn parse(name: &str) -> Option<Abi> {
        [Abi::Gnu, Abi::Musl]
            .into_iter()
            .find(|abi| abi.selector_name() == Some(name))
    }
}

// ---------------------------------------------------------------------------
// Artifact kinds
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    AppImage,
    Archive,
    Deb,
    Rpm,
    Dmg,
    Pkg,
    Msi,
    Exe,
    Apk,
    Flatpak,
    Snap,
    Checksum,
    Signature,
    SourceArchive,
    DebugSymbols,
    Unknown,
}

impl AssetKind {
    pub const fn label(self) -> &'static str {
        match self {
            AssetKind::AppImage => "AppImage",
            AssetKind::Archive => "archive",
            AssetKind::Deb => "deb package",
            AssetKind::Rpm => "rpm package",
            AssetKind::Dmg => "macOS disk image",
            AssetKind::Pkg => "macOS package",
            AssetKind::Msi => "Windows installer",
            AssetKind::Exe => "Windows executable",
            AssetKind::Apk => "Android package",
            AssetKind::Flatpak => "Flatpak bundle",
            AssetKind::Snap => "Snap package",
            AssetKind::Checksum => "checksum sidecar",
            AssetKind::Signature => "signature sidecar",
            AssetKind::SourceArchive => "source archive",
            AssetKind::DebugSymbols => "debug symbols",
            AssetKind::Unknown => "unrecognized file",
        }
    }

    /// Sidecars and build metadata that must never be suggested as an
    /// installable executable.
    pub const fn is_sidecar(self) -> bool {
        matches!(
            self,
            AssetKind::Checksum
                | AssetKind::Signature
                | AssetKind::SourceArchive
                | AssetKind::DebugSymbols
        )
    }
}

// ---------------------------------------------------------------------------
// Filename classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Arch(Arch),
    Os(Os),
    Abi(Abi),
}

#[derive(Debug, Clone)]
pub struct SpannedToken {
    pub span: Range<usize>,
    pub token: Token,
}

#[derive(Debug, Clone)]
pub struct Classification {
    pub kind: AssetKind,
    pub arch: Option<Arch>,
    pub os: Option<Os>,
    pub abi: Option<Abi>,
    /// Byte ranges where the release version was found.
    pub version_spans: Vec<Range<usize>>,
    /// Recognized platform tokens (arch/os/abi), including duplicates.
    pub tokens: Vec<SpannedToken>,
    /// Contradictions between markers or between a marker and the extension.
    pub notes: Vec<String>,
}

impl Classification {
    /// Short human-readable summary for onboarding previews.
    pub fn summary(&self) -> String {
        let mut parts = vec![self.kind.label().to_string()];
        if let Some(os) = self.os {
            parts.push(format!("os={}", os.canonical()));
        }
        if let Some(arch) = self.arch {
            parts.push(format!("arch={}", arch.canonical()));
        }
        if let Some(abi) = self.abi {
            parts.push(format!("abi={}", abi.label()));
        }
        if self.version_spans.is_empty() {
            parts.push("version not found in filename".into());
        }
        parts.join(", ")
    }
}

struct Alias {
    text: &'static str,
    arch: Option<Arch>,
    os: Option<Os>,
    abi: Option<Abi>,
}

fn aliases() -> impl Iterator<Item = Alias> {
    [
        Arch::X86_64,
        Arch::X86,
        Arch::Aarch64,
        Arch::Arm,
        Arch::Riscv64,
        Arch::Ppc64le,
        Arch::S390x,
        Arch::Universal,
    ]
    .into_iter()
    .flat_map(|arch| {
        arch.aliases().iter().map(move |text| Alias {
            text,
            arch: Some(arch),
            os: None,
            abi: None,
        })
    })
    .chain(
        [Os::Linux, Os::Windows, Os::Macos]
            .into_iter()
            .flat_map(|os| {
                os.aliases().iter().map(move |text| Alias {
                    text,
                    arch: None,
                    os: Some(os),
                    abi: None,
                })
            }),
    )
    .chain(
        [Abi::Gnu, Abi::Musl, Abi::Msvc, Abi::Mingw]
            .into_iter()
            .flat_map(|abi| {
                abi.aliases().iter().map(move |text| Alias {
                    text,
                    arch: None,
                    os: None,
                    abi: Some(abi),
                })
            }),
    )
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn boundary_before(s: &str, pos: usize) -> bool {
    pos == 0 || s[..pos].chars().next_back().is_some_and(|c| !is_word(c))
}

fn boundary_after(s: &str, end: usize) -> bool {
    end == s.len() || s[end..].chars().next().is_some_and(|c| !is_word(c))
}

fn next_char_len(s: &str, pos: usize) -> usize {
    s[pos..].chars().next().map_or(1, char::len_utf8)
}

/// Longest alias that starts exactly at `pos` and is delimited on both sides.
fn alias_at(s: &str, pos: usize) -> Option<Alias> {
    if !boundary_before(s, pos) {
        return None;
    }
    aliases()
        .filter(|alias| {
            let end = pos + alias.text.len();
            s.get(pos..end)
                .is_some_and(|slice| slice.eq_ignore_ascii_case(alias.text))
                && boundary_after(s, end)
        })
        .max_by_key(|alias| alias.text.len())
}

fn set_once<T: Copy + PartialEq + fmt::Display>(
    slot: &mut Option<T>,
    value: T,
    label: &str,
    notes: &mut Vec<String>,
) {
    match *slot {
        None => *slot = Some(value),
        Some(existing) if existing != value => notes.push(format!(
            "contradictory {label} markers ({existing} and {value})"
        )),
        Some(_) => {}
    }
}

fn extension_os(lower: &str) -> Option<Os> {
    if lower.ends_with(".appimage") || lower.ends_with(".deb") || lower.ends_with(".rpm") {
        Some(Os::Linux)
    } else if lower.ends_with(".exe") || lower.ends_with(".msi") {
        Some(Os::Windows)
    } else if lower.ends_with(".dmg") || lower.ends_with(".pkg") {
        Some(Os::Macos)
    } else {
        None
    }
}

const CHECKSUM_SUFFIXES: &[&str] = &[
    ".sha256sum",
    ".sha512sum",
    ".sha1sum",
    ".md5sum",
    ".b2sum",
    ".intoto.jsonl",
    ".sha256",
    ".sha512",
    ".sha1",
    ".md5",
    ".digest",
];

const SIGNATURE_SUFFIXES: &[&str] = &[
    ".minisig",
    ".sigstore",
    ".asc",
    ".sig",
    ".pem",
    ".crt",
    ".sbom",
    ".spdx",
    ".spdx.json",
    ".sbom.json",
];

const DEBUG_SUFFIXES: &[&str] = &[".debuginfo", ".debug", ".dsym.zip", ".dwp", ".pdb"];

const DEBUG_MARKERS: &[&str] = &[
    "dbgsym",
    "debugsymbols",
    "debug-symbols",
    "debug_symbols",
    "debuginfos",
    "debug-info",
];

const INSTALLER_SUFFIXES: &[(&str, AssetKind)] = &[
    (".flatpakref", AssetKind::Flatpak),
    (".flatpak", AssetKind::Flatpak),
    (".appimage", AssetKind::AppImage),
    (".msi", AssetKind::Msi),
    (".pkg", AssetKind::Pkg),
    (".dmg", AssetKind::Dmg),
    (".deb", AssetKind::Deb),
    (".rpm", AssetKind::Rpm),
    (".apk", AssetKind::Apk),
    (".exe", AssetKind::Exe),
    (".snap", AssetKind::Snap),
];

const ARCHIVE_SUFFIXES: &[&str] = &[
    ".tar.zst", ".tar.bz2", ".tar.xz", ".tar.gz", ".tbz2", ".tgz", ".txz", ".tar", ".zip", ".7z",
];

fn ends_with_any(lower: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| lower.ends_with(suffix))
}

fn archive_stem(lower: &str) -> Option<&str> {
    ARCHIVE_SUFFIXES
        .iter()
        .find_map(|suffix| lower.strip_suffix(suffix))
}

fn contains_token(lower: &str, token: &str) -> bool {
    let mut pos = 0;
    while pos < lower.len() {
        if lower[pos..].starts_with(token)
            && boundary_before(lower, pos)
            && boundary_after(lower, pos + token.len())
        {
            return true;
        }
        pos += next_char_len(lower, pos);
    }
    false
}

fn asset_kind(lower: &str) -> AssetKind {
    let base = lower.rsplit('/').next().unwrap_or(lower);
    if matches!(
        base,
        "sha256sums"
            | "sha256sums.txt"
            | "sha512sums"
            | "sha512sums.txt"
            | "checksums"
            | "checksums.txt"
            | "checksums.sha256"
            | "digests.txt"
    ) || ends_with_any(lower, CHECKSUM_SUFFIXES)
    {
        return AssetKind::Checksum;
    }
    if ends_with_any(lower, SIGNATURE_SUFFIXES) {
        return AssetKind::Signature;
    }
    if ends_with_any(lower, DEBUG_SUFFIXES)
        || DEBUG_MARKERS.iter().any(|marker| lower.contains(marker))
    {
        return AssetKind::DebugSymbols;
    }
    for (suffix, kind) in INSTALLER_SUFFIXES {
        if lower.ends_with(suffix) {
            return *kind;
        }
    }
    if let Some(stem) = archive_stem(lower) {
        if ["source", "sources", "src"]
            .iter()
            .any(|t| contains_token(stem, t))
        {
            return AssetKind::SourceArchive;
        }
        return AssetKind::Archive;
    }
    AssetKind::Unknown
}

/// Classify one release asset against its release version.
pub fn classify(name: &str, version: &str) -> Classification {
    let lower = name.to_ascii_lowercase();
    let kind = asset_kind(&lower);
    let mut arch = None;
    let mut os = None;
    let mut abi = None;
    let mut tokens = Vec::new();
    let mut notes = Vec::new();

    let mut pos = 0;
    while pos < name.len() {
        if let Some(alias) = alias_at(name, pos) {
            let end = pos + alias.text.len();
            let span = pos..end;
            if let Some(value) = alias.arch {
                set_once(&mut arch, value, "architecture", &mut notes);
                tokens.push(SpannedToken {
                    span: span.clone(),
                    token: Token::Arch(value),
                });
            }
            if let Some(value) = alias.os {
                set_once(&mut os, value, "platform", &mut notes);
                tokens.push(SpannedToken {
                    span: span.clone(),
                    token: Token::Os(value),
                });
            }
            if let Some(value) = alias.abi {
                set_once(&mut abi, value, "ABI", &mut notes);
                tokens.push(SpannedToken {
                    span,
                    token: Token::Abi(value),
                });
            }
            pos = end;
        } else {
            pos += next_char_len(name, pos);
        }
    }

    if let (Some(marker), Some(extension)) = (os, extension_os(&lower)) {
        if marker != extension {
            notes.push(format!(
                "filename marks {} but the extension implies {}",
                marker.canonical(),
                extension.canonical()
            ));
        }
    } else if os.is_none() {
        os = extension_os(&lower);
    }

    Classification {
        kind,
        arch,
        os,
        abi,
        version_spans: find_version_spans(name, version),
        tokens,
        notes,
    }
}

// ---------------------------------------------------------------------------
// Version detection
// ---------------------------------------------------------------------------

fn core_version(version: &str) -> &str {
    version.trim().trim_start_matches(['v', 'V'])
}

fn is_separator(c: char) -> bool {
    matches!(c, '.' | '-' | '_')
}

/// Compare `core` at `start`, treating `.`/`-`/`_` as interchangeable.
fn match_core(name: &str, start: usize, core: &str) -> Option<usize> {
    let mut pos = start;
    for expected in core.chars() {
        let actual = name.get(pos..)?.chars().next()?;
        let matches = if is_separator(expected) {
            is_separator(actual)
        } else {
            actual.eq_ignore_ascii_case(&expected)
        };
        if !matches {
            return None;
        }
        pos += actual.len_utf8();
    }
    Some(pos)
}

/// Reject `1.2` inside `1.2.3`: a trailing separator plus digit means the
/// version token continues.
fn complete_version_end(name: &str, end: usize) -> bool {
    if !boundary_after(name, end) {
        return false;
    }
    let Some(next) = name.get(end..).and_then(|s| s.chars().next()) else {
        return true;
    };
    if is_separator(next)
        && let Some(after) = name
            .get(end + next.len_utf8()..)
            .and_then(|s| s.chars().next())
        && after.is_ascii_digit()
    {
        return false;
    }
    true
}

/// Reject a version match that starts inside a longer dotted numeric token,
/// such as `1.2.3` inside `1.1.2.3`. Only `.` is treated as intra-version here:
/// `-` and `_` also separate application-name or architecture components
/// (`gtk4-1.2.3`, `app-x86_64-1.2.3`), so rejecting those would lose valid
/// files.
fn intra_version_start(name: &str, pos: usize) -> bool {
    let Some(previous) = name[..pos].chars().next_back() else {
        return false;
    };
    if previous != '.' {
        return false;
    }
    let token = name[..pos - 1]
        .rsplit(|c: char| is_separator(c) || !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or("");
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())
}

/// Match the release version at exactly `pos`, accepting an optional leading
/// `v`/`V` and interchangeable separators.
fn match_version(name: &str, pos: usize, version: &str) -> Option<usize> {
    let core = core_version(version);
    if core.is_empty() || !boundary_before(name, pos) || intra_version_start(name, pos) {
        return None;
    }
    if let Some(prefix) = name[pos..].chars().next()
        && matches!(prefix, 'v' | 'V')
        && let Some(end) = match_core(name, pos + prefix.len_utf8(), core)
        && complete_version_end(name, end)
    {
        return Some(end);
    }
    let end = match_core(name, pos, core)?;
    complete_version_end(name, end).then_some(end)
}

pub fn find_version_spans(name: &str, version: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let mut pos = 0;
    while pos < name.len() {
        if let Some(end) = match_version(name, pos, version) {
            spans.push(pos..end);
            pos = end;
        } else {
            pos += next_char_len(name, pos);
        }
    }
    spans
}

// ---------------------------------------------------------------------------
// Selector rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Version,
    Arch(Arch),
    Os(Os),
    Abi(Abi),
}

#[derive(Debug, Clone)]
pub struct Selector {
    raw: String,
    parts: Vec<Part>,
}

impl Selector {
    pub fn parse(raw: &str) -> Result<Selector> {
        ensure!(!raw.is_empty(), "asset_selector must not be empty");
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' => {
                    if chars.peek() == Some(&'{') {
                        chars.next();
                        literal.push('{');
                        continue;
                    }
                    if !literal.is_empty() {
                        parts.push(Part::Literal(std::mem::take(&mut literal)));
                    }
                    let mut token = String::new();
                    let mut closed = false;
                    for c in chars.by_ref() {
                        if c == '}' {
                            closed = true;
                            break;
                        }
                        ensure!(
                            c != '{',
                            "nested '{{' in asset_selector {raw:?}; escape literal braces as '{{{{'"
                        );
                        token.push(c);
                    }
                    ensure!(closed, "unclosed '{{' in asset_selector {raw:?}");
                    parts.push(parse_token(&token, raw)?);
                }
                '}' => {
                    if chars.peek() == Some(&'}') {
                        chars.next();
                        literal.push('}');
                    } else {
                        bail!("unescaped '}}' in asset_selector {raw:?}; escape it as '}}}}'");
                    }
                }
                _ => literal.push(c),
            }
        }
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        ensure!(!parts.is_empty(), "asset_selector must not be empty");
        Ok(Selector {
            raw: raw.to_owned(),
            parts,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Match an asset filename, URL path, or full URL. The broader labels let
    /// link-scraped sources pin version directories while generated filename
    /// rules continue to match ordinary GitHub assets.
    pub fn matches_asset(&self, asset: &Asset, version: &str) -> bool {
        self.matches(&asset.name, version)
            || self.matches(asset.url.path(), version)
            || self.matches(asset.url.as_str(), version)
    }

    pub fn matches(&self, name: &str, version: &str) -> bool {
        let mut pos = 0;
        for part in &self.parts {
            let end = match part {
                Part::Literal(literal) => {
                    let Some(slice) = name.get(pos..pos + literal.len()) else {
                        return false;
                    };
                    if !slice.eq_ignore_ascii_case(literal) {
                        return false;
                    }
                    pos + literal.len()
                }
                Part::Version => match match_version(name, pos, version) {
                    Some(end) => end,
                    None => return false,
                },
                Part::Arch(arch) => match match_aliases(name, pos, arch.aliases()) {
                    Some(end) => end,
                    None => return false,
                },
                Part::Os(os) => match match_aliases(name, pos, os.aliases()) {
                    Some(end) => end,
                    None => return false,
                },
                Part::Abi(abi) => match abi.selector_name() {
                    Some(_) => match match_aliases(name, pos, abi.aliases()) {
                        Some(end) => end,
                        None => return false,
                    },
                    None => return false, // constructors never create these
                },
            };
            pos = end;
        }
        pos == name.len()
    }
}

fn parse_token(token: &str, raw: &str) -> Result<Part> {
    let part = match token {
        "version" => Part::Version,
        other => {
            let (kind, class) = other.split_once(':').with_context(|| {
                format!(
                    "unknown placeholder '{{{other}}}' in asset_selector {raw:?} \
                     (expected {{version}}, {{arch:CLASS}}, {{os:CLASS}} or {{abi:CLASS}})"
                )
            })?;
            match kind {
                "arch" => Part::Arch(Arch::parse(class).with_context(|| {
                    format!(
                        "unknown architecture class '{class}' in asset_selector {raw:?} \
                         (expected x86_64, x86, aarch64, arm, riscv64, ppc64le, s390x or universal)"
                    )
                })?),
                "os" => Part::Os(Os::parse(class).with_context(|| {
                    format!(
                        "unknown platform class '{class}' in asset_selector {raw:?} \
                         (expected linux, windows or macos)"
                    )
                })?),
                "abi" => Part::Abi(Abi::parse(class).with_context(|| {
                    format!(
                        "unknown ABI class '{class}' in asset_selector {raw:?} \
                         (expected gnu or musl)"
                    )
                })?),
                _ => bail!(
                    "unknown placeholder '{{{other}}}' in asset_selector {raw:?} \
                     (expected {{version}}, {{arch:CLASS}}, {{os:CLASS}} or {{abi:CLASS}})"
                ),
            }
        }
    };
    Ok(part)
}

fn match_aliases(name: &str, pos: usize, aliases: &[&str]) -> Option<usize> {
    if !boundary_before(name, pos) {
        return None;
    }
    aliases
        .iter()
        .filter_map(|alias| {
            let end = pos + alias.len();
            name.get(pos..end)
                .filter(|slice| slice.eq_ignore_ascii_case(alias) && boundary_after(name, end))
                .map(|_| end)
        })
        .max()
}

/// A compiled selection rule: the reusable selector or the legacy/hand-written
/// regex override.
#[derive(Debug, Clone)]
pub enum AssetRule {
    Selector(Selector),
    Regex { raw: String, regex: regex::Regex },
}

impl AssetRule {
    pub fn selector(raw: &str) -> Result<AssetRule> {
        Ok(AssetRule::Selector(Selector::parse(raw)?))
    }

    pub fn regex(raw: &str) -> Result<AssetRule> {
        Ok(AssetRule::Regex {
            raw: raw.to_owned(),
            regex: regex::Regex::new(raw).with_context(|| format!("bad asset_regex {raw:?}"))?,
        })
    }

    pub fn describe(&self) -> &str {
        match self {
            AssetRule::Selector(selector) => selector.as_str(),
            AssetRule::Regex { raw, .. } => raw,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            AssetRule::Selector(_) => "asset_selector",
            AssetRule::Regex { .. } => "asset_regex",
        }
    }

    pub fn matches(&self, name: &str, version: &str) -> bool {
        match self {
            AssetRule::Selector(selector) => selector.matches(name, version),
            AssetRule::Regex { regex, .. } => regex.is_match(name),
        }
    }

    /// Match an asset's filename, URL path, or full URL. `asset_regex` remains
    /// filename-only for compatibility; selectors can target link paths.
    pub fn matches_asset(&self, asset: &Asset, version: &str) -> bool {
        match self {
            AssetRule::Regex { .. } => self.matches(&asset.name, version),
            AssetRule::Selector(selector) => selector.matches_asset(asset, version),
        }
    }
}

/// Compatibility policy for a source that historically accepted multiple
/// assets without an explicit rule. Explicit rules always require uniqueness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetFallback {
    /// `html-links` kept the lexicographically largest asset URL per version.
    LargestUrl,
    /// External provider plugins choose their first asset.
    First,
}

/// Result of applying the configured rule, including all candidates for
/// diagnostics and the legacy fallback used when no rule is configured.
#[derive(Debug)]
pub struct AssetSelection<'a> {
    pub rule: Option<AssetRule>,
    pub matching: Vec<&'a Asset>,
    pub selected: Option<&'a Asset>,
    pub fallback: Option<AssetFallback>,
}

/// Apply `rule` to `assets`, falling back to the source's historical choice
/// only when no rule is configured. A rule with zero or several matches leaves
/// `selected` empty so callers can report all candidates.
pub fn select<'a>(
    rule: Option<AssetRule>,
    assets: &'a [Asset],
    version: &str,
    fallback: Option<AssetFallback>,
) -> AssetSelection<'a> {
    let matching = candidates(rule.as_ref(), assets, version);
    let fallback = if rule.is_none() { fallback } else { None };
    let selected = match matching.as_slice() {
        [asset] => Some(*asset),
        [] => None,
        _ => match fallback {
            Some(AssetFallback::LargestUrl) => matching
                .iter()
                .copied()
                .max_by(|a, b| a.url.as_str().cmp(b.url.as_str())),
            Some(AssetFallback::First) => matching.first().copied(),
            None => None,
        },
    };
    AssetSelection {
        rule,
        matching,
        selected,
        fallback,
    }
}

/// All assets the rule accepts. `None` means no rule is configured.
pub fn candidates<'a>(
    rule: Option<&AssetRule>,
    assets: &'a [Asset],
    version: &str,
) -> Vec<&'a Asset> {
    assets
        .iter()
        .filter(|asset| rule.is_none_or(|rule| rule.matches_asset(asset, version)))
        .collect()
}

// ---------------------------------------------------------------------------
// Rule generation and host suitability
// ---------------------------------------------------------------------------

fn escape_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            _ => out.push(c),
        }
    }
    out
}

/// Build a reusable selector from a confirmed asset filename. Version and
/// recognized platform tokens become placeholders; everything else is
/// preserved literally, including build flavors and the extension.
pub fn generate_selector(name: &str, version: &str) -> Result<String> {
    let classification = classify(name, version);
    ensure!(
        classification.notes.is_empty(),
        "cannot derive a selector for {name:?}: {}",
        classification.notes.join("; ")
    );
    ensure!(
        !matches!(
            classification.kind,
            AssetKind::Checksum
                | AssetKind::Signature
                | AssetKind::SourceArchive
                | AssetKind::DebugSymbols
        ),
        "{} is a sidecar or metadata artifact, not an installable build",
        classification.kind.label()
    );

    let mut replacements: Vec<(Range<usize>, String)> = classification
        .version_spans
        .iter()
        .map(|span| (span.clone(), "{version}".to_string()))
        .collect();
    for token in &classification.tokens {
        let replacement = match token.token {
            Token::Arch(arch) => format!("{{arch:{}}}", arch.canonical()),
            Token::Os(os) => format!("{{os:{}}}", os.canonical()),
            Token::Abi(abi) => match abi.selector_name() {
                Some(_) => format!("{{abi:{}}}", abi.label()),
                // msvc/mingw are platform evidence, not selector classes.
                None => continue,
            },
        };
        replacements.push((token.span.clone(), replacement));
    }
    replacements.sort_by_key(|(span, _)| span.start);

    let mut selector = String::new();
    let mut pos = 0;
    for (span, replacement) in replacements {
        ensure!(
            span.start >= pos,
            "internal error: overlapping filename tokens in {name:?}"
        );
        selector.push_str(&escape_literal(&name[pos..span.start]));
        selector.push_str(&replacement);
        pos = span.end;
    }
    selector.push_str(&escape_literal(&name[pos..]));

    let parsed = Selector::parse(&selector)
        .with_context(|| format!("generated selector for {name:?} is invalid"))?;
    ensure!(
        parsed.matches(name, version),
        "generated selector {selector:?} does not select the confirmed asset {name:?}"
    );
    Ok(selector)
}

/// Why an asset is or is not suggested for generic AppImage onboarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Suitability {
    Suggested,
    Uncertain(Vec<String>),
    Incompatible(Vec<String>),
    Excluded(String),
}

impl Suitability {
    pub fn reason(&self) -> Option<String> {
        match self {
            Suitability::Suggested => None,
            Suitability::Uncertain(notes) | Suitability::Incompatible(notes) => {
                Some(notes.join("; "))
            }
            Suitability::Excluded(reason) => Some(reason.clone()),
        }
    }
}

pub fn appimage_suitability(
    classification: &Classification,
    host_arch: Option<Arch>,
) -> Suitability {
    if matches!(
        classification.kind,
        AssetKind::Checksum
            | AssetKind::Signature
            | AssetKind::SourceArchive
            | AssetKind::DebugSymbols
    ) {
        return Suitability::Excluded(format!(
            "{} is not an executable",
            classification.kind.label()
        ));
    }
    if classification.kind == AssetKind::Archive {
        return Suitability::Excluded(
            "archive requires an explicit archive install configuration".into(),
        );
    }
    if classification.kind != AssetKind::AppImage {
        return Suitability::Incompatible(vec![format!(
            "{} is not an AppImage",
            classification.kind.label()
        )]);
    }

    let mut hard = classification.notes.clone();
    let mut soft = Vec::new();
    if let Some(os) = classification.os
        && os != Os::Linux
    {
        hard.push(format!("platform {} does not match Linux", os.canonical()));
    }
    match (classification.arch, host_arch) {
        (Some(arch), Some(host)) if arch != host => hard.push(format!(
            "architecture {} does not match host {}",
            arch.canonical(),
            host.canonical()
        )),
        (Some(_), Some(_)) => {}
        (Some(_), None) => soft.push("host architecture is unknown; verify manually".into()),
        (None, _) => soft.push("architecture is not recognized in the filename".into()),
    }
    if classification.abi == Some(Abi::Musl) {
        soft.push("musl ABI differs from a typical glibc host; verify it runs".into());
    }

    if !hard.is_empty() {
        Suitability::Incompatible(hard)
    } else if !soft.is_empty() {
        Suitability::Uncertain(soft)
    } else {
        Suitability::Suggested
    }
}

/// If `pattern` is an anchored regex that pins exactly one literal filename,
/// return that filename. Used to offer a reviewed replacement for legacy
/// onboarding output without touching general hand-authored filters.
pub fn exact_pin_literal(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    if inner.is_empty() {
        return None;
    }
    let mut literal = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let escaped = chars.next()?;
            // `\d`, `\w`, ... are metacharacters; `\.` and friends are literal.
            if escaped.is_ascii_alphanumeric() {
                return None;
            }
            literal.push(escaped);
        } else if ".*+?()[]{}|^$".contains(c) {
            return None;
        } else {
            literal.push(c);
        }
    }
    Some(literal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cls(name: &str) -> Classification {
        classify(name, "1.2.3")
    }

    fn asset(name: &str) -> Asset {
        Asset {
            name: name.into(),
            url: url::Url::parse(&format!("https://example.com/{name}")).unwrap(),
            size: None,
            digest: None,
            digest_source: None,
            signature_url: None,
            signature_source: None,
            signature_ambiguous: Vec::new(),
        }
    }

    #[test]
    fn architecture_aliases_stay_distinct() {
        for (name, expected) in [
            ("tool-1.2.3-linux-x86_64.AppImage", Arch::X86_64),
            ("tool-1.2.3-linux-amd64.AppImage", Arch::X86_64),
            ("tool-1.2.3-linux-x64.AppImage", Arch::X86_64),
            ("tool-1.2.3-linux-x86-64.AppImage", Arch::X86_64),
            ("tool-1.2.3-linux-aarch64.AppImage", Arch::Aarch64),
            ("tool-1.2.3-linux-arm64.AppImage", Arch::Aarch64),
            ("tool-1.2.3-linux-i686.AppImage", Arch::X86),
            ("tool-1.2.3-linux-x86.AppImage", Arch::X86),
            ("tool-1.2.3-linux-armv7l.AppImage", Arch::Arm),
            ("tool-1.2.3-linux-armhf.AppImage", Arch::Arm),
            ("tool-1.2.3-macos-universal.dmg", Arch::Universal),
        ] {
            assert_eq!(cls(name).arch, Some(expected), "{name}");
        }
        // 64-bit aliases must not be reported as 32-bit and vice versa.
        assert_eq!(cls("tool-x86_64.AppImage").arch, Some(Arch::X86_64));
        assert_eq!(cls("tool-x86.AppImage").arch, Some(Arch::X86));
        assert_eq!(cls("tool-i686.AppImage").arch, Some(Arch::X86));
        // `arm64e` is a distinct Apple variant, not plain arm64.
        assert_eq!(cls("tool-arm64e.AppImage").arch, None);
        // App names containing an alias are not tokens.
        assert_eq!(cls("LinuxCNC-1.2.3.AppImage").os, Some(Os::Linux)); // extension
        assert_eq!(cls("LinuxCNC-1.2.3.tar.gz").os, None);
        assert_eq!(cls("armadillo-1.2.3.AppImage").arch, None);
    }

    #[test]
    fn platform_triples_and_abi_variants_are_recognized() {
        let gnu = cls("Example-1.2.3-x86_64-unknown-linux-gnu.tar.gz");
        assert_eq!(gnu.os, Some(Os::Linux));
        assert_eq!(gnu.arch, Some(Arch::X86_64));
        assert_eq!(gnu.abi, Some(Abi::Gnu));
        assert_eq!(gnu.kind, AssetKind::Archive);

        let musl = cls("Example-1.2.3-linux-musl-aarch64.AppImage");
        assert_eq!(musl.os, Some(Os::Linux));
        assert_eq!(musl.arch, Some(Arch::Aarch64));
        assert_eq!(musl.abi, Some(Abi::Musl));

        let windows = cls("Example-1.2.3-x86_64-pc-windows-msvc.zip");
        assert_eq!(windows.os, Some(Os::Windows));
        assert_eq!(windows.arch, Some(Arch::X86_64));
        assert_eq!(windows.abi, Some(Abi::Msvc));

        let mac = cls("Example-1.2.3-aarch64-apple-darwin.tar.gz");
        assert_eq!(mac.os, Some(Os::Macos));
        assert_eq!(mac.arch, Some(Arch::Aarch64));

        let contradictory = cls("Example-1.2.3-linux-windows-x86_64.AppImage");
        assert!(!contradictory.notes.is_empty(), "{contradictory:?}");
    }

    #[test]
    fn sidecars_sources_symbols_and_installers_are_classified() {
        for name in [
            "app-1.2.3-x86_64.AppImage.sha256",
            "SHA256SUMS",
            "checksums.txt",
        ] {
            assert_eq!(cls(name).kind, AssetKind::Checksum, "{name}");
        }
        for name in ["app-1.2.3.AppImage.asc", "app-1.2.3.AppImage.sig"] {
            assert_eq!(cls(name).kind, AssetKind::Signature, "{name}");
        }
        for name in [
            "app-1.2.3-source.tar.gz",
            "app-1.2.3-src.zip",
            "source-1.2.3.tar.xz",
        ] {
            assert_eq!(cls(name).kind, AssetKind::SourceArchive, "{name}");
        }
        for name in [
            "app-1.2.3-debugsymbols.zip",
            "app-1.2.3-dbgsym.deb",
            "app-1.2.3.debug",
            "app-1.2.3.dSYM.zip",
        ] {
            assert_eq!(cls(name).kind, AssetKind::DebugSymbols, "{name}");
        }
        for (name, kind) in [
            ("app-1.2.3.deb", AssetKind::Deb),
            ("app-1.2.3.rpm", AssetKind::Rpm),
            ("app-1.2.3.dmg", AssetKind::Dmg),
            ("app-1.2.3.msi", AssetKind::Msi),
            ("app-1.2.3.exe", AssetKind::Exe),
            ("app-1.2.3.tar.gz", AssetKind::Archive),
            ("app-1.2.3.AppImage", AssetKind::AppImage),
        ] {
            assert_eq!(cls(name).kind, kind, "{name}");
        }
        // A debug *build* flavor is an executable, not a symbols sidecar.
        assert_eq!(cls("app-1.2.3-debug.AppImage").kind, AssetKind::AppImage);
    }

    #[test]
    fn version_detection_handles_prefixes_separators_and_adjacent_digits() {
        assert_eq!(
            generate_selector("Example-1.2.3-linux-x86_64.AppImage", "v1.2.3").unwrap(),
            "Example-{version}-{os:linux}-{arch:x86_64}.AppImage"
        );
        assert_eq!(
            generate_selector("Example-v1.2.3-linux-aarch64.AppImage", "1.2.3").unwrap(),
            "Example-{version}-{os:linux}-{arch:aarch64}.AppImage"
        );
        assert_eq!(
            generate_selector("Foo-2024.06.12-x86_64.AppImage", "2024.06.12").unwrap(),
            "Foo-{version}-{arch:x86_64}.AppImage"
        );
        assert_eq!(
            generate_selector("llama-b1234-bin-linux-x64.tar.gz", "b1234").unwrap(),
            "llama-{version}-bin-{os:linux}-{arch:x86_64}.tar.gz"
        );
        // Separator spelling may differ between tag and filename.
        let separated = generate_selector("Example-1-2-3-linux-x86_64.AppImage", "1.2.3").unwrap();
        assert_eq!(
            separated,
            "Example-{version}-{os:linux}-{arch:x86_64}.AppImage"
        );
        // A prefix inside the release version must not swallow a longer number.
        let spans = find_version_spans("Example-1.2.3-linux-x86_64.AppImage", "1.2");
        assert!(spans.is_empty(), "{spans:?}");
        // Nor may a version be lifted out of the middle of a longer dotted
        // numeric token, while digit-suffixed application names still work.
        let spans = find_version_spans("Example-1.1.2.3-linux-x86_64.AppImage", "1.2.3");
        assert!(spans.is_empty(), "{spans:?}");
        let spans = find_version_spans("gtk4-1.2.3-linux-x86_64.AppImage", "1.2.3");
        assert_eq!(spans.len(), 1);
        assert_eq!(
            &"gtk4-1.2.3-linux-x86_64.AppImage"[spans[0].clone()],
            "1.2.3"
        );
        // Digits in application names are preserved literally.
        assert_eq!(
            generate_selector("7zip-19.00-linux-x86_64.AppImage", "19.00").unwrap(),
            "7zip-{version}-{os:linux}-{arch:x86_64}.AppImage"
        );
        assert_eq!(
            generate_selector("gtk4-1.2.3-linux-x86_64.AppImage", "1.2.3").unwrap(),
            "gtk4-{version}-{os:linux}-{arch:x86_64}.AppImage"
        );
        // No version token: keep the stable parts and say so.
        let versionless = generate_selector("Example-linux-x86_64.AppImage", "1.2.3").unwrap();
        assert_eq!(versionless, "Example-{os:linux}-{arch:x86_64}.AppImage");
        assert!(
            cls("Example-linux-x86_64.AppImage")
                .version_spans
                .is_empty()
        );
    }

    #[test]
    fn selectors_survive_releases_but_keep_platform_and_flavor() {
        let selector = generate_selector("Example-1.2.3-linux-x86_64.AppImage", "v1.2.3").unwrap();
        let rule = AssetRule::selector(&selector).unwrap();
        for (ok, version) in [
            ("Example-1.2.4-linux-x86_64.AppImage", "1.2.4"),
            ("Example-2.0.0-linux-amd64.AppImage", "2.0.0"),
            ("Example-1.3.0-linux-x64.APPIMAGE", "1.3.0"),
            ("example-1.3.1-Linux-X86_64.AppImage", "1.3.1"),
            ("Example-1.2.5-linux-x86_64.AppImage", "1.2.5"),
        ] {
            assert!(rule.matches(ok, version), "{ok} @ {version}");
        }
        for (bad, version) in [
            ("Example-1.2.4-linux-aarch64.AppImage", "1.2.4"),
            ("Example-1.2.4-windows-x86_64.exe", "1.2.4"),
            ("Example-1.2.4-linux-x86_64.AppImage.sha256", "1.2.4"),
            ("Example-1.2.4-linux-x86_64-debug.AppImage", "1.2.4"),
            ("Other-1.2.4-linux-x86_64.AppImage", "1.2.4"),
            // A different release's version cannot satisfy {version}.
            ("Example-1.2.3-linux-x86_64.AppImage", "1.2.4"),
        ] {
            assert!(!rule.matches(bad, version), "{bad} @ {version}");
        }

        let cuda = generate_selector("Example-1.2.3-linux-x86_64-cuda.AppImage", "1.2.3").unwrap();
        assert_eq!(
            cuda,
            "Example-{version}-{os:linux}-{arch:x86_64}-cuda.AppImage"
        );
        let cuda_rule = AssetRule::selector(&cuda).unwrap();
        assert!(cuda_rule.matches("Example-1.2.4-linux-amd64-cuda.AppImage", "1.2.4"));
        assert!(!cuda_rule.matches("Example-1.2.4-linux-amd64.AppImage", "1.2.4"));
    }

    #[test]
    fn selectors_match_filenames_url_paths_and_full_urls() {
        let asset = Asset {
            name: "tool.AppImage".into(),
            url: "https://example.com/releases/1.2.3/tool.AppImage"
                .parse()
                .unwrap(),
            size: None,
            digest: None,
            digest_source: None,
            signature_url: None,
            signature_source: None,
            signature_ambiguous: Vec::new(),
        };
        let full = Selector::parse("https://example.com/releases/{version}/tool.AppImage").unwrap();
        assert!(full.matches_asset(&asset, "1.2.3"));
        assert!(!full.matches_asset(&asset, "1.2.4"));
        let path = Selector::parse("/releases/{version}/tool.AppImage").unwrap();
        assert!(path.matches_asset(&asset, "1.2.3"));
        let filename = Selector::parse("tool-{version}.AppImage").unwrap();
        assert!(!filename.matches_asset(&asset, "1.2.3"));

        // Hand-authored regex overrides remain filename-only.
        let regex = AssetRule::regex("^https://").unwrap();
        assert!(!regex.matches_asset(&asset, "1.2.3"));
    }

    #[test]
    fn explicit_rules_ignore_legacy_fallbacks() {
        let rule = AssetRule::selector("tool-{version}.AppImage").unwrap();
        let unique = [
            asset("tool-1.2.3.AppImage"),
            asset("tool-1.2.3-arm64.AppImage"),
        ];
        let selection = select(
            Some(rule.clone()),
            &unique,
            "1.2.3",
            Some(AssetFallback::LargestUrl),
        );
        assert_eq!(selection.selected.unwrap().name, "tool-1.2.3.AppImage");
        assert_eq!(selection.fallback, None);

        let ambiguous = [
            asset("tool-1.2.3.AppImage"),
            Asset {
                name: "tool-1.2.3.AppImage".into(),
                url: "https://mirror.example.com/tool-1.2.3.AppImage"
                    .parse()
                    .unwrap(),
                size: None,
                digest: None,
                digest_source: None,
                signature_url: None,
                signature_source: None,
                signature_ambiguous: Vec::new(),
            },
        ];
        let selection = select(Some(rule), &ambiguous, "1.2.3", Some(AssetFallback::First));
        assert!(selection.selected.is_none());
        assert_eq!(selection.matching.len(), 2);
    }

    #[test]
    fn missing_or_conflicting_metadata_is_never_guessed() {
        let missing = cls("Example-1.2.3.AppImage");
        assert_eq!(missing.arch, None);
        assert!(matches!(
            appimage_suitability(&missing, Some(Arch::X86_64)),
            Suitability::Uncertain(_)
        ));

        let conflict = cls("Example-1.2.3-linux-windows-x86_64.AppImage");
        assert!(matches!(
            appimage_suitability(&conflict, Some(Arch::X86_64)),
            Suitability::Incompatible(_)
        ));

        let other_arch = cls("Example-1.2.3-linux-aarch64.AppImage");
        assert!(matches!(
            appimage_suitability(&other_arch, Some(Arch::X86_64)),
            Suitability::Incompatible(_)
        ));

        let musl = cls("Example-1.2.3-linux-musl-x86_64.AppImage");
        assert!(matches!(
            appimage_suitability(&musl, Some(Arch::X86_64)),
            Suitability::Uncertain(_)
        ));

        let sidecar = cls("Example-1.2.3-linux-x86_64.AppImage.sha256");
        assert!(matches!(
            appimage_suitability(&sidecar, Some(Arch::X86_64)),
            Suitability::Excluded(_)
        ));
        let archive = cls("Example-1.2.3-linux-x86_64.tar.gz");
        assert!(matches!(
            appimage_suitability(&archive, Some(Arch::X86_64)),
            Suitability::Excluded(_)
        ));
        let windows = cls("Example-1.2.3-windows-x86_64.exe");
        assert!(matches!(
            appimage_suitability(&windows, Some(Arch::X86_64)),
            Suitability::Incompatible(_)
        ));
    }

    #[test]
    fn ambiguous_matches_are_returned_not_silently_resolved() {
        let selector = generate_selector("Example-1.2.3-linux-x86_64.AppImage", "1.2.3").unwrap();
        let rule = AssetRule::selector(&selector).unwrap();
        let assets = [
            asset("Example-1.2.4-linux-x86_64.AppImage"),
            asset("Example-1.2.4-linux-amd64.AppImage"),
            asset("Example-1.2.4-linux-aarch64.AppImage"),
        ];
        let matched = candidates(Some(&rule), &assets, "1.2.4");
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0].name, assets[0].name);
        assert_eq!(matched[1].name, assets[1].name);
    }

    #[test]
    fn selectors_reject_invalid_placeholders_and_braces() {
        for raw in [
            "",
            "{version",
            "x-version}",
            "{unknown}",
            "{arch:sparc}",
            "{os:beos}",
            "{abi:msvc}",
            "{{version}",
        ] {
            assert!(Selector::parse(raw).is_err(), "{raw:?}");
        }
        let literal = Selector::parse("{{literal}}-{version}.AppImage").unwrap();
        assert!(literal.matches("{literal}-1.2.3.AppImage", "1.2.3"));
    }

    #[test]
    fn exact_pins_are_detected_but_general_filters_are_not() {
        let pin = format!("^{}$", regex::escape("Example-1.2.3-linux-x86_64.AppImage"));
        assert_eq!(
            exact_pin_literal(&pin).as_deref(),
            Some("Example-1.2.3-linux-x86_64.AppImage")
        );
        assert_eq!(
            exact_pin_literal(r"^Example-1\.2\.3-AppImage$").as_deref(),
            Some("Example-1.2.3-AppImage")
        );
        for pattern in [
            r"\.AppImage$",
            r"^Example-.*\.AppImage$",
            r"^Example-\d+\.\d+\.\d+\.AppImage$",
            r"^Example-1\.2\.3-AppImage",
            "^$",
        ] {
            assert_eq!(exact_pin_literal(pattern), None, "{pattern}");
        }
    }

    #[test]
    fn regex_override_keeps_unique_candidate_semantics() {
        let rule = AssetRule::regex(r"\.AppImage$").unwrap();
        let assets = [
            asset("a-linux-x86_64.AppImage"),
            asset("a-windows-x86_64.AppImage"),
            asset("a-linux-x86_64.AppImage.sha256"),
        ];
        assert_eq!(candidates(Some(&rule), &assets, "1.0.0").len(), 2);
    }
}
