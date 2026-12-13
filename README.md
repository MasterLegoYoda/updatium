# updatium

Software updates do not all come from a package manager. An AppImage might live
on GitHub, a container in a registry, and a tool you built yourself in a Git
checkout. Updatium brings those different release channels into one Linux update
workflow: discover versions, review what will change, and apply updates using
the installation method configured for each app.

Use it from the command line or the terminal dashboard. Start with guided
onboarding, describe an existing installation with a version probe, or extend
the engine with provider and installer plugins. Updates can have side effects:
review your configuration and the recovery guidance before applying them.

## Find your way

- **Get started:** [Install](#install) and try the [quickstart](#quickstart).
- **Configure:** [runtime layout](#runtime-layout), [global config](#global-configtoml),
  [app files and provider fields](#app-files-appsdidtoml), and [update policies](#update-policies).
- **Operate safely:** [plans, verification, and recovery](#update-plans-verification-and-recovery),
  [cleanup](#untracking-uninstalling-and-cleanup), and the [security model](#security-model).
- **Go further:** [CLI and dashboard](#cli), [external providers](#external-provider-protocol-v2),
  [installer plugins](#installer-plugins), and [development](#development).

## Supported channels

Providers discover releases from these sources:

| Channel | Provider id | Example |
|---|---|---|
| GitHub release assets | `github-releases` | FreeCAD AppImages |
| Vendor website links | `html-links` | scraped `.AppImage` downloads |
| Self-managed version managers | `command` | nvm / pyenv |
| Build-from-source repos | `source-build` | llama.cpp (`b1234` tags) |
| Docker image tags | `docker-registry` | Docker Hub, ghcr.io (lobe-chat, open-webui) |
| apt repositories | `apt` | htop (track-only, or apply via sudo) |
| Flatpak remotes | `flatpak` | Firefox on Flathub |

Providers discover releases; installers publish the selected artifacts. External
providers and installer plugins use the same engine lifecycle as their builtin
counterparts. Builtin command, package-manager, Docker, and source-build flows
still have explicit engine dispatch because their apply operations differ.
The engine is also a reusable library.

## Install

Download a Linux x86-64 or ARM64 build from the [releases page](https://github.com/MasterLegoYoda/updatium/releases),
or build and install from source below. Release binaries are statically linked
with musl, so they do not require Ubuntu's shared libraries. They still require
a compatible Linux kernel and CPU; HTTPS requires system CA certificates.

### Build and install from source

On Linux, the included installer builds the release binary from the checkout
and installs it into `~/.local/bin`:

```bash
./install.sh
```

Requirements: Rust 1.90 or newer, Cargo, Git for obtaining the checkout, and a C
compiler for bundled SQLite. The script requires Linux and runs `cargo build
--release`; it does not install or modify your application configuration or
state. Use `--prefix` or `PREFIX` to install into a different `<prefix>/bin`:

```bash
./install.sh --prefix "$HOME/.local"
# Equivalent: PREFIX="$HOME/.local" ./install.sh
"$HOME/.local/bin/updatium" --version
```

Run `./install.sh --help` for options. Contributors can build without installing:

```bash
cargo build                 # debug binary: target/debug/updatium
cargo build --release       # optimized binary: target/release/updatium
```

### Self-update

`updatium self-update` previews an update of Updatium itself and, with `--yes`,
replaces the executable that is running the command. The default
`source = "auto"` prefers a digest-verified GitHub release asset and falls back
to an isolated source build when no eligible release asset can be used. Preview
is the default; `--check` makes it explicit and never downloads an archive or
builds:

```bash
updatium self-update --check
updatium self-update --yes
updatium self-update --json --check
updatium self-update --source binary --yes
updatium self-update --source git --yes
```

The trusted default is `https://github.com/MasterLegoYoda/updatium.git` and
the releases published from that repository. Configure a fork, a GitHub
Enterprise API, or a deliberate custom build in the global config:

```toml
[self_update]
source = "auto"          # auto | binary | git
repo_url = "https://github.com/MasterLegoYoda/updatium.git"
ref = "HEAD"             # source build: branch, tag, HEAD, or full commit
github_repo = "MasterLegoYoda/updatium"  # owner/name; derived when omitted
api_base = "https://api.github.com"      # or https://ghe.example/api/v3
asset = "updatium-linux-{arch}.tar.gz"   # {arch} and {os}
include_prereleases = false
allow_insecure_http = false              # trusted local endpoint only
timeout_secs = 3600                      # isolated cargo build deadline
```

`--source` overrides the mode for one invocation. `--repo-url` and `--ref`
override the configured source and revision; an explicit `--ref` always selects
source mode. `--allow-downgrade` permits a release that is behind, diverged
from, or not comparable to the running build. It does not bypass digest,
archive, candidate, or activation validation.

Release mode selects the newest non-draft release (skipping prereleases unless
`include_prereleases = true`), requires one exact asset for Linux on the host
architecture (`x86_64` or `aarch64`), and requires a sha256 or sha512 digest
from the GitHub API or a checksum sibling such as `<asset>.sha256`,
`<asset>.sha256sum`, `SHA256SUMS.txt`, or `checksums.txt`. It downloads the
archive, verifies the digest (and the asset size when the API provides it), and
extracts only a root-level regular `updatium` member. A missing
release, asset, digest, or API context makes `--source binary` fail without
touching the executable; `auto` warns and falls back to a source build. A
downloaded asset that fails candidate validation fails without replacing the
executable.

When the release metadata identifies its revision, the running executable's
embedded revision is compared before download. Otherwise the downloaded
candidate's `build-info` (or, failing that, the release metadata) is compared
before replacement. A release that is older than, diverged from, or not
comparable to the running build is blocked rather than installed. This is
intentional for development builds: a release built from `main` can be older
than the local checkout. Use `--source git` to build and install the selected
source explicitly, or `--allow-downgrade` if replacing with an older release is
truly intended.

Source mode also requires `git`, Cargo, Rust 1.90 or newer, and a C compiler.
Plain `http://`, `git://`, and relative source paths are refused; use HTTPS,
SSH, `file://`, or an absolute local path for a deliberate custom build. A
custom source or revision is labeled in the preview. `ref` is resolved with
`git ls-remote` to a full commit and shown before any build code runs. The
preview also reports the running binary's embedded revision and dirty marker,
the exact destination, PATH copies and symlink resolutions, destination
writability, pending application updates, and for release mode the selected
tag, asset, digest, and revision relation.

A source build embeds its Git revision plus a dirty-tree marker; release builds
publish the same provenance, and `updatium --json build-info` exposes it. An
update is reported as already current only when that revision equals the
selected commit and the build was clean. Builds without embedded provenance,
and dirty local builds, are reported as unknown identity rather than being
treated as current because the package version string happens to match.

Applying an update:

1. Takes an exclusive operation lock. Application updates and interactive TUI
   sessions hold a shared lock, so self-update refuses while they are running;
   a pending or interrupted application update also blocks it. Concurrent
   self-updates fail fast with an actionable message. Scheduled `check` runs
   may continue because they do not replace files.
2. Re-checks the destination under the lock. Release mode downloads into a
   fresh temporary directory under the cache, verifies the published digest,
   and extracts the binary; source mode fetches the exact resolved commit into
   a fresh checkout and builds with
   `cargo build --release --locked --bin updatium` into a fresh target
   directory. The user's checkout and any inherited target directory are not
   used. Release mode does not require a Rust toolchain.
3. Validates that the candidate is a nonempty executable whose `--version`
   identifies as Updatium. Release candidates must resolve to a source
   revision from the asset's `build-info` or the release metadata; the
   revision relation is checked again before replacement. A release candidate
   that is not provably newer is refused unless `--allow-downgrade` was given.
4. Copies the current executable to a hidden `.<binary>.updatium-previous`
   sibling, writes the candidate to the same directory, atomically renames it
   into place, and runs the installed destination's `--version`. If that
   post-activation check fails, the previous binary is restored atomically.

The previous binary is preserved until activation validates. An interruption
before replacement leaves the old executable intact. An interruption after the
rename leaves the already-validated new executable and the hidden backup for
manual recovery; a crash may also leave `.updatium-candidate-*`,
`.updatium-new-*` staging files and an isolated download/build directory under
the cache. Inspect them before removing anything. Permission bits are
preserved; extended attributes and file capabilities are not. Power-loss
durability is not claimed.

Self-update replaces only the displayed target. Another copy earlier on `PATH`
or a service's `ExecStart` is not changed; update those separately. It does not
modify application configuration, state, managed installations, or application
data, and it does not run the new binary against the state database. Apply
attempts append `self_update_ok` or `self_update_failed` to the existing event
history when the state database is present; they do not change application
installation state. The new binary may create missing SQLite tables on its next
ordinary invocation, but there is no general cross-version schema migration or
compatibility guarantee.
Replacing the binary does not roll back configuration, database state, or
application changes; restore matching backups if a revision must be reversed.
Review release notes before applying an update.

The release workflow publishes statically linked
`updatium-linux-{x86_64,aarch64}.tar.gz` assets and `.sha256` sidecars for
commits pushed to `main` or `master`. Each archive contains a root `updatium`
plus `LICENSE` and embeds the pushed commit as its build revision. Release mode
verifies the published digest before extraction. A release is not assumed to
be newer: the revision comparison above is the guard against replacing a newer
development build. If no eligible release exists yet, `auto` falls back to the
source path.

### Upgrade an existing installation manually

Routine release and source installations can use `self-update` above. Use the
manual procedure when you need a different prefix or copy, cannot satisfy the
download, build, or permission checks, or deliberately want to control each
step.

1. Choose the newer source revision deliberately and read its release notes for
   configuration or state changes. Find the binary currently used with
   `command -v updatium`; also check any service's `ExecStart`, which may point
   to a different copy. Choose the same install prefix to replace that binary.
2. Stop scheduled jobs from starting and let all Updatium commands, TUI
   sessions, and updates finish. For the optional packaged user timer, run
   `systemctl --user stop updatium-check.timer` and wait for any running
   `updatium-check.service` to finish. Do not interrupt an update in progress.
3. Back up the old binary and the configuration and state directories before
   proceeding. With `--home` or `UPDATIUM_HOME`, back up that entire root; with
   the default layout, back up `$XDG_CONFIG_HOME/updatium` (default
   `~/.config/updatium`) and `$XDG_DATA_HOME/updatium` (default
   `~/.local/share/updatium`). The state directory includes the SQLite database,
   managed installations, source checkouts, and retained snapshots. Copy the
   database only after all processes have stopped, including any `state.db-wal`
   and `state.db-shm` files present. Back up application data and external
   install locations separately; they can be outside these directories.
4. In the checkout at the selected revision, run `./install.sh --prefix PREFIX`,
   substituting the prefix from step 1 (omit `--prefix` for `~/.local`). This
   rebuilds and replaces `PREFIX/bin/updatium`; it does not automatically update
   other copies or service definitions.
5. Run `PREFIX/bin/updatium --version`, then run `PREFIX/bin/updatium list`
   and `PREFIX/bin/updatium history` with the same `--home` or environment as
   before. Confirm configuration and recorded state are present. Restart any
   scheduler stopped in step 2.

The installer replaces the binary and does not intentionally reset configuration
or state. On startup, the current version
creates missing SQLite tables; it has no general versioned schema migration or
guarantee that arbitrary older or newer revisions are compatible. Configuration
parsing rejects unknown keys. Inspect release notes and validate your actual
configuration when changing revisions. Downgrading against a database or config
modified by a newer version is not guaranteed to work; if rollback is needed,
stop Updatium and restore the backed-up binary **and** matching configuration
and state. Restoring a backup also discards state changes made since that backup;
it does not undo changes to managed applications or their data.

## Quickstart

### Guided GitHub onboarding

```bash
updatium onboard freecad https://github.com/FreeCAD/FreeCAD
updatium onboard rg recipe:ripgrep
updatium onboard fd recipe:fd
updatium validate rg
```

The wizard previews stable releases and assets, suggests a Linux/host-architecture
match where recognizable, and requires explicit artifact and configuration
confirmation. The maintained `ripgrep` and `fd` recipes support Linux x86_64
and aarch64 archives. Their filters and archive layouts are tested offline;
upstream release changes can still require recipe maintenance. Generic GitHub
onboarding supports AppImages and writes a reusable `asset_selector` derived
from the artifact you confirm, not an exact versioned filename:

```toml
asset_selector = "Example-{version}-{os:linux}-{arch:x86_64}.AppImage"
```

`{version}` matches only the selected release's version; an optional `v`
prefix and `.`, `-`, or `_` separators are accepted. Platform placeholders
accept documented aliases for one class (`x86_64`/`amd64`/`x64`,
`aarch64`/`arm64`, `linux`, `gnu`/`musl`, and so on), so 32-bit builds,
other architectures, other operating systems, and other ABIs do not match.
Application names, build flavors (CPU/GPU, CUDA, AVX, debug/release,
portable/installer), and the extension stay literal. The wizard explains
the rule, refuses a contradictory or host-incompatible selection, and rejects
one that is not a unique match. If the release version does not appear as a
distinct filename token, it warns that the rule pins the stable name as-is and
that a later naming change will stop selection instead of guessing. No
artifact is downloaded or installed by onboarding.

To upgrade an older exact-filename onboarding pin:

```bash
updatium onboard myapp https://github.com/owner/myapp --replace-asset-rule
```

This uses the same preview and explicit confirmation, changes only the
selection key in the existing app file, and refuses general hand-authored
`asset_regex` filters. The file is rewritten in its current format, so comments
and key order may change; all other settings are preserved.

Asset selection is shared by onboarding validation and updates. A configured
`asset_selector` must match exactly one asset; zero or several matches report
every candidate instead of guessing. The same app-level rule can be
hand-authored for `html-links` and external asset providers; see
[Asset selection](#asset-selection). `asset_regex` remains a GitHub-only
hand-authored override and cannot be combined with a selector. Inspect the
proposed destination before confirming.

To adopt an installation, enter an executable path when prompted. The wizard runs
it with `--version` and shows the first nonempty output line for confirmation;
that line must itself be a version compatible with the release tags. Programs
that print additional text or need different arguments require a manually
configured `installed_version_cmd`. Adoption does not reinstall the application;
a later explicit update can install into the displayed managed destination.

`validate` checks trusted configurations against live discovery, asset selection,
destination paths, and a configured version probe. Provider checks and probes
can execute commands; build, apply, and installer commands are not executed.
Validation does not prove an archive layout, filesystem permissions at install
time, or the behavior of an actual build or installation.

### FreeCAD from GitHub releases

```bash
updatium add freecad --provider github-releases   # writes the scaffold, then edit:
```

```toml
id = "freecad"
provider = "github-releases"
repo = "FreeCAD/FreeCAD"
tag_regex = '^v?\d'
# `updatium onboard` generates the real rule after you confirm an artifact.
asset_selector = "FreeCAD-{version}-{os:linux}-{arch:x86_64}.AppImage"

[install]
type = "appimage"

[install.desktop]
name = "FreeCAD"
categories = ["Graphics"]
terminal = false
```

```bash
updatium check --all          # table of ID/PROVIDER/INSTALLED/LATEST/STATUS
updatium update freecad       # download -> verify digest -> install -> .desktop entry
```

The AppImage lands in `~/Applications` (mode 0755) and a
`~/.local/share/applications/updatium.freecad.desktop` launcher is written.

### llama.cpp built from source

```toml
id = "llama.cpp"
provider = "source-build"
repo_url = "https://github.com/ggml-org/llama.cpp"
source_dir = "~/Software/llamacpp/llama.cpp"
install_dir = "~/Software/llama.cpp"
ref_regex = '^refs/tags/b\d+$'
installed_version_cmd = ["sh", "-c", "~/Software/llama.cpp/llama-cli --version 2>&1 | sed -n 's/.*build \\([0-9]*\\).*/b\\1/p'"]

[build]
steps = [["cmake", "-B", "build", "-DGGML_CUDA=ON"], ["cmake", "--build", "build", "-j"]]
tracked_files = ["CMakeLists.txt", "cmake/**", "ggml/CMakeLists.txt", "ggml/src/**"]
artifacts = ["build/bin/*"]
install_steps = [["cmake", "--install", "build", "--prefix", "{install_dir}", "--strip"]]
timeout_secs = 3600
env = { CMAKE_BUILD_TYPE = "Release" }

[install]
type = "dir"
link_bins = ["llama-cli", "llama-server"]
```

`source_dir` reuses an existing checkout, and `install_dir` with `install_steps` stages a replacement for an external installation directory after a successful build. `{install_dir}` is substituted with a staging path before the old directory is replaced.

Archive and source-build publication match artifact paths before copying them;
artifact contents are not retained in memory for selection. Tracked build
scripts are read separately for integrity hashing and review snapshots.
ZIP and tar files retain their stored Unix permission bits when extracted and
published, including executable bits.

Managed archive/source directories and external `install_dir` replacements use
an atomic directory exchange on Linux. Before the exchange, the previous
installation remains active; after it, the new installation is active and the
previous one remains in a sibling `.updatium-staging-*` directory until cleanup.
An interrupted process needs no rollback to keep an installation available.
Archive extraction and publication use independently owned staging directories;
normal completion removes them, but a crash can leave them behind. Older
`.staging-*` directories are not automatically removed. Before removing any
abandoned stage, confirm that no process is using it and inspect its contents;
an exchanged stage may contain the previous installation. If the filesystem does
not support atomic exchange, replacement fails without removing the existing
installation. AppImage replacement at the same filename uses an atomic file
rename, but does not retain the old file for rollback after success; a changed
filename leaves the old file in place. Command, apt, Flatpak, and Docker apply
operations, external installer plugins, and source-build install commands control
their own side effects; Updatium cannot roll those effects back. Source-build
`install_dir` publication is protected only after those commands finish staging.

These guarantees cover process interruption, not power-loss durability. Before
running an update, Updatium records a pending operation; after the file cutover
it records the installed version and `install_ok` together in one database
transaction, before attempting desktop or symlink integration. A crash between
cutover and that transaction can leave the recorded version stale; a crash
afterward can leave integration incomplete. A reported failure after a build,
installer, or apply operation starts also retains the pending marker because the
operation may already have changed files. On the next `list` or `check`, the
pending update is reported as incomplete or still running. A normal `update`
refuses to guess what happened. Inspect the actual installation and history,
then use `updatium update <id> --force` to retry the current latest release;
the marker clears after a successful retry. Retrying user-supplied commands or
external plugins can repeat side effects, so inspect those before forcing.

Updates, approvals, removals, and rollback for the same app ID under the same
Updatium home use a nonblocking per-app lock; a concurrent operation is refused.
Acquisition retries
for a short bounded window so a file descriptor transiently inherited by a
concurrent fork/exec does not produce a false “operation running” error. This
protects the managed checkout, staging, download use, and installed-state writes
of those operations. Download caches are isolated by app ID. Locks are advisory
and do not protect files from unrelated programs, different Updatium homes, or
different app IDs configured to share a checkout or installation target. Avoid
sharing those paths across concurrently updated apps.

Cancelling a running Updatium command future requests termination of its direct
child. On timeout, Updatium also waits up to one second for the child to be
reaped; cleanup after that is best effort. Descendants are not tracked or killed
and can continue modifying files after the app lock is released. Process crash,
forced termination, and detached processes can leave even the direct command or
plugin running. Before forcing a retry or removing staging, partial downloads,
or an incomplete source checkout, inspect for and stop surviving work; preserve
local checkout changes. An interrupted clone may leave a non-git directory that
must be inspected and moved or removed manually before retrying. Never delete
lock files to stop a running operation.

The installer or apply operation completing is reported as `installed`; the
version and `install_ok` event are then committed together (`recorded` in JSON).
If that commit fails, the installation is retained and the pending marker
requires inspection and a forced retry. Desktop entries and binary symlinks are
separate integration work: failures leave the installed files and recorded
version in place, emit `integration_failed` events, and return exit code 2.
Update JSON reports contain `installed`, `recorded`, and `integration_failures`;
the latter also reports post-install bookkeeping errors. `failed` describes an
installation failure, not a rollback. To retry integration after fixing its
cause, use `--force`, which reruns the installer as well. Warnings unrelated to
integration do not by themselves change the exit code.

There is no automatic integration-only retry. The database records the version
and, for supported install shapes, a target path, but not the exact published
files, plugin-provided executable hint, or integration configuration used by
the successful installation. Reconstructing these from current configuration
could target a different executable or installation. Inspect and repair the
desktop entry or links manually, or explicitly rerun the installer with `--force`
after accepting its side effects.

Before using unattended bulk updates, test each actual configured apply command,
build/install step, and installer plugin in an isolated representative environment,
including partial failure and retry. Fixture tests cannot establish that a
user's commands or plugins are idempotent, or that external side effects can be
rolled back.

When Updatium has no recorded install, it can infer a source-build version from
the checkout tag if the configured install target exists. A checkout is not
proof that the installed binaries match it. `tracked_files` are hashed after
every build. If they change upstream,
the next update **stops before building** (approval required) and snapshots both
states. Review and clear with:

```bash
updatium approve llamacpp --show-diff
updatium update llamacpp
```

### Adopting an install made outside Updatium

Set `installed_version_cmd` to observe installations managed inside or outside
Updatium. Its first non-empty stdout line is authoritative on every `list`,
`check`, update selection, and dashboard refresh, even after a successful
Updatium update. Empty output, a nonzero exit, or a failure to start means the
installed version is unknown; Updatium does not silently use an older record.
An update with an unknown configured probe is refused unless `--force` is used
after inspection; track-only updates and dry runs do not apply an installation.

```toml
# vllm.cpp ships a VERSION file (version=0.0.2)
installed_version_cmd = ["sed", "-n", "s/^version=//p", "~/Software/vllm.cpp/VERSION"]

# llama.cpp exposes its build number; map it to the `b<number>` tag form
installed_version_cmd = ["sh", "-c", "~/Software/llama.cpp/llama-cli --version 2>&1 | sed -n 's/.*build \\([0-9]*\\).*/b\\1/p'"]
```

Version provenance is shown as **observed** (successful configured probe),
**inferred** (source checkout tag and an existing install target), **recorded**
(last successful Updatium installation, not independently verified), or
**unknown**. `list` and `check` JSON expose `installed_source`. Observations
are not persisted over the installation record: removing the probe exposes the
last recorded installation, not the last observation.

For new managed directory, external source-directory, and AppImage installs,
Updatium records the installation path and reports unknown if that file or
directory is missing. Legacy managed directories can also be checked, but older
AppImage records may lack a known path. Existence alone cannot detect changed
contents, out-of-band upgrades or downgrades; configure a probe for those and
for package managers, plugins, and command-driven installs. A source checkout may
change without changing installed files, so its tag is only an inference and
never overrides a recorded version.

Probes run afresh on reads, once per app per check/dashboard refresh; they are
not cached. Each probe has a three-second deadline and a 64 KiB limit on each of
stdout and stderr. Timeout, excessive output, or command failure leaves the
installed version unknown and reports a diagnostic; the recorded version is not
used instead. Updatium requests termination of the direct child on timeout or
output-limit failure and waits up to one second to reap it; later cleanup is best
effort. Descendants are not terminated and can survive; they may also keep pipes
open until the deadline. Use fast, side-effect-free probes that manage their own
children. Source-checkout inference runs a local `git tag` command when needed.

Track-only updates (`command`, `apt`, or `flatpak` without `apply_cmd`, and
external providers with `install.type = "none"`) observe the selected release
without changing installed state or running an installation. An existing
`installed_version_cmd` remains effective, and a newer release remains an
outstanding update. Update reports identify these runs as track-only; JSON
reports set `track_only` to `true`, and `to` is the observed target, not a
claim that it was installed. A track-only update exits successfully.

## Runtime layout

| Purpose | Default | Override |
|---|---|---|
| Config (`config.{toml,yaml,yml,json}`, `apps.d/`, `providers.d/`) | `$XDG_CONFIG_HOME/updatium/` | |
| State (`state.db`, `installs/`, `src/`, `script-snapshots/`) | `$XDG_DATA_HOME/updatium/` | |
| Cache (`downloads/`, temporary `self-update/` downloads and builds) | `$XDG_CACHE_HOME/updatium/` | |
| Desktop entries | `~/.local/share/applications/` | |

Set `UPDATIUM_HOME=<dir>` or pass `--home <dir>` to relocate everything under
one root (used by tests and CI; nothing outside it is touched).

## Global `config.toml`

The global config file may be `config.toml`, `config.yaml`/`config.yml`, or
`config.json`; if several exist the first in that order wins.

```toml
max_parallel_checks = 4          # concurrent provider checks (default 4)
download_timeout_secs = 600      # per-download deadline (default 600)
max_download_mb = 2048           # hard mid-stream cap (default 2048)
notify_cmd = []                  # argv; JSON summary piped to stdin; empty = off
# proxy = "http://127.0.0.1:3128"  # optional; applies to all apps

[github]
token_cmd = []                   # argv whose stdout line 1 is a PAT;
                                 # falls back to $GITHUB_TOKEN; never stored plaintext

[self_update]
source = "auto"                  # auto | binary | git
repo_url = "https://github.com/MasterLegoYoda/updatium.git"
ref = "HEAD"                     # source build: branch, tag, HEAD, or commit
github_repo = "MasterLegoYoda/updatium"  # owner/name; derived if omitted
api_base = "https://api.github.com"      # or a GitHub Enterprise API
asset = "updatium-linux-{arch}.tar.gz"   # {arch} and {os}
include_prereleases = false
allow_insecure_http = false      # trusted local API/asset endpoint only
timeout_secs = 3600              # isolated cargo build deadline
```

`self_update.source` selects `auto` (prefer a verified release, then fall back
to source), `binary` (require a verified release), or `git` (always build).
`repo_url` and `ref` control source builds; `github_repo`, `api_base`, and
`asset` control release selection. `github_repo` is required when `repo_url` is
not a GitHub URL. `--source`, `--repo-url`, and `--ref` override these settings
for one invocation. GitHub tokens are used for API requests; asset downloads
use the advertised browser URL without an Authorization header, so binary mode
expects publicly downloadable release assets. Use source mode for a private
repository.

## App files `apps.d/<id>.toml`

Filename stem must equal `id` regardless of extension; app files may be
`.toml`, `.yaml`/`.yml`, or `.json`, freely mixed. Unknown keys are startup
errors.

Common keys: `id`, `provider`, `enabled` (default true),
`digest_policy` = `required | prefer | off` (default `prefer`),
optional `signature_policy` = `off | prefer | required` (default `off`),
`signature_cmd` (required for `prefer`/`required`), `signature_suffix`
(required on `html-links`), and `signature_timeout_secs` (default 30,
range 1–300) for detached-signature verification (see “Checksums, sizes,
and verification”),
optional `allow_insecure_http` (permits plain http for this app),
optional `installed_version_cmd` (argv whose first non-empty stdout line is the
currently installed version, for installs made outside Updatium), plus one
provider block and an `[install]` table.

Set `proxy` in an app file to override the global proxy for that app's provider
checks and downloads:

```toml
id = "example"
provider = "html-links"
url = "https://example.com/downloads/"
link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+)'
proxy = "socks5h://127.0.0.1:1080"
```

Proxy URLs support `http://`, `https://`, `socks5://` and `socks5h://` (SOCKS5
with proxy-side DNS), including optional `user:password@` credentials. Protect
config files containing credentials. Explicit proxy settings apply to both HTTP
and HTTPS destinations and override inherited proxy and `no_proxy` settings.
Without a configured proxy, Updatium's built-in HTTP client connects directly;
subprocesses retain their inherited environment. Provider, git, build and apply
subprocesses receive standard proxy environment variables, but each external
program or daemon must support and honor them independently (for example, a
Docker daemon may require its own proxy configuration).

```toml
[install]
type = "appimage"                 # appimage | archive | dir | deb | none
target = "~/Applications"         # appimage only; default ~/Applications
bin_glob = ["bin/llama-cli"]      # archive: staged paths published into current/
link_bins = ["llama-cli"]         # names symlinked into ~/.local/bin
install_cmd = ["sudo", "apt-get", "install", "-y", "--allow-downgrades", "{download}"]  # deb only
uninstall_cmd = ["sudo", "apt-get", "remove", "-y", "pkg"]  # builtin shape removal hook; never implicit
timeout_secs = 600                # deb, external installers, and removal hooks

[install.desktop]
name = "FreeCAD"
icon = "~/.local/share/updatium/installs/freecad/current/icon.svg"   # optional
categories = ["Graphics"]
terminal = false
```

`type = "deb"` installs a digest-verified `.deb` asset as a system package
through `apt-get`; the default command is
`sudo apt-get install -y --allow-downgrades <download>`, so sudo prompts on the
controlling terminal when needed. For unattended runs, override it with
`install_cmd` using a non-interactive prefix such as `sudo -n` (with
passwordless sudo configured) or a privileged wrapper. `install_cmd` is argv,
not a shell; every `{download}` token is replaced with the verified package
path, or the path is appended when no token is present. Package maintainer
scripts run as root, and
the package owns its files and desktop entry, so `[install.desktop]`,
`link_bins`, and `updatium desktop` integration do not apply. The package is not
tracked under Updatium's install tree; configure `installed_version_cmd` (for
example `["dpkg-query", "-W", "-f=${Version}", "<package>"]`) to observe it.

### Asset selection

`asset_selector` is an app-level key, not a provider field. It applies to any
provider that exposes downloadable assets: `github-releases`, `html-links`, and
external providers. Channels that select a tag, ref, branch, or package
(`source-build`, `docker-registry`, `flatpak`, `apt`, `command`) do not use it;
keep `ref_regex`, `tag_regex`, `branch_regex`, or the package manager's version
selection for those.

A selector is anchored and case-insensitive. It is matched against the asset
filename, its URL path, and the full URL. This lets a scraped page pin a
version directory even when the filename never changes:

```toml
provider = "html-links"
url = "https://example.com/downloads/"
link_regex = 'href="(?P<href>[^"]+\.AppImage)"'
version_capture = '(?P<version>\d+\.\d+\.\d+)'
asset_selector = "/downloads/{version}/Example.AppImage"
```

`{version}` matches the selected release's version (optional `v` prefix;
`.`, `-`, and `_` separators are interchangeable). `{arch:CLASS}`,
`{os:CLASS}`, and `{abi:CLASS}` accept only aliases of the named class, so
Linux/Windows/macOS, x86_64/aarch64/32-bit variants, and GNU/musl cannot
silently cross over. Everything else is literal, including application names,
flavors such as CUDA/AVX/portable/debug, and extensions. Escape literal `{` or
`}` by doubling it.

A configured rule requires exactly one matching asset. With no rule,
`github-releases` requires the release to expose exactly one asset;
`html-links` keeps its historical lexicographically-largest URL per version;
install-capable external providers keep their plugin's first-asset contract.
Those fallbacks exist for compatibility, not as a recommendation: add a
selector when a release carries several variants. `asset_regex` is a
GitHub-only, filename-only override and cannot be combined with
`asset_selector`.

Run `updatium validate <id>` after editing a selector to preview the chosen
release, asset, and destination without installing.

### Checksums, sizes, and verification

Updatium accepts only SHA-256 and SHA-512. Provider API and external-plugin
`digest` values must be tagged `sha256:<hex>` or `sha512:<hex>`; tags and hex
are case-insensitive and normalized to lowercase. MD5, SHA-1, SHA-384, untagged
API/plugin values, wrong lengths, and non-hex values are rejected with a
provider- or checksum-specific error, never treated as an absent digest.

Checksum sources differ by provider:

- `github-releases` uses the API asset `digest` when present. Otherwise it
  tries checksum assets in the same release in this order:
  `<asset>.sha256`, `<asset>.sha512`, `<asset>.sha256sum`,
  `<asset>.sha512sum`, `SHA256SUMS`, `SHA256SUMS.txt`, `SHA512SUMS`,
  `SHA512SUMS.txt`, `checksums`, `checksums.txt`, `checksums.sha256`, and
  `checksums.sha512`. Names are matched case-insensitively. A candidate
  without an entry for the asset is skipped; malformed candidate content
  fails the check.
- `html-links` fetches only `<asset-url><digest_suffix>` when configured; it
  does not discover sibling names. A missing or non-success sidecar response
  means no digest; body-read errors and malformed content fail the check.
- External providers supply a tagged `digest` in their `check` JSON.
- Self-update binary mode uses the GitHub API digest or the same
  release-sibling names listed above, and requires a digest before activation.

Checksum-file bodies are read with a 1 MiB cap. Accepted formats are GNU
`<hex>  <name>` and `<hex> *<name>`, BSD `SHA256 (<name>) = <hex>` (or
`SHA512`), and a bare digest in a filename-qualified sidecar. A bare digest is
attributable only when the sidecar filename names the asset
(`App.AppImage.sha256`, `.sha256sum`, `.sha512`, or `.sha512sum`). CRLF, UTF-8
BOM, `./`, directory prefixes, comments, and signature-armor headers are
tolerated; names are matched case-insensitively. Untagged hex is classified by
length (64 = SHA-256, 128 = SHA-512) or by a sidecar filename that implies an
algorithm. A full asset-name match beats a basename match; among entries for
the selected match, SHA-512 wins when both algorithms are present.
Conflicting duplicate digests, ambiguous basenames with different digests,
unknown or weak algorithms, and bare digests in generic checksum files fail
closed. Signatures and SBOMs are excluded from executable selection and are
not checksum sources. They are also excluded as installable artifacts; when
`signature_policy` is enabled, a signature sidecar is fetched as a
verification input only (see below), never installed.

`digest_policy` governs missing digests, not a digest that is present:
`required` stops when no digest is available, `prefer` (default) records a
warning and continues, and `off` suppresses that warning. Any digest that is
present is still verified.

When a provider declares `size` (GitHub API assets, external-plugin assets,
and self-update release metadata), the downloaded byte count must equal it
before digest comparison. For app and external-provider updates, a mismatch is
recorded as `verify_failed` with `kind: "size_mismatch"`; self-update reports
it as a download failure. Either path stops before installation or activation.
`html-links` does not declare asset sizes, so it relies on the HTTP transfer
length, the global `max_download_mb` cap, and the digest.

A checksum hosted beside the artifact, or supplied by the same provider
account, is not independent authentication. It detects corruption, truncation,
and replacement when the expected value is trustworthy, but a compromised
origin or account can replace both the artifact and its checksum. Detached
signatures can close that gap when the verification key is pinned
out-of-band; Updatium supports that via `signature_policy` (next section).
Use HTTPS and trusted provider configuration;
`allow_insecure_http` is only for trusted local endpoints.

### Detached artifact signatures

`signature_policy` = `off | prefer | required` (default `off`) with a
required `signature_cmd` verifies a detached signature over the exact
downloaded bytes, using a local verifier whose trust material comes from
your config — a pinned public key or a dedicated keyring obtained
independently. Updatium never fetches keys, imports keys, or lets an
artifact, signature, or provider response supply the trust root. This
applies only to downloadable app updates (`github-releases`, `html-links`,
install-capable external plugins); the signature keys are rejected on other
providers, and `updatium self-update` is unchanged in both modes (its
binary mode keeps the required-digest rule above; see Security model).

- **Verifier contract.** `signature_cmd` runs as direct argv (never a
  shell), before any installer — including `sudo` deb installs — as your
  user, and must treat both files as read-only. `{artifact}` (the download
  that passed the size/digest gate) and `{signature}` (the fetched sidecar)
  must each be a standalone argv element and render to absolute paths
  through the substitution firewall (`[A-Za-z0-9._+/=@:-]`): paths with
  spaces or other unsafe characters stop verification before anything runs.
  No stdin; deadline `signature_timeout_secs` (1–300, default 30); output
  captured at 64 KiB per stream. Only exit 0 passes. A normal nonzero exit
  is a rejection; spawn failure, signal, timeout, and other runner errors
  also fail closed. On timeout only the direct verifier child is killed —
  descendants may survive. Expiry, revocation, key rotation, and chain
  validation are the verifier's responsibility; Updatium uses only its exit
  status. Do not point the verifier at ambient trust stores that auto-import
  keys from the release.
- **Discovery (update-time only, selected artifact only).** The sidecar is
  fetched with the app's proxy under a whole-request deadline, a 1 MiB cap,
  and HTTPS enforced on the initial URL and every redirect (plain HTTP only
  with `allow_insecure_http`). `github-releases` matches `<asset><suffix>`
  case-insensitively against the release's full asset list (default suffixes
  `.minisig`, `.asc`, `.sig`, `.sigstore`, or only the configured
  `signature_suffix`); multiple matches are ambiguity — candidates are never
  tried in turn. `html-links` requires `signature_suffix` and probes exactly
  `<asset-url><suffix>` (appended to the path; the query is preserved and
  the fragment cleared). External plugins may supply a per-asset
  `signature_url` in their `check` JSON (no suffix synthesis). Absence
  means exactly: no GitHub sibling match, an omitted plugin `signature_url`,
  or a final HTTP 404 from the HTML suffix probe. A 404 from an advertised
  GitHub/plugin URL, any other unsuccessful HTTP status, timeouts, oversize
  bodies, and redirect-policy refusals are fetch failures, not absence.
- **Policy outcomes.** `off` performs no signature discovery, fetch,
  execution, or signature logging: digest-only behavior is unchanged.
  `prefer` warns and continues only for absence; ambiguity, fetch failures,
  invalid signatures, and verifier errors stop the update under either
  enabled policy, and `--force` does not bypass the gate. Because `prefer`
  tolerates absence, a compromised origin can strip a signature and the
  update proceeds — use `required` when publisher authentication is
  mandatory. Success records `verify_ok` with `kind: "signature_verified"`
  (asset, policy, artifact and signature SHA-256/size, signature source) and
  a `signature verified <asset>` action. Failures record `verify_failed`
  with kind `signature_missing`, `signature_ambiguous`,
  `signature_fetch_failed`, `signature_invalid`, or
  `signature_verifier_failed`, using fixed reason codes and numeric
  exit/HTTP status where available — never raw argv, URLs, or verifier
  output. The download remains in the cache for inspection after a failure.
- **What it does not prove.** A pinned signature binds the signer to the
  exact artifact bytes, not to a version, release date, or freshness: a
  previously signed older artifact can be replayed. Combine it with
  `pin`/`range` for rollback protection. The two gates are independent —
  a valid signature does not excuse a digest mismatch, and a missing digest
  under `prefer` does not excuse an invalid signature.

Two typical wirings (obtain the public key or keyring out-of-band first;
nothing is auto-fetched):

```toml
# minisign, .minisig sidecars in GitHub releases (suffix pin optional there)
signature_policy = "required"
signature_cmd = ["minisign", "-V", "-m", "{artifact}", "-x", "{signature}", "-p", "~/.config/updatium/trusted/example.pub"]
signature_suffix = ".minisig"

# gpgv, .asc sidecar probed on html-links (signature_suffix required there)
signature_policy = "required"
signature_cmd = ["gpgv", "--keyring", "~/.config/updatium/trusted/example-keyring.gpg", "{signature}", "{artifact}"]
signature_suffix = ".asc"
```

For app updates, download verification happens before installation: the
streamed download is hashed and checked against the provider digest/size,
copy-only AppImage publication is re-hashed before ownership is recorded, and
digest success/failure is stored as `verify_ok`/`verify_failed` (a copy
mismatch uses `kind: "published_mismatch"`). `updatium verify <id>` is
different: it is a local, non-mutating re-hash of ownership-manifest entries
against the fingerprints recorded at install time. It does not contact
providers, compare against a published checksum, attest publisher
authenticity, re-download, repair, or delete. It reports
unchanged/modified/missing/foreign paths, exits `0` or `2` for clean or drifted
state as described below, and exits `1` for setup/IO errors.
`cleanup --downloads` also checks recorded hashes, but only to decide which
cached downloads are safe to remove.

### Provider fields

**`github-releases`** — `repo` (owner/name, required), `tag_regex`,
`asset_regex`, `include_prereleases` (default false), `api_base`
(default `https://api.github.com`; override for GHES/tests). `tag_regex`
matches the tag, not the display name. Drafts always skipped. Asset selection
uses the app-level `asset_selector` (recommended) or GitHub's `asset_regex`;
they cannot be combined. A GitHub release with neither key must expose exactly
one asset.
Checksum sources, accepted formats, and trust limits are described in
“Checksums, sizes, and verification” above.

**`html-links`** — `url`, `link_regex` (named group `href`),
`version_capture` (named group `version`), optional `base_url`,
`digest_suffix`. Every matching link becomes an asset for its captured version.
`digest_suffix` probes exactly `<asset-url><suffix>` for one checksum; it does
not enable sibling discovery. The app-level `asset_selector` chooses one;
without it, the historical lexicographically-largest URL per version is used.
See “Checksums, sizes, and verification” above for read limits and failure
behavior.

**`command`** — `check_cmd` (argv; newline-separated versions on stdout),
optional `apply_cmd` (`{version}` substituted; omit = track-only), optional
`remove_cmd` (only consulted by `uninstall --provider`).

**`source-build`** — `repo_url`, `ref_regex` (matched against full
`refs/tags/<tag>` names from Git and optional GitHub releases), optional
`api_base` to also query GitHub releases, `[build]`: `steps`, `tracked_files`,
`artifacts`, `timeout_secs` (default 3600), `env`.

**`docker-registry`** — `image`
(`docker.io/<owner>/<name>`, bare `owner/name`, or `<registry>/<host-path>`),
`tag_regex`, required `pull_cmd`, optional `redeploy_cmd`, optional `remove_cmd`,
`api_base`. `{version}`, `{image}`, `{registry}`, `{repo}` are substitutable in
commands. `remove_cmd` is only consulted by `uninstall --provider`.

**`apt`** — `package` (required), optional `apply_cmd` (omit = track-only;
`{package}` and `{version}` substitutable). Removal is explicit: either
`remove_cmd` (only consulted by `uninstall --provider`) or
`remove_action = "remove" | "purge"`, which opts in to the built-in
`apt-get <remove|purge> -y <package>` hook. The two are mutually exclusive and
neither adds `sudo`; run `updatium` with the privilege you intend. `check` reads
the `Candidate:`
version from `apt-cache policy <package>`; no candidate means no release.
Installed and candidate versions use Debian/dpkg ordering, including epochs,
revisions and `~`; configure `installed_version_cmd` to return a Debian version.
Nothing runs as root implicitly — an unattended `apply_cmd` should start with a
privilege-escalation prefix such as `sudo -n apt-get install --only-upgrade -y`.

**`flatpak`** — `app_id` and `remote` (required), `user` (default true:
`--user` scope; false = `--system`), `version_field`
(`"version" | "branch" | "auto"`, default `auto`: Version column when non-empty
else Branch), optional `branch_regex` (filter on branch), optional `apply_cmd`
(omit = track-only; `{app_id}`, `{remote}`, `{version}` substitutable), and
optional `remove_cmd` (only consulted by `uninstall --provider`; `{scope}` is
substituted with the configured `--user` or `--system` flag). Multiple
matching branches are rejected: select one with an anchored filter such as
`^stable$`, and ensure the apply command targets the same branch. Flatpak refs
are not ordered against other branches. If `version_field = "branch"`, a fixed
branch name cannot identify changes to its underlying commit. `check` lists the
remote with `flatpak remote-ls --user|--system <remote> --app`.

## Update policies

Add an optional `[policy]` table to an app file (the same fields work in YAML
and JSON). Omitted settings impose no restriction:

```toml
[policy]
hold = false              # true: check for releases but do not apply updates
pin = "v1.8.0"            # only this exact provider version is eligible
skip = ["v1.7.2"]         # exact releases to exclude, not later releases
manual = true             # exclude from bulk updates; allow update <id>
```

Alternatively, replace `pin` with a SemVer requirement such as `range = "^1"`
to stay on major version 1. Ranges are supported only for GitHub releases and
HTML links with strict three-component SemVer versions (an optional `v` or `V`
prefix is accepted). Unsupported providers and non-SemVer candidates fail
explicitly; Debian package versions and branch names are not treated as SemVer.
Pin and skip use exact provider strings, including any prefix. Pin and range
cannot be combined; a pin cannot also be skipped. A pin never causes an
automatic downgrade; `--force` can select an eligible older version.

Updatium checks releases even while held. It selects the newest eligible release
newer than the installed version, or reports why candidates are blocked. Check
and TUI status explain when the newest available release is held, pinned,
skipped, outside the range, or restricted to manual updates. `manual` excludes
an app from CLI `update --all` and TUI bulk/marked updates, but not an explicit
single-app update. `--force` never bypasses any policy.

To release a pin, run `updatium unpin <id>` or remove `policy.pin` from the app
file. The command preserves other values, comments, and formatting; if it cannot
do so safely, it refuses and asks you to edit the file. Other restrictions stay
in effect. Target-version restrictions cannot be enforced for arbitrary apply
commands or external installers, so Updatium refuses to apply with pin, range,
or skip configured for those mechanisms. Hold and manual policies remain usable.
Track-only configurations perform no installation.

## Update plans, verification, and recovery

Run `updatium update <id> --dry-run` to review the selected source and target
versions, download, paths, configured commands, and limitations without running
the installer or apply/build commands. Provider checks and installed-version
probes still run, and Updatium may create its normal database and lock files.
GitHub release pages are shown by `check` and update reports when supplied by
the provider; JSON output exposes `release_url`. A page is an upstream link,
not an endorsement or a guarantee that its contents describe the artifact.
Plans print configured commands and URLs, which may contain sensitive data.

To run an optional health check after an installation or apply command completes:

```toml
post_install_check_cmd = ["/path/to/my-app", "--self-test"]
```

This is an argv array, not a shell expression unless you explicitly invoke a
shell. Exit status zero means the check passed; it does not automatically compare
versions or prove the application works. It runs only after a completed install,
not during a dry run, a track-only operation, or rollback. It has the same
three-second deadline, output limits, and direct-child-only termination caveat
as installed-version probes. Configure trusted, fast, side-effect-free commands.
JSON update reports distinguish `installed` and `recorded` from `verified`:
`verified` is `true` or `false` when the check ran, and `null` otherwise. A
failed check is reported as a post-install failure with exit code 2; the
installation and recorded version remain in place. The check's output and
arguments are not included in failure diagnostics.

For a recorded managed archive installation or a source build published into
Updatium's managed `current` directory, Updatium copies the prior tree before
replacement and retains the two newest snapshots under that app's `retained`
directory. An attempt can create a snapshot even if the later update fails;
repeated attempts can evict older snapshots. An initial installation has no
previous snapshot. Retention refuses symlinks or special files in the tree and
aborts the update if a known managed installation cannot be safely retained.
Snapshot storage consumes disk space and is not a substitute for backups.

```bash
updatium rollback <id> --list
updatium rollback <id> --version <retained-version> --yes
# Omit --version to restore the newest retained version.
```

Rollback atomically replaces the current managed tree with a copy of the chosen
snapshot and records its version; it does not remove the retained snapshot.
Inspect the current tree first: changes made inside it since installation will
be replaced. Existing binary links and desktop entries are not recreated and
may need repair. An installed-version probe remains authoritative and may report
a different version after rollback. Application data, migrations, build command
effects, package-manager operations, containers, plugins, and external state are
not rolled back. Automatic rollback is unavailable for AppImages, external
source install directories, adopted installations, and arbitrary apply commands;
inspect the application and its history, and use the application's or package
manager's own recovery procedure and backups. If an interrupted operation or
bookkeeping failure is reported, inspect the files and history before retrying.

## Untracking, uninstalling, and cleanup

These commands preview by default. Review the output, then repeat with `--yes`
to apply. For `untrack` and `uninstall`, JSON output includes the preview, the
applied result when present, any error, the pending-removal marker when present,
and the process exit code that will be returned.
The scope is checked again under the app lock before removal; if it changes
within an invocation, the command refuses and must be reviewed again.

```bash
updatium untrack myapp                  # preview removing only its configuration
updatium untrack myapp --yes            # retain installation and state
updatium uninstall myapp                # preview owned files and integration
updatium uninstall myapp --yes          # same, applied
updatium uninstall myapp --provider     # preview the configured removal hook only
updatium uninstall myapp --managed --provider --forget --confirm-forget myapp --yes
updatium verify myapp                   # re-hash recorded files; mutate nothing
updatium cleanup myapp --downloads --staging
updatium cleanup myapp --retained --yes # explicitly delete rollback snapshots
```

`untrack` removes the app's `apps.d` configuration, but leaves its installation,
links, desktop entry, state, ownership records, caches, and history untouched.
`uninstall` does not require the app configuration. After every successful
installation Updatium persists the install shape, provider identity (for
example apt package, Flatpak refs/scope, `.deb` package name, AppImage path,
managed tree, external plugin and claimed paths, source-build checkout), the
installed version, and the explicit removal hook that was configured at that
time. Managed and forget
removal therefore work immediately after `untrack`; provider removal uses the
persisted hook and refuses if none was recorded. A configured `source_dir` is
recorded as unmanaged and is never deleted; only Updatium's
`state/src/<id>` checkout is eligible for `--forget`.

`uninstall` supports three explicitly selected scopes. With no scope flag it
keeps its historical default: `--managed` only. Passing any scope flag selects
exactly the flags given, so combine them when several effects are intended.
JSON output includes the selected scopes, the rendered provider argv, the
forget plan, and, after application, the actions performed. Managed and
provider removal keep events/history; only an explicitly confirmed forget
scope drops them.

- **`--managed`** removes individually recorded files, binary links, and desktop
  entries only while their current fingerprints still match what Updatium
  recorded. It preserves unknown or modified files and adopted installations,
  including older installations without an ownership manifest. A configured
  destination or an old installed-version record by itself does not establish
  ownership. It may remove empty parent directories of removed files, but
  retains unrelated directories. Installed state is cleared only when all
  recorded installation files are gone and the managed tree can be removed;
  otherwise it is preserved. Application data outside recorded paths is never
  deleted. Desktop entries and binary links created during installation or
  through the `desktop` command are recorded the same way and are removed only
  while their fingerprints still match; existing unverified or modified entries
  are not overwritten or removed by its desktop command.
- **`--provider`** runs the one removal hook configured for the app's install
  or provider shape. A hook is never inferred merely because a file, package,
  or plugin is configured, and `--provider` without a hook is an error. The
  preview shows the exact argv and timeout. Commands run as direct argv, never
  through a shell, with no added `sudo` or other privilege escalation. Hooks
  are:
  - `[install] uninstall_cmd` for the builtin `appimage`, `archive`, `dir`,
    and `deb` shapes. Placeholders: `{app}`, `{version}` (recorded installed
    version), `{target}` (recorded install target), `{current}` (managed
    install directory), and `{package}` (the package name read from the
    installed `.deb`, when available).
  - `[command] remove_cmd` (`{app}`, `{version}`),
    `[apt] remove_cmd` (`{app}`, `{package}`, `{version}`) or
    `[apt] remove_action` (`remove`/`purge`; built-in argv),
    `[flatpak] remove_cmd` (`{app}`, `{app_id}`, `{remote}`, `{scope}`,
    `{version}`), and `[docker-registry] remove_cmd` (`{app}`, `{version}`,
    `{image}`, `{registry}`, `{repo}`).
  - The external installer protocol's optional `uninstall` verb. The plugin is
    asked to declare the verb again immediately before execution; a plugin that
    does not declare it fails before any removal.
  Provider hooks and their identity are persisted after each successful
  installation, so they remain available after `untrack`. They use
  `[install] timeout_secs` (default 600 s), bounded output, and report nonzero
  exits distinctly. Configure at most one provider-level hook; combining a
  provider `remove_cmd`/`remove_action` with `[install] uninstall_cmd` is a
  configuration error.
- **`--forget`** permanently removes the app configuration, database rows
  (identity, known versions, installed state, target, ownership evidence,
  removal record, pending marker, and history events), the app-keyed download
  cache, validated retained snapshots, recognized staging directories, and the
  managed source-build checkout (`state/src/<id>`, never a configured
  `source_dir`). It does not delete the current installation unless `--managed`
  is also selected. It cannot be undone. Applying it requires stronger
  confirmation than other scopes: in the CLI pass `--forget --yes` together
  with `--confirm-forget <id>` repeating the app ID exactly, and in the TUI
  type the app ID exactly before confirming. A missing or wrong confirmation
  refuses before any scope runs.

Scopes apply in a fixed order: provider, managed files, then local forget. A
failed provider hook stops the operation before managed or forget removal, and
a failure in any scope returns an error naming what completed; remaining scopes
are not attempted. Partial failures therefore leave the earlier effects and
their local state visible instead of claiming complete removal. The scope is
recomputed under the app lock immediately before application; if the preview
no longer matches, the command refuses and must be reviewed again.

Before the first destructive scope, Updatium persists a pending-removal marker
under the same per-app lock used by updates, approvals, and rollback. The
marker records the selected scopes, completed scopes, and the latest failure.
If a scope fails or the process stops, the marker remains, installed state and
ownership evidence are retained, and the error, preview, and TUI status report
what remains. While it is active, updates, approvals, rollback, untrack, and
desktop-entry changes for that app are blocked; removal itself still refuses
apps with a pending update. Rerun `uninstall` with exactly the same scopes to
resume: completed scopes are skipped and incomplete scopes are attempted
again. The marker clears only after every selected scope succeeds (a
successful `--forget` deletes it with the other app rows). A provider hook
that succeeded but whose completion could not be recorded before process death
can be repeated on retry, so inspect non-idempotent hook effects before
rerunning it. For `uninstall`, exit `0` means preview-only or all selected
scopes succeeded, exit `1` is a refusal or hard error before a pending marker
remains (including a missing/wrong forget confirmation), and exit `2` means
the operation did not complete and a pending-removal marker remains. `untrack`
uses the same JSON shape with exit `1` for failures.

`verify` is the installed-file check: it re-hashes every path in the ownership
manifest against the fingerprint recorded at install time and reports it as
`unchanged`, `modified`, `missing`, or `foreign` (present under the managed
install target but not recorded). It does not contact providers, re-download,
compare against a published checksum, repair, rewrite, or delete anything.
Exit `0` means every recorded path matched and no foreign paths were found;
exit `2` means drift, foreign files, or no manifest; exit `1` is a setup/IO
error. `--json` emits per-path statuses and counts.

`cleanup` requires at least one category. `--downloads` selects completed
downloads whose recorded SHA-256 still matches; legacy, changed, partial, and
unrecorded downloads are left alone. `--staging` selects marked stale staging
directories under the managed app and retained-snapshot directories; unmarked
legacy and external-directory staging are left alone. `--retained` selects
recognized snapshots and permanently removes those rollback points. None of
these categories removes the current installation, configuration, history, or
application data. Cleanup holds the app lock and, for downloads, the download
directory lock; active or interrupted/pending updates block it. Resolve recovery
first. Other processes that do not use Updatium's locks can still race filesystem
checks, so do not modify these paths while removing or cleaning them.

## CLI

```
updatium add <id> --provider <p> [--edit] [--format toml|yaml|json]
updatium list [--json]
updatium check [ids...|--all] [--json]     # default: all enabled
updatium update (<id>|--all) [--yes] [--dry-run] [--force]
updatium self-update [--check] [--yes] [--source auto|git|binary]
                       [--repo-url <url>] [--ref <ref>] [--allow-downgrade]
updatium build-info [--json]
updatium unpin <id>
updatium untrack <id> [--yes]
updatium uninstall <id> [--managed] [--provider] [--forget] [--confirm-forget <id>] [--yes]
updatium verify <id>
updatium cleanup <id> [--downloads] [--staging] [--retained] [--yes]
updatium rollback <id> (--list | [--version <version>] --yes)
updatium approve <id> [--show-diff] [--yes]
updatium history [<id>] [--limit 50] [--json]
updatium plugins [--json]
updatium desktop <id> [--remove]
updatium tui [--print-frame]
updatium completions <shell>
```

Exit codes: `0` success/no-op · `1` error · `2` completed-with-failures or
pending approvals (script-friendly).

Status markers identify ok (U+25CF), update (U+25B2), policy (U+23F8),
approval (U+26A0), error (U+2716), and unchecked (U+00B7).
`LATEST` is the newest version in the current provider result; versions removed
by a config filter (such as `tag_regex` or `ref_regex`) do not linger.

Except for apt, version selection uses SemVer precedence for three-component
SemVer versions, including tags prefixed with `v` or `V`; build metadata does not
change precedence. Two-component numeric versions are compared with a zero
patch; numeric cores with leading zeros are normalized. Other versions, such as
`b1234`, use natural ordering. Mixed SemVer-like and natural-order releases, or
an installed version from a different class, produce an error rather than an
arbitrary update decision, even with `--force`. Constrain the source using
`tag_regex`, `ref_regex`, `version_capture`, or `branch_regex`, and make the
installed-version probe use the same format. These filters are source-specific;
arbitrary command and plugin outputs must be constrained by their author. Original
GitHub and source-build tags, including `v`/`V`, are retained for selection,
fetching, applying and recorded state; older records without the prefix continue
to compare equal. Natural ordering does not reproduce application-specific
version rules.

TUI keys: `/` search · `f` cycle status filters · `r` refresh · `u` update the highlighted app · `U` bulk update eligible apps · `Space` toggle a mark · `s` update marked apps · `c` clear all marks · `a` approve · `j/k/arrows/pgup/pgdn` navigate · `d` app history · `e` edit config in `$EDITOR` · `n` create app · `x` delete config only · `g/G` write/remove desktop entry · `m` confirm managed uninstall · `P` confirm provider uninstall · `F` forget uninstall (type the app ID exactly, then Enter) · `p` plugins · `F1` help · `q` quit. Destructive actions ask for confirmation; config-only deletion retains installed files, desktop entry, and database history/state, while managed/provider uninstall retain history unless forget is confirmed.

Marks are identified by app ID and persist across searches, status filters, and refreshes; the marked count includes hidden apps. Removed apps are unmarked on refresh. `s` confirms the complete marked list in ID order (scroll with `j/k` or arrows); an empty selection does nothing, and the operation is cancelled if an app is removed or disabled before confirmation. Marked updates respect all policies, including `manual`. For eligible apt and flatpak apps, the configured `apply_cmd` determines the actual operation and may update dependencies or other packages beyond the selected apps; selection does not constrain package-manager side effects.

During an update, the activity line shows the current app and stage. Asset downloads show bytes received and, when the server provides a content length, the total and percentage. Git, package-manager, Docker, and plugin operations report their stage but not internal transfer progress.

Interrupted asset downloads can resume when the server supplies a strong ETag and supports validated HTTP range requests. If the resource changes or the server cannot validate the partial download, the download restarts. The configured timeout and size cap still apply; available asset digests are verified as usual.
Engine downloads use per-app cache directories; older partial downloads in the
shared cache root are not migrated or resumed. Inspect them and confirm no older
Updatium process is using them before removing them.

`updatium tui --print-frame` renders one frame from DB state and exits — CI-safe.

## Security model

* **Injection firewall** — every variable interpolated into an argv template is
  validated against `^[A-Za-z0-9._+/=@:-]+$`; commands execute via direct argv,
  never a shell.
* **HTTPS enforced** — every fetched URL must be https unless an app explicitly
  sets `allow_insecure_http = true`.
* **Digest verification** — sha256 and sha512 digests are checked in bounded
  memory by streaming the downloaded file before installation; mismatch
  hard-stops with a `verify_failed` event. A provider-declared asset size is
  checked first and reported as a distinct size mismatch. Successful checks
  record `verify_ok` with the algorithm, expected and actual digest, size, and
  digest source (provider API, sidecar, or external plugin). Copy-only AppImage
  publication is re-hashed after installation and must match the verified
  download before ownership or installed state is recorded; a mismatch records
  `verify_failed` with `kind: "published_mismatch"` and leaves the install
  unrecorded. A same-origin or same-account checksum is integrity metadata, not
  independent authentication: a compromised origin can replace both the
  artifact and its sidecar.
* **Signature verification (opt-in)** — `signature_policy = "prefer" | "required"`
  fetches one detached sidecar for the selected artifact during an update
  (1 MiB cap, HTTPS on every redirect hop) and runs the configured
  `signature_cmd` verifier on the exact bytes that passed the digest gate,
  before any installer runs. The verifier's key or keyring must be pinned in
  local config and obtained out-of-band; Updatium never fetches or imports
  trust material. `required` rejects a missing signature; `prefer` tolerates
  only absence (a compromised origin can strip the signature — use
  `required` when authentication is mandatory), while ambiguity, fetch
  failures, invalid signatures, and verifier errors stop the update under
  either policy. A pinned signature proves signer-to-bytes binding, not
  version freshness or rollback resistance.
* **Build-script gate** — source builds hash `tracked_files`; any change stops
  the pipeline until a human approves (diffable snapshot kept).
* **Archive safety** — zip/tar members are rejected on absolute paths, `..`
  escapes, and ALL symlink/hardlink members; formats are sniffed from magic
  bytes, not extensions.
* **Package installers** — `.deb` assets are downloaded and digest-verified
  before the configured install command runs. That command escalates privileges
  (default `sudo apt-get`), so package maintainer scripts and their side
  effects are trusted exactly like a manual system package installation.
* **Symlink hygiene** — `~/.local/bin` entries are replaced only when they are
  our own symlinks pointing into this app's install tree; foreign files are
  never overwritten (reported as conflicts).
* **Self-update trust** — release mode trusts the configured GitHub API for
  release metadata and requires a sha256 or sha512 digest, a matching asset size
  when provided, and a root-level regular `updatium` archive member; it also
  validates the candidate executable and compares source revisions before
  activation. Source mode
  executes build scripts, build dependencies, and compiler code from the
  selected revision. Use only trusted HTTPS/SSH sources, API endpoints, and
  revisions, and review the resolved commit in the preview. Activation
  replaces only the displayed executable; it does not migrate state or escalate
  privileges. App `signature_policy` does not apply to `updatium self-update`
  in any mode: binary mode keeps its required sha256/sha512 digest and size
  checks, and source mode keeps its configured repository/ref trust.
* **Secrets** — GitHub tokens come from `token_cmd` stdout or env at runtime;
  never persisted.

## External provider protocol (v2)

Any executable named `updatium-provider-*` on `PATH`, or any executable directly
inside `<config>/providers.d/`, becomes available as
`provider = "external:<name>"`.

1. `describe` → stdout JSON `{"protocol":2,"id":"<basename>","verbs":["check"]}`.
   Protocol `1` (no `verbs` field) is still accepted, check-only.
2. `check` — receives the app's remaining config as JSON on **stdin**, replies
   with `{"releases":[...]}` where each release matches
   `{version, published_at, assets:[{name,url,size,digest}]}` (snake_case).
   `digest` must be tagged `sha256:<hex>` or `sha512:<hex>`; hex is normalized
   to lowercase, and malformed, weak, or unsupported values fail the check.

Nonzero exit fails the app's check with the stderr tail; timeout is 60 s.
See `examples/provider-example.sh` for a working bash+python implementation.

External-provider apps are no longer limited to tracking: with an `[install]`
section they flow through the same download → digest-verify → install pipeline
as builtin providers. An app-level `asset_selector` is applied to the returned
assets; without one, the first asset is used for backward compatibility. The
selector is consumed by the engine and is not forwarded in the plugin's
remaining config.

## Installer plugins

Installation itself is pluggable. Builtins cover the native shapes
(`appimage`, `archive`, `dir`, `deb`); anything else is delegated to an external
installer plugin.

**Discovery** — executables named `updatium-installer-*` on `PATH`, plus any
executable directly inside `<config>/installers.d/` (registered under its exact
file name). Reference them in an app file with:

```toml
[install]
type = "external:copytool"
timeout_secs = 120        # optional; default 600 s per install/uninstall invocation
dest = "/opt/tool"        # any extra key → passed to the plugin verbatim
```

Extra `[install]` keys are only allowed with `type = "external:…"`, and are
handed to the plugin as its `config` object. Builtins keep strict
unknown-key rejection.

**Contract**

1. `describe` → stdout JSON
   `{"protocol":2,"id":"<basename>","verbs":["install","uninstall"]}`. The
   handshake requires protocol ≥ 2, an `id` matching the filename, and the
   verb being invoked (`install` or `uninstall`). `uninstall` is optional;
   omitting it means `uninstall --provider` fails before touching anything.
2. `install` — receives JSON on **stdin**:

   ```json
   {
     "app": "<id>",
     "version": "<version>",
     "config": { "...": "remaining [install] keys" },
     "paths": {
       "download": "/abs/path/or/null",
       "checkout": "/abs/path/or/null",
       "home": "<UPDATIUM_HOME or null>"
     }
   }
   ```

   It replies on stdout with:

   ```json
   {"actions":["copied by copytool"],"exec":"/abs/exec-or-null","installed":["..."]}
   ```

   `actions` appear verbatim in the update report and history; `exec` becomes
   the desktop-entry target when `[install.desktop]` is configured (if null,
   a warning is recorded instead of a desktop entry). `installed` is persisted
   in the removal record for the later `uninstall` payload; the managed scope
   never deletes those paths.
3. `uninstall` — runs only when the user selects `uninstall --provider`; the
   verb declaration is rechecked immediately before execution. It receives
   JSON on **stdin**:

   ```json
   {
     "app": "<id>",
     "version": "<recorded installed version or null>",
     "config": { "...": "remaining [install] keys" },
     "paths": {
       "install_target": "/abs/recorded-target-or/null",
       "current": "/abs/managed-current-or-unused",
       "home": "<UPDATIUM_HOME or null>",
       "installed": ["/abs/paths-previously-reported-by-install"]
     }
   }
   ```

   After `untrack`, the recorded plugin executable, remaining `[install]`
   config, install target, and `installed` paths are used. A recorded plugin
   that no longer declares the verb fails before later removal scopes.

   It replies on stdout with:

   ```json
   {"actions":["removed by copytool"],"removed":["..."]}
   ```

   Actions are appended to the removal result. The call has the same timeout
   and bounded output as command hooks; a nonzero exit or timeout is reported
   and stops later removal scopes. The plugin must not assume extra privilege:
   Updatium adds no `sudo` or escalation wrapper.

The plugin runs with `UPDATIUM_HOME` set in its environment when updatium's
data root was relocated (`--home`/`UPDATIUM_HOME`); under default XDG layout no
single root exists and it stays unset.

**Trust model** — installer plugins execute arbitrary code with full access to
updatium's home directories, exactly like provider plugins: dropping an
executable into a discovery location IS the opt-in. Nothing is sandboxed in
this iteration; only install plugins you have reviewed.

Run `updatium plugins` to list every registered provider and installer plugin
(builtin and external) with its source path.

## Writing and loading plugins

### Loading rules

Plugins are plain executables — any language works as long as it can read
stdin, print JSON to stdout, and exit nonzero on failure. Both plugin kinds are
loaded the same way:

* **Scanned fresh at every updatium invocation.** No cache, no restart, no
  registration step: drop a file in place and run `updatium plugins`.
* **Two locations per kind**, checked in this order:

  | Kind | On `PATH` | Config dir |
  |---|---|---|
  | Provider | `updatium-provider-<name>` | `<config>/providers.d/<file>` |
  | Installer | `updatium-installer-<name>` | `<config>/installers.d/<file>` |

* A file qualifies only if it is a regular file directly inside the directory
  (no recursion) with at least one execute bit set.
* Registry keys: a PATH entry registers under what follows the prefix
  (`updatium-installer-copytool` → `external:copytool`); a config-dir file
  registers under its exact file name, extension included
  (`copy.sh` → `external:copy.sh`). Prefer extension-less names so the name
  stays simple — for providers the describe `id` must match it exactly.
* A config-dir file overrides a same-named PATH entry; externals live under
  the `external:` prefix and can never shadow a builtin.
* `--home` / `UPDATIUM_HOME` relocates `providers.d/`/`installers.d/` too, so
  you can develop plugins against an isolated tree without touching your real
  one.

### Walkthrough: minimal installer plugin

```bash
mkdir -p ~/.config/updatium/installers.d
cat > ~/.config/updatium/installers.d/copytool <<'EOF'
#!/usr/bin/env bash
case "$1" in
  describe) echo '{"protocol":2,"id":"copytool","verbs":["install"]}' ;;
  install)
    cfg=$(cat)
    download=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["paths"]["download"])')
    dest=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["dest"])')
    cp "$download" "$dest"
    echo '{"actions":["copied by copytool"],"exec":null,"installed":[]}'
    ;;
  *) echo "unknown verb $1" >&2; exit 9 ;;
esac
EOF
chmod +x ~/.config/updatium/installers.d/copytool
```

Confirm registration, then point an app at it:

```console
$ updatium plugins        # must list `installer external:copytool`
```

```toml
# apps.d/myapp.toml (provider side can be any provider, builtin or external)
[install]
type = "external:copytool"
dest = "/opt/myapp/current"   # arbitrary keys become the plugin's `config`
```

A working end-to-end version of both halves lives in
`tests/installer_plugin.rs`; a provider plugin example is
`examples/provider-example.sh`.

### Debugging

* Registration problems → `updatium plugins`: missing row means wrong location,
  missing exec bit, nested file, or PATH-prefix mismatch.
* Handshake failures surface verbatim in check/update errors: unsupported
  protocol, undeclared verb, or describe `id` not matching the file name.
* Nonzero exits fail with the plugin's stderr tail attached — log there.
* Timeouts: 60 s hard limit for every `describe`/`check` call; installer
  `install` calls get `timeout_secs` (default 600 s). Long builds belong in
  source-build apps, not installer plugins.
* Every install attempt lands in `updatium history <id>` (`install_ok`,
  `verify_ok`, `verify_failed`, …), so a failed plugin run leaves a trace even
  when its own output is unhelpful.

## Development

```bash
cargo test              # unit + integration suites (fixture-server backed)
bash scripts/e2e.sh     # end-to-end smoke; prints E2E OK
```

## License

Updatium is available under the [Unlicense](LICENSE): use, modify, and
redistribute it for any purpose, without warranty.
