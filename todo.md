# Updatium improvement backlog

Scope: findings and improvement areas identified during the repository review. This is not an exhaustive code or security audit. Confirmed defects, inspection findings, and areas requiring investigation are distinguished below.

## Open priorities after reassessment

The original correctness defects are fixed. Keep the completed checklist below
as implementation history; the remaining work is focused hardening, not a
reopening of those fixes.

### P1 — Intelligent, reusable artifact filename handling

Generic GitHub onboarding previously pinned the selected AppImage's exact
filename. Versioned filenames therefore required manual edits on later releases.
It now derives an explainable selection rule that survives version changes
without silently changing platform, architecture, or build flavor.

- [x] Recognize common CPU architecture aliases using token-aware matching, including `x86_64`/`amd64`/`x64` and `aarch64`/`arm64`; distinguish 32-bit x86 and ARM variants rather than conflating them with 64-bit builds.
- [x] Recognize OS/platform markers such as Linux, Windows, and macOS/Darwin, including target triples; distinguish relevant ABI/runtime variants such as GNU versus musl instead of treating every matching CPU as compatible.
- [x] Separate release-version tokens from stable application, platform, architecture, extension, and build-flavor components. Support optional `v` prefixes, separators, and date/build-style versions without wildcarding unrelated digits in application names or platform identifiers.
- [x] Generate a reusable artifact selector from the confirmed asset and release metadata rather than an exact versioned filename. Preserve explicit user/recipe overrides and show the resulting rule before saving it.
- [x] Preserve meaningful variants such as CPU/GPU, CUDA, AVX, debug/release, and portable/installer packages. Ask for a choice when those variants cannot be inferred safely; never silently switch variants across releases.
- [x] Exclude checksum/signature sidecars, source archives, debug symbols, and unsupported installer formats from automatic executable suggestions; keep actual archive/install-shape support explicit.
- [x] Treat absent or contradictory platform information as uncertainty. Explain suggestions and reject incompatible or ambiguous selections instead of choosing the first asset or broadening the rule until something matches.
- [x] Use the same selection semantics during onboarding, validation, checking, and updating so a confirmed preview agrees with the artifact actually installed. Continue supporting maintained recipe filters.
- [x] Provide a reviewed way to replace existing exact-filename onboarding rules; do not silently rewrite hand-authored filters.
- [x] Add focused regression coverage across consecutive releases, architecture aliases, OS/ABI variants, uppercase extensions, version-like digits in names, missing metadata, multiple matching builds, and upstream naming changes. Verify both the onboarding preview and a subsequent update with a changed versioned filename.
- [x] Update onboarding guidance and the product-improvement checklist only after reusable selection works end to end.

Implemented through an app-level `asset_selector`. Rules are anchored,
case-insensitive patterns with `{version}`, `{arch:CLASS}`, `{os:CLASS}`, and
`{abi:CLASS}` placeholders; everything else, including flavors and extensions,
stays literal. The same rule is shared by `github-releases`, `html-links`, and
external asset providers, and matches the asset filename, its URL path, or the
full URL. Onboarding classifies every GitHub asset, explains the suggestion,
rejects contradictory/host-incompatible selections, and prints the generated
rule before writing. Validation and the update engine share one selection
helper and require exactly one match when a rule is configured. Without a rule,
GitHub keeps unique-match semantics, `html-links` keeps its historical
largest-URL link, and install-capable external plugins keep first-asset
compatibility. `html-links` now emits every matching link instead of discarding
variants inside the provider. Tag/ref/branch/package providers reject
`asset_selector` with a provider-specific hint and keep their regex/version
selection. `updatium onboard <id> <repo> --replace-asset-rule` upgrades only a
provable exact-filename pin, with an explicit confirmation and every other
setting preserved. Recipes keep their maintained `asset_regex` filters.

**Acceptance example:** after confirming `Example-1.2.3-linux-x86_64.AppImage`,
the next release's `Example-1.2.4-linux-x86_64.AppImage` is selected without
editing configuration; ARM, Windows, and unrelated build variants are not.
If a naming change makes the selection uncertain, stop with an actionable
diagnostic rather than installing a guessed artifact.

### P2 — Updatium self-update

Implemented as `updatium self-update` with a verified GitHub release path and
an isolated source-build fallback. Auto mode selects the newest eligible
release, verifies its SHA-256 digest and archive member, compares embedded
revisions, and refuses an unprovable downgrade. Source mode resolves a trusted
ref to an exact commit and builds with `cargo build --release --locked` in an
isolated checkout. Both paths validate the candidate and atomically replace the
running executable.

- [x] Define trusted upstream release and source policies, with an explicit override for deliberate custom builds. Resolve the selected release or source revision and show it before downloading or executing build code.
- [x] Offer a non-mutating preview/check and explicit confirmation for applying an update; distinguish an already-current build from an unknown build identity rather than relying only on an unchanged package version string.
- [x] Block release assets that are not provably newer than the running build, so a release built from the main branch cannot silently replace a newer development build; keep `--source git` and `--allow-downgrade` as explicit choices.
- [x] Fetch and build in an isolated checkout with the lockfile honored. Do not modify the user's working checkout, discard local changes, or accidentally select unrelated build artifacts from an inherited target directory.
- [x] Check required tools and destination permissions, report build/download failures clearly, and never invoke privilege escalation implicitly. Explain when an externally managed installation must be upgraded through its owner instead.
- [x] Identify and display the actual executable being replaced, accounting for PATH copies and symlinks. Validate the candidate executable before activation, then atomically replace the intended binary on the same filesystem while preserving the previous working binary until activation succeeds.
- [x] Serialize concurrent self-updates and define interaction with running updates, TUI sessions, and scheduled jobs. Preserve application configuration, state, and managed installations; do not assume new and old processes can safely share arbitrary future schemas.
- [x] Document source-code execution trust, release digest trust, revision/channel selection, interruption behavior, recovery, and configuration/database compatibility limits. Do not claim binary rollback also rolls back state or application changes.
- [x] Add isolated verification for a successful release update and source update, an already-current revision, release lag and downgrade protection, digest mismatch, missing assets, failed builds, invalid candidates, unwritable destinations, and failed activation. Prove that failures leave the existing executable runnable and user state untouched.
- [x] Publish release assets with embedded provenance and SHA-256 sidecars; verify artifact integrity before activation and retain the source-build path where supported.

**Success:** a source- or release-installed Updatium can deliberately upgrade
its own executable without a manual checkout/build/install sequence, while
failure preserves the existing executable and does not reset application state.

Both paths embed a Git revision and dirty marker; the release workflow passes
the pushed commit explicitly. Self-update holds an exclusive operation lock,
while application updates and the interactive TUI hold a shared lock. Pending
application updates block activation. Failed builds, downloads, digest checks,
and post-activation validation leave the previous executable runnable; the new
binary is never run against the existing state database.

### P2 — Complete uninstall lifecycle

A conservative `updatium uninstall` already exists: it previews and removes only
fingerprint-matching files, binary links, and desktop entries recorded in the
ownership manifest, clears installed state when the managed tree is provably
gone, and retains configuration, history, caches, snapshots, and application
data. It cannot reverse package-manager or external-installer effects, requires
the app configuration to still exist, and has no TUI action. Extend that command
into a complete, provider-aware removal workflow; keep the existing preview and
ownership checks rather than adding a second removal pipeline.

- [x] Define explicit removal scopes: managed files and integration, provider-level uninstall, and optional local-forget (configuration, database rows, caches, retained snapshots, history). Require an explicit selection for each scope; never infer provider removal from configuration alone.
- [x] Add an optional removal hook per install/provider shape (for example `uninstall_cmd`/`remove_cmd`) with argument substitution, rendered argv in the preview, timeout and output bounds, nonzero-exit reporting, and no implicit privilege escalation. Extend the external-installer protocol with an `uninstall` verb declared in `describe`.
- [x] Make removal work without `apps.d` configuration, for example after `untrack`, by relying on persisted ownership and install-target data. Alternatively, fold untrack and uninstall into one reviewed operation; do not require restoring configuration merely to uninstall.
- [x] Record enough provider identity for each shape to support removal: apt package name and remove-versus-purge choice, Flatpak refs and system/user scope, the `.deb` package identity (currently not recorded), AppImage path, managed archive/dir tree, external install directory, and source-build checkout. Preserve adopted, external, or unknown installations unless an explicit supported hook claims them.
- [x] Before any destructive provider command, define and persist a pending-removal marker under the same app lock used by updates. Interlock with pending updates, approvals, rollback, and active TUI sessions; on partial failure keep installed state and ownership evidence, report exactly what remains, and make retries idempotent.
- [x] Ensure every new removal path preserves the existing ownership-proof integration cleanup for desktop entries and binary links, including entries created during installation and through the desktop command; still refuse foreign, legacy, or fingerprint-mismatched targets and do not delete unowned parent directories.
- [x] Preserve auditability and make irreversibility explicit: keep events/history by default, and require stronger confirmation before local-forget drops configuration, known versions, ownership evidence, or retained rollback snapshots.
- [x] Expose the workflow in CLI and TUI with JSON output and meaningful exit statuses; distinguish uninstall from untrack, cleanup, and rollback in help, previews, and the README. Recheck preview and applied scope under lock as the existing removal contract requires.
- [x] Add isolated coverage for every install/provider shape, absent or malformed ownership manifests, modified/foreign files and links, missing configuration, pending or concurrent updates, hook failure/timeout/nonzero exit, interrupted and repeated removal, partial state clearing, JSON output, and TUI confirmation. Prove unselected scopes remain untouched.

Implemented so far: `uninstall` accepts `--managed`, `--provider`, and
`--forget`; an empty scope selection keeps the historical managed-only default.
Provider removal is never inferred and requires the explicit scope. Builtin
install shapes use `[install] uninstall_cmd`; `command`, `apt`, `flatpak`, and
`docker-registry` accept `remove_cmd`; external installers declare the
`uninstall` verb in `describe`. Hooks render their argv in the preview, run as
direct argv with the configured timeout (default 600 s) and bounded output, and
report nonzero exits. `--forget` removes configuration, database rows, the
app-keyed download cache, validated retained snapshots, recognized staging, and
history after the managed/provider scopes succeed. Applying `--forget` also
requires repeating the app ID (`--confirm-forget <id>` in the CLI, typed-ID
confirmation in the TUI); managed/provider removal keeps events/history by
default. Untrack/uninstall JSON reports preview/applied/error/pending marker
and exit status (0 success or preview, 1 refusal/hard error, 2 incomplete
uninstall with a pending marker). The TUI exposes managed (`m`), provider
(`P`), and typed forget (`F`) uninstall confirmations, distinct from config-only
deletion (`x`). Scope is recomputed under
the app lock before application. Before the first destructive scope, a
pending-removal marker records selected/completed scopes under that app lock;
partial failures retain installed state and ownership evidence, report what
remains, and block updates, approvals, rollback, untrack, and desktop changes
until the same scopes are rerun and completed scopes are skipped. Managed
cleanup still uses fingerprint proof for installation files, binary links,
and desktop entries created at install time or through the desktop command.
Successful installs also persist a removal
record with the install shape and provider identity: apt package and
remove/purge choice, Flatpak refs and user/system scope, `.deb` package name
(read with `dpkg-deb`), AppImage path, managed archive/dir tree, external
plugin plus its claimed paths, the source-build checkout, and the installed
version. The record keeps
the unrendered explicit provider hook so managed/forget/provider removal can
run after `untrack`; configured `source_dir` checkouts stay unmanaged, while
`--forget` removes the managed `state/src/<id>` checkout. Legacy installs with
no record keep managed/forget availability but refuse provider removal after
configuration loss. Isolated coverage spans the install/provider shapes and
recorded identities, absent/malformed manifests, modified/foreign/legacy
targets, configuration-free removal, pending updates and pending-removal
interlocks, hook nonzero/timeout failures, interrupted or repeated removal,
partial state clearing, CLI JSON/exit statuses, TUI confirmations/status, and
proof that unselected scopes remain untouched.

**Success:** a user can remove an app's managed installation and, where the
provider exposes a supported removal operation, its package-manager or plugin
effects through one reviewed workflow, optionally forgetting local configuration
and state. Partial failures leave accurate state and actionable recovery instead
of silently claiming removal.

### P1 — Bound installed-version probes

Installed-version probes use asynchronous subprocesses with a three-second
deadline and a 64 KiB limit per output stream. Failures report unknown state
without substituting recorded versions. Termination is requested for timed-out
or excessive-output direct children, followed by a bounded reap attempt;
descendants are not terminated.

- [x] Give installed-version probes a finite deadline and bounded stdout/stderr capture, reusing existing subprocess execution patterns where practical.
- [x] Ensure probe execution does not block the TUI event loop or an async runtime worker while waiting for a subprocess.
- [x] On timeout or excessive output, report the installed version as unknown with an actionable diagnostic; do not silently fall back to stale recorded state.
- [x] Terminate and reap timed-out probe processes; define the treatment of descendants explicitly.
- [x] Add focused coverage for stalled and excessive-output probes, plus successful and failed probes, proving other apps can still be reported.
- [x] Update the README's probe execution contract and verify the affected CLI and interactive TUI behavior.

### P2 — Recovery hardening before unattended use

Reported failures after build, installer, or apply work starts now retain the
pending marker, preventing an ordinary retry from repeating uncertain effects.
Timeout cleanup requests direct-child termination and waits up to one second to
reap it. Descendants, detached processes, and abrupt parent death remain outside
that guarantee; the README describes the required inspection before retry.

The database records installed version and sometimes target path, but does not
persist publication contents, plugin executable hints, or integration config.
Automatic integration-only replay could therefore select a different target;
manual repair or an explicitly forced installer retry remains necessary.

- [x] Investigate subprocess ownership and cancellation across interruption, including descendants that may keep modifying files after the app lock is released; implement a bounded lifecycle where feasible or retain explicit limits where it is not.
- [x] Evaluate whether failed desktop/symlink integration can be retried without rerunning a successful installer; choose a design only after checking the stored information and installer contracts.
- [x] Exercise isolated representative command and installer-plugin fixtures after partial failure; both can repeat side effects on forced retry.
- [ ] Before enabling unattended bulk updates, exercise the actual deployment's configured commands and plugins after partial failure; fixture results do not establish their repeatability.

Power-loss durability is outside the current process-interruption guarantee.
Do not claim it without a separate design and appropriate verification.

### P2 — Provider-specific version policy

Apt update decisions use Debian version ordering, including epoch, revision,
and `~` rules. Flatpak branches are distinct refs, not ordered versions: a
check matching multiple branches fails until `branch_regex` selects one. Mixed
SemVer-like and natural-order classes now produce an actionable error instead
of an arbitrary selection. GitHub and source-build preserve upstream tags;
source-build applies `ref_regex` to both Git and GitHub results.

- [x] Evaluate native/provider-specific comparison where update decisions depend on package-manager version semantics; cover concrete epoch, revision, or branch cases before changing the shared comparator.
- [x] Evaluate whether mixed comparison classes should produce an actionable diagnostic rather than relying solely on users to configure provider filters.
- [x] Keep each configured app's release format constrained where possible, preserving the original tag passed to fetch and apply operations.

### P2 — Stronger file-hash verification

Artifact verification parses and normalizes `sha256`/`sha512` digests at
ingestion, accepts common GNU, BSD, and bare checksum-file shapes, discovers
checksum siblings beyond exact `<asset>.sha256` names, bounds every sidecar
read, and enforces provider-declared asset sizes with a distinct diagnostic.
Malformed, weak, or ambiguous checksum metadata fails closed. Downloads hash
bytes as they are written (seeding from the retained prefix when resuming), so
verification and the `download_done` record share one pass. Verification now
records algorithm, expected/actual digest, size, and digest source,
`updatium verify <id>` re-hashes ownership-manifest entries without mutation,
and copy-only AppImage publication is re-hashed against the verified download
before ownership is recorded. The checksum formats, declared-size checks,
sidecar trust limits, and the distinction between download verification and
installed-file verification are documented in the README.

- [x] Normalize digest values at ingestion. Require an explicit algorithm tag,
  accept at least `sha256` and `sha512`, lowercase hex, and reject malformed,
  unsupported, or weak digests with a provider-specific error instead of
  letting them reach the comparison as a mismatch. Use the same parser for
  GitHub, `html-links`, external providers, and self-update sidecars.
- [x] Accept common checksum-file shapes: GNU `<hex>  <name>` and
  `<hex> *<name>`, BSD `SHA256 (<name>) = <hex>`, a bare digest in a sidecar
  whose filename already identifies the asset, CRLF, UTF-8 BOM, `./` and
  directory prefixes, and case-insensitive asset/sidecar names. Match the full
  asset name before its basename; fail closed on duplicate entries with
  conflicting digests or ambiguous basenames.
- [x] Discover checksum siblings beyond the current exact names, for example
  `<asset>.sha256sum`, `SHA256SUMS.txt`, and `checksums.txt`, while keeping
  signatures and SBOMs out of executable selection. Apply the bounded sidecar
  read used by self-update to every checksum fetch.
- [x] Verify provider-declared asset size together with the digest when a
  provider supplies it, including ordinary GitHub and `html-links` updates;
  report size mismatches distinctly rather than treating them as generic
  download failures.
- [x] Keep hash work bounded: hash bytes as they are written for fresh
  downloads, keep an incremental file read for resumed downloads, and avoid
  blocking the async executor with a synchronous full-file pass. Reuse one
  hash result for verification and the `download_done` event instead of
  hashing the download twice.
- [x] Record verification provenance in history: algorithm, expected and
  actual digest, size, and whether the digest came from the provider API, a
  sibling sidecar, or an external plugin. Preserve compatibility with the
  existing `verify_failed` event and add a success event for auditability.
- [x] Add a non-mutating installed-file verification path (for example
  `updatium verify <id>`) that re-hashes ownership-manifest entries and reports
  unchanged, modified, missing, and foreign paths with JSON output and
  meaningful exit statuses. It must not repair, overwrite, or delete anything.
- [x] Where the install shape publishes a direct file (AppImage and other
  copy-only installers), compare the published file's hash with the verified
  download digest before recording ownership, and fail rather than record a
  corrupt copy. Keep archive extraction and source builds on their existing
  member and commit checks instead of inventing a whole-tree digest.
- [x] Cover sidecar variants and encodings, bare-digest sidecars, duplicate and
  conflicting entries, unknown and weak algorithms, size and digest mismatch,
  malformed external-plugin digests, bounded large-file hashing, and the
  installed-file verifier in isolated tests. Assert CLI JSON output and exit
  statuses for a modified and a missing installed file.
- [x] Document supported checksum formats and algorithms, size enforcement,
  sidecar trust limits (a same-origin checksum does not authenticate a
  compromised host), and the difference between download verification and
  installed-file verification.

**Success:** every supported provider and install shape discovers, normalizes,
and enforces published checksums consistently; malformed or ambiguous
metadata fails closed with an actionable diagnostic; and users can verify
installed files against recorded hashes without any mutation.

## Future candidates

Single-user project (sole user is the author); pick by personal usefulness,
not external adoption. Titles only — detailed tasks get written when a
feature is actually picked up.

- `updatium doctor`: read-only diagnostics across config validity, pending
  markers, broken links/desktop entries, stale staging/locks, disk use,
  timer and token status.
- [x] Artifact signature verification beyond same-origin checksums
  (`signature_policy` + external verifier) — detailed tasks in
  [`todo-signature-verification.md`](todo-signature-verification.md).
- AppImage rollback via retained previous AppImage.
- Generic JSON-endpoint provider (version URL + selector + asset template).
- Language-package providers (`pip`/`cargo`/`npm`) on the apt/Flatpak pattern.
- Release-notes preview in `check` and the TUI.
- Expand the curated onboarding recipe catalog (currently ripgrep, fd).
- Schedule UX: `updatium service install/status` around the existing timer
  units, plus a built-in desktop-notification preset for `notify_cmd`.

## Completed initial-review work

The checked items below remain completed. Their original priorities are retained
for historical context, not as current open blockers.

## P0 — Installed-state correctness

### Track-only updates must not claim an installation occurred

Original defect, now fixed: reproduced through the CLI with a `command` provider lacking `apply_cmd`.

- [x] Keep the installed version unchanged when no installation or apply operation runs.
- [x] Apply the same rule to command, apt, Flatpak, and external-provider track-only paths.
- [x] Keep observed release information separate from installed state; if acknowledging a release is desirable, model it separately rather than calling it installed.
- [x] Make update reports distinguish an actual installation from a track-only observation.
- [x] Add regression coverage proving a track-only update cannot replace an installed-version probe result or hide an outstanding update.

Previously, track-only paths recorded the target as installed; a CLI scenario changed the reported installed version from `1.0.0` to `2.0.0` without executing an apply command. Track-only updates now leave installed state unchanged.

## P1 — Release selection

### Handle common version-tag formats correctly

Original defect, now fixed: the CLI selected `v1.0.0-rc.1` as newer than installed `v1.0.0`.

- [x] Define supported version formats and normalize conventional SemVer tag prefixes for comparison without changing the original tag used for fetching or applying a release.
- [x] Ensure stable releases sort above their prereleases for supported SemVer formats.
- [x] Preserve numeric ordering for source-build tags such as `b999` and `b1234` and for date-like versions.
- [x] Check comparator consistency across mixed strict-SemVer and fallback inputs, including transitivity; pair-dependent comparison rules need explicit coverage.
- [x] Add behavioral regression cases for prefixed prereleases, build metadata, mixed formats, and numeric tags.
- [x] Document provider-specific limits: natural ordering is not automatically equivalent to every package manager's version semantics.

Previously, `src/version.rs` used SemVer only when both inputs parsed strictly, and otherwise used natural ordering. Version formats now have a consistent comparison class, with prefixed SemVer tags normalized for comparison.

## P1 — Recoverable installation publication

### Retain a usable installation across failed cutovers

Managed directories and external source-install directories now use a Linux
atomic exchange. AppImages use an atomic file rename at the same filename.

- [x] Replace the delete-then-rename publication sequence with a recoverable cutover that retains the previous installation until activation succeeds.
- [x] Define recovery behavior for interruption before, during, and after activation.
- [x] Ensure failed activation restores or preserves the previous usable installation.
- [x] Add failure-path regression coverage asserting installed files remain usable when activation fails.
- [x] Review the other publication paths, including external source-install directories and AppImages, for equivalent recovery guarantees.

Recovery, filesystem limitations, and the completion contract are documented in the README.

### Define completion and partial-failure semantics

Installation and state recording are distinguished from post-install integration;
pending operations surface uncertain state and require an explicit retry.

- [x] Decide which operations constitute successful installation versus optional integration work, such as desktop-entry creation.
- [x] Align installed state, history events, warnings, and command exit status with that definition.
- [x] Cover a successful file installation followed by desktop-entry failure: report the installed version accurately without implying the whole operation was rolled back.
- [x] Make symlink conflicts explicit as partial integration failures while retaining the existing protection for foreign files.
- [x] Review the ordering of filesystem publication and database writes; define how the next invocation reconciles an interrupted operation.

## P2 — Installed-version reconciliation

Explicit probes now provide fresh observations; recorded installs remain
historical, and known missing installation targets are reported as unknown.

- [x] Define how Updatium detects installations changed, removed, upgraded, or downgraded outside Updatium after its first successful update.
- [x] Decide when an explicit installed-version probe should refresh recorded state rather than being ignored indefinitely.
- [x] Distinguish unknown, observed, and recorded installed versions if needed to avoid presenting stale state as verified fact.
- [x] Cover out-of-band changes and missing installation targets once the reconciliation policy is chosen.
- [x] Document the policy and its cost, especially for expensive probes or package-manager calls.

Probe precedence, checkout inference, target-existence limits, and retry behavior
are documented in the README.

## P2 — Resource usage

### Avoid loading large assets into memory for digest verification

Downloaded assets are now hashed incrementally with a fixed-size read buffer.

- [x] Compute SHA-256 incrementally from a file reader rather than reading the entire download into a byte vector.
- [x] Preserve digest mismatch behavior and verification history.
- [x] Verify the streaming path with matching and mismatching digests and a representative large asset.

### Review redundant artifact reads

Publication only needs matching paths; script integrity hashing and snapshots
still require the collected file contents.

- [x] Inspect whether artifact collection needs file contents for publication callers.
- [x] Avoid retaining artifact bytes solely to obtain file paths when publication subsequently copies those files from disk.
- [x] Preserve existing matching and executable-permission behavior.

## P2 — Architecture and maintainability

- [x] Keep the provider/installer separation; avoid introducing a second installation pipeline for new integrations.
- [x] Review provider-specific dispatch in `Engine::pipeline` before adding more provider kinds. Move responsibilities only where doing so removes real coupling; do not replace straightforward code with speculative abstractions.
- [x] Consolidate installation finalization where practical so state updates, history, warnings, and desktop integration share one explicit success contract.
- [x] Remove the unused `tail` helper in `src/exec.rs` if it is obsolete, or connect it to its intended consumer if genuinely required.

The engine retains explicit dispatch for distinct built-in apply operations;
moving these into check-only providers would couple discovery to installation.
Registered installers now share one outcome-finalization path.

## P2 — Concurrency and interruption review

Same-app updates and approvals share an advisory lock; engine downloads are
isolated by app ID. Archive stages are independently owned. Recovery limits,
including surviving subprocesses and shared external paths, are in the README.

- [x] Establish whether simultaneous CLI/TUI update invocations can modify the same app's checkout, staging directory, download, or installed state.
- [x] If same-app mutations are not already serialized, define and enforce the smallest appropriate locking boundary.
- [x] Review stale staging directories and interrupted operations; specify safe recovery without deleting another active operation's files.
- [x] Exercise one focused concurrent or interrupted-update scenario after identifying the actual guarantees and gaps.

## P1 — ZIP extraction permissions

- [x] Fix ZIP entry mode handling: `ZipFile::unix_mode()` is already a mode;
  extraction now applies its permission bits without shifting them a second time.

## P2 — Documentation and verification

- [x] Update the README alongside fixes to track-only behavior, version ordering, installation recovery, and completion semantics.
- [x] State which install shapes support rollback or recovery and which delegate responsibility to an external command or plugin.
- [x] Add focused regression tests for the reproduced state and release-selection defects and the identified publication failure paths.
- [x] Retain the existing integration coverage for installation, digest rejection, and source-build approval transitions.
- [x] Verify affected CLI JSON reports and exit statuses through actual isolated invocations; verify the interactive TUI when its behavior changes.

## Review evidence and limits

### Latest independent reassessment

- The development binary built successfully with `cargo build --bin updatium`.
- Both original CLI scenarios were rerun in temporary `--home` directories: stable `v1.0.0` correctly wins over its release candidate; a track-only update leaves installed `1.0.0` unchanged and `2.0.0` outstanding.
- All 40 focused tests passed: 8 engine integration tests, 7 version tests, 16 installer tests, and 9 integration tests across `track_only`, `version_selection`, `completion`, `engine_locking`, and `large_digest`.
- The exercised regressions include process interruption, failed state commits, concurrent operations, integration failures, and digest rejection.
- No real software was updated. No full test suite, power-loss simulation, or security audit was performed. Interactive TUI behavior was not re-exercised during this reassessment.

### P1 reusable-selection verification

- `cargo test --lib` (expanded): 169 passed, including selector
  classification, filename/path/URL matching, generation, generic-provider
  config parse/rejection, fallback selection, onboarding replacement, and
  validation preview tests.
- Focused integration suites passed: `engine` (9), `completion` (6),
  `providers` (7), `installer_plugin` (2), `external_plugin` (5), `ownership`
  (5), `version_selection` (1), `provider_policy` (4), and the expanded
  `asset_selector` suite (8), plus the unchanged cleanup, net, proxy, recovery,
  track-only, engine-locking, source-build, docker/command, probe-limit, and
  large-digest suites.
- The `asset_selector` suite generates the rule from release 1.2.3, previews
  release 1.2.4 with a renamed and alias-spelled artifact, installs exactly
  that artifact, then updates to a further renamed release. It also proves
  ambiguous matches and missing platform metadata stop with diagnostics,
  exercises `--replace-asset-rule` end to end, and runs the same selector and
  legacy largest-URL path through `html-links` validation and installation.
  Config unit tests cover an external provider with a selector and rejection
  of selectors on tag/package channels.
- Verification used a local GitHub-like HTTP fixture with
  `allow_insecure_http`; no live GitHub API, real repository, or real
  installation was touched. The `self_update` suites and the interactive
  menu were not re-run in this pass.

### P2 file-hash verification completion

- The full `cargo test` suite passed: 174 library tests plus every integration
  suite, including `digest_verification` (5), `net` (16), `verify` (2),
  `providers` (7), `external_plugin` (6), `engine` (9), `large_digest` (1),
  `ownership` (5), `self_update_binary` (9), and `self_update` (8).
- The AppImage published-copy gate is exercised twice: an isolated engine test
  proves matching provider or streamed SHA-256 references pass and a tampered
  installed file records `verify_failed` with `kind: published_mismatch`; the
  SHA-512 integration test asserts the `published copy verified` action and a
  recorded install. Hashing runs through the `spawn_blocking` helper.
- The `net` suite proves fresh downloads hash the bytes as they are written and
  resumed downloads hash the retained prefix plus appended bytes for both
  SHA-256 and SHA-512.
- `verify` drives the built CLI with `--json`: clean state exits 0 and reports
  `ok`; a modified file and a removed file each exit 2 with per-path statuses,
  expected/actual fingerprints, and counts; verification leaves modified files
  and missing files untouched. A recorded installation without an ownership
  manifest exits 2 without mutation.
- `digest_verification` asserts `verify_ok` provenance (`sha512`, expected and
  actual digest, size, and `sidecar` source), and that size failures record no
  verification success. Provider tests assert `provider_api`, `sidecar`, and
  `external_plugin` digest sources, including malformed external-plugin hex.
- The README now documents the accepted algorithms and tagged/untagged values,
  GNU/BSD/bare formats and encodings, GitHub sibling order versus the single
  `html-links` suffix probe, the 1 MiB sidecar cap, declared-size enforcement,
  `digest_policy` behavior, sidecar trust limits, and the difference between
  update-time download verification and local installed-file verification.
  `updatium verify --help` identifies the check as local.
- No live upstream, package manager, or real installation was touched. No
  power-loss simulation was performed. One full-suite run hit a transient
  `ETXTBSY` in the pre-existing `failed_activation_keeps_the_previous_installation_usable`
  test; the library suite and the subsequent full run passed.

### Earlier implementation verification

- The implementation pass reported successful isolated CLI JSON checks and interactive TUI track-only and partial-integration flows.
- The initial review exercised CLI help and the empty TUI frame and reproduced the two original CLI defects before they were fixed.
