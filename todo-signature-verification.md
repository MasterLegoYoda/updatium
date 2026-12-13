# Artifact signature verification beyond same-origin checksums

Status: D1–D6 settled. Implementation and test tasks remain open.

## Problem

A checksum fetched from the same origin (or provider account) as the artifact
is integrity metadata, not independent authentication: a compromised origin
or account can replace both the artifact and its checksum. The README states
this explicitly ("Signatures are not verified", Security model). Signature
verification closes that gap only if the verification key is trusted
out-of-band — from user configuration, never fetched from the release.

## Current state (evidence)

- `digest_policy = required | prefer | off` (default `prefer`) is an app-level
  key on `AppFile` (`src/config.rs` `DigestPolicy`, parsed via `opt_field` in
  `AppFile::parse_value`). It governs *missing* digests only; a present digest
  is always checked.
- The digest gate is step 4 of `Engine::pipeline` (`src/engine.rs`): the
  download is hashed as written, provider-declared size is checked first,
  then the digest, recording `verify_ok` / `verify_failed`
  (`digest_missing` warn under `prefer`, `digest_mismatch` hard stop). Only
  after this gate does installer dispatch (steps 5–7) run.
- `Asset` (`src/provider/mod.rs`) carries `name`, `url`, `size`, `digest`,
  `digest_source` (`provider_api | sidecar | external_plugin`) — no signature
  field. Providers resolve digests only: GitHub via inline API digest or a
  checksum sibling (`resolve_sums_digest` in
  `src/provider/github_releases.rs`, names from `checksum_sibling_names`),
  `html-links` via an optional `digest_suffix` probe (`src/provider/html_links.rs`
  `probe_digest`), external plugins via their `check` JSON (normalized in
  `src/provider/mod.rs`). Self-update (`src/self_update/binary.rs`) similarly
  requires a GitHub/sidecar digest and verifies nothing else about origin.
- `SIGNATURE_SUFFIXES` in `src/asset_selector.rs` classifies sidecars for
  onboarding suggestions. The GitHub provider separately builds its asset
  list from the API; classification does not itself enforce the install-time
  candidate set. Signature sidecars are not fetched or checked as signatures.
- Bounded sidecar reads exist (`MAX_CHECKSUM_BYTES` = 1 MiB in
  `src/hash.rs`, `net::read_text_bounded` in `src/net.rs`). These are
  text-oriented; a signature body may be binary.
- There is no signature crypto dependency in `Cargo.toml` (only `sha2` etc.)
  and no in-process OpenPGP/minisign/Sigstore parser. The feature title —
  `signature_policy` + external verifier — implies delegating cryptographic
  verification to a user-configured local program, consistent with the
  existing `*_cmd` hook pattern.
- Hook execution precedent: argv templates rendered by `exec::substitute`
  (`src/exec.rs`) under the injection firewall (values restricted to
  `[A-Za-z0-9._+/=@:-]`, direct argv, never a shell), bounded capture/timeout
  via `exec::run_bounded`, nonempty-executable validation via `validate_hook`
  (`src/config.rs`). `apply_cmd`, install/uninstall hooks, and
  `post_install_check_cmd` all follow this pattern and render their argv in
  previews where a preview exists.

## Trust model and non-goals

- A trusted verifier binds a pinned signer to the exact artifact bytes, not
  to a release tag, version, or publication date. A previously signed artifact
  can still be replayed; this is not freshness or rollback protection.
- `signature_cmd` is trusted local code, like `apply_cmd`/`install_cmd`: it
  runs as the current user, with no implicit privilege escalation, and it runs
  *before* installer dispatch — in particular before any `sudo` deb install.
  It must treat both input files as read-only. This is not a sandbox.
- Updatium uses the verifier's exit status, not its output, as the verdict.
  Expiry, revocation, key rotation, and chain validation remain the verifier's
  responsibility. D4 defines how the verifier gets its trust material.
- Non-goals for v1: in-process signature parsing (no new crypto deps);
  keyserver/key fetching; key management or rotation UX; signing artifacts;
  SBOM verification (`.sbom`/`.spdx` stay classified but are not signatures);
  embedded-signature formats (signed AppImages, dpkg-internal signatures);
  TUI configuration editing of the new keys. Display in check/update reports
  only.

## Settled decisions

- [x] **D1 — Run a configured verifier as direct argv.** `signature_cmd`
  uses the existing hook model, not built-in adapters or a shell. The
  executable is a literal from local config. Require both `{artifact}` and
  `{signature}` as standalone arguments rendered through `exec::substitute`
  to absolute local paths. Provider metadata (name, version, URL, digest) is
  not exposed as placeholders. Only normal exit 0 passes; nonzero exit is a rejection, and
  spawn failure, signal, and timeout are execution failures. Use no stdin,
  a 30-second default deadline (configurable to 1–300 seconds), and bounded
  output capture (64 KiB per stream).
- [x] **D2 — Default to `off`; distinguish absence from failure.** `off`
  performs no signature discovery, fetch, execution, or logging; existing
  configs keep digest-only behavior. `prefer` warns and continues only for
  absence as defined in D3. `required` rejects absence. Under either enabled
  policy, ambiguity, failed fetch, and any failed verification stop the update
  before installation. `--force` does not bypass this gate. A compromised
  origin can strip a signature under `prefer`; use `required` when publisher
  authentication is mandatory.
- [x] **D3 — Resolve one detached sidecar for the selected artifact.** GitHub
  attaches candidates from the same release's full asset list before asset
  filtering, using the API-provided download URLs. Match the exact name
  `<asset><suffix>` case-insensitively; default to `.minisig`, `.asc`, `.sig`,
  and `.sigstore`, or only the configured suffix. Multiple matches, including
  case-only duplicates, are an error for the selected artifact. `html-links`
  requires `signature_suffix` and appends it to the selected URL's path,
  preserving its query and clearing its fragment; probe only that URL.
  Install-capable external providers can add an optional per-asset
  `signature_url` to check JSON; old responses remain valid, and suffix
  synthesis is not supported for plugins. Fetch only during an actual update.
  No GitHub match, omitted plugin metadata, or a final HTTP 404 from the HTML
  suffix probe counts as absence. A GitHub/plugin URL advertised in metadata
  returning 404 is a fetch failure, as are timeouts, other unsuccessful
  HTTP responses, and policy violations. Never try candidates until one works.
- [x] **D4 — Pin trust outside the release.** No separate key setting in
  Updatium. The local command names a public key or app-specific keyring
  obtained independently (e.g. `minisign -p` or `gpgv --keyring` with a
  dedicated keyring). Do not use ambient trust stores, auto-import keys, or
  let an artifact, signature, or provider response supply the trust root.
  The sidecar itself can come from the release origin. The operator is
  responsible for configuring a verifier that enforces the pin.
- [x] **D5 — Reuse history events; store structured, non-sensitive details.**
  Use `verify_ok` with detail `kind: "signature_verified"`; use
  `verify_failed` with detail kind `signature_missing`, `signature_ambiguous`,
  `signature_fetch_failed`, `signature_invalid` (normal nonzero exit), or
  `signature_verifier_failed` (render/spawn/signal/timeout/process error).
  Include `asset`, `policy`, and `artifact_sha256`; add `signature_source`
  (`github_sibling`, `html_suffix`, or `external_plugin`) when known, and
  `signature_size`/`signature_sha256` when the body was fetched. Missing
  under `prefer` adds `level: "warn"`. Use fixed reason codes and numeric
  exit or HTTP status where available. Never expose raw argv, URLs, verifier
  output, or underlying runner errors in history or user-facing reports.
  `Store::event` already accepts both outer kinds and treats detail as text;
  CLI and TUI history display it without interpreting inner kinds. No schema
  or history JSON envelope change is needed; digest events stay unchanged.
- [x] **D6 — App artifact updates only.** `updatium self-update` is unchanged:
  binary mode retains its required digest/size checks; source mode retains
  its configured repository/ref trust. `SelfUpdateCfg` is independent of
  `AppFile`, and `auto` can choose a source build when binary planning fails.
  A binary signature policy would need its own trust configuration and an
  explicit no-fallback rule on verification failure; app policy cannot imply
  that protection. Document the boundary in the README when shipping.

## Configuration sketch (app-level, beside `digest_policy`)

```toml
signature_policy = "required"  # off | prefer | required; default off
signature_cmd = ["minisign", "-V", "-m", "{artifact}", "-x", "{signature}", "-p", "/path/to/trusted-example.pub"]
signature_suffix = ".minisig"   # optional on GitHub, required on html-links
signature_timeout_secs = 30     # optional; 1–300 seconds
```

`{artifact}` is the downloaded file that passed the size/digest gate;
`{signature}` is its fetched sidecar. Paths outside the existing substitution
charset (including paths with spaces) stop verification with a diagnostic.

Validation in `AppFile::parse_value` (startup errors naming file + key,
mirroring `asset_selector`/`remove_cmd` handling):

- [x] `signature_policy` accepts only `off|prefer|required`; unknown values
      and unknown keys already fail via `deny_unknown_fields`/`opt_field`.
- [x] Validate nonempty argv with `validate_hook` and enforce D1's executable
      and placeholder rules at config load.
- [x] Require `signature_cmd` for `prefer` and `required`; reject verifier,
      suffix, or timeout settings with `off` (explicit or default).
- [x] Reject signature keys on providers without installable downloads,
      including `command`, `source-build`, `docker-registry`, `apt`, `flatpak`,
      and track-only plugins. Name the provider and config key in the error.
- [x] Validate `signature_suffix` as a dot followed by an ASCII alphanumeric
      and then only ASCII alphanumerics, dots, underscores, or hyphens.
      Enforce provider-specific requirements from D3 and the D1 timeout range.
- [x] Parse identically from TOML/YAML/JSON app files (the canonical-IR
      two-pass parse should make this free; cover with a config test).

## Implementation tasks

### 1. Config plumbing

- [x] Add `SignaturePolicy` enum beside `DigestPolicy` in `src/config.rs`;
      add `signature_policy`, `signature_cmd`, `signature_suffix`,
      `signature_timeout_secs` fields to `AppFile`, parsed beside
      `digest_policy` in `AppFile::parse_value` with the validation above.
- [x] No generated config in onboarding v1: `src/onboarding.rs` does not emit
      signature keys (manual configuration only). CLI example template in
      `src/cli.rs` (beside `digest_suffix`) gains commented signature lines.

### 2. Signature discovery and bounded fetch

- [x] Implement D3's provider-specific discovery and source reporting; keep
      discovered signature sidecars out of installable candidates when enabled.
      Discovery and ambiguity must concern the selected artifact, not abort on
      an unrelated asset or change the legacy selection path when off.
- [x] Fetch only the resolved signature with the app's proxy and a full
      request/body deadline. Enforce HTTPS (or the explicit HTTP opt-in) on
      the initial URL and every redirect. Read raw bytes with a 1 MiB cap;
      oversize and transport errors are failures, not absence.
- [x] Use a private temporary file for signature bytes with a local filename
      independent of provider metadata. Retain it through the verifier run,
      then clean it up on success or failure. Do not cache verifier verdicts.

### 3. Engine gate

- [x] Insert step 4b in `Engine::pipeline` (`src/engine.rs`), after the digest
      gate and before installer lookup/dispatch. Show `"Verifying signature"`
      only when enabled. Apply D2 and surface `prefer` absence through
      `UpdateReport.warnings`. Pass the same checked download to the verifier
      and then the installer; do not re-download between them.
- [x] Reuse bounded subprocess execution with D1's timeout and capture limits.
      Map errors to structured D5 reasons before reporting; the current
      `exec::run_bounded` timeout error includes the expanded command. Document
      that timeout cleanup only targets the direct child.
- [x] On success, record the D5 success event and an `UpdateReport` action
      (`signature verified <asset>`). On any failure, the installer must not
      run and `effects_started` stays false; the download remains in cache
      for inspection, exactly as for digest mismatch.
- [x] Keep digest and signature gates independent: a valid signature does not
      excuse a digest mismatch, and a missing digest under `prefer` does not
      excuse an invalid signature.

## Documentation tasks

- [x] README "Checksums, sizes, and verification": document D1–D4, including
      exact absence rules, why `prefer` permits signature stripping, and why
      a pinned signature is not version/freshness protection.
- [x] Update the app-file common keys and Security model. State that app
      signature policy does not apply to `updatium self-update` in any mode (D6).
- [x] Provide `minisign` (`.minisig`) and `gpgv` (`.asc`) examples that name
      a locally pinned key or dedicated keyring, without auto-fetching trust
      material.
- [x] Clarify the existing "signatures are excluded from executable
      selection" note: still excluded as *installable* artifacts, now fetched
      as verification inputs when a policy is configured.
- [x] Check off implementation and test tasks as they land; remove the
      Future-candidates bullet from `todo.md` once the feature ships.

## Test tasks

Mirror `tests/digest_verification.rs` with a local fixture server and a
fixture verifier that checks both input files, not only a fixed exit status.
No external cryptographic tools or services are required for these tests.

- [x] Config: default `off`; bad policy string; missing/empty `signature_cmd`;
      cmd set with `off`; unsupported provider rejection; each error names the
      app file and key. TOML/YAML/JSON parity spot-check.
- [x] `off`: update installs with zero signature requests to the fixture
      server and zero verifier invocations (sentinel file).
- [x] `prefer` + missing signature: installs, warning recorded, history shows
      `signature_missing` at warn level.
- [x] `required` + missing signature: hard stop, installer sentinel absent,
      `verify_failed` recorded, download retained.
- [x] Present but invalid (artifact or sidecar bytes changed): hard stop
      under `prefer` and `required`; installer never runs even with `--force`.
- [x] Valid signature + valid digest installs; valid signature + digest
      mismatch still stops at the digest gate; valid digest + missing
      signature under `prefer` installs with both outcomes recorded.
- [x] Verifier missing from PATH (spawn error) and verifier exceeding
      `signature_timeout_secs`: distinct diagnostics, both fail closed,
      bounded runtime (no hang).
- [x] Oversized bodies and disallowed HTTP URLs or redirect hops fail closed.
      Under `prefer`, exercise the HTML 404 absence case separately from
      advertised-sidecar 404, server error, and transport timeout failures.
- [x] Ambiguity: two present sibling candidates with no pinned
      `signature_suffix` fails closed and names both; pinned suffix selects
      exactly that one.
- [x] Paths are separate absolute argv arguments; unsafe paths, missing or
      unknown placeholders, and templated executables fail before invocation.
- [x] GitHub finds siblings outside the asset filter and rejects duplicate
      case-insensitive matches. HTML appends the suffix to the path, not
      the query. A legacy external plugin without `signature_url` follows
      the missing-signature policy; supplied metadata follows D3.
- [x] History: success event carries signature SHA-256/size/source and
      artifact SHA-256; failure kinds match D5. Check history JSON and update
      diagnostics for absence of sentinel secrets in argv, verifier output,
      or sidecar URLs.
- [x] Regression: with no signature keys configured, the existing digest
      verification suite passes unchanged (default-off guarantee).
- [ ] Optional: extend `scripts/e2e.sh` digest-tamper section with a
      signature-tamper scenario (artifact replaced, signature kept).

## Success

An app configured with `signature_policy = "required"` and a `signature_cmd`
whose key comes from local config installs only when the fetched signature
validates against the exact downloaded bytes; a tampered artifact, tampered
signature, wrong key, missing verifier, or missing signature stops the update
before any installer runs. `prefer` degrades only the *missing* case to a
recorded warning. With no signature configuration, the existing digest-only
pipeline is unchanged.
