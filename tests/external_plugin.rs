//! External plugin protocol tests: bash stub providers in a temp providers.d.
use std::path::PathBuf;
use updatium::config::{GlobalConfig, HomePaths, SourceKind};
use updatium::net;
use updatium::provider::{Provider, registry};

fn write_stub(dir: &PathBuf, name: &str, body: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn home_with_providers(dir: &std::path::Path) -> GlobalConfig {
    let mut g = GlobalConfig::default();
    g.home = HomePaths::resolve(Some(dir)).unwrap();
    g
}

const STUB_OK: &str = r#"#!/usr/bin/env bash
case "$1" in
  describe) echo '{"protocol":1,"id":"stub"}' ;;
  check)
    cfg=$(cat)
    VER=$(printf '%s' "$cfg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
    printf '{"releases":[{"version":"%s","published_at":null,"assets":[{"name":"f.bin","url":"https://example.invalid/f.bin","size":3,"digest":"sha256:%s"}]}]}' "$VER" "$(printf 'a%.0s' $(seq 64))"
    ;;
  *) exit 9 ;;
esac
"#;

#[tokio::test]
async fn stub_provider_round_trips_config() {
    let home = tempfile::tempdir().unwrap();
    let g = home_with_providers(home.path());
    write_stub(&g.home.providers_d(), "stub", STUB_OK);

    let reg = registry(&g);
    let prov = registry_lookup_ok(&reg, "external:stub");

    let raw = serde_json::json!({ "version": "9.9.9" });
    let src = updatium::config::AppSource {
        allow_insecure_http: false,
        proxy: None,
        kind: SourceKind::External {
            id: "stub".into(),
            raw,
        },
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    let rels = prov
        .check(&src, &net::build_client().unwrap())
        .await
        .unwrap();
    assert_eq!(rels.len(), 1);
    assert_eq!(
        rels[0].version, "9.9.9",
        "stdin config must reach the plugin"
    );
    assert_eq!(rels[0].assets[0].digest_hex(), Some(&"a".repeat(64)[..]));
    assert_eq!(
        rels[0].assets[0].digest_source,
        Some(updatium::provider::DigestSource::ExternalPlugin)
    );
}

#[tokio::test]
async fn proxy_reaches_describe_and_check() {
    let home = tempfile::tempdir().unwrap();
    let g = home_with_providers(home.path());
    write_stub(
        &g.home.providers_d(),
        "proxy",
        r##"#!/bin/sh
for key in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
  eval "value=\$$key"
  [ "$value" = "http://proxy.example:8080" ] || exit 1
done
[ -z "${no_proxy+x}" ] && [ -z "${NO_PROXY+x}" ] || exit 2
case "$1" in
  describe) echo '{"protocol":1,"id":"proxy"}' ;;
  check) echo '{"releases":[]}' ;;
  *) exit 3 ;;
esac
"##,
    );
    let reg = registry(&g);
    let prov = registry_lookup_ok(&reg, "external:proxy");
    let src = updatium::config::AppSource {
        allow_insecure_http: false,
        proxy: Some("http://proxy.example:8080".into()),
        kind: SourceKind::External {
            id: "proxy".into(),
            raw: serde_json::json!({}),
        },
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    assert!(
        prov.check(&src, &net::build_client().unwrap())
            .await
            .unwrap()
            .is_empty()
    );
}

const STUB_BAD_PROTOCOL: &str = r#"#!/usr/bin/env bash
echo '{"protocol":3,"id":"future"}'
"#;

#[tokio::test]
async fn wrong_protocol_version_is_rejected() {
    let home = tempfile::tempdir().unwrap();
    let g = home_with_providers(home.path());
    write_stub(&g.home.providers_d(), "future", STUB_BAD_PROTOCOL);

    let reg = registry(&g);
    let prov = registry_lookup_ok(&reg, "external:future");
    let src = updatium::config::AppSource {
        allow_insecure_http: false,
        proxy: None,
        kind: SourceKind::External {
            id: "future".into(),
            raw: serde_json::Value::Object(Default::default()),
        },
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    let err = prov
        .check(&src, &net::build_client().unwrap())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("protocol"), "{err:#}");
}

const STUB_FAILING: &str = r#"#!/usr/bin/env bash
echo "disk exploded" >&2
exit 4
"#;

#[tokio::test]
async fn nonzero_exit_surfaces_stderr() {
    let home = tempfile::tempdir().unwrap();
    let g = home_with_providers(home.path());
    write_stub(&g.home.providers_d(), "broken", STUB_FAILING);

    let reg = registry(&g);
    let prov = registry_lookup_ok(&reg, "external:broken");
    let src = updatium::config::AppSource {
        allow_insecure_http: false,
        proxy: None,
        kind: SourceKind::External {
            id: "broken".into(),
            raw: serde_json::Value::Object(Default::default()),
        },
        signature_policy: updatium::config::SignaturePolicy::Off,
        signature_suffix: None,
    };
    let err = prov
        .check(&src, &net::build_client().unwrap())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("disk exploded"), "{err:#}");
}

#[tokio::test]
async fn unknown_id_lists_valid_ones() {
    let home = tempfile::tempdir().unwrap();
    let g = home_with_providers(home.path());
    write_stub(&g.home.providers_d(), "stub", STUB_OK);
    let reg = registry(&g);
    let err = match updatium::provider::lookup(&reg, "external:nope") {
        Ok(_) => panic!("expected lookup failure"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("external:nope") && msg.contains("external:stub"),
        "{msg}"
    );
}

#[tokio::test]
async fn plugin_digests_are_normalized_and_malformed_values_rejected() {
    let home = tempfile::tempdir().unwrap();
    let g = home_with_providers(home.path());
    let script = |name: &str, digest: &str| {
        format!(
            r#"#!/usr/bin/env bash
case "$1" in
  describe) echo '{{"protocol":1,"id":"{name}"}}' ;;
  check) echo '{{"releases":[{{"version":"1","assets":[{{"name":"f.bin","url":"https://example.invalid/f","digest":"{digest}"}}]}}]}}' ;;
  *) exit 9 ;;
esac
"#
        )
    };
    write_stub(
        &g.home.providers_d(),
        "upper",
        &script("upper", &format!("SHA256:{}", "AB".repeat(32))),
    );
    write_stub(
        &g.home.providers_d(),
        "weak",
        &script("weak", &format!("sha1:{}", "a".repeat(40))),
    );
    write_stub(
        &g.home.providers_d(),
        "untagged",
        &script("untagged", &"a".repeat(64)),
    );
    write_stub(
        &g.home.providers_d(),
        "malformed",
        &script("malformed", &format!("sha256:{}", "z".repeat(64))),
    );
    let reg = registry(&g);
    let check = |name: &str| {
        let prov = registry_lookup_ok(&reg, &format!("external:{name}"));
        let src = updatium::config::AppSource {
            allow_insecure_http: false,
            proxy: None,
            kind: SourceKind::External {
                id: name.into(),
                raw: serde_json::json!({}),
            },
            signature_policy: updatium::config::SignaturePolicy::Off,
            signature_suffix: None,
        };
        async move { prov.check(&src, &net::build_client().unwrap()).await }
    };

    let releases = check("upper").await.unwrap();
    let expected = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        releases[0].assets[0].digest.as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(
        releases[0].assets[0].digest_source,
        Some(updatium::provider::DigestSource::ExternalPlugin)
    );

    for (name, snippet) in [
        ("weak", "unsupported or weak checksum algorithm"),
        ("untagged", "no algorithm tag"),
        ("malformed", "not hexadecimal"),
    ] {
        let err = check(name).await.unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains(&format!("external provider '{name}'")),
            "{err}"
        );
        assert!(err.contains(snippet), "{err}");
    }
}

fn registry_lookup_ok(
    reg: &std::collections::HashMap<String, std::sync::Arc<dyn Provider>>,
    id: &str,
) -> std::sync::Arc<dyn Provider> {
    updatium::provider::lookup(reg, id).unwrap()
}
