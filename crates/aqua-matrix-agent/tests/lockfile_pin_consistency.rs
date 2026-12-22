//! Guards against Cargo.lock drifting from `Cargo.toml` (which breaks
//! `cargo build --workspace --locked`) or resolving duplicate `aqua-auth` copies.
//! `siwx-oidc-auth` is either a git rev pin (the lock must name exactly that rev)
//! or a sibling path checkout (its manifest's `aqua-auth` pin must match the lock).

use std::path::{Path, PathBuf};

const EXPECTED_AQUA_AUTH_SOURCE: &str =
    "git+https://github.com/inblockio/aqua-auth?tag=v0.9.1#a5c4205b2242ddf157c4c47cadb15cf38da9e508";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/aqua-matrix-agent must sit two directories below the workspace root")
        .to_path_buf()
}

fn check_aqua_auth_manifest_dep(
    manifest_label: &str,
    dep: &toml::Value,
    locked_source: &str,
) -> Result<(), String> {
    let table = dep
        .as_table()
        .ok_or_else(|| format!("{manifest_label}: aqua-auth dependency must be a table"))?;
    let git = table
        .get("git")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("{manifest_label}: aqua-auth dependency is missing `git`"))?;
    let tag = table
        .get("tag")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("{manifest_label}: aqua-auth dependency is missing `tag`"))?;

    let expected_prefix = format!("git+{git}?tag={tag}#");
    if !locked_source.starts_with(&expected_prefix) {
        return Err(format!(
            "{manifest_label} expects `{expected_prefix}<40-hex>`, but Cargo.lock pins `{locked_source}`"
        ));
    }
    let commit = &locked_source[expected_prefix.len()..];
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "Cargo.lock aqua-auth source `{locked_source}` does not end with a 40-hex commit hash"
        ));
    }
    Ok(())
}

fn verify_aqua_auth_lock_consistency(
    lock_toml: &str,
    workspace_cargo_toml: &str,
    sibling_manifest_toml: Option<&str>,
    expected_source: &str,
) -> Result<(), String> {
    let lock: toml::Value =
        toml::from_str(lock_toml).map_err(|e| format!("failed to parse Cargo.lock: {e}"))?;
    let packages = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "Cargo.lock missing [[package]] array".to_string())?;

    let aqua_auth_pkgs: Vec<&toml::Value> = packages
        .iter()
        .filter(|pkg| pkg.get("name").and_then(toml::Value::as_str) == Some("aqua-auth"))
        .collect();
    if aqua_auth_pkgs.len() != 1 {
        return Err(format!(
            "expected exactly 1 aqua-auth entry in Cargo.lock, found {}",
            aqua_auth_pkgs.len()
        ));
    }

    let locked_source = aqua_auth_pkgs[0]
        .get("source")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| "Cargo.lock aqua-auth entry is missing `source`".to_string())?;
    if locked_source != expected_source {
        return Err(format!(
            "Cargo.lock aqua-auth source `{locked_source}` does not match expected `{expected_source}`"
        ));
    }

    if let Some(sibling_manifest_toml) = sibling_manifest_toml {
        let sibling: toml::Value = toml::from_str(sibling_manifest_toml)
            .map_err(|e| format!("failed to parse siwx-oidc-auth Cargo.toml: {e}"))?;
        let sibling_dep = sibling
            .get("dependencies")
            .and_then(|d| d.get("aqua-auth"))
            .ok_or_else(|| {
                "siwx-oidc-auth Cargo.toml missing [dependencies].aqua-auth".to_string()
            })?;
        check_aqua_auth_manifest_dep("siwx-oidc-auth/Cargo.toml", sibling_dep, locked_source)?;
    }

    let root_manifest: toml::Value = toml::from_str(workspace_cargo_toml)
        .map_err(|e| format!("failed to parse workspace Cargo.toml: {e}"))?;
    if let Some(ws_dep) = root_manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.get("aqua-auth"))
    {
        check_aqua_auth_manifest_dep(
            "workspace Cargo.toml [workspace.dependencies]",
            ws_dep,
            locked_source,
        )?;
    }

    let siwx_pkgs: Vec<&toml::Value> = packages
        .iter()
        .filter(|pkg| pkg.get("name").and_then(toml::Value::as_str) == Some("siwx-oidc-auth"))
        .collect();
    if siwx_pkgs.len() != 1 {
        return Err(format!(
            "expected exactly 1 siwx-oidc-auth entry in Cargo.lock, found {}",
            siwx_pkgs.len()
        ));
    }
    let siwx_deps = siwx_pkgs[0]
        .get("dependencies")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "Cargo.lock siwx-oidc-auth missing dependencies".to_string())?;
    let has_plain_aqua_auth = siwx_deps.iter().any(|d| d.as_str() == Some("aqua-auth"));
    if !has_plain_aqua_auth {
        return Err(
            "Cargo.lock siwx-oidc-auth should depend on unambiguous `aqua-auth`".to_string(),
        );
    }

    Ok(())
}

#[test]
fn workspace_cargo_lock_matches_train_and_siwx_oidc_sibling() {
    let root = workspace_root();
    let workspace_toml_text =
        std::fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
    let lock_text =
        std::fs::read_to_string(root.join("Cargo.lock")).expect("read workspace Cargo.lock");

    let workspace_toml: toml::Value =
        toml::from_str(&workspace_toml_text).expect("parse workspace Cargo.toml");
    let siwx_dep = workspace_toml
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.get("siwx-oidc-auth"))
        .expect("workspace Cargo.toml must declare siwx-oidc-auth");

    let sibling_toml_text = match siwx_dep.get("path").and_then(toml::Value::as_str) {
        Some(sibling_rel) => {
            let sibling_manifest_path = root.join(sibling_rel).join("Cargo.toml");
            assert!(
                sibling_manifest_path.is_file(),
                "sibling manifest missing at {}",
                sibling_manifest_path.display()
            );
            Some(
                std::fs::read_to_string(&sibling_manifest_path)
                    .expect("read sibling siwx-oidc-auth Cargo.toml"),
            )
        }
        None => {
            let expected = siwx_git_rev_source(siwx_dep)
                .expect("siwx-oidc-auth must be a `path` or a `git` + `rev` dependency");
            verify_siwx_locked_source(&lock_text, &expected)
                .expect("Cargo.lock siwx-oidc-auth must be the pinned rev");
            None
        }
    };

    verify_aqua_auth_lock_consistency(
        &lock_text,
        &workspace_toml_text,
        sibling_toml_text.as_deref(),
        EXPECTED_AQUA_AUTH_SOURCE,
    )
    .expect("Cargo.lock aqua-auth pin must be unique and consistent with train & sibling");
}

/// The Cargo.lock source a `{ git, rev }` dependency resolves to.
fn siwx_git_rev_source(dep: &toml::Value) -> Option<String> {
    let git = dep.get("git")?.as_str()?;
    let rev = dep.get("rev")?.as_str()?;
    Some(format!("git+{git}?rev={rev}#{rev}"))
}

fn verify_siwx_locked_source(lock_toml: &str, expected: &str) -> Result<(), String> {
    let lock: toml::Value =
        toml::from_str(lock_toml).map_err(|e| format!("failed to parse Cargo.lock: {e}"))?;
    let sources: Vec<&str> = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "Cargo.lock missing [[package]] array".to_string())?
        .iter()
        .filter(|pkg| pkg.get("name").and_then(toml::Value::as_str) == Some("siwx-oidc-auth"))
        .filter_map(|pkg| pkg.get("source").and_then(toml::Value::as_str))
        .collect();
    match sources.as_slice() {
        [only] if *only == expected => Ok(()),
        _ => Err(format!(
            "Cargo.lock siwx-oidc-auth sources {sources:?}, expected exactly `{expected}`"
        )),
    }
}

#[test]
fn validator_rejects_siwx_rev_drift() {
    let lock = r#"
[[package]]
name = "siwx-oidc-auth"
version = "0.2.0"
source = "git+https://github.com/inblockio/siwx-oidc?rev=aaaa#aaaa"
"#;
    let dep: toml::Value = toml::from_str(
        r#"git = "https://github.com/inblockio/siwx-oidc"
rev = "bbbb""#,
    )
    .unwrap();
    let expected = siwx_git_rev_source(&dep).unwrap();
    assert_eq!(
        expected,
        "git+https://github.com/inblockio/siwx-oidc?rev=bbbb#bbbb"
    );
    let err = verify_siwx_locked_source(lock, &expected).unwrap_err();
    assert!(err.contains("expected exactly"), "{err}");
}

#[test]
fn validator_rejects_duplicate_aqua_auth_entries() {
    let dup_lock = r#"
[[package]]
name = "aqua-auth"
version = "0.9.0"
source = "git+https://github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111"

[[package]]
name = "aqua-auth"
version = "0.9.0"
source = "git+ssh://git@github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111"

[[package]]
name = "siwx-oidc-auth"
version = "0.2.0"
dependencies = ["aqua-auth"]
"#;
    let sibling = r#"
[dependencies]
aqua-auth = { git = "https://github.com/inblockio/aqua-auth", tag = "v0.0.1" }
"#;
    let err = verify_aqua_auth_lock_consistency(
        dup_lock,
        "[workspace]\n",
        Some(sibling),
        "git+https://github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111",
    )
    .unwrap_err();
    assert!(err.contains("expected exactly 1 aqua-auth entry"), "{err}");
}

#[test]
fn validator_rejects_tag_drift_between_lock_and_sibling() {
    let stale_lock = r#"
[[package]]
name = "aqua-auth"
version = "0.9.0"
source = "git+https://github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111"

[[package]]
name = "siwx-oidc-auth"
version = "0.2.0"
dependencies = ["aqua-auth"]
"#;
    let bumped_sibling = r#"
[dependencies]
aqua-auth = { git = "https://github.com/inblockio/aqua-auth", tag = "v0.0.2" }
"#;
    let err = verify_aqua_auth_lock_consistency(
        stale_lock,
        "[workspace]\n",
        Some(bumped_sibling),
        "git+https://github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111",
    )
    .unwrap_err();
    assert!(
        err.contains("expects `git+https://github.com/inblockio/aqua-auth?tag=v0.0.2#"),
        "{err}"
    );
}

#[test]
fn validator_rejects_git_url_scheme_mismatch() {
    let ssh_lock = r#"
[[package]]
name = "aqua-auth"
version = "0.9.0"
source = "git+ssh://git@github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111"

[[package]]
name = "siwx-oidc-auth"
version = "0.2.0"
dependencies = ["aqua-auth"]
"#;
    let sibling = r#"
[dependencies]
aqua-auth = { git = "https://github.com/inblockio/aqua-auth", tag = "v0.0.1" }
"#;
    let err = verify_aqua_auth_lock_consistency(
        ssh_lock,
        "[workspace]\n",
        Some(sibling),
        "git+ssh://git@github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111",
    )
    .unwrap_err();
    assert!(err.contains("expects `git+https://"), "{err}");
}
