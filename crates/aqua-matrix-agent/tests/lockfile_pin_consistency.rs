//! Guards against Cargo.lock drifting from `Cargo.toml` / `../siwx-oidc/siwx-oidc-auth/Cargo.toml`
//! (which breaks `cargo build --workspace --locked`) or resolving duplicate `aqua-auth` copies.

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
    sibling_manifest_toml: &str,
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

    let sibling: toml::Value = toml::from_str(sibling_manifest_toml)
        .map_err(|e| format!("failed to parse siwx-oidc-auth Cargo.toml: {e}"))?;
    let sibling_dep = sibling
        .get("dependencies")
        .and_then(|d| d.get("aqua-auth"))
        .ok_or_else(|| "siwx-oidc-auth Cargo.toml missing [dependencies].aqua-auth".to_string())?;
    check_aqua_auth_manifest_dep("siwx-oidc-auth/Cargo.toml", sibling_dep, locked_source)?;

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
    let has_plain_aqua_auth = siwx_deps
        .iter()
        .any(|d| d.as_str() == Some("aqua-auth"));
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
    let workspace_toml_text = std::fs::read_to_string(root.join("Cargo.toml"))
        .expect("read workspace Cargo.toml");
    let lock_text = std::fs::read_to_string(root.join("Cargo.lock"))
        .expect("read workspace Cargo.lock");

    let workspace_toml: toml::Value =
        toml::from_str(&workspace_toml_text).expect("parse workspace Cargo.toml");
    let sibling_rel = workspace_toml
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.get("siwx-oidc-auth"))
        .and_then(|s| s.get("path"))
        .and_then(toml::Value::as_str)
        .expect("workspace Cargo.toml must declare siwx-oidc-auth path dependency");

    let sibling_manifest_path = root.join(sibling_rel).join("Cargo.toml");
    assert!(
        sibling_manifest_path.is_file(),
        "sibling manifest missing at {}",
        sibling_manifest_path.display()
    );
    let sibling_toml_text = std::fs::read_to_string(&sibling_manifest_path)
        .expect("read sibling siwx-oidc-auth Cargo.toml");

    verify_aqua_auth_lock_consistency(
        &lock_text,
        &workspace_toml_text,
        &sibling_toml_text,
        EXPECTED_AQUA_AUTH_SOURCE,
    )
    .expect("Cargo.lock aqua-auth pin must be unique and consistent with train & sibling");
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
        sibling,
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
        bumped_sibling,
        "git+https://github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111",
    )
    .unwrap_err();
    assert!(err.contains("expects `git+https://github.com/inblockio/aqua-auth?tag=v0.0.2#"), "{err}");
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
        sibling,
        "git+ssh://git@github.com/inblockio/aqua-auth?tag=v0.0.1#1111111111111111111111111111111111111111",
    )
    .unwrap_err();
    assert!(err.contains("expects `git+https://"), "{err}");
}
