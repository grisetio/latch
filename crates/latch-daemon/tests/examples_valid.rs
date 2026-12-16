use latch_daemon::DaemonConfig;
use std::path::{Path, PathBuf};
use std::process::Command;

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

#[test]
fn every_example_config_loads_and_builds_catalog_rules() -> Result<(), Box<dyn std::error::Error>> {
    let mut count = 0;
    for entry in std::fs::read_dir(examples())? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "toml") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let cfg =
            DaemonConfig::load_from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        for capability in cfg.capabilities {
            let context = |e: &dyn std::error::Error| {
                format!("{}: capability {}: {e}", path.display(), capability.id)
            };
            capability.to_catalog_rule().map_err(|e| context(&e))?;
            capability.auth_scheme.validate().map_err(|e| context(&e))?;
        }
        count += 1;
    }
    assert!(
        count > 0,
        "no TOML examples found in {}",
        examples().display()
    );
    Ok(())
}

#[test]
fn exec_vault_helper_has_valid_shell_syntax() -> std::io::Result<()> {
    let helper = examples().join("exec-vault-helper.sh");
    let status = Command::new("sh").arg("-n").arg(&helper).status()?;
    assert!(
        status.success(),
        "sh -n {} failed: {status}",
        helper.display()
    );
    Ok(())
}
