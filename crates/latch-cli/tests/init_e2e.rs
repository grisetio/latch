use latch_daemon::{DaemonConfig, LatchDaemon, UnsealMode, VaultBackend};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LATCH_BIN: &str = env!("CARGO_BIN_EXE_latch");

fn init_cmd(home: &Path, xdg_runtime: &Path) -> Command {
    let mut cmd = Command::new(LATCH_BIN);
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_RUNTIME_DIR", xdg_runtime)
        .env_remove("LATCH_CONFIG")
        .env_remove("LATCH_PROFILE")
        .env_remove("LATCH_AGENT_SOCKET")
        .env_remove("LATCH_ADMIN_SOCKET");
    cmd
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latch_init_dry_run_refuses_overwrite_and_boots_real_daemon() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;

    let cfg_dir = tmp.path().join("custom-cfg");
    let cfg_path = cfg_dir.join("latch.toml");
    let cfg_arg = cfg_path.display().to_string();
    let data_dir = home.join(".local/share/latch");

    // 1. `--dry-run` prints the plan and rendered TOML and writes nothing to disk.
    let dry = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--approver",
            "none",
            "--config",
            &cfg_arg,
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(!cfg_path.exists(), "dry-run must not write config");
    assert!(!cfg_dir.exists(), "dry-run must not create config dir");
    assert!(!data_dir.exists(), "dry-run must not create data dir");
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout)?;
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["profile"], "personal");
    let dry_toml = dry_json["config_toml"]
        .as_str()
        .ok_or("missing config_toml in dry-run JSON")?;
    assert!(!dry_toml.contains("allow_non_root_keys_dir"));
    let parsed_dry = DaemonConfig::load_from_str(dry_toml)?;
    assert_eq!(parsed_dry.effective_profile(), "personal");
    assert!(!parsed_dry.daemon.allow_non_root_keys_dir);

    // 2. Real `latch init` writes `0600` config inside `0700` dir and creates `0700` data dir.
    let init = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--approver",
            "none",
            "--config",
            &cfg_arg,
            "--json",
        ])
        .output()?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout)?;
    assert_eq!(init_json["dry_run"], false);
    assert_eq!(init_json["profile"], "personal");
    assert_eq!(init_json["vault"], "local");
    assert_eq!(init_json["approver"], "none");
    assert_eq!(init_json["config_path"], cfg_arg);

    assert!(cfg_path.exists());
    assert_eq!(
        std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&cfg_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&data_dir)?.permissions().mode() & 0o777,
        0o700
    );

    let toml_text = std::fs::read_to_string(&cfg_path)?;
    assert!(!toml_text.contains("allow_non_root_keys_dir"));
    let cfg = DaemonConfig::load_from_str(&toml_text)?;
    assert_eq!(cfg.effective_profile(), "personal");
    assert_eq!(cfg.effective_vault_backend(), VaultBackend::Local);
    assert!(!cfg.daemon.allow_non_root_keys_dir);

    // 3. Second `latch init` refuses to overwrite the existing config file.
    let second = init_cmd(&home, &xdg_runtime)
        .args(["init", "--yes", "--approver", "none", "--config", &cfg_arg])
        .output()?;
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("already exists"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(std::fs::read_to_string(&cfg_path)?, toml_text);

    // 4. Boot a real `LatchDaemon` on the generated config and verify `latch status` succeeds.
    let daemon = LatchDaemon::start(cfg, Some(cfg_path.clone()), None, Vec::new()).await?;
    let status = init_cmd(&home, &xdg_runtime)
        .env("LATCH_CONFIG", &cfg_path)
        .args(["status", "--json"])
        .output()?;
    assert!(
        status.status.success(),
        "latch status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(status_json["code"], "ok");
    assert_eq!(status_json["payload"]["kind"], "status");
    assert_eq!(status_json["payload"]["locked"], true);

    daemon.shutdown().await;
    Ok(())
}

#[test]
fn latch_init_bitwarden_fido2_staging_and_named_profile() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;
    std::fs::create_dir_all(&shim_bin)?;

    // `--vault bitwarden` requires `--bitwarden-url` when `--yes` / `--non-interactive`.
    let missing_url = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--non-interactive",
            "--vault",
            "bitwarden",
            "--approver",
            "none",
        ])
        .output()?;
    assert!(!missing_url.status.success());
    assert!(String::from_utf8_lossy(&missing_url.stderr).contains("--bitwarden-url"));

    // `--vault bitwarden --bitwarden-url` generates a fresh UUID device identifier.
    let bw_dry = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--vault",
            "bitwarden",
            "--bitwarden-url",
            "https://vault.example",
            "--approver",
            "none",
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(
        bw_dry.status.success(),
        "{}",
        String::from_utf8_lossy(&bw_dry.stderr)
    );
    let bw_json: serde_json::Value = serde_json::from_slice(&bw_dry.stdout)?;
    let bw_cfg = DaemonConfig::load_from_str(
        bw_json["config_toml"]
            .as_str()
            .ok_or("missing config_toml")?,
    )?;
    let bw = bw_cfg
        .bitwarden
        .as_ref()
        .ok_or("missing bitwarden section")?;
    assert_eq!(bw.base_url, "https://vault.example");
    assert_eq!(bw.device_identifier.len(), 36);
    assert_eq!(bw.device_identifier.matches('-').count(), 4);

    // FIDO2 enrollment stages `<keyId>.json` in `pending-keys` and prints exact `sudo install`
    // commands without ever invoking `sudo`.
    let mock_fido2 = shim_bin.join("latch-approve-fido2");
    std::fs::write(
        &mock_fido2,
        r#"#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--out" ]; then
    out="$2"
    shift 2
  else
    shift
  fi
done
printf '{"version":1,"keyId":"key-test-1"}\n' > "$out/key-test-1.json"
exit 0
"#,
    )?;
    std::fs::set_permissions(&mock_fido2, std::fs::Permissions::from_mode(0o755))?;
    // Poison `sudo` on PATH so any attempt to run it fails immediately.
    let poison_sudo = shim_bin.join("sudo");
    std::fs::write(
        &poison_sudo,
        "#!/bin/sh\necho 'sudo must never be invoked' >&2\nexit 99\n",
    )?;
    std::fs::set_permissions(&poison_sudo, std::fs::Permissions::from_mode(0o755))?;

    let path_env = format!(
        "{}:{}",
        shim_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let fido_init = init_cmd(&home, &xdg_runtime)
        .env("PATH", &path_env)
        .args([
            "--profile",
            "work",
            "init",
            "--yes",
            "--approver",
            "fido2",
            "--approver-socket",
            "/tmp/relay.sock",
            "--keys-dir",
            "/etc/latch/keys/alice",
            "--json",
        ])
        .output()?;
    assert!(
        fido_init.status.success(),
        "fido2 init failed: {}",
        String::from_utf8_lossy(&fido_init.stderr)
    );
    let fido_json: serde_json::Value = serde_json::from_slice(&fido_init.stdout)?;
    assert_eq!(fido_json["profile"], "work");
    assert_eq!(fido_json["approver"], "fido2");
    assert_eq!(
        fido_json["approvers"],
        serde_json::json!(["local_fido2", "relay_socket"])
    );
    let pending = home.join(".local/share/latch/profiles/work/pending-keys/key-test-1.json");
    assert!(pending.exists(), "pending key file not created");
    assert_eq!(fido_json["pending_key_file"], pending.display().to_string());
    assert_eq!(
        fido_json["install_commands"],
        serde_json::json!([
            "sudo install -d -o root -m 0755 /etc/latch/keys/alice",
            format!(
                "sudo install -o root -m 0644 {} /etc/latch/keys/alice/",
                pending.display()
            ),
        ])
    );

    let work_cfg =
        DaemonConfig::load_from_path(&home.join(".config/latch/profiles/work/latch.toml"))?;
    assert_eq!(work_cfg.effective_profile(), "work");
    assert_eq!(work_cfg.approvers.len(), 2);
    assert!(!work_cfg.daemon.allow_non_root_keys_dir);
    Ok(())
}

#[test]
fn latch_init_custom_config_preserves_existing_parent_dir_mode() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let custom_dir = tmp.path().join("shared-dir");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;
    std::fs::create_dir_all(&custom_dir)?;
    std::fs::set_permissions(&custom_dir, std::fs::Permissions::from_mode(0o755))?;
    assert_eq!(
        std::fs::metadata(&custom_dir)?.permissions().mode() & 0o777,
        0o755
    );

    let cfg_path = custom_dir.join("latch.toml");
    let cfg_arg = cfg_path.display().to_string();
    let out = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--approver",
            "none",
            "--unseal",
            "passphrase",
            "--config",
            &cfg_arg,
        ])
        .output()?;
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::metadata(&custom_dir)?.permissions().mode() & 0o777,
        0o755,
        "existing custom --config parent directory permissions must be preserved"
    );
    assert_eq!(
        std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(home.join(".local/share/latch"))?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let parsed = DaemonConfig::load_from_path(&cfg_path)?;
    assert_eq!(parsed.daemon.unseal_mode, Some(UnsealMode::Passphrase));
    Ok(())
}

#[test]
fn latch_init_rolls_back_enrolled_key_when_config_write_fails() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    let target_dir = tmp.path().join("ro-cfg");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;
    std::fs::create_dir_all(&shim_bin)?;
    std::fs::create_dir_all(&target_dir)?;

    let cfg_path = target_dir.join("latch.toml");
    let cfg_arg = cfg_path.display().to_string();
    let race_marker = tmp.path().join("simulate-race");
    let mock_fido2 = shim_bin.join("latch-approve-fido2");
    std::fs::write(
        &mock_fido2,
        format!(
            r#"#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--out" ]; then
    out="$2"
    shift 2
  else
    shift
  fi
done
printf '{{"version":1,"keyId":"key-rollback-1"}}\n' > "$out/key-rollback-1.json"
if [ -f '{}' ]; then
  # Simulate a concurrent init creating the config path after enrollment succeeds so
  # `write_file_0600_atomic_new` fails even when tests run as root.
  printf 'existing\n' > '{}'
fi
exit 0
"#,
            race_marker.display(),
            cfg_path.display(),
        ),
    )?;
    std::fs::set_permissions(&mock_fido2, std::fs::Permissions::from_mode(0o755))?;
    let path_env = format!(
        "{}:{}",
        shim_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let pending = home.join(".local/share/latch/pending-keys/key-rollback-1.json");

    // 1. Trigger a config-write failure after FIDO2 enrollment (via read-only dir for non-root,
    //    or via a concurrent target file creation if running as root).
    let non_root = latch_platform::current_uid() != 0;
    if non_root {
        std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o500))?;
    } else {
        std::fs::write(&race_marker, b"1")?;
    }
    let failed = init_cmd(&home, &xdg_runtime)
        .env("PATH", &path_env)
        .args([
            "init",
            "--yes",
            "--approver",
            "fido2",
            "--unseal",
            "passphrase",
            "--config",
            &cfg_arg,
        ])
        .output()?;
    if non_root {
        std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700))?;
    } else {
        let _ = std::fs::remove_file(&race_marker);
        let _ = std::fs::remove_file(&cfg_path);
    }
    assert!(
        !failed.status.success(),
        "expected init to fail when target config cannot be written"
    );
    assert!(
        !pending.exists(),
        "staged pending key `{}` must be rolled back on config write failure",
        pending.display()
    );

    // 2. Subsequent retry succeeds cleanly and stages the key + writes latch.toml.
    let retried = init_cmd(&home, &xdg_runtime)
        .env("PATH", &path_env)
        .args([
            "init",
            "--yes",
            "--approver",
            "fido2",
            "--unseal",
            "passphrase",
            "--config",
            &cfg_arg,
        ])
        .output()?;
    assert!(
        retried.status.success(),
        "retry init failed: {}",
        String::from_utf8_lossy(&retried.stderr)
    );
    assert!(pending.exists(), "retry must create staged key");
    assert!(cfg_path.exists(), "retry must create latch.toml");
    Ok(())
}

#[test]
fn latch_init_bitwarden_email_flag_and_omission_note() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;

    // `--bitwarden-email` is rejected for non-bitwarden vaults.
    for vault in ["local", "deadbolt"] {
        let bad = init_cmd(&home, &xdg_runtime)
            .args([
                "init",
                "--yes",
                "--vault",
                vault,
                "--bitwarden-email",
                "alice@example.com",
                "--approver",
                "none",
                "--dry-run",
            ])
            .output()?;
        assert!(!bad.status.success());
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("--bitwarden-email"),
            "unexpected stderr for `{vault}`: {}",
            String::from_utf8_lossy(&bad.stderr)
        );
    }

    // With `--bitwarden-email`, `[bitwarden].email` is populated and no omission note is emitted.
    let with_email = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--vault",
            "bitwarden",
            "--bitwarden-url",
            "https://vault.example",
            "--bitwarden-email",
            "alice@example.com",
            "--approver",
            "none",
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(
        with_email.status.success(),
        "{}",
        String::from_utf8_lossy(&with_email.stderr)
    );
    let with_email_json: serde_json::Value = serde_json::from_slice(&with_email.stdout)?;
    assert!(with_email_json.get("note").is_none());
    let cfg_with_email = DaemonConfig::load_from_str(
        with_email_json["config_toml"]
            .as_str()
            .ok_or("missing config_toml")?,
    )?;
    assert_eq!(
        cfg_with_email
            .bitwarden
            .as_ref()
            .and_then(|bw| bw.email.as_deref()),
        Some("alice@example.com")
    );

    // Without `--bitwarden-email`, `[bitwarden].email` is omitted and the note tells the user
    // to set `[bitwarden].email` in `latch.toml` before running `latch vault sync`.
    let cfg_path = tmp.path().join("bw-no-email/latch.toml");
    let cfg_arg = cfg_path.display().to_string();
    let without_email_json_out = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--vault",
            "bitwarden",
            "--bitwarden-url",
            "https://vault.example",
            "--approver",
            "none",
            "--config",
            &cfg_arg,
            "--json",
        ])
        .output()?;
    assert!(
        without_email_json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&without_email_json_out.stderr)
    );
    let without_json: serde_json::Value = serde_json::from_slice(&without_email_json_out.stdout)?;
    let note = without_json["note"]
        .as_str()
        .ok_or("expected omission note in JSON summary")?;
    assert!(note.contains("[bitwarden].email"), "{note}");
    assert!(note.contains("latch vault sync"), "{note}");
    let cfg_without_email = DaemonConfig::load_from_path(&cfg_path)?;
    assert_eq!(
        cfg_without_email
            .bitwarden
            .as_ref()
            .and_then(|bw| bw.email.as_deref()),
        None
    );

    // Non-JSON text output also prints the guidance note.
    let without_email_text = init_cmd(&home, &xdg_runtime)
        .args([
            "init",
            "--yes",
            "--vault",
            "bitwarden",
            "--bitwarden-url",
            "https://vault.example",
            "--approver",
            "none",
            "--dry-run",
        ])
        .output()?;
    assert!(without_email_text.status.success());
    let stdout_text = String::from_utf8_lossy(&without_email_text.stdout);
    assert!(stdout_text.contains("[bitwarden].email"), "{stdout_text}");
    assert!(stdout_text.contains("latch vault sync"), "{stdout_text}");
    Ok(())
}
