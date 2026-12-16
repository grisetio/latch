use latch_bitwarden::{DecryptedLogin, DecryptedUri, VaultItem};
use latch_crypto::store::VaultMasterKey;
use latch_daemon::{
    ApproverConfig, CapabilityConfig, DaemonConfig, DaemonSection, LatchDaemon, VaultBackend,
    VaultConfig,
};
use latch_platform::MemoryUnsealer;
use latch_protocol::{
    ApprovalTier, AuthScheme, BrowserRequest, CapVerb, CaptureCheckRequest, CaptureCheckResponse,
    CaptureSecretRequest, CaptureSecretResponse, KeyFile, LATCH_CAPABILITY_CONTEXT, PendingState,
    b64, decode_ndjson_line, encode_ndjson_line, key_id, signed_message,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EXEC_SECRET: &str = "exec-ephemeral-secret-999888";
const LOGIN_PASSWORD: &str = "cloudflare-login-password-424242";
const CF_TOTP_ITEM: &str = "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01";
const CF_PLAIN_ITEM: &str = "1a7e3d9c-5b2f-4e6a-9c80-7d4b2a1f0e02";

/// An `ExecInject` capability bound to `item_id` that injects `DEMO_INJECTED_SECRET`.
fn test_cap(id: &str, approval_tier: ApprovalTier, item_id: &str) -> CapabilityConfig {
    CapabilityConfig {
        id: id.to_owned(),
        verb: CapVerb::Exec,
        description: "ephemeral env exec test".to_owned(),
        target: None,
        methods: Vec::new(),
        approval_tier,
        state: PendingState::Active,
        default_ttl_secs: 600,
        default_max_uses: None,
        vault_id: None,
        vault_item_id: Some(item_id.to_owned()),
        vault_field: None,
        service_prefix: None,
        forward_mitm: false,
        scheme: "https".to_owned(),
        host: None,
        port: None,
        path_glob: "/**".to_owned(),
        slot_header: "Authorization".to_owned(),
        slot_body_field: None,
        allow_credential_minting: false,
        oauth_capture: false,
        block_redirects: false,
        allow_private_ip: false,
        max_request_body_bytes: None,
        auth_scheme: AuthScheme::None,
        base_url_env: None,
        placeholder_prefix: None,
        placeholder: None,
        header_prefix: None,
        oci_key_id: None,
        aws_region: None,
        aws_allowed_regions: Vec::new(),
        aws_service: None,
        aws_endpoint_override: None,
        github_app_id: None,
        github_installation_id: None,
        github_api_base: None,
        tailscale_api_base: None,
        cookie_domain: None,
        allowed_cookie_names: Vec::new(),
        env_var: Some("DEMO_INJECTED_SECRET".to_owned()),
        ssh_allow_sshsig: false,
        ssh_allow_login: false,
        ssh_require_session_bind: true,
        ssh_allowed_host_keys_b64: Vec::new(),
        ssh_allow_forwarding: false,
        browser_fillable: false,
        upstream_base_path: String::new(),
        oauth_token_url: None,
        oauth_scope: None,
        oauth_audience: None,
        oauth_client_id: None,
    }
}

fn test_daemon_config(
    dir: &Path,
    keys_dir: PathBuf,
    capabilities: Vec<CapabilityConfig>,
) -> Result<DaemonConfig, std::net::AddrParseError> {
    Ok(DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: DaemonSection {
            agent_socket: dir.join("agent.sock"),
            browser_socket: Some(dir.join("browser.sock")),
            admin_socket: dir.join("admin.sock"),
            ssh_agent_socket: Some(dir.join("ssh-agent.sock")),
            reverse_proxy_addr: Some("127.0.0.1:0".parse()?),
            forward_proxy_addr: Some("127.0.0.1:0".parse()?),
            vault_db_path: dir.join("vault.sqlite"),
            audit_log_path: dir.join("audit.jsonl"),
            audit_head_path: dir.join("audit.head"),
            keys_dirs: vec![keys_dir],
            backup_dir: None,
            user: "alice".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x11u8; 32]),
            browser_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            blocked_env_prefixes: latch_daemon::config::default_blocked_env_prefixes(),
            default_adhoc_route_tier: ApprovalTier::SignedApproval,
            default_inject_file_tier: ApprovalTier::SignedApproval,
            default_credential_helper_tier: ApprovalTier::SignedApproval,
            allow_non_root_keys_dir: true,
            allow_debugger_attach: true,
            allow_loopback_proxy_targets: true,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            browser_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            unseal_mode: None,
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: None,
            profile: None,
            allow_vault_browser_fill: false,
            default_browser_fill_tier: ApprovalTier::SignedApproval,
            default_vault_exec_tier: ApprovalTier::SignedApproval,
            capture_exec_approval_tier: ApprovalTier::Auto,
            capture_save_approval_tier: ApprovalTier::Auto,
            generate_login_approval_tier: ApprovalTier::Auto,
            generate_alias_approval_tier: ApprovalTier::Auto,
            auto_sync_interval_secs: None,
        },
        vault: None,
        bitwarden: None,
        backup: None,
        capabilities,
        alias_providers: Vec::new(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_catalog_run_masked_audit_and_exit_codes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;

    let cap_exec = test_cap("demo.exec", ApprovalTier::Auto, "item-exec");

    let mut cap_pending = cap_exec.clone();
    cap_pending.id = "stripe.onboard".to_owned();
    cap_pending.verb = CapVerb::Http;
    cap_pending.state = PendingState::PendingOnboarding;
    cap_pending.env_var = None;

    let cfg = test_daemon_config(tmp.path(), keys_dir, vec![cap_exec, cap_pending])?;

    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;

    // Store secret item in vault
    daemon.state().store_vault_item(&VaultItem {
        id: "item-exec".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        browser_fillable: false,
        name: "Exec Secret".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("u".to_owned()),
            password: Some(EXEC_SECRET.to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let admin_sock = daemon.admin_socket_path().display().to_string();

    // 1. `latch catalog --json`
    let cat_out = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "catalog", "--json"])
        .output()?;
    assert!(cat_out.status.success());
    let cat_text = String::from_utf8(cat_out.stdout)?;
    assert!(cat_text.contains("demo.exec"));
    assert!(cat_text.contains("stripe.onboard"));
    assert!(!cat_text.contains(EXEC_SECRET));

    // 2. `latch run demo.exec -- /bin/sh -c ...` injects env ephemerally AND masks stdout!
    let run_out = Command::new(latch_bin)
        .args([
            "--agent-socket",
            &agent_sock,
            "run",
            "demo.exec",
            "--",
            "/bin/sh",
            "-c",
            "printf 'len=%s val=%s' \"${#DEMO_INJECTED_SECRET}\" \"$DEMO_INJECTED_SECRET\"",
        ])
        .output()?;
    assert!(run_out.status.success());
    let run_stdout = String::from_utf8(run_out.stdout)?;
    assert!(!run_stdout.contains(EXEC_SECRET));
    assert_eq!(
        run_stdout,
        format!(
            "len={} val={}",
            EXEC_SECRET.len(),
            "*".repeat(EXEC_SECRET.len())
        )
    );

    // 3. A pending-onboarding capability refuses with a nonzero exit and a `latch:` hint.
    let pending_out = Command::new(latch_bin)
        .args([
            "--agent-socket",
            &agent_sock,
            "request",
            "stripe.onboard",
            "--why",
            "need billing key",
        ])
        .output()?;
    assert!(!pending_out.status.success());
    assert!(String::from_utf8(pending_out.stderr)?.starts_with("latch: "));

    // 4. `latch audit verify` via admin.sock AND offline `--path`/`--head`
    let audit_out = Command::new(latch_bin)
        .args(["--admin-socket", &admin_sock, "audit", "verify"])
        .output()?;
    assert!(audit_out.status.success());
    assert!(String::from_utf8(audit_out.stdout)?.contains("audit verified"));

    let offline_audit = Command::new(latch_bin)
        .args([
            "audit",
            "verify",
            "--path",
            &tmp.path().join("audit.jsonl").display().to_string(),
            "--head",
            &tmp.path().join("audit.head").display().to_string(),
        ])
        .output()?;
    assert!(offline_audit.status.success());

    // 5. Fixed exit code 4 (denied/forbidden) + `latch:` stderr hint on unknown capability
    let denied_out = Command::new(latch_bin)
        .args([
            "--agent-socket",
            &agent_sock,
            "request",
            "nonexistent.cap",
            "--why",
            "test",
        ])
        .output()?;
    assert_eq!(denied_out.status.code(), Some(4));
    assert!(String::from_utf8(denied_out.stderr)?.starts_with("latch: "));

    // 6. `latch request` on an Auto cap returns `lease_token`. With no `LATCH_SESSION_ID`, the
    // session comes from the first set name in the default `LATCH_SESSION_ENV_VARS` list (`SESSION_ID`).
    let req_out = Command::new(latch_bin)
        .env_remove("LATCH_SESSION_ID")
        .env_remove("LATCH_SESSION_ENV_VARS")
        .env("UNLISTED_SESSION_VAR", "ignored-thread")
        .env("SESSION_ID", "generic-session-primary")
        .args([
            "--agent-socket",
            &agent_sock,
            "request",
            "demo.exec",
            "--why",
            "cli regression test",
            "--json",
        ])
        .output()?;
    assert!(req_out.status.success());
    let req_json: serde_json::Value = serde_json::from_slice(&req_out.stdout)?;
    assert!(
        req_json["payload"]["lease_token"]
            .as_str()
            .is_some_and(|t| t.len() >= 32),
        "expected minted lease_token in LeaseGranted JSON: {req_json}"
    );
    assert_eq!(
        req_json["payload"]["lease"]["thread_id"].as_str(),
        Some("generic-session-primary")
    );
    let custom_session = Command::new(latch_bin)
        .env_remove("LATCH_SESSION_ID")
        .env("LATCH_SESSION_ENV_VARS", "MY_AGENT_RUN,SESSION_ID")
        .env("MY_AGENT_RUN", "custom-agent-run")
        .env("SESSION_ID", "generic-session-primary")
        .args([
            "--agent-socket",
            &agent_sock,
            "request",
            "demo.exec",
            "--why",
            "custom session env",
            "--json",
        ])
        .output()?;
    assert!(custom_session.status.success());
    let custom_json: serde_json::Value = serde_json::from_slice(&custom_session.stdout)?;
    assert_eq!(
        custom_json["payload"]["lease"]["thread_id"].as_str(),
        Some("custom-agent-run")
    );

    // 7. S6: `latch vault backup --passphrase-stdin` writes 0600 file and rejects empty stdin!
    let backup_path = tmp.path().join("cli-backup.latch");
    let mut empty_backup = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "vault",
            "backup",
            &backup_path.display().to_string(),
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = empty_backup.stdin.take() {
        writeln!(stdin)?;
    }
    let empty_backup_out = empty_backup.wait_with_output()?;
    assert!(!empty_backup_out.status.success());
    assert!(!backup_path.exists());

    let mut good_backup = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "vault",
            "backup",
            &backup_path.display().to_string(),
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = good_backup.stdin.take() {
        writeln!(stdin, "strong-cli-backup-passphrase-2026")?;
    }
    let good_backup_out = good_backup.wait_with_output()?;
    assert!(
        good_backup_out.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&good_backup_out.stderr)
    );
    let backup_mode = std::fs::metadata(&backup_path)?.permissions().mode() & 0o777;
    assert_eq!(backup_mode, 0o600);

    // 8. `latch vault lock` -> `latch status` exits with fixed exit code 3 (locked)!
    let lock_out = Command::new(latch_bin)
        .args(["--admin-socket", &admin_sock, "vault", "lock"])
        .output()?;
    assert!(lock_out.status.success());

    let locked_status = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "status"])
        .output()?;
    assert_eq!(locked_status.status.code(), Some(3));
    assert!(String::from_utf8(locked_status.stderr)?.starts_with("latch: "));

    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_passphrase_unlock_rejects_wrong_passphrase_and_imports_backup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;

    let cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: DaemonSection {
            agent_socket: tmp.path().join("agent.sock"),
            browser_socket: Some(tmp.path().join("browser.sock")),
            admin_socket: tmp.path().join("admin.sock"),
            ssh_agent_socket: Some(tmp.path().join("ssh-agent.sock")),
            reverse_proxy_addr: Some("127.0.0.1:0".parse()?),
            forward_proxy_addr: Some("127.0.0.1:0".parse()?),
            vault_db_path: tmp.path().join("vault.sqlite"),
            audit_log_path: tmp.path().join("audit.jsonl"),
            audit_head_path: tmp.path().join("audit.head"),
            keys_dirs: vec![keys_dir],
            backup_dir: None,
            user: "alice".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x22u8; 32]),
            browser_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            blocked_env_prefixes: latch_daemon::config::default_blocked_env_prefixes(),
            default_adhoc_route_tier: ApprovalTier::SignedApproval,
            default_inject_file_tier: ApprovalTier::SignedApproval,
            default_credential_helper_tier: ApprovalTier::SignedApproval,
            allow_non_root_keys_dir: true,
            allow_debugger_attach: true,
            allow_loopback_proxy_targets: true,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            browser_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            unseal_mode: None,
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: None,
            profile: None,
            allow_vault_browser_fill: false,
            default_browser_fill_tier: ApprovalTier::SignedApproval,
            default_vault_exec_tier: ApprovalTier::SignedApproval,
            capture_exec_approval_tier: ApprovalTier::Auto,
            capture_save_approval_tier: ApprovalTier::Auto,
            generate_login_approval_tier: ApprovalTier::Auto,
            generate_alias_approval_tier: ApprovalTier::Auto,
            auto_sync_interval_secs: None,
        },
        vault: None,
        bitwarden: None,
        backup: None,
        capabilities: Vec::new(),
        alias_providers: Vec::new(),
    };

    // Start locked (no hardware unsealer) to test S7 passphrase KDF + key verification via CLI!
    let daemon = LatchDaemon::start(cfg, None, None, Vec::new()).await?;
    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let admin_sock = daemon.admin_socket_path().display().to_string();

    // First unlock initializes the Argon2id salt + encrypted key-check sentinel in SQLite.
    let mut init_unlock = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "vault",
            "unlock",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = init_unlock.stdin.take() {
        writeln!(stdin, "correct-vault-passphrase-2026")?;
    }
    assert!(init_unlock.wait_with_output()?.status.success());

    // Lock, then try wrong passphrase: must fail and remain locked!
    assert!(
        Command::new(latch_bin)
            .args(["--admin-socket", &admin_sock, "vault", "lock"])
            .output()?
            .status
            .success()
    );

    let mut wrong_unlock = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "vault",
            "unlock",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = wrong_unlock.stdin.take() {
        writeln!(stdin, "wrong-vault-passphrase")?;
    }
    let wrong_out = wrong_unlock.wait_with_output()?;
    assert!(!wrong_out.status.success());

    // Confirm vault is STILL locked (exit code 3) after wrong passphrase!
    let still_locked = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "status"])
        .output()?;
    assert_eq!(still_locked.status.code(), Some(3));

    // Unlock again with the correct passphrase: succeeds!
    let mut right_unlock = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "vault",
            "unlock",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = right_unlock.stdin.take() {
        writeln!(stdin, "correct-vault-passphrase-2026")?;
    }
    assert!(right_unlock.wait_with_output()?.status.success());
    assert!(
        Command::new(latch_bin)
            .args(["--agent-socket", &agent_sock, "status"])
            .output()?
            .status
            .success()
    );

    daemon.shutdown().await;
    Ok(())
}

fn spawn_labeled_agent_socket(path: &std::path::Path, label: &str) -> std::io::Result<()> {
    spawn_canned_agent_socket(
        path,
        &serde_json::json!({ "v": 1, "id": "cli-1", "code": "ok", "message": label }),
    )
}

/// Serves `reply` as the answer to every request on a fake `agent.sock`.
fn spawn_canned_agent_socket(
    path: &std::path::Path,
    reply: &serde_json::Value,
) -> std::io::Result<()> {
    use std::io::{BufRead as _, BufReader};
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let reply = format!("{reply}\n");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut line = String::new();
            let Ok(reader_stream) = stream.try_clone() else {
                continue;
            };
            if BufReader::new(reader_stream).read_line(&mut line).is_ok() {
                let _ = stream.write_all(reply.as_bytes());
            }
        }
    });
    Ok(())
}

#[test]
fn named_profile_ignores_personal_agent_socket_env() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let config_home = home.join(".config");
    let runtime = tmp.path().join("run");
    std::fs::create_dir_all(&home)?;

    let personal_sock = tmp.path().join("personal-agent.sock");
    let acme_sock = runtime.join("latch/profiles/acme/agent.sock");
    let custom_sock = tmp.path().join("custom-agent.sock");
    let beta_sock = tmp.path().join("beta-cfg-agent.sock");
    spawn_labeled_agent_socket(&personal_sock, "personal-daemon")?;
    spawn_labeled_agent_socket(&acme_sock, "acme-daemon")?;
    spawn_labeled_agent_socket(&custom_sock, "custom-daemon")?;
    spawn_labeled_agent_socket(&beta_sock, "beta-daemon")?;

    let beta_dir = config_home.join("latch/profiles/beta");
    std::fs::create_dir_all(&beta_dir)?;
    let beta_state = tmp.path().join("beta-state");
    std::fs::write(
        beta_dir.join("latch.toml"),
        format!(
            r#"[daemon]
agent_socket = "{agent}"
browser_socket = "{state}/browser.sock"
admin_socket = "{state}/admin.sock"
ssh_agent_socket = "{state}/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{state}/vault.db"
audit_log_path = "{state}/audit.jsonl"
audit_head_path = "{state}/audit.head"
keys_dirs = ["{state}/keys"]
"#,
            agent = beta_sock.display(),
            state = beta_state.display(),
        ),
    )?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let run = |envs: &[(&str, &std::path::Path)], args: &[&str]| -> Result<String, String> {
        let mut cmd = Command::new(latch_bin);
        cmd.env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("LATCH_AGENT_SOCKET", &personal_sock)
            .env("LATCH_ADMIN_SOCKET", tmp.path().join("personal-admin.sock"))
            .env_remove("LATCH_PROFILE")
            .env_remove("LATCH_CONFIG");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd
            .args(["--json"])
            .args(args)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "{args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let json: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
        Ok(json["message"].as_str().unwrap_or_default().to_owned())
    };

    assert_eq!(run(&[], &["--profile", "acme", "status"])?, "acme-daemon");
    assert_eq!(run(&[], &["status", "--profile", "acme"])?, "acme-daemon");
    assert_eq!(run(&[], &["--profile", "acme", "catalog"])?, "acme-daemon");
    let acme = std::path::Path::new("acme");
    assert_eq!(run(&[("LATCH_PROFILE", acme)], &["status"])?, "acme-daemon");
    assert_eq!(run(&[], &["--profile", "beta", "status"])?, "beta-daemon");

    let custom = custom_sock.display().to_string();
    assert_eq!(
        run(
            &[],
            &["--profile", "acme", "--agent-socket", &custom, "status"]
        )?,
        "custom-daemon"
    );
    assert_eq!(
        run(
            &[],
            &["--profile", "acme", "status", "--agent-socket", &custom]
        )?,
        "custom-daemon"
    );
    assert_eq!(
        run(
            &[("LATCH_PROFILE", acme)],
            &["--agent-socket", &custom, "status"]
        )?,
        "custom-daemon"
    );

    assert_eq!(run(&[], &["status"])?, "personal-daemon");
    assert_eq!(
        run(&[], &["--profile", "personal", "status"])?,
        "personal-daemon"
    );
    Ok(())
}

#[cfg(feature = "backup")]
fn spawn_labeled_admin_socket(path: &std::path::Path, label: &str) -> std::io::Result<()> {
    use std::io::{BufRead as _, BufReader};
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let label = label.to_owned();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut line = String::new();
            let Ok(reader_stream) = stream.try_clone() else {
                continue;
            };
            if BufReader::new(reader_stream).read_line(&mut line).is_ok() {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                let op = req["op"].as_str().unwrap_or_default();
                let reply_obj = if op == "handover_manifest" {
                    latch_protocol::AdminResponse {
                        v: 1,
                        id: "cli-admin-1".to_owned(),
                        ok: true,
                        code: latch_protocol::DecisionCode::Ok,
                        message: None,
                        details: std::collections::BTreeMap::new(),
                        payload: Some(latch_protocol::AdminResponsePayload::HandoverManifest(
                            latch_protocol::HandoverManifest {
                                profile: label.clone(),
                                backend: "local".to_owned(),
                                capabilities: Vec::new(),
                                items: Vec::new(),
                                audit_entries: 0,
                                audit_head_hash: String::new(),
                                backup_targets: Vec::new(),
                            },
                        )),
                    }
                } else {
                    latch_protocol::AdminResponse {
                        v: 1,
                        id: "cli-admin-1".to_owned(),
                        ok: false,
                        code: latch_protocol::DecisionCode::Denied,
                        message: Some(format!("dialed:{label}:{op}")),
                        details: std::collections::BTreeMap::new(),
                        payload: None,
                    }
                };
                if let Ok(reply) = serde_json::to_string(&reply_obj) {
                    let _ = stream.write_all(format!("{reply}\n").as_bytes());
                }
            }
        }
    });
    Ok(())
}

// `profile destroy` and `backup run` against a profile with backup targets need the
// `backup` feature; minimal builds refuse both before dialing any socket.
#[cfg(feature = "backup")]
#[test]
fn positional_profile_and_backup_config_ignore_personal_admin_socket_env() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let config_home = home.join(".config");
    let runtime = tmp.path().join("run");
    std::fs::create_dir_all(&home)?;

    let personal_admin = tmp.path().join("personal-admin.sock");
    let acme_admin = tmp.path().join("acme-admin.sock");
    let custom_admin = tmp.path().join("custom-admin.sock");
    spawn_labeled_admin_socket(&personal_admin, "personal")?;
    spawn_labeled_admin_socket(&acme_admin, "acme")?;
    spawn_labeled_admin_socket(&custom_admin, "custom")?;

    let acme_dir = config_home.join("latch/profiles/acme");
    std::fs::create_dir_all(&acme_dir)?;
    let acme_state = tmp.path().join("acme-state");
    let backup_dir = tmp.path().join("backups");
    std::fs::create_dir_all(&backup_dir)?;
    let acme_cfg = acme_dir.join("latch.toml");
    std::fs::write(
        &acme_cfg,
        format!(
            r#"[daemon]
profile = "acme"
agent_socket = "{state}/agent.sock"
browser_socket = "{state}/browser.sock"
admin_socket = "{admin}"
ssh_agent_socket = "{state}/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{state}/vault.db"
audit_log_path = "{state}/audit.jsonl"
audit_head_path = "{state}/audit.head"
keys_dirs = ["{state}/keys"]

[backup]
recipient = "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
key_mode = "crypto_shred"

[[backup.targets]]
type = "local"
name = "disk"
path = "{backup}"
"#,
            admin = acme_admin.display(),
            state = acme_state.display(),
            backup = backup_dir.display(),
        ),
    )?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let run = |args: &[&str]| -> Result<std::process::Output, String> {
        Command::new(latch_bin)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("LATCH_AGENT_SOCKET", tmp.path().join("personal-agent.sock"))
            .env("LATCH_ADMIN_SOCKET", &personal_admin)
            .env_remove("LATCH_PROFILE")
            .env_remove("LATCH_CONFIG")
            .args(args)
            .output()
            .map_err(|e| e.to_string())
    };

    // S1: `profile handover acme` (positional target, no `--profile`) must hit `acme`, NOT `personal`.
    let handover = run(&["profile", "handover", "acme", "--json"])?;
    assert!(
        handover.status.success(),
        "profile handover acme failed: {}",
        String::from_utf8_lossy(&handover.stderr)
    );
    let handover_json: serde_json::Value = serde_json::from_slice(&handover.stdout)?;
    assert_eq!(handover_json["manifest"]["profile"], "acme");

    // S1: explicit CLI `--admin-socket` still overrides on `profile handover acme`.
    let custom_str = custom_admin.display().to_string();
    let handover_custom = run(&[
        "profile",
        "handover",
        "acme",
        "--admin-socket",
        &custom_str,
        "--json",
    ])?;
    assert!(handover_custom.status.success());
    let handover_custom_json: serde_json::Value = serde_json::from_slice(&handover_custom.stdout)?;
    assert_eq!(handover_custom_json["manifest"]["profile"], "custom");

    // S1: `profile destroy acme` dials `acme`'s admin socket first, not `personal`'s env socket.
    let destroy = run(&["profile", "destroy", "acme"])?;
    assert!(!destroy.status.success());
    let destroy_err = String::from_utf8_lossy(&destroy.stderr);
    assert!(
        destroy_err.contains("dialed:acme:request_admin_approval"),
        "expected acme admin socket first, got: {destroy_err}"
    );

    // S2: `backup run --config <acme-latch.toml>` (no `--profile`) must export from `acme`, NOT `personal`.
    let acme_cfg_str = acme_cfg.display().to_string();
    let backup = run(&["backup", "run", "--config", &acme_cfg_str])?;
    assert!(!backup.status.success());
    let backup_err = String::from_utf8_lossy(&backup.stderr);
    assert!(
        backup_err.contains("dialed:acme:backup"),
        "expected acme admin socket for backup run --config, got: {backup_err}"
    );

    Ok(())
}

fn setup_enrolled_key(keys_dir: &Path) -> Result<(SigningKey, String), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(keys_dir)?;
    std::fs::set_permissions(keys_dir, std::fs::Permissions::from_mode(0o755))?;
    let sk = SigningKey::random(&mut OsRng);
    let spki = sk.verifying_key().to_public_key_der()?;
    let kid = key_id(spki.as_bytes());
    let key_file = KeyFile {
        version: 1,
        key_id: kid.clone(),
        alg: "es256".to_owned(),
        public_key: b64::encode(spki.as_bytes()),
        label: "CLI wait E2E Hardware Key".to_owned(),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    std::fs::write(
        keys_dir.join(format!("{kid}.json")),
        serde_json::to_vec(&key_file)?,
    )?;
    Ok((sk, kid))
}

/// Mock relay `elevation.sock`: signs every capability approval with the enrolled
/// key while `approve` is set, and denies otherwise.
fn spawn_relay_approver(
    sock_path: &Path,
    signing_key: SigningKey,
    approver_key_id: String,
    approve: Arc<AtomicBool>,
) -> std::io::Result<()> {
    use std::io::{BufRead as _, BufReader};
    let listener = std::os::unix::net::UnixListener::bind(sock_path)?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Ok(reader_stream) = stream.try_clone() else {
                continue;
            };
            let mut reader = BufReader::new(reader_stream);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let Ok(req) = decode_ndjson_line::<latch_daemon::ElevationSocketRequest>(&line) else {
                continue;
            };
            let Some(payload_bytes) = b64::decode(&req.payload) else {
                continue;
            };
            let resp = if approve.load(Ordering::SeqCst) {
                let sig: DerSignature =
                    signing_key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
                serde_json::json!({
                    "type": "response",
                    "decision": "approve",
                    "keyId": approver_key_id,
                    "alg": "es256-der",
                    "signature": b64::encode(sig.as_bytes()),
                })
            } else {
                serde_json::json!({ "type": "response", "decision": "deny" })
            };
            if let Ok(resp_line) = encode_ndjson_line(&resp) {
                let _ = stream.write_all(resp_line.as_bytes());
                let _ = stream.flush();
            }
            // Drain the trailing `result` notification before closing.
            let mut result_line = String::new();
            let _ = reader.read_line(&mut result_line);
        }
    });
    Ok(())
}

fn browser_login(id: &str, name: &str, uri: &str, totp: Option<&str>) -> VaultItem {
    VaultItem {
        id: id.to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-12T08:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: name.to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("ops@example.com".to_owned()),
            password: Some(LOGIN_PASSWORD.to_owned()),
            totp: totp.map(str::to_owned),
            uris: vec![DecryptedUri {
                uri: uri.to_owned(),
                match_type: None,
            }],
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_logins_request_and_wait() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let relay_sock = tmp.path().join("relay-elevation.sock");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let approve = Arc::new(AtomicBool::new(true));
    spawn_relay_approver(&relay_sock, sk, kid.clone(), Arc::clone(&approve))?;

    let mut cfg = test_daemon_config(
        tmp.path(),
        keys_dir,
        vec![
            test_cap("demo.auto", ApprovalTier::Auto, "item-exec"),
            test_cap("demo.signed", ApprovalTier::SignedApproval, "item-exec"),
        ],
    )?;
    cfg.approvers = vec![ApproverConfig::RelaySocket {
        name: "relay".to_owned(),
        socket: relay_sock,
    }];
    cfg.daemon.allow_vault_browser_fill = true;

    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    let state = daemon.state();
    state.store_vault_item(&browser_login(
        CF_TOTP_ITEM,
        "Cloudflare\tops",
        "https://dash.cloudflare.com/login",
        Some("JBSWY3DPEHPK3PXP"),
    ))?;
    state.store_vault_item(&browser_login(
        CF_PLAIN_ITEM,
        "Cloudflare billing",
        "https://dash.cloudflare.com",
        None,
    ))?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let latch = |session: &str, args: &[&str]| {
        Command::new(latch_bin)
            .args(["--agent-socket", &agent_sock, "--session-id", session])
            .args(args)
            .output()
    };

    // 1. `latch logins <origin>`: one value-free tab-separated line per item, full item_id first.
    let plain = latch("s-logins", &["logins", "https://dash.cloudflare.com"])?;
    assert!(plain.status.success(), "{plain:?}");
    let plain_text = String::from_utf8(plain.stdout)?;
    assert!(!plain_text.contains(LOGIN_PASSWORD));
    assert!(!plain_text.contains("JBSWY3DPEHPK3PXP"));
    let mut lines: Vec<&str> = plain_text.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines.len(), 2, "{plain_text}");
    let totp_line: Vec<&str> = lines[1].split('\t').collect();
    assert_eq!(
        totp_line,
        [
            CF_TOTP_ITEM,
            "Cloudflare ops",
            "fields=username,password,totp",
            "match=exact",
            "saved_host=dash.cloudflare.com",
            "source=dynamic",
            "approval=signed_approval",
            "revision_date=2026-12-12T08:00:00Z",
        ]
    );
    assert!(lines[0].starts_with(&format!(
        "{CF_PLAIN_ITEM}\tCloudflare billing\tfields=username,password\t"
    )));

    // 2. `--json` emits the full response envelope; `--field totp` filters.
    let json_out = latch(
        "s-logins",
        &[
            "logins",
            "https://dash.cloudflare.com",
            "--field",
            "totp",
            "--json",
        ],
    )?;
    assert!(json_out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(json["code"], "ok");
    assert_eq!(json["payload"]["kind"], "origin_logins");
    assert_eq!(json["payload"]["origin"], "https://dash.cloudflare.com");
    let items = json["payload"]["items"].as_array().ok_or("missing items")?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["item_id"], CF_TOTP_ITEM);
    assert_eq!(items[0]["vault_id"], "default");
    assert_eq!(items[0]["requires_approval"], true);
    assert!(!String::from_utf8(json_out.stdout.clone())?.contains(LOGIN_PASSWORD));

    // 3. No match prints a clear message; non-HTTPS origins are rejected with exit 4.
    let none = latch("s-logins", &["logins", "https://example.org"])?;
    assert!(none.status.success());
    assert!(String::from_utf8(none.stdout)?.starts_with("no saved logins for https://example.org"));
    let insecure = latch("s-logins", &["logins", "http://dash.cloudflare.com"])?;
    assert_eq!(insecure.status.code(), Some(4));
    let insecure_err = String::from_utf8(insecure.stderr)?;
    assert!(insecure_err.starts_with("latch: "), "{insecure_err}");
    assert!(insecure_err.contains("origin_mismatch"), "{insecure_err}");
    assert!(insecure.stdout.is_empty());

    // 4. `latch request --wait` on an Auto capability returns the lease without waiting.
    let auto = latch(
        "s-auto",
        &["request", "demo.auto", "--why", "auto fast path", "--wait"],
    )?;
    assert!(auto.status.success(), "{auto:?}");
    let auto_text = String::from_utf8(auto.stdout)?;
    assert!(auto_text.starts_with("granted lease_id="), "{auto_text}");
    assert!(auto.stderr.is_empty());

    // 5. `latch request --wait=10` on a SignedApproval capability waits inline for the
    //    hardware-signed approval and prints exactly what `latch wait` prints.
    let signed = latch(
        "s-signed",
        &[
            "request",
            "--wait=10",
            "demo.signed",
            "--why",
            "signed inline wait",
        ],
    )?;
    assert!(signed.status.success(), "{signed:?}");
    let signed_text = String::from_utf8(signed.stdout)?;
    assert!(
        signed_text.starts_with("approved lease_id="),
        "{signed_text}"
    );
    assert!(signed_text.contains(&format!("cap=demo.signed key_id={kid} lease_token=")));
    assert!(String::from_utf8(signed.stderr)?.contains("waiting up to 10s"));

    let signed_json = latch(
        "s-signed-json",
        &[
            "request",
            "demo.signed",
            "--why",
            "signed json wait",
            "--wait",
            "--json",
        ],
    )?;
    assert!(signed_json.status.success(), "{signed_json:?}");
    let signed_json: serde_json::Value = serde_json::from_slice(&signed_json.stdout)?;
    assert_eq!(signed_json["code"], "ok");
    assert_eq!(signed_json["payload"]["kind"], "lease_granted");
    assert_eq!(
        signed_json["payload"]["lease"]["approved_by_key_id"],
        kid.as_str()
    );

    // 6. Without `--wait` the request stays pending; `latch wait <request_id>` resolves it.
    let pending = latch(
        "s-explicit-wait",
        &["request", "demo.signed", "--why", "explicit wait", "--json"],
    )?;
    let pending: serde_json::Value = serde_json::from_slice(&pending.stdout)?;
    assert_eq!(pending["code"], "needs_approval", "{pending}");
    let request_id = pending["request_id"]
        .as_str()
        .ok_or("missing request_id")?
        .to_owned();
    let resolved = latch(
        "s-explicit-wait",
        &["wait", &request_id, "--timeout", "10", "--json"],
    )?;
    assert!(resolved.status.success(), "{resolved:?}");
    let resolved: serde_json::Value = serde_json::from_slice(&resolved.stdout)?;
    assert_eq!(resolved["code"], "ok", "{resolved}");
    assert_eq!(resolved["payload"]["kind"], "lease_granted");

    // 7. A denied inline wait keeps `latch wait`'s exit code 4 and `latch:` stderr.
    approve.store(false, Ordering::SeqCst);
    let denied = latch(
        "s-denied",
        &[
            "request",
            "demo.signed",
            "--why",
            "denied inline wait",
            "--wait=10",
        ],
    )?;
    assert_eq!(denied.status.code(), Some(4), "{denied:?}");
    assert!(denied.stdout.is_empty());
    let denied_err = String::from_utf8(denied.stderr)?;
    assert!(denied_err.contains("latch: denied"), "{denied_err}");

    // 8. Real daemon status without a sync omits `last_sync_unix`.
    let status = latch("s-status", &["status"])?;
    assert!(status.status.success());
    assert!(!String::from_utf8(status.stdout)?.contains("last_sync_unix"));

    daemon.shutdown().await;
    Ok(())
}

#[test]
fn status_reports_last_sync_unix_when_present() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("agent.sock");
    spawn_canned_agent_socket(
        &sock,
        &serde_json::json!({
            "v": 1,
            "id": "cli-1",
            "code": "ok",
            "payload": {
                "kind": "status",
                "locked": false,
                "active_leases": 2,
                "reverse_proxy_addr": "127.0.0.1:7777",
                "last_sync_unix": 1_765_000_000_i64,
            }
        }),
    )?;
    let sock = sock.display().to_string();
    let latch_bin = env!("CARGO_BIN_EXE_latch");

    let plain = Command::new(latch_bin)
        .args(["--agent-socket", &sock, "status"])
        .output()?;
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(
        String::from_utf8(plain.stdout)?,
        "locked=false active_leases=2 reverse_proxy=127.0.0.1:7777 forward_proxy=- ssh_agent=- last_sync_unix=1765000000\n"
    );

    let json = Command::new(latch_bin)
        .args(["--agent-socket", &sock, "status", "--json"])
        .output()?;
    assert!(json.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(json["payload"]["last_sync_unix"], 1_765_000_000_i64);
    Ok(())
}

const CAPTURE_SECRET: &str = "blind-capture-secret-31337";
const CAPTURE_SESSION: &str = "s-capture";
const CAPTURE_ORIGIN: &str = "https://capture.example.com";

fn browser_rpc<Resp: serde::de::DeserializeOwned>(
    sock: &Path,
    req: &BrowserRequest,
) -> Result<Resp, Box<dyn std::error::Error>> {
    use std::io::BufRead as _;
    let mut stream = std::os::unix::net::UnixStream::connect(sock)?;
    stream.write_all(encode_ndjson_line(req)?.as_bytes())?;
    stream.flush()?;
    let mut line = String::new();
    std::io::BufReader::new(stream).read_line(&mut line)?;
    Ok(decode_ndjson_line(&line)?)
}

/// Simulates a browser helper capturing `CAPTURE_SECRET` from a page; returns the capture id.
fn blind_capture(browser_sock: &Path, label: &str) -> Result<String, Box<dyn std::error::Error>> {
    let reply: CaptureSecretResponse = browser_rpc(
        browser_sock,
        &BrowserRequest::CaptureSecret(CaptureSecretRequest {
            v: 1,
            id: "capture".to_owned(),
            origin: CAPTURE_ORIGIN.to_owned(),
            frame_origin: CAPTURE_ORIGIN.to_owned(),
            session_id: CAPTURE_SESSION.to_owned(),
            tab_id: "tab-1".to_owned(),
            label: Some(label.to_owned()),
            value: CAPTURE_SECRET.to_owned(),
        }),
    )?;
    let CaptureSecretResponse::Ok(ok) = reply else {
        return Err(format!("capture failed: {reply:?}").into());
    };
    assert_eq!(ok.byte_len, CAPTURE_SECRET.len());
    Ok(ok.capture_id)
}

/// Daemon with a local vault, plus a `latch.toml` copy of its config for `latch doctor`.
async fn capture_daemon(
    tmp: &Path,
    exec_tier: ApprovalTier,
    save_tier: ApprovalTier,
    relay_sock: Option<PathBuf>,
) -> Result<(latch_daemon::DaemonHandle, PathBuf), Box<dyn std::error::Error>> {
    let keys_dir = tmp.join("keys");
    if !keys_dir.exists() {
        std::fs::create_dir(&keys_dir)?;
        std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let mut cfg = test_daemon_config(tmp, keys_dir, Vec::new())?;
    cfg.vault = Some(VaultConfig {
        backend: VaultBackend::Local,
    });
    cfg.daemon.capture_exec_approval_tier = exec_tier;
    cfg.daemon.capture_save_approval_tier = save_tier;
    cfg.approvers = relay_sock
        .map(|socket| {
            vec![ApproverConfig::RelaySocket {
                name: "relay".to_owned(),
                socket,
            }]
        })
        .unwrap_or_default();
    let cfg_path = tmp.join("latch.toml");
    std::fs::write(&cfg_path, toml::to_string(&cfg)?)?;
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    Ok((daemon, cfg_path))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Fails if the raw capture leaked into any stdout/stderr byte.
fn assert_value_free(out: &std::process::Output) {
    for stream in [&out.stdout, &out.stderr] {
        assert!(
            !text(stream).contains(CAPTURE_SECRET),
            "capture value leaked: {out:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_capture_list_run_save_drop_and_doctor() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (daemon, cfg_path) =
        capture_daemon(tmp.path(), ApprovalTier::Auto, ApprovalTier::Auto, None).await?;
    let browser = daemon
        .browser_socket_path()
        .ok_or("browser socket disabled")?
        .clone();
    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let admin_sock = daemon.admin_socket_path().display().to_string();
    let latch = |args: &[&str]| -> std::io::Result<std::process::Output> {
        let out = Command::new(latch_bin)
            .args([
                "--agent-socket",
                &agent_sock,
                "--session-id",
                CAPTURE_SESSION,
            ])
            .args(args)
            .output()?;
        assert_value_free(&out);
        Ok(out)
    };
    let listed = |id: &str| -> Result<Option<String>, Box<dyn std::error::Error>> {
        let out = latch(&["capture", "list"])?;
        assert!(out.status.success(), "{out:?}");
        Ok(text(&out.stdout)
            .lines()
            .find(|l| l.starts_with(&format!("{id}\t")))
            .map(str::to_owned))
    };

    // 1. browser preflight + capture, then `latch capture list` (plain and --json).
    let check: CaptureCheckResponse = browser_rpc(
        &browser,
        &BrowserRequest::CaptureCheck(CaptureCheckRequest {
            v: 1,
            id: "check".to_owned(),
            origin: CAPTURE_ORIGIN.to_owned(),
            frame_origin: CAPTURE_ORIGIN.to_owned(),
            session_id: CAPTURE_SESSION.to_owned(),
        }),
    )?;
    assert!(matches!(check, CaptureCheckResponse::Ok(ref ok) if ok.available_slots == 8));
    let empty = latch(&["capture", "list"])?;
    assert!(empty.status.success());
    assert_eq!(text(&empty.stdout), "no active captures\n");

    let stdin_id = blind_capture(&browser, "API\ttoken\n\u{202e}x")?;
    let line = listed(&stdin_id)?.ok_or("capture missing from list")?;
    let ttl = line
        .split('\t')
        .find_map(|f| f.strip_prefix("ttl="))
        .and_then(|t| t.strip_suffix('s'))
        .ok_or("missing ttl")?
        .parse::<u64>()?;
    assert!(ttl > 0 && ttl <= 600, "{line}");
    assert_eq!(
        line,
        format!(
            "{stdin_id}\t{CAPTURE_ORIGIN}\tbytes={}\tttl={ttl}s\tuses=32\tlabel=APItokenx",
            CAPTURE_SECRET.len()
        )
    );
    let json = latch(&["capture", "list", "--json"])?;
    assert!(json.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(json["code"], "ok");
    assert_eq!(json["payload"]["kind"], "captures");
    assert_eq!(
        json["payload"]["captures"][0]["capture_id"],
        stdin_id.as_str()
    );
    assert_eq!(
        json["payload"]["captures"][0]["byte_len"],
        CAPTURE_SECRET.len()
    );
    // Captures are scoped to their session.
    let other = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "--session-id", "s-other"])
        .args(["capture", "list"])
        .output()?;
    assert_eq!(text(&other.stdout), "no active captures\n");

    // 2. `run --capture --stdin`: exact bytes on stdin, echoes masked, dropped on exit 0.
    let dump = tmp.path().join("stdin.bin");
    let dump_arg = dump.display().to_string();
    let run = latch(&[
        "run",
        "--capture",
        &stdin_id,
        "--stdin",
        "--",
        "/bin/sh",
        "-c",
        "cat > \"$1\"; v=$(cat \"$1\"); printf 'out=%s' \"$v\"; printf 'err=%s' \"$v\" >&2",
        "sh",
        &dump_arg,
    ])?;
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let stars = "*".repeat(CAPTURE_SECRET.len());
    assert_eq!(text(&run.stdout), format!("out={stars}"));
    assert_eq!(text(&run.stderr), format!("err={stars}"));
    assert_eq!(std::fs::read(&dump)?, CAPTURE_SECRET.as_bytes());
    assert_eq!(listed(&stdin_id)?, None, "capture not dropped after exit 0");

    // 3. `--keep` and a failing command both preserve the capture; `--env` delivers via env.
    let env_id = blind_capture(&browser, "env")?;
    let kept = latch(&[
        "run",
        "--capture",
        &env_id,
        "--stdin",
        "--keep",
        "--",
        "/bin/sh",
        "-c",
        "cat >/dev/null",
    ])?;
    assert_eq!(kept.status.code(), Some(0), "{kept:?}");
    assert!(listed(&env_id)?.is_some_and(|l| l.contains("\tuses=31")));
    let failed = latch(&[
        "run",
        "--capture",
        &env_id,
        "--env",
        "MY_TOKEN",
        "--",
        "/bin/sh",
        "-c",
        "printf 'env=%s' \"$MY_TOKEN\"; exit 7",
    ])?;
    assert_eq!(failed.status.code(), Some(7), "{failed:?}");
    assert_eq!(text(&failed.stdout), format!("env={stars}"));
    assert!(listed(&env_id)?.is_some_and(|l| l.contains("\tuses=30")));
    let env_dump = tmp.path().join("env.bin");
    let env_dump_arg = env_dump.display().to_string();
    let via_env = latch(&[
        "run",
        "--capture",
        &env_id,
        "--env",
        "MY_TOKEN",
        "--",
        "/bin/sh",
        "-c",
        "printf '%s' \"$MY_TOKEN\" > \"$1\"; printf 'len=%s %s' \"${#MY_TOKEN}\" \"$MY_TOKEN\"",
        "sh",
        &env_dump_arg,
    ])?;
    assert_eq!(via_env.status.code(), Some(0), "{via_env:?}");
    assert_eq!(
        text(&via_env.stdout),
        format!("len={} {stars}", CAPTURE_SECRET.len())
    );
    assert_eq!(std::fs::read(&env_dump)?, CAPTURE_SECRET.as_bytes());
    assert_eq!(listed(&env_id)?, None);

    // Exactly one delivery mode, and a gone capture is refused before anything runs.
    let no_mode = latch(&["run", "--capture", &env_id, "--", "true"])?;
    assert_eq!(no_mode.status.code(), Some(2));
    assert!(text(&no_mode.stderr).contains("--stdin"));
    let gone = latch(&["run", "--capture", &env_id, "--stdin", "--", "true"])?;
    assert_eq!(gone.status.code(), Some(4), "{gone:?}");
    assert!(text(&gone.stderr).starts_with("latch: "));

    // 4. `capture save`: create-only local Secure Note, idempotent retry, then --drop.
    let save_id = blind_capture(&browser, "pat")?;
    let save = |extra: &[&str]| {
        latch(
            &[
                &[
                    "capture",
                    "save",
                    &save_id,
                    "--name",
                    "Blind PAT",
                    "--field",
                    "token",
                ],
                extra,
            ]
            .concat(),
        )
    };
    let first = save(&[])?;
    assert!(first.status.success(), "{first:?}");
    let first_line = text(&first.stdout);
    let item_id = first_line
        .split_whitespace()
        .find_map(|f| f.strip_prefix("item_id="))
        .ok_or("missing item_id")?
        .to_owned();
    assert!(item_id.starts_with("local-"), "{first_line}");
    assert_eq!(
        first_line,
        format!("saved item_id={item_id} name=Blind PAT field=token backend=local dropped=false\n")
    );
    let retry = save(&[])?;
    assert_eq!(
        text(&retry.stdout),
        first_line,
        "retry must return the same item"
    );
    assert!(listed(&save_id)?.is_some());
    let dropped = save(&["--drop", "--json"])?;
    assert!(dropped.status.success(), "{dropped:?}");
    let dropped: serde_json::Value = serde_json::from_slice(&dropped.stdout)?;
    assert_eq!(dropped["payload"]["kind"], "capture_saved");
    assert_eq!(dropped["payload"]["item"]["id"], item_id.as_str());
    assert_eq!(dropped["payload"]["backend"], "local");
    assert_eq!(dropped["payload"]["dropped"], true);
    assert_eq!(listed(&save_id)?, None);
    let secrets = Command::new(latch_bin)
        .args(["--admin-socket", &admin_sock, "secret", "list"])
        .output()?;
    assert_value_free(&secrets);
    let secrets = text(&secrets.stdout);
    let saved = secrets
        .lines()
        .find(|l| l.starts_with(&format!("{item_id}\t")))
        .ok_or("saved item missing from vault")?;
    assert!(saved.contains("\tBlind PAT\tsecure_note\t"), "{saved}");
    assert!(saved.contains("token"), "{saved}");

    // 5. `capture drop`, plain and --json.
    let drop_id = blind_capture(&browser, "drop")?;
    let drop_out = latch(&["capture", "drop", &drop_id])?;
    assert!(drop_out.status.success());
    assert_eq!(
        text(&drop_out.stdout),
        format!("dropped capture_id={drop_id}\n")
    );
    let again = latch(&["capture", "drop", &drop_id])?;
    assert!(again.status.success());
    assert_eq!(
        text(&again.stdout),
        format!("not_found capture_id={drop_id}\n")
    );
    let again = latch(&["capture", "drop", &drop_id, "--json"])?;
    let again: serde_json::Value = serde_json::from_slice(&again.stdout)?;
    assert_eq!(again["payload"]["kind"], "capture_dropped");
    assert_eq!(again["payload"]["dropped"], false);

    // 6. `latch doctor --config` shows the effective approval tiers.
    let cfg_arg = cfg_path.display().to_string();
    let doctor = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "doctor",
            "--config",
            &cfg_arg,
        ])
        .output()?;
    assert!(doctor.status.success(), "{doctor:?}");
    let doctor_text = text(&doctor.stdout);
    assert!(doctor_text.starts_with("doctor: ok ("), "{doctor_text}");
    assert!(
        doctor_text.contains(&format!(
            "\nconfig: {cfg_arg} default_browser_fill_tier=signed_approval default_vault_exec_tier=signed_approval capture_exec_approval_tier=auto capture_save_approval_tier=auto generate_login_approval_tier=auto generate_alias_approval_tier=auto\n"
        )),
        "{doctor_text}"
    );
    let doctor_json = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &admin_sock,
            "doctor",
            "--config",
            &cfg_arg,
            "--json",
        ])
        .output()?;
    let doctor_json: serde_json::Value = serde_json::from_slice(&doctor_json.stdout)?;
    assert_eq!(
        doctor_json["details"]["config"]["capture_save_approval_tier"],
        "auto"
    );
    assert_eq!(
        doctor_json["details"]["config"]["default_vault_exec_tier"],
        "signed_approval"
    );
    // latchd reports its own effective floor alongside the local config's.
    assert_eq!(
        doctor_json["details"]["default_vault_exec_tier"],
        "signed_approval"
    );
    assert_eq!(doctor_json["details"]["config"]["path"], cfg_arg.as_str());

    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_capture_signed_tiers_report_needs_approval_and_wait_inline() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let relay_sock = tmp.path().join("relay-elevation.sock");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    spawn_relay_approver(&relay_sock, sk, kid, Arc::new(AtomicBool::new(true)))?;
    let (daemon, cfg_path) = capture_daemon(
        tmp.path(),
        ApprovalTier::SignedApproval,
        ApprovalTier::SignedApproval,
        Some(relay_sock),
    )
    .await?;
    let browser = daemon
        .browser_socket_path()
        .ok_or("browser socket disabled")?
        .clone();
    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let latch = |args: &[&str]| -> std::io::Result<std::process::Output> {
        let out = Command::new(latch_bin)
            .args([
                "--agent-socket",
                &agent_sock,
                "--session-id",
                CAPTURE_SESSION,
            ])
            .args(args)
            .output()?;
        assert_value_free(&out);
        Ok(out)
    };
    let stars = "*".repeat(CAPTURE_SECRET.len());
    let echo = ["--", "/bin/sh", "-c", "v=$(cat); printf 'got=%s' \"$v\""];

    // Without --wait: needs_approval on stdout, next step on stderr, exit 4, nothing ran.
    let id = blind_capture(&browser, "signed")?;
    let pending = latch(&[&["run", "--capture", &id, "--stdin"][..], &echo].concat())?;
    assert_eq!(pending.status.code(), Some(4), "{pending:?}");
    let pending_out = text(&pending.stdout);
    let request_id = pending_out
        .strip_prefix("needs_approval request_id=")
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(|| format!("unexpected stdout: {pending_out:?}"))?
        .to_owned();
    assert!(pending_out.contains(" expires_at="));
    let hint = text(&pending.stderr);
    assert!(hint.starts_with("latch: needs_approval"), "{hint}");
    assert!(hint.contains(&format!("latch wait {request_id}")), "{hint}");
    assert!(hint.contains("--wait"), "{hint}");

    // Follow the hint: `latch wait`, then rerun with the minted lease token.
    let waited = latch(&["wait", &request_id, "--timeout", "10"])?;
    assert!(waited.status.success(), "{waited:?}");
    let token = text(&waited.stdout)
        .split_whitespace()
        .find_map(|f| f.strip_prefix("lease_token="))
        .ok_or("missing lease_token")?
        .to_owned();
    let leased = latch(
        &[
            &["run", "--capture", &id, "--stdin", "--lease", &token][..],
            &echo,
        ]
        .concat(),
    )?;
    assert_eq!(leased.status.code(), Some(0), "{leased:?}");
    assert_eq!(text(&leased.stdout), format!("got={stars}"));

    // --wait approves inline and runs in one step, ignoring an unrelated LATCH_LEASE_TOKEN env var.
    let id = blind_capture(&browser, "signed-wait")?;
    let inline = Command::new(latch_bin)
        .env("LATCH_LEASE_TOKEN", "unrelated-other-capability-lease")
        .args([
            "--agent-socket",
            &agent_sock,
            "--session-id",
            CAPTURE_SESSION,
            "run",
            "--capture",
            &id,
            "--stdin",
            "--wait=10",
        ])
        .args(echo)
        .output()?;
    assert_value_free(&inline);
    assert_eq!(inline.status.code(), Some(0), "{inline:?}");
    assert_eq!(text(&inline.stdout), format!("got={stars}"));

    // Signed save: pending without --wait, saved with --wait.
    let id = blind_capture(&browser, "signed-save")?;
    let pending = latch(&["capture", "save", &id, "--name", "Signed PAT"])?;
    assert_eq!(pending.status.code(), Some(4), "{pending:?}");
    assert!(text(&pending.stdout).starts_with("needs_approval request_id="));
    assert!(text(&pending.stderr).contains("rerun `latch capture save`"));
    let saved = latch(&["capture", "save", &id, "--name", "Signed PAT", "--wait=10"])?;
    assert!(saved.status.success(), "{saved:?}");
    assert!(text(&saved.stdout).starts_with("saved item_id=local-"));

    let doctor = Command::new(latch_bin)
        .args([
            "--admin-socket",
            &daemon.admin_socket_path().display().to_string(),
            "doctor",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()?;
    assert!(
        text(&doctor.stdout).contains(
            "capture_exec_approval_tier=signed_approval capture_save_approval_tier=signed_approval"
        ),
        "{doctor:?}"
    );

    daemon.shutdown().await;
    Ok(())
}

#[test]
fn cli_onboard_ddg_uses_admin_socket_and_stdin_only() -> TestResult {
    use serde_json::{Value, json};
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixListener;

    const OTP: &str = "synthetic words +&";
    let tmp = tempfile::tempdir()?;
    let socket = tmp.path().join("admin.sock");
    let listener = UnixListener::bind(&socket)?;
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        for step in 0..5 {
            let (mut stream, _) = listener.accept()?;
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line)?;
            let req: Value = serde_json::from_str(&line)?;
            assert_eq!(req["op"], "alias_provider_onboard");
            assert_eq!(req["provider_kind"], "duckduckgo");
            assert_eq!(req["username"], "test_user@duck.com");
            let details = if step == 0 || step == 3 {
                assert!(req.get("otp").is_none());
                assert!(req.get("item_name").is_none() && req.get("field_name").is_none());
                json!({"status":"otp_sent","username":"test_user"})
            } else {
                assert!(req["otp"] == OTP);
                assert_eq!(req["item_name"], "Custom");
                assert_eq!(req["field_name"], "api_key");
                json!({"status":"saved", "item_id":"mock-id", "name":"Custom",
                       "field_name":"api_key", "backend":"local", "username":"test_user"})
            };
            let response =
                json!({"v":1, "id":req["id"], "ok":true, "code":"ok", "details":details});
            writeln!(stream, "{response}")?;
        }
        Ok(())
    });
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_latch"));
        cmd.arg("--admin-socket")
            .arg(&socket)
            .arg("--agent-socket")
            .arg(tmp.path().join("absent.sock"))
            .args(["generate", "onboard-ddg", "--user", "test_user@duck.com"]);
        cmd
    };
    for args in [
        vec!["--otp", OTP],
        vec!["--otp=synthetic-passphrase"],
        vec!["--otp-stdin"],
    ] {
        let out = command().args(args).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert_absent(&out, OTP);
        assert_absent(&out, "synthetic-passphrase");
    }
    let sent = command().output()?;
    assert!(sent.status.success());
    assert!(text(&sent.stdout).contains("otp_sent"));
    assert!(text(&sent.stderr).contains("--otp-stdin"));
    for json_mode in [false, true] {
        let mut cmd = command();
        if json_mode {
            cmd.arg("--json");
        }
        let mut child = cmd
            .args(["--otp-stdin", "--name", "Custom", "--field", "api_key"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        write!(child.stdin.take().ok_or("stdin")?, "{OTP}\r\n")?;
        let out = child.wait_with_output()?;
        assert!(out.status.success());
        assert_absent(&out, OTP);
        if json_mode {
            let reply: Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(reply["details"]["status"], "saved");
            assert_eq!(reply["details"]["item_id"], "mock-id");
        } else {
            assert_eq!(
                text(&out.stdout).trim(),
                "saved item_id=mock-id name=Custom field=api_key backend=local"
            );
        }
    }
    // `latch alias onboard <provider>` sends the same provider-neutral admin op.
    let alias = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_latch"));
        cmd.arg("--admin-socket").arg(&socket).args([
            "alias",
            "onboard",
            "duckduckgo",
            "--user",
            "test_user@duck.com",
        ]);
        cmd
    };
    let sent = alias().output()?;
    assert!(sent.status.success(), "{sent:?}");
    assert!(text(&sent.stdout).contains("otp_sent"));
    let mut child = alias()
        .args(["--otp-stdin", "--name", "Custom", "--field", "api_key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    writeln!(child.stdin.take().ok_or("stdin")?, "{OTP}")?;
    let out = child.wait_with_output()?;
    assert!(out.status.success(), "{out:?}");
    assert_absent(&out, OTP);
    server.join().map_err(|_| "admin mock failed")??;
    Ok(())
}

const GEN_SESSION: &str = "s-generate";
const GEN_ORIGIN: &str = "https://newsite.example";

/// Local-vault daemon with browser fill on and a local `catchall` alias provider.
async fn generate_daemon(
    tmp: &Path,
) -> Result<latch_daemon::DaemonHandle, Box<dyn std::error::Error>> {
    let keys_dir = tmp.join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;
    let mut cfg = test_daemon_config(tmp, keys_dir, Vec::new())?;
    cfg.vault = Some(VaultConfig {
        backend: VaultBackend::Local,
    });
    cfg.daemon.allow_vault_browser_fill = true;
    cfg.alias_providers = serde_json::from_value(serde_json::json!([{
        "id": "local-catchall",
        "kind": "catchall",
        "domain": "catch.example",
        "default": true
    }]))?;
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    Ok(LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?)
}

/// Fails if `needle` appears in any stdout/stderr byte of `out`.
fn assert_absent(out: &std::process::Output, needle: &str) {
    assert!(needle.len() >= 13, "needle too short to be meaningful");
    for stream in [&out.stdout, &out.stderr] {
        assert!(
            !text(stream).contains(needle),
            "generated value leaked: {out:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_generate_login_secret_alias_and_providers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = generate_daemon(tmp.path()).await?;
    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let latch = |args: &[&str]| -> std::io::Result<std::process::Output> {
        Command::new(latch_bin)
            .args(["--agent-socket", &agent_sock, "--session-id", GEN_SESSION])
            .args(args)
            .output()
    };
    let json_of = |out: &std::process::Output| -> serde_json::Result<serde_json::Value> {
        serde_json::from_slice(&out.stdout)
    };
    // Delivers a capture on stdin to a command that writes it to a file and echoes it.
    let reveal = |capture_id: &str,
                  file: &str|
     -> Result<(String, std::process::Output), Box<dyn std::error::Error>> {
        let dump = tmp.path().join(file);
        let dump_arg = dump.display().to_string();
        let run = latch(&[
            "run",
            "--capture",
            capture_id,
            "--stdin",
            "--keep",
            "--",
            "/bin/sh",
            "-c",
            "cat > \"$1\"; printf 'pw=%s' \"$(cat \"$1\")\"",
            "sh",
            &dump_arg,
        ])?;
        assert_eq!(run.status.code(), Some(0), "{run:?}");
        Ok((std::fs::read_to_string(&dump)?, run))
    };

    // 1. `generate providers`: the provider list and the security floor.
    let providers = latch(&["generate", "providers", "--json"])?;
    assert!(providers.status.success(), "{providers:?}");
    let providers = json_of(&providers)?;
    let payload = &providers["payload"];
    assert_eq!(payload["kind"], "generate_providers");
    assert_eq!(payload["min_password_bits"], 80);
    assert_eq!(payload["min_secret_bytes"], 16);
    let p = &payload["providers"][0];
    assert_eq!(
        (
            &p["id"],
            &p["kind"],
            &p["external"],
            &p["default"],
            &p["ready"]
        ),
        (
            &serde_json::json!("local-catchall"),
            &serde_json::json!("catchall"),
            &serde_json::json!(false),
            &serde_json::json!(true),
            &serde_json::json!(true)
        )
    );
    let human = latch(&["generate", "providers"])?;
    assert!(human.status.success(), "{human:?}");
    let human = text(&human.stdout);
    assert!(
        human.starts_with(
            "local-catchall\tkind=catchall\texternal=false\tdefault=true\tapproval_tier=auto\t"
        ),
        "{human}"
    );
    assert!(human.contains("\nfloor: min_password_bits=80 "), "{human}");

    // 2. `generate alias`: a local catch-all address, plain and --json.
    let alias = latch(&["generate", "alias", "--origin", GEN_ORIGIN, "--json"])?;
    assert!(alias.status.success(), "{alias:?}");
    let alias = json_of(&alias)?;
    assert_eq!(alias["payload"]["kind"], "alias_generated");
    assert_eq!(alias["payload"]["provider"], "local-catchall");
    assert_eq!(alias["payload"]["external"], false);
    assert!(
        alias["payload"]["address"]
            .as_str()
            .is_some_and(|a| a.ends_with("@catch.example"))
    );
    let human = latch(&["generate", "alias", "--provider", "local-catchall"])?;
    assert!(human.status.success(), "{human:?}");
    let human = text(&human.stdout);
    assert!(human.starts_with("address="), "{human}");
    assert!(
        human.ends_with("@catch.example provider=local-catchall external=false\n"),
        "{human}"
    );

    // 3. `generate login --capture --json`: saved, listed, deliverable, never printed.
    let login = latch(&[
        "generate",
        "login",
        GEN_ORIGIN,
        "--name",
        "NewSite",
        "--username-words",
        "--email-provider",
        "local-catchall",
        "--capture",
        "--json",
    ])?;
    assert!(login.status.success(), "{login:?}");
    let reply = json_of(&login)?;
    let payload = &reply["payload"];
    assert_eq!(reply["code"], "ok");
    assert_eq!(payload["kind"], "login_generated");
    assert_eq!(payload["origin"], GEN_ORIGIN);
    assert_eq!(payload["backend"], "local");
    assert_eq!(payload["browser_fill_enabled"], true);
    assert!(payload["password_bits"].as_u64().is_some_and(|b| b >= 80));
    assert!(
        payload["email"]
            .as_str()
            .is_some_and(|e| e.ends_with("@catch.example"))
    );
    assert!(
        payload["generation_id"]
            .as_str()
            .is_some_and(|g| g.starts_with("gen_"))
    );
    assert!(payload.get("password").is_none());
    let item_id = payload["item"]["id"].as_str().ok_or("missing item id")?;
    let capture_id = payload["capture"]["capture_id"]
        .as_str()
        .ok_or("missing capture id")?;
    let listed = latch(&["logins", GEN_ORIGIN])?;
    assert!(listed.status.success(), "{listed:?}");
    let listed_text = text(&listed.stdout);
    assert!(
        listed_text.starts_with(&format!("{item_id}\tNewSite\t")),
        "{listed_text}"
    );
    let (password, run) = reveal(capture_id, "login.pw")?;
    assert!(password.len() >= 13, "password shorter than the floor");
    assert_eq!(
        text(&run.stdout),
        format!("pw={}", "*".repeat(password.len()))
    );
    for out in [&login, &listed, &run] {
        assert_absent(out, &password);
    }

    // Human output with `--wait` before the origin: value-free key=value lines.
    let human = latch(&[
        "generate",
        "login",
        "--wait",
        "https://other.example",
        "--name",
        "Other",
        "--username",
        "public-handle",
        "--passphrase",
        "--words",
        "8",
        "--capture",
    ])?;
    assert!(human.status.success(), "{human:?}");
    let stdout = text(&human.stdout);
    let field = |key: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(str::to_owned)
    };
    assert_eq!(field("origin").as_deref(), Some("https://other.example"));
    assert_eq!(field("name").as_deref(), Some("Other"));
    assert_eq!(field("username").as_deref(), Some("public-handle"));
    assert_eq!(field("fill_fields").as_deref(), Some("username,password"));
    assert_eq!(field("backend").as_deref(), Some("local"));
    assert_eq!(field("password_mode").as_deref(), Some("passphrase"));
    assert!(field("email").is_none() && field("resumed").is_none());
    assert!(
        field("item_id").is_some() && field("generation_id").is_some_and(|g| g.starts_with("gen_"))
    );
    let bits: u32 = field("password_bits").ok_or("missing bits")?.parse()?;
    assert!(bits >= 80);
    let other_capture = field("capture_id").ok_or("missing capture_id")?;
    assert!(text(&human.stderr).contains(&format!(
        "latch run --capture {other_capture} (--stdin | --env VAR)"
    )));
    let (passphrase, run) = reveal(&other_capture, "other.pw")?;
    assert_eq!(
        passphrase.split('-').count(),
        8,
        "unexpected passphrase shape"
    );
    assert_absent(&human, &passphrase);
    assert_absent(&run, &passphrase);

    // 4. `generate secret --bytes 32 --encoding hex`: delivered via env, masked.
    let secret = latch(&[
        "generate",
        "secret",
        "--bytes",
        "32",
        "--encoding",
        "hex",
        "--json",
    ])?;
    assert!(secret.status.success(), "{secret:?}");
    let reply = json_of(&secret)?;
    assert_eq!(reply["payload"]["kind"], "secret_generated");
    assert_eq!(reply["payload"]["entropy_bits"], 256);
    assert_eq!(reply["payload"]["capture"]["byte_len"], 64);
    let secret_id = reply["payload"]["capture"]["capture_id"]
        .as_str()
        .ok_or("missing capture id")?;
    let dump = tmp.path().join("secret.hex");
    let dump_arg = dump.display().to_string();
    let run = latch(&[
        "run",
        "--capture",
        secret_id,
        "--env",
        "TEST_SECRET",
        "--",
        "/bin/sh",
        "-c",
        "printf '%s' \"$TEST_SECRET\" > \"$1\"; printf 's=%s' \"$TEST_SECRET\"",
        "sh",
        &dump_arg,
    ])?;
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let value = std::fs::read_to_string(&dump)?;
    assert!(value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(text(&run.stdout), format!("s={}", "*".repeat(64)));
    assert_absent(&secret, &value);
    assert_absent(&run, &value);

    let human = latch(&["generate", "secret", "--label", "api", "--preset", "token"])?;
    assert!(human.status.success(), "{human:?}");
    let stdout = text(&human.stdout);
    assert!(stdout.starts_with("capture_id=cap_"), "{stdout}");
    for key in [
        " mode=",
        " entropy_bits=",
        " byte_len=",
        " expires_in_secs=",
        " max_uses=32",
    ] {
        assert!(stdout.contains(key), "{key} missing: {stdout}");
    }
    let stderr = text(&human.stderr);
    assert!(
        stderr.contains("(--stdin | --env VAR) -- <cmd...>"),
        "{stderr}"
    );
    assert!(stderr.contains("latch capture save cap_"), "{stderr}");

    // 5. Below the 80-bit floor: refused before anything is generated.
    let weak = latch(&["generate", "secret", "--length", "10"])?;
    assert_eq!(weak.status.code(), Some(4), "{weak:?}");
    let stderr = text(&weak.stderr);
    assert!(stderr.starts_with("latch: "), "{stderr}");
    assert!(stderr.contains("minimum 80 bits"), "{stderr}");
    assert!(weak.stdout.is_empty());

    // 6. Conflicting password modes are usage errors that never reach latchd.
    let conflict = latch(&[
        "generate",
        "login",
        GEN_ORIGIN,
        "--name",
        "X",
        "--passphrase",
        "--length",
        "20",
    ])?;
    assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");

    daemon.shutdown().await;
    Ok(())
}

const ITEM_SESSION: &str = "s-items";
const SERVICE_SECRET: &str = "static-service-secret-55aa77";
const ITEM_PASSWORD: &str = "dynamic-login-password-31415";
const ITEM_API_KEY: &str = "dynamic-note-api-key-27182";
const SIGNED_SECRET: &str = "signed-item-password-16180";
const ITEM_SECRETS: [&str; 4] = [SERVICE_SECRET, ITEM_PASSWORD, ITEM_API_KEY, SIGNED_SECRET];

fn custom_field(name: &str, value: &str) -> latch_bitwarden::DecryptedField {
    latch_bitwarden::DecryptedField {
        name: name.to_owned(),
        value: value.to_owned(),
        field_type: 1,
    }
}

fn exec_login(id: &str, name: &str, uri: &str, password: &str, revision: &str) -> VaultItem {
    let mut item = browser_login(id, name, uri, None);
    item.browser_fillable = false;
    item.revision_date = revision.to_owned();
    if let Some(login) = item.login.as_mut() {
        login.password = Some(password.to_owned());
    }
    item
}

/// Fails if any vault item value leaked into any stdout/stderr byte.
fn assert_items_value_free(out: &std::process::Output) {
    for secret in ITEM_SECRETS {
        assert_absent(out, secret);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_items_and_run_item_or_cap_stdin_deliver_masked_and_value_free() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let relay_sock = tmp.path().join("relay-elevation.sock");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    spawn_relay_approver(&relay_sock, sk, kid, Arc::new(AtomicBool::new(true)))?;
    let mut cfg = test_daemon_config(
        tmp.path(),
        keys_dir,
        vec![test_cap("svc.exec", ApprovalTier::Auto, "svc-item")],
    )?;
    cfg.vault = Some(VaultConfig {
        backend: VaultBackend::Local,
    });
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    cfg.approvers = vec![ApproverConfig::RelaySocket {
        name: "relay".to_owned(),
        socket: relay_sock,
    }];
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    let state = daemon.state();
    // Bound to `svc.exec`: newest, yet never listed or deliverable by item ID.
    state.store_vault_item(&exec_login(
        "svc-item",
        "Service token",
        "https://svc.example.com",
        SERVICE_SECRET,
        "2026-12-13T08:00:00Z",
    ))?;
    state.store_vault_item(&exec_login(
        "dyn-login",
        "GitHub bot",
        "https://github.com/login",
        ITEM_PASSWORD,
        "2026-12-12T08:00:00Z",
    ))?;
    state.store_vault_item(&VaultItem {
        id: "dyn-note".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-11T08:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Deploy\tAPI key".to_owned(),
        notes: None,
        login: None,
        fields: vec![
            custom_field("api", ITEM_API_KEY),
            custom_field("latch.approval_tier", "auto"),
        ],
    })?;
    let mut signed = exec_login(
        "dyn-signed",
        "Prod DB",
        "https://db.example.net",
        SIGNED_SECRET,
        "2026-12-10T08:00:00Z",
    );
    signed.fields = vec![custom_field("latch.approval_tier", "signed_approval")];
    state.store_vault_item(&signed)?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    // Every call carries an unrelated ambient lease token: `--item` must ignore it.
    let latch = |args: &[&str]| -> std::io::Result<std::process::Output> {
        let out = Command::new(latch_bin)
            .env("LATCH_LEASE_TOKEN", "ambient-unrelated-capability-lease")
            .args(["--agent-socket", &agent_sock, "--session-id", ITEM_SESSION])
            .args(args)
            .output()?;
        assert_items_value_free(&out);
        Ok(out)
    };

    // 1. `latch items`: value-free lines, newest first, the service-bound item excluded.
    let all = latch(&["items"])?;
    assert!(all.status.success(), "{all:?}");
    assert_eq!(
        text(&all.stdout).lines().collect::<Vec<_>>(),
        [
            "dyn-login\tGitHub bot\tkind=login\tfields=username,password\thosts=github.com\tapproval=auto\trevision_date=2026-12-12T08:00:00Z",
            "dyn-note\tDeploy API key\tkind=secure_note\tfields=field:api\thosts=-\tapproval=auto\trevision_date=2026-12-11T08:00:00Z",
            "dyn-signed\tProd DB\tkind=login\tfields=username,password\thosts=db.example.net\tapproval=signed_approval\trevision_date=2026-12-10T08:00:00Z",
        ]
    );
    let by_name = latch(&["items", "GITHUB", "--refresh"])?;
    assert!(by_name.status.success(), "{by_name:?}");
    assert!(text(&by_name.stdout).starts_with("dyn-login\t"));
    assert_eq!(text(&by_name.stdout).lines().count(), 1);
    let by_host = latch(&["items", "example.net"])?;
    assert!(
        text(&by_host.stdout).starts_with("dyn-signed\t"),
        "{by_host:?}"
    );
    for query in ["svc", "Service token", "nothing-matches"] {
        let none = latch(&["items", query])?;
        assert!(none.status.success(), "{none:?}");
        assert_eq!(
            text(&none.stdout),
            "no matching vault items (try --refresh to sync the vault first)\n"
        );
    }
    let json = latch(&["items", "deploy", "--json"])?;
    assert!(json.status.success(), "{json:?}");
    let json: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(json["code"], "ok");
    assert_eq!(json["payload"]["kind"], "vault_items");
    assert_eq!(
        json["payload"]["items"],
        serde_json::json!([{
            "item_id": "dyn-note",
            "name": "Deploy\tAPI key",
            "kind": "secure_note",
            "fields": ["field:api"],
            "approval_tier": "auto",
            "revision_date": "2026-12-11T08:00:00Z",
            "vault_id": "default",
        }])
    );

    // 2. `--item --stdin`: the login password arrives byte-exact on stdin, echoes are masked.
    let dump = tmp.path().join("item-stdin.bin");
    let dump_arg = dump.display().to_string();
    let run = latch(&[
        "run",
        "--item",
        "dyn-login",
        "--stdin",
        "--",
        "/bin/sh",
        "-c",
        "cat > \"$1\"; v=$(cat \"$1\"); printf 'out=%s' \"$v\"; printf 'err=%s' \"$v\" >&2",
        "sh",
        &dump_arg,
    ])?;
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let stars = "*".repeat(ITEM_PASSWORD.len());
    assert_eq!(text(&run.stdout), format!("out={stars}"));
    assert_eq!(text(&run.stderr), format!("err={stars}"));
    assert_eq!(std::fs::read(&dump)?, ITEM_PASSWORD.as_bytes());

    // 3. `--item --env --field field:api`: env delivery, masking, and the child's exit code.
    let env_dump = tmp.path().join("item-env.bin");
    let env_dump_arg = env_dump.display().to_string();
    let via_env = latch(&[
        "run",
        "--item",
        "dyn-note",
        "--env",
        "API_KEY",
        "--field",
        "field:api",
        "--",
        "/bin/sh",
        "-c",
        "printf '%s' \"$API_KEY\" > \"$1\"; printf 'len=%s %s|%s' \"${#API_KEY}\" \"$API_KEY\" \"${LATCH_LEASE_TOKEN:-unset}\"; printf '%s' \"$API_KEY\" >&2; exit 5",
        "sh",
        &env_dump_arg,
    ])?;
    assert_eq!(via_env.status.code(), Some(5), "{via_env:?}");
    let stars = "*".repeat(ITEM_API_KEY.len());
    assert_eq!(
        text(&via_env.stdout),
        format!("len={} {stars}|unset", ITEM_API_KEY.len())
    );
    assert_eq!(text(&via_env.stderr), stars);
    assert_eq!(std::fs::read(&env_dump)?, ITEM_API_KEY.as_bytes());
    // A username is an identifier, so it is delivered but not masked.
    let user = latch(&[
        "run",
        "--item",
        "dyn-login",
        "--env",
        "GH_USER",
        "--field",
        "username",
        "--",
        "/bin/sh",
        "-c",
        "printf '%s' \"$GH_USER\"",
    ])?;
    assert_eq!(user.status.code(), Some(0), "{user:?}");
    assert_eq!(text(&user.stdout), "ops@example.com");

    // 4. Refusals exit 4 before anything runs: static-bound items, reserved `latch.*`
    //    fields, unknown items, and reserved env vars.
    let marker = tmp.path().join("must-not-run");
    let marker_arg = marker.display().to_string();
    let touch = ["--", "/bin/sh", "-c", "touch \"$1\"", "sh", &marker_arg];
    for (args, reason) in [
        (&["--item", "svc-item", "--stdin"][..], "static capability"),
        (
            &[
                "--item",
                "dyn-note",
                "--env",
                "X",
                "--field",
                "field:latch.approval_tier",
            ],
            "reserved vault field",
        ),
        (&["--item", "no-such-item", "--stdin"], "not found"),
        (
            &["--item", "dyn-login", "--env", "LD_PRELOAD"],
            "environment variable",
        ),
    ] {
        let refused = latch(&[&["run"][..], args, &touch].concat())?;
        assert_eq!(refused.status.code(), Some(4), "{args:?}: {refused:?}");
        let stderr = text(&refused.stderr);
        assert!(stderr.starts_with("latch: "), "{stderr}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
        assert!(!marker.exists(), "{args:?} ran the command");
    }

    // 5. A per-item `latch.approval_tier=signed_approval` raises the auto floor: pending
    //    without `--wait`, with the `latch wait` hint, and nothing runs.
    let echo = ["--", "/bin/sh", "-c", "v=$(cat); printf 'got=%s' \"$v\""];
    let signed_stars = "*".repeat(SIGNED_SECRET.len());
    let pending = latch(&[&["run", "--item", "dyn-signed", "--stdin"][..], &echo].concat())?;
    assert_eq!(pending.status.code(), Some(4), "{pending:?}");
    let pending_out = text(&pending.stdout);
    let request_id = pending_out
        .strip_prefix("needs_approval request_id=")
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(|| format!("unexpected stdout: {pending_out:?}"))?
        .to_owned();
    let hint = text(&pending.stderr);
    assert!(hint.starts_with("latch: needs_approval"), "{hint}");
    assert!(hint.contains(&format!("latch wait {request_id}")), "{hint}");
    assert!(hint.contains("rerun `latch run --item`"), "{hint}");
    let waited = latch(&["wait", &request_id, "--timeout", "10"])?;
    assert!(waited.status.success(), "{waited:?}");
    let token = text(&waited.stdout)
        .split_whitespace()
        .find_map(|f| f.strip_prefix("lease_token="))
        .ok_or("missing lease_token")?
        .to_owned();
    let leased = latch(
        &[
            &["run", "--item", "dyn-signed", "--stdin", "--lease", &token][..],
            &echo,
        ]
        .concat(),
    )?;
    assert_eq!(leased.status.code(), Some(0), "{leased:?}");
    assert_eq!(text(&leased.stdout), format!("got={signed_stars}"));
    // The approval is timer-scoped: the same item and field reuse it in this session.
    let reused = latch(&[&["run", "--item", "dyn-signed", "--stdin"][..], &echo].concat())?;
    assert_eq!(reused.status.code(), Some(0), "{reused:?}");
    assert_eq!(text(&reused.stdout), format!("got={signed_stars}"));
    // Another field needs its own approval; `--wait` approves inline and runs.
    let other_field = [
        "run",
        "--item",
        "dyn-signed",
        "--field",
        "username",
        "--stdin",
    ];
    let pending = latch(&[&other_field[..], &echo].concat())?;
    assert_eq!(pending.status.code(), Some(4), "{pending:?}");
    let inline = latch(&[&other_field[..], &["--wait=10"], &echo].concat())?;
    assert_eq!(inline.status.code(), Some(0), "{inline:?}");
    assert_eq!(text(&inline.stdout), "got=ops@example.com");

    // 6. Static `<CAP> --stdin`: the capability's secret on stdin instead of its env var.
    let cap_dump = tmp.path().join("cap-stdin.bin");
    let cap_dump_arg = cap_dump.display().to_string();
    let cap_run = latch(&[
        "run",
        "svc.exec",
        "--stdin",
        "--",
        "/bin/sh",
        "-c",
        "cat > \"$1\"; v=$(cat \"$1\"); printf 'out=%s|%s' \"$v\" \"${DEMO_INJECTED_SECRET:-unset}\"; printf 'err=%s' \"$v\" >&2",
        "sh",
        &cap_dump_arg,
    ])?;
    assert_eq!(cap_run.status.code(), Some(0), "{cap_run:?}");
    let stars = "*".repeat(SERVICE_SECRET.len());
    assert_eq!(text(&cap_run.stdout), format!("out={stars}|unset"));
    assert_eq!(text(&cap_run.stderr), format!("err={stars}"));
    assert_eq!(std::fs::read(&cap_dump)?, SERVICE_SECRET.as_bytes());
    let two = latch(&[&["run", "svc.exec", "svc.exec", "--stdin"][..], &touch].concat())?;
    assert_eq!(two.status.code(), Some(2), "{two:?}");
    assert!(text(&two.stderr).contains("exactly one capability"));
    assert!(!marker.exists());

    daemon.shutdown().await;
    Ok(())
}

/// Mock `exec` approver speaking the approver line protocol. latchd's own fan-out to it (no
/// `MOCK_APPROVER_REPLY`) waits like an unanswered prompt until latchd closes its stdin, so
/// the request stays pending for `latch approve`. The `latch approve` instance records the
/// request it got, and cancels if its stdin closes before it replies.
const MOCK_EXEC_APPROVER: &str = r#"#!/bin/sh
IFS= read -r request || exit 1
if [ -z "$MOCK_APPROVER_REPLY" ]; then
  cat >/dev/null
  exit 0
fi
printf '%s\n' "$request" > "$MOCK_APPROVER_REPLY.request"
exec 3<&0
( cat <&3 >/dev/null; : > "$MOCK_APPROVER_REPLY.eof" ) >/dev/null 2>&1 &
sleep 0.2
if [ -e "$MOCK_APPROVER_REPLY.eof" ]; then
  printf '%s\n' '{"type":"cancel","reason":"stdin closed before reply"}'
  exit 0
fi
cat "$MOCK_APPROVER_REPLY"
"#;

/// `latch approve <REQUEST_ID>` with no `--payload-b64url` and no `--key-file`: it fetches
/// the pending payload over `admin.sock`, signs it with the `exec` approver configured in
/// the profile's `latch.toml`, and delivers it, which unblocks the waiting `latch wait`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approve_fetches_pending_payload_and_signs_with_configured_approver() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let approver = tmp.path().join("mock-approver.sh");
    std::fs::write(&approver, MOCK_EXEC_APPROVER)?;
    std::fs::set_permissions(&approver, std::fs::Permissions::from_mode(0o755))?;

    let mut cfg = test_daemon_config(
        tmp.path(),
        keys_dir,
        vec![test_cap(
            "demo.signed",
            ApprovalTier::SignedApproval,
            "item-exec",
        )],
    )?;
    cfg.approvers = vec![ApproverConfig::Exec {
        name: "mock".to_owned(),
        command: approver,
        args: Vec::new(),
    }];
    let cfg_path = tmp.path().join("latch.toml");
    std::fs::write(&cfg_path, toml::to_string(&cfg)?)?;
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let agent_sock = daemon.agent_socket_path().display().to_string();
    let admin_sock = daemon.admin_socket_path().to_path_buf();
    let pending = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "--session-id", "s-approve"])
        .args(["request", "demo.signed", "--why", "approve e2e", "--json"])
        .output()?;
    let pending: serde_json::Value = serde_json::from_slice(&pending.stdout)?;
    assert_eq!(pending["code"], "needs_approval", "{pending}");
    let request_id = pending["request_id"]
        .as_str()
        .ok_or("missing request_id")?
        .to_owned();

    // An agent blocks on the approval.
    let waiter = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "--session-id", "s-approve"])
        .args(["wait", &request_id, "--timeout", "30", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // The mock approver's signature over the payload latchd holds for this request.
    let payload_b64url = {
        use std::io::BufRead as _;
        let mut stream = std::os::unix::net::UnixStream::connect(&admin_sock)?;
        stream.write_all(
            format!(
                "{}\n",
                serde_json::json!({
                    "v": 1, "id": "adm", "op": "get_pending_approval", "request_id": request_id,
                })
            )
            .as_bytes(),
        )?;
        let mut line = String::new();
        std::io::BufReader::new(stream).read_line(&mut line)?;
        let reply: serde_json::Value = serde_json::from_str(&line)?;
        reply["payload"]["payload_b64url"]
            .as_str()
            .ok_or("missing pending payload")?
            .to_owned()
    };
    let payload = b64::decode(&payload_b64url).ok_or("payload is not base64url")?;
    let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload));
    let reply_file = tmp.path().join("approver-reply.json");
    std::fs::write(
        &reply_file,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "response",
                "decision": "approve",
                "keyId": kid,
                "alg": "es256-der",
                "signature": b64::encode(sig.as_bytes()),
            })
        ),
    )?;

    // No `--payload-b64url`, no `--key-file`: everything comes from latchd and `latch.toml`.
    let approved = Command::new(latch_bin)
        .env("LATCH_CONFIG", &cfg_path)
        .env("MOCK_APPROVER_REPLY", &reply_file)
        .env_remove("LATCH_PROFILE")
        .arg("--admin-socket")
        .arg(&admin_sock)
        .args(["approve", &request_id])
        .output()?;
    assert!(approved.status.success(), "{approved:?}");
    assert!(
        String::from_utf8(approved.stdout)?
            .starts_with(&format!("approved request_id={request_id}")),
    );
    assert!(String::from_utf8(approved.stderr)?.contains("approve exec demo.signed"));
    // The approver got the payload `latch approve` fetched from latchd.
    let request_line = std::fs::read_to_string(tmp.path().join("approver-reply.json.request"))?;
    let request: serde_json::Value = serde_json::from_str(&request_line)?;
    assert_eq!(
        request["payload"],
        payload_b64url.as_str(),
        "{request_line}"
    );

    let waited = tokio::task::spawn_blocking(move || waiter.wait_with_output()).await??;
    assert!(waited.status.success(), "{waited:?}");
    let waited: serde_json::Value = serde_json::from_slice(&waited.stdout)?;
    assert_eq!(waited["code"], "ok", "{waited}");
    assert_eq!(waited["payload"]["kind"], "lease_granted");
    assert_eq!(
        waited["payload"]["lease"]["approved_by_key_id"],
        kid.as_str()
    );

    // An unknown request ID is refused by latchd before any approver runs.
    let unknown = Command::new(latch_bin)
        .env("LATCH_CONFIG", &cfg_path)
        .env("MOCK_APPROVER_REPLY", &reply_file)
        .arg("--admin-socket")
        .arg(&admin_sock)
        .args(["approve", "req-unknown"])
        .output()?;
    assert_eq!(unknown.status.code(), Some(4), "{unknown:?}");

    daemon.shutdown().await;
    Ok(())
}
