use latch_bitwarden::{DecryptedLogin, VaultItem};
use latch_crypto::store::VaultMasterKey;
use latch_daemon::{CapabilityConfig, DaemonConfig, DaemonSection, LatchDaemon, SignerKind};
use latch_platform::MemoryUnsealer;
use latch_protocol::{ApprovalTier, CapVerb, PendingState, b64};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EXEC_SECRET: &str = "exec-ephemeral-secret-999888";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_catalog_run_masked_audit_exit_codes_and_mcp_elicitation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;

    let cap_exec = CapabilityConfig {
        id: "demo.exec".to_owned(),
        verb: CapVerb::ExecInject,
        description: "ephemeral env exec test".to_owned(),
        target: None,
        methods: Vec::new(),
        approval_tier: ApprovalTier::Auto,
        state: PendingState::Active,
        default_ttl_secs: 600,
        default_max_uses: None,
        vault_item_id: Some("item-exec".to_owned()),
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
        signer: SignerKind::None,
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
    };

    let mut cap_pending = cap_exec.clone();
    cap_pending.id = "stripe.onboard".to_owned();
    cap_pending.verb = CapVerb::HttpProxy;
    cap_pending.state = PendingState::PendingOnboarding;
    cap_pending.env_var = None;

    let cfg = DaemonConfig {
        daemon: DaemonSection {
            agent_socket: tmp.path().join("agent.sock"),
            betake_socket: tmp.path().join("betake.sock"),
            admin_socket: tmp.path().join("admin.sock"),
            ssh_agent_socket: tmp.path().join("ssh-agent.sock"),
            reverse_proxy_addr: "127.0.0.1:0".parse()?,
            forward_proxy_addr: "127.0.0.1:0".parse()?,
            vault_db_path: tmp.path().join("vault.sqlite"),
            audit_log_path: tmp.path().join("audit.jsonl"),
            audit_head_path: tmp.path().join("audit.head"),
            keys_dir,
            backup_dir: None,
            user: "kgriset".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x11u8; 32]),
            t3_elevation_socket: None,
            betake_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            allow_non_root_keys_dir: true,
            allow_debugger_attach: true,
            allow_loopback_proxy_targets: true,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            betake_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: None,
            profile: None,
            allow_vault_browser_fill: false,
            auto_sync_interval_secs: None,
        },
        vault: None,
        bitwarden: None,
        backup: None,
        capabilities: vec![cap_exec, cap_pending],
    };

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

    // 3. `latch mcp` stdio JSON-RPC (`initialize`, `tools/list`, `latch_catalog`, and `-32042` on pending onboarding!)
    let mut mcp_child = Command::new(latch_bin)
        .args(["--agent-socket", &agent_sock, "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = mcp_child.stdin.take() {
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )?;
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )?;
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"latch_catalog","arguments":{{}}}}}}"#
        )?;
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"latch_request","arguments":{{"cap_id":"stripe.onboard","why":"need billing key"}}}}}}"#
        )?;
        stdin.flush()?;
    }
    let mcp_out = mcp_child.wait_with_output()?;
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<serde_json::Value> = String::from_utf8(mcp_out.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(mcp_lines.len(), 4);
    assert_eq!(mcp_lines[0]["result"]["serverInfo"]["name"], "latch");
    assert_eq!(
        mcp_lines[1]["result"]["tools"].as_array().map(Vec::len),
        Some(3)
    );
    assert!(
        mcp_lines[2]["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("demo.exec"))
    );
    // Verify exact MCP -32042 URLElicitationRequiredError!
    assert_eq!(mcp_lines[3]["error"]["code"], -32042);
    assert!(
        mcp_lines[3]["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("URLElicitationRequiredError"))
    );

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

    // 6. S1 + S11: `latch request` on Auto cap returns `lease_token` and prefers `T3CODE_THREAD_ID` over `T3_THREAD_ID`!
    let req_out = Command::new(latch_bin)
        .env("T3CODE_THREAD_ID", "t3code-thread-primary")
        .env("T3_THREAD_ID", "legacy-thread-fallback")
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
        Some("t3code-thread-primary")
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
        daemon: DaemonSection {
            agent_socket: tmp.path().join("agent.sock"),
            betake_socket: tmp.path().join("betake.sock"),
            admin_socket: tmp.path().join("admin.sock"),
            ssh_agent_socket: tmp.path().join("ssh-agent.sock"),
            reverse_proxy_addr: "127.0.0.1:0".parse()?,
            forward_proxy_addr: "127.0.0.1:0".parse()?,
            vault_db_path: tmp.path().join("vault.sqlite"),
            audit_log_path: tmp.path().join("audit.jsonl"),
            audit_head_path: tmp.path().join("audit.head"),
            keys_dir,
            backup_dir: None,
            user: "kgriset".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x22u8; 32]),
            t3_elevation_socket: None,
            betake_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            allow_non_root_keys_dir: true,
            allow_debugger_attach: true,
            allow_loopback_proxy_targets: true,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            betake_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: None,
            profile: None,
            allow_vault_browser_fill: false,
            auto_sync_interval_secs: None,
        },
        vault: None,
        bitwarden: None,
        backup: None,
        capabilities: Vec::new(),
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
    use std::io::{BufRead as _, BufReader};
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let reply = format!(
        "{}\n",
        serde_json::json!({ "v": 1, "id": "cli-1", "code": "ok", "message": label })
    );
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
betake_socket = "{state}/betake.sock"
admin_socket = "{state}/admin.sock"
ssh_agent_socket = "{state}/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{state}/vault.db"
audit_log_path = "{state}/audit.jsonl"
audit_head_path = "{state}/audit.head"
keys_dir = "{state}/keys"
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
betake_socket = "{state}/betake.sock"
admin_socket = "{admin}"
ssh_agent_socket = "{state}/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{state}/vault.db"
audit_log_path = "{state}/audit.jsonl"
audit_head_path = "{state}/audit.head"
keys_dir = "{state}/keys"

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
