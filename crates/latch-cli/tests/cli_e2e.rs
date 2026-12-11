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
        signer: SignerKind::None,
        placeholder: None,
        header_prefix: None,
        oci_key_id: None,
        aws_region: None,
        aws_service: None,
        aws_endpoint_override: None,
        github_app_id: None,
        github_installation_id: None,
        github_api_base: None,
        tailscale_api_base: None,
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
            age_se_identity_path: None,
            sealed_master_key_path: None,
        },
        bitwarden: None,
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

    // 6. `latch vault lock` -> `latch status` exits with fixed exit code 3 (locked)!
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
