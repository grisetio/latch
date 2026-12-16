//! End-to-end tests for the decoupled `latch run` facades, `latch inject`, and
//! `latch browser fill`, each against a real in-process `latchd` or a canned socket.

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use latch_bitwarden::{DecryptedField, DecryptedLogin, DecryptedUri, VaultItem};
use latch_crypto::store::VaultMasterKey;
use latch_daemon::ApproverConfig;
use latch_daemon::{
    CapabilityConfig, DaemonConfig, DaemonHandle, DaemonSection, LatchDaemon, VaultBackend,
    VaultConfig,
};
use latch_platform::MemoryUnsealer;
use latch_protocol::{
    ApprovalTier, KeyFile, LATCH_CAPABILITY_CONTEXT, b64, decode_ndjson_line, encode_ndjson_line,
    key_id, signed_message,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const UPSTREAM_SECRET: &str = "upstream-bearer-secret-31337";
const INJECT_PASSWORD: &str = "inject-db-password-8675309";
const LATCH_BIN: &str = env!("CARGO_BIN_EXE_latch");

fn daemon_config(dir: &Path) -> TestResult<DaemonConfig> {
    let keys_dir = dir.join("keys");
    std::fs::create_dir_all(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;
    Ok(DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: DaemonSection {
            agent_socket: dir.join("agent.sock"),
            browser_socket: None,
            admin_socket: dir.join("admin.sock"),
            ssh_agent_socket: None,
            reverse_proxy_addr: Some("127.0.0.1:0".parse()?),
            forward_proxy_addr: Some("127.0.0.1:0".parse()?),
            vault_db_path: dir.join("vault.sqlite"),
            audit_log_path: dir.join("audit.jsonl"),
            audit_head_path: dir.join("audit.head"),
            keys_dirs: vec![keys_dir],
            backup_dir: None,
            user: "alice".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x44u8; 32]),
            browser_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: true,
            blocked_env_prefixes: latch_daemon::config::default_blocked_env_prefixes(),
            default_adhoc_route_tier: ApprovalTier::SignedApproval,
            default_inject_file_tier: ApprovalTier::Auto,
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
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: Vec::new(),
        alias_providers: Vec::new(),
    })
}

fn login_item(id: &str, uri: &str, password: &str, auto: bool) -> VaultItem {
    let fields = if auto {
        vec![DecryptedField {
            name: "latch.approval_tier".to_owned(),
            value: "auto".to_owned(),
            field_type: 0,
        }]
    } else {
        Vec::new()
    };
    VaultItem {
        id: id.to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: id.to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("svc".to_owned()),
            password: Some(password.to_owned()),
            totp: None,
            uris: vec![DecryptedUri::domain_default(uri)],
            passkeys: Vec::new(),
        }),
        fields,
    }
}

/// Enrolls a software P-256 key and serves an approver relay that signs every request with
/// it, counting the prompts.
fn approving_relay(dir: &Path) -> TestResult<(ApproverConfig, Arc<AtomicUsize>)> {
    use std::io::{BufRead as _, BufReader, Write as _};
    let sk = SigningKey::random(&mut rand::rngs::OsRng);
    let spki = sk.verifying_key().to_public_key_der()?;
    let kid = key_id(spki.as_bytes());
    let key_file = KeyFile {
        version: 1,
        key_id: kid.clone(),
        alg: "es256".to_owned(),
        public_key: b64::encode(spki.as_bytes()),
        label: "run e2e approver".to_owned(),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    std::fs::write(
        dir.join("keys").join(format!("{kid}.json")),
        serde_json::to_vec(&key_file)?,
    )?;
    let socket = dir.join("approver.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket)?;
    let prompts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&prompts);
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
            let Some(payload) = b64::decode(&req.payload) else {
                continue;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload));
            let resp = serde_json::json!({
                "type": "response",
                "decision": "approve",
                "keyId": kid,
                "alg": "es256-der",
                "signature": b64::encode(sig.as_bytes()),
            });
            if let Ok(resp_line) = encode_ndjson_line(&resp) {
                let _ = stream.write_all(resp_line.as_bytes());
                let _ = stream.flush();
            }
            let mut result_line = String::new();
            let _ = reader.read_line(&mut result_line);
        }
    });
    Ok((
        ApproverConfig::RelaySocket {
            name: "test".to_owned(),
            socket,
        },
        prompts,
    ))
}

async fn start(cfg: DaemonConfig) -> TestResult<DaemonHandle> {
    Ok(LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?)
}

/// A loopback upstream that answers 200 only to the real bearer secret.
async fn spawn_upstream() -> TestResult<(u16, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let app = Router::new().route(
            "/v1/whoami",
            get(|headers: HeaderMap| async move {
                let expected = format!("Bearer {UPSTREAM_SECRET}");
                if headers
                    .get("authorization")
                    .is_some_and(|v| v.as_bytes() == expected.as_bytes())
                {
                    (StatusCode::OK, "upstream-ok")
                } else {
                    (StatusCode::UNAUTHORIZED, "bad-credential")
                }
            }),
        );
        let _ = axum::serve(listener, app).await;
    });
    Ok((port, server))
}

fn http_cap(port: u16) -> TestResult<CapabilityConfig> {
    Ok(toml::from_str(&format!(
        r#"
id = "svc.api"
verb = "http"
description = "loopback upstream"
approval_tier = "auto"
vault_item_id = "svc-item"
scheme = "http"
host = "127.0.0.1"
port = {port}
auth_scheme = "bearer"
service_prefix = "svc"
base_url_env = "SVC_API_URL"
env_var = "SVC_API_KEY"
placeholder_prefix = "key-"
"#
    ))?)
}

/// A child that records its environment and whether `latch catalog` works from inside the
/// run, then blocks until the test creates `$OUT/go`.
const CHILD_SCRIPT: &str = r#"
env > "$OUT/env"
"$LATCH_BIN" --agent-socket "$SOCK" catalog >/dev/null 2>&1
echo $? > "$OUT/catalog.rc"
touch "$OUT/ready"
i=0
while [ ! -f "$OUT/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
printf 'url=%s\n' "$SVC_API_URL"
printf 'proxy=%s\n' "$HTTPS_PROXY"
"#;

fn spawn_run(daemon: &DaemonHandle, out: &Path, extra: &[&str]) -> TestResult<Child> {
    let mut cmd = Command::new(LATCH_BIN);
    for var in [
        "LATCH_LEASE_TOKEN",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "AWS_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "CARGO_HTTP_CAINFO",
        "NODE_EXTRA_CA_CERTS",
        "DENO_CERT",
        "NODE_USE_ENV_PROXY",
    ] {
        cmd.env_remove(var);
    }
    Ok(cmd
        .env("OUT", out)
        .env("LATCH_BIN", LATCH_BIN)
        .env("SOCK", daemon.agent_socket_path())
        .env("NO_PROXY", "internal.example")
        .args([
            "--agent-socket",
            &daemon.agent_socket_path().display().to_string(),
            "--session-id",
            "s-run",
            "run",
        ])
        .args(extra)
        .args(["svc.api", "--", "/bin/sh", "-c", CHILD_SCRIPT])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?)
}

async fn wait_for_file(path: &Path) -> TestResult {
    for _ in 0..400 {
        if path.exists() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(format!("timed out waiting for {}", path.display()).into())
}

fn read_env(out: &Path) -> TestResult<BTreeMap<String, String>> {
    Ok(std::fs::read_to_string(out.join("env"))?
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect())
}

async fn finish(child: Child, out: &Path) -> TestResult<Output> {
    std::fs::write(out.join("go"), b"")?;
    Ok(tokio::task::spawn_blocking(move || child.wait_with_output()).await??)
}

fn mode(path: &Path) -> TestResult<u32> {
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_http_capability_base_url_mode_reaches_upstream_only_during_run() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (port, server) = spawn_upstream().await?;
    let mut cfg = daemon_config(tmp.path())?;
    cfg.capabilities.push(http_cap(port)?);
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&login_item(
        "svc-item",
        &format!("http://127.0.0.1:{port}"),
        UPSTREAM_SECRET,
        false,
    ))?;
    let out = tmp.path().join("base");
    std::fs::create_dir(&out)?;

    let child = spawn_run(&daemon, &out, &[])?;
    wait_for_file(&out.join("ready")).await?;
    let env = read_env(&out)?;
    let base = env.get("SVC_API_URL").ok_or("missing SVC_API_URL")?.clone();
    let key = env.get("SVC_API_KEY").ok_or("missing placeholder")?.clone();
    assert!(
        base.starts_with("http://127.0.0.1:") && base.contains("/_run/"),
        "{base}"
    );
    assert!(key.starts_with("key-") && key != UPSTREAM_SECRET, "{key}");
    assert!(env.get("NO_PROXY").is_some_and(|v| v.contains("127.0.0.1")));
    assert!(!env.contains_key("HTTPS_PROXY"));
    assert!(!env.values().any(|v| v.contains(UPSTREAM_SECRET)));
    // The run's process tree is tainted: agent calls other than status are refused.
    assert_eq!(std::fs::read_to_string(out.join("catalog.rc"))?.trim(), "4");

    let client = reqwest::Client::builder().no_proxy().build()?;
    let whoami = format!("{}/v1/whoami", base.trim_end_matches('/'));
    let response = client.get(&whoami).bearer_auth(&key).send().await?;
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await?, "upstream-ok");

    let output = finish(child, &out).await?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    let token_path = base
        .split("/_run/")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .ok_or("missing run token")?;
    assert!(!stdout.contains(token_path), "run token leaked: {stdout}");
    assert!(!stdout.contains(UPSTREAM_SECRET));

    // The grant ended with the run: the same base URL no longer reaches the upstream.
    let after = client.get(&whoami).bearer_auth(&key).send().await;
    assert!(after.is_err() || after.is_ok_and(|r| r.status() != 200));
    // A fresh catalog from outside the run works again.
    let catalog = Command::new(LATCH_BIN)
        .args([
            "--agent-socket",
            &daemon.agent_socket_path().display().to_string(),
            "catalog",
        ])
        .output()?;
    assert!(catalog.status.success(), "{catalog:?}");

    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_http_capability_proxy_mode_sets_proxy_and_combined_ca_bundle() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (port, server) = spawn_upstream().await?;
    let mut cfg = daemon_config(tmp.path())?;
    cfg.capabilities.push(http_cap(port)?);
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&login_item(
        "svc-item",
        &format!("http://127.0.0.1:{port}"),
        UPSTREAM_SECRET,
        false,
    ))?;
    let out = tmp.path().join("proxy");
    std::fs::create_dir(&out)?;

    let child = spawn_run(&daemon, &out, &["--proxy"])?;
    wait_for_file(&out.join("ready")).await?;
    let env = read_env(&out)?;
    let proxy = env.get("HTTPS_PROXY").ok_or("missing HTTPS_PROXY")?.clone();
    let proxy_url = url::Url::parse(&proxy)?;
    assert_eq!(proxy_url.scheme(), "http");
    assert_eq!(proxy_url.username(), "latch");
    assert_eq!(proxy_url.password().map(str::len), Some(64));
    for name in ["HTTP_PROXY", "https_proxy", "http_proxy"] {
        assert_eq!(env.get(name), Some(&proxy), "{name}");
    }
    assert_eq!(env.get("NODE_USE_ENV_PROXY").map(String::as_str), Some("1"));
    let no_proxy = env.get("NO_PROXY").ok_or("missing NO_PROXY")?;
    assert!(no_proxy.contains("internal.example") && no_proxy.contains("127.0.0.1"));
    assert_eq!(env.get("no_proxy"), Some(no_proxy));
    let placeholder = env.get("SVC_API_KEY").ok_or("missing placeholder")?;
    assert!(placeholder.starts_with("key-"), "{placeholder}");
    assert!(!env.contains_key("SVC_API_URL"));

    let bundle = PathBuf::from(env.get("SSL_CERT_FILE").ok_or("missing SSL_CERT_FILE")?);
    let extra = PathBuf::from(
        env.get("NODE_EXTRA_CA_CERTS")
            .ok_or("missing NODE_EXTRA_CA_CERTS")?,
    );
    for name in ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"] {
        assert_eq!(
            env.get(name).map(PathBuf::from),
            Some(bundle.clone()),
            "{name}"
        );
    }
    let ca_dir = bundle.parent().ok_or("bundle has no parent")?.to_path_buf();
    assert_eq!(extra.parent(), Some(ca_dir.as_path()));
    assert_eq!(mode(&ca_dir)?, 0o700);
    assert_eq!(mode(&bundle)?, 0o600);
    assert_eq!(mode(&extra)?, 0o600);
    let ca_pem = daemon.ca_cert_pem().trim();
    let bundle_text = std::fs::read_to_string(&bundle)?;
    assert!(bundle_text.contains(ca_pem));
    assert!(
        bundle_text.matches("BEGIN CERTIFICATE").count() > 1,
        "bundle should also carry the system roots"
    );
    assert_eq!(std::fs::read_to_string(&extra)?.trim(), ca_pem);
    assert_eq!(std::fs::read_to_string(out.join("catalog.rc"))?.trim(), "4");

    // A request through the run proxy reaches the upstream with the real credential.
    let via_proxy = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy.as_str())?)
        .build()?;
    let whoami = format!("http://127.0.0.1:{port}/v1/whoami");
    let response = via_proxy
        .get(&whoami)
        .bearer_auth(placeholder)
        .send()
        .await?;
    let status = response.status();
    assert_eq!(status, 200, "{}", response.text().await?);

    let output = finish(child, &out).await?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let after = via_proxy.get(&whoami).bearer_auth(placeholder).send().await;
    assert!(after.is_err() || after.is_ok_and(|r| r.status() != 200));
    let stdout = String::from_utf8(output.stdout)?;
    let token = proxy_url.password().ok_or("missing token")?;
    assert!(!stdout.contains(token), "proxy token leaked: {stdout}");
    assert!(!ca_dir.exists(), "per-run CA dir survived the run");

    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_env_file_resolves_refs_and_keeps_literals_unexpanded() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = daemon_config(tmp.path())?;
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&login_item(
        "db",
        "https://db.example.com",
        INJECT_PASSWORD,
        true,
    ))?;
    let env_file = tmp.path().join(".env.tpl");
    std::fs::write(
        &env_file,
        "# comment\nexport DB_PASSWORD=latch://db/password\nGREETING='$HOME stays literal'\n",
    )?;
    let dump = tmp.path().join("env.out");
    let output = Command::new(LATCH_BIN)
        .args([
            "--agent-socket",
            &daemon.agent_socket_path().display().to_string(),
            "--session-id",
            "s-envfile",
            "run",
            "--env-file",
            &env_file.display().to_string(),
            "--env",
            "EXTRA=plain",
            "--",
            "/bin/sh",
            "-c",
            "printf '%s|%s|%s' \"$DB_PASSWORD\" \"$GREETING\" \"$EXTRA\" > \"$1\"; printf 'pw=%s' \"$DB_PASSWORD\"",
            "sh",
            &dump.display().to_string(),
        ])
        .output()?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(&dump)?,
        format!("{INJECT_PASSWORD}|$HOME stays literal|plain")
    );
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!("pw={}", "*".repeat(INJECT_PASSWORD.len()))
    );
    daemon.shutdown().await;
    Ok(())
}

fn inject_cmd(daemon: &DaemonHandle, home: &Path) -> Command {
    let mut cmd = Command::new(LATCH_BIN);
    cmd.env("HOME", home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--agent-socket",
            &daemon.agent_socket_path().display().to_string(),
            "--session-id",
            "s-inject",
            "inject",
            "--wait=10",
        ]);
    cmd
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inject_writes_0600_atomically_and_refuses_foreign_edits_without_force() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = daemon_config(tmp.path())?;
    // A file render is a reveal: latchd always asks the approver, once per render.
    let (approver, prompts) = approving_relay(tmp.path())?;
    cfg.approvers = vec![approver];
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&login_item(
        "db",
        "https://db.example.com",
        INJECT_PASSWORD,
        true,
    ))?;
    let home = tmp.path().join("home");
    std::fs::create_dir(&home)?;
    let template = tmp.path().join("config.tpl");
    std::fs::write(
        &template,
        "user = \"svc\"\npassword = \"{{ latch://db/password }}\"\n",
    )?;
    let rendered = tmp.path().join("config.toml");
    let expected = format!("user = \"svc\"\npassword = \"{INJECT_PASSWORD}\"\n");
    let tpl_arg = template.display().to_string();
    let out_arg = rendered.display().to_string();

    // First render creates a 0600 file and prints no secret.
    let first = inject_cmd(&daemon, &home)
        .args(["-i", &tpl_arg, "-o", &out_arg])
        .output()?;
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    assert!(!String::from_utf8_lossy(&first.stdout).contains(INJECT_PASSWORD));
    assert!(!String::from_utf8_lossy(&first.stderr).contains(INJECT_PASSWORD));
    assert_eq!(std::fs::read_to_string(&rendered)?, expected);
    assert_eq!(mode(&rendered)?, 0o600);
    let state_file = home.join(".local/share/latch/injected.json");
    assert!(state_file.exists(), "inject state not recorded");
    assert_eq!(mode(&state_file)?, 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(tmp.path())?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("latch-tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temp file left behind");

    // Re-rendering a file latch wrote and nobody changed is allowed.
    let again = inject_cmd(&daemon, &home)
        .args(["-i", &tpl_arg, "-o", &out_arg])
        .output()?;
    assert_eq!(again.status.code(), Some(0), "{again:?}");

    // A foreign edit is refused without --force and left untouched.
    std::fs::write(&rendered, "edited by hand\n")?;
    let refused = inject_cmd(&daemon, &home)
        .args(["-i", &tpl_arg, "-o", &out_arg])
        .output()?;
    assert_ne!(refused.status.code(), Some(0), "{refused:?}");
    assert!(String::from_utf8(refused.stderr)?.contains("--force"));
    assert_eq!(std::fs::read_to_string(&rendered)?, "edited by hand\n");

    let forced = inject_cmd(&daemon, &home)
        .args(["-i", &tpl_arg, "-o", &out_arg, "--force"])
        .output()?;
    assert_eq!(forced.status.code(), Some(0), "{forced:?}");
    assert_eq!(std::fs::read_to_string(&rendered)?, expected);
    assert_eq!(mode(&rendered)?, 0o600);

    // A pre-existing file latch never wrote is refused too, and a symlink is never followed.
    let foreign = tmp.path().join("foreign.toml");
    std::fs::write(&foreign, "keep me\n")?;
    let foreign_out = inject_cmd(&daemon, &home)
        .args(["-i", &tpl_arg, "-o", &foreign.display().to_string()])
        .output()?;
    assert_ne!(foreign_out.status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&foreign)?, "keep me\n");
    let link = tmp.path().join("link.toml");
    std::os::unix::fs::symlink(&foreign, &link)?;
    let link_out = inject_cmd(&daemon, &home)
        .args(["-i", &tpl_arg, "-o", &link.display().to_string(), "--force"])
        .output()?;
    assert_ne!(link_out.status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&foreign)?, "keep me\n");

    // Without -o (and with -o -), rendering goes to stdout and never loads, creates, or modifies
    // `injected.json`.
    let stdout_home = tmp.path().join("stdout-home");
    std::fs::create_dir(&stdout_home)?;
    let stdout_state_path = stdout_home.join(".local/share/latch/injected.json");
    let run_stdout_inject = |extra_args: &[&str]| -> TestResult<std::process::Output> {
        let mut child = inject_cmd(&daemon, &stdout_home)
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            use std::io::Write as _;
            let mut stdin = child.stdin.take().ok_or("stdin")?;
            stdin.write_all(b"pw={{ latch://db/password }}\n")?;
        }
        Ok(child.wait_with_output()?)
    };

    let clean_out = run_stdout_inject(&[])?;
    assert_eq!(clean_out.status.code(), Some(0), "{clean_out:?}");
    assert_eq!(
        String::from_utf8(clean_out.stdout)?,
        format!("pw={INJECT_PASSWORD}\n")
    );
    assert!(
        !stdout_state_path.exists(),
        "stdout render must not create injected.json"
    );

    // Pre-seed a malformed `injected.json` in the state dir and verify BOTH omitted `-o` and
    // `-o -` succeed without reading or altering its exact bytes.
    let malformed_bytes: &[u8] = b"{malformed-injected-json\x00\n";
    let stdout_state_dir = stdout_state_path.parent().ok_or("missing state dir")?;
    std::fs::create_dir_all(stdout_state_dir)?;
    std::fs::write(&stdout_state_path, malformed_bytes)?;
    for extra_args in [&[][..], &["-o", "-"][..]] {
        let out = run_stdout_inject(extra_args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout inject ({extra_args:?}) failed: {out:?}"
        );
        assert_eq!(
            String::from_utf8(out.stdout)?,
            format!("pw={INJECT_PASSWORD}\n")
        );
        assert_eq!(
            std::fs::read(&stdout_state_path)?,
            malformed_bytes,
            "stdout inject ({extra_args:?}) must leave pre-existing injected.json untouched"
        );
    }
    // Six renders reached latchd (three file renders + three stdout renders); the three refused
    // writes never asked the approver.
    assert_eq!(prompts.load(Ordering::SeqCst), 6);

    daemon.shutdown().await;
    Ok(())
}

/// Serves each canned reply in turn and records every request line on a fake `agent.sock`.
fn spawn_scripted_agent_socket(
    path: &Path,
    replies: Vec<serde_json::Value>,
) -> TestResult<std::thread::JoinHandle<Vec<serde_json::Value>>> {
    use std::io::{BufRead as _, BufReader, Write as _};
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    Ok(std::thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut line = String::new();
            let Ok(reader) = stream.try_clone() else {
                break;
            };
            if BufReader::new(reader).read_line(&mut line).is_err() {
                break;
            }
            if let Ok(request) = serde_json::from_str::<serde_json::Value>(&line) {
                seen.push(request);
            }
            let _ = writeln!(stream, "{reply}");
        }
        seen
    }))
}

#[test]
fn browser_fill_dispatches_value_free_request_and_maps_exit_codes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let socket = tmp.path().join("agent.sock");
    let status = |state: &str, reason: Option<&str>| {
        let mut payload = serde_json::json!({
            "kind": "browser_fill_status", "request_id": "bf-1", "state": state,
        });
        if let Some(reason) = reason {
            payload["reason"] = serde_json::json!(reason);
        }
        serde_json::json!({ "v": 1, "id": "cli-1", "code": "ok", "payload": payload })
    };
    let cases: Vec<(serde_json::Value, i32, &str)> = vec![
        (status("signed_in", None), 0, "state=signed_in"),
        (status("needs_2fa", None), 0, "state=needs_2fa"),
        (status("refused", Some("locked")), 3, "reason=locked"),
        (status("refused", Some("denied")), 4, "reason=denied"),
        (status("refused", Some("no_tab")), 1, "reason=no_tab"),
        (
            serde_json::json!({ "v": 1, "id": "cli-1", "code": "denied", "message": "nope" }),
            4,
            "",
        ),
    ];
    let server = spawn_scripted_agent_socket(
        &socket,
        cases.iter().map(|(reply, _, _)| reply.clone()).collect(),
    )?;
    for (index, (_, code, needle)) in cases.iter().enumerate() {
        let mut cmd = Command::new(LATCH_BIN);
        cmd.arg("--agent-socket")
            .arg(&socket)
            .args(["--session-id", "s-fill", "browser", "fill"])
            .args([
                "--origin",
                "https://app.example.com",
                "--purpose",
                "pull invoices",
            ]);
        if index == 0 {
            cmd.args(["--item", "billing-login", "--wait=5"]);
        } else {
            cmd.args(["--match", "billing"]);
        }
        let out = cmd.output()?;
        assert_eq!(out.status.code(), Some(*code), "case {index}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(needle),
            "case {index}: {out:?}"
        );
    }
    let seen = server.join().map_err(|_| "agent mock panicked")?;
    assert_eq!(seen.len(), cases.len());
    assert_eq!(seen[0]["op"], "browser_fill");
    assert_eq!(seen[0]["session_id"], "s-fill");
    assert_eq!(seen[0]["origin"], "https://app.example.com");
    assert_eq!(seen[0]["item"], "billing-login");
    assert_eq!(seen[0]["purpose"], "pull invoices");
    assert_eq!(seen[0]["wait_timeout_secs"], 5);
    assert_eq!(seen[1]["match_query"], "billing");
    assert!(seen[1].get("item").is_none());
    Ok(())
}

const RUN_CAPTURE_SECRET: &str = "captured-run-secret-24680";
const RUN_ITEM_SECRET: &str = "item-run-secret-13579";
const RUN_EXEC_SECRET: &str = "exec-cap-secret-97531";

/// A child that records whether `latch catalog` works from inside the run, then saves the
/// secret it received (`$1` names the variable, or `stdin`) and echoes it for masking.
const RELEASED_CHILD: &str = r#"
"$LATCH_BIN" --agent-socket "$SOCK" catalog >/dev/null 2>&1
echo $? > "$OUT/catalog.rc"
if [ "$1" = stdin ]; then cat > "$OUT/secret"; else printenv "$1" | tr -d '\n' > "$OUT/secret"; fi
printf 'secret=%s\n' "$(cat "$OUT/secret")"
"#;

/// `--capture`, `--item`, and `<CAP> --stdin` all run through `run_open` → `run_begin` →
/// `run_close` on one held connection: the child's process tree is tainted while it runs,
/// and the taint is gone once `latch run` returns, including when the command cannot spawn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_capture_item_and_cap_stdin_share_the_run_lifecycle() -> TestResult {
    use latch_protocol::{BrowserRequest, CaptureSecretRequest, CaptureSecretResponse};
    use std::io::{BufRead as _, Write as _};

    let tmp = tempfile::tempdir()?;
    let mut cfg = daemon_config(tmp.path())?;
    let browser_sock = tmp.path().join("browser.sock");
    cfg.daemon.browser_socket = Some(browser_sock.clone());
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    cfg.daemon.capture_exec_approval_tier = ApprovalTier::Auto;
    cfg.capabilities.push(toml::from_str(
        r#"
id = "svc.exec"
verb = "exec"
description = "exec secret on stdin"
approval_tier = "auto"
vault_item_id = "exec-item"
env_var = "SVC_TOKEN"
"#,
    )?);
    let daemon = start(cfg).await?;
    let state = daemon.state();
    state.store_vault_item(&login_item(
        "exec-item",
        "https://exec.example.com",
        RUN_EXEC_SECRET,
        false,
    ))?;
    state.store_vault_item(&login_item(
        "dyn-item",
        "https://item.example.com",
        RUN_ITEM_SECRET,
        true,
    ))?;

    // browser host hands latchd a blind capture owned by the run's session.
    let mut stream = std::os::unix::net::UnixStream::connect(&browser_sock)?;
    stream.write_all(
        encode_ndjson_line(&BrowserRequest::CaptureSecret(CaptureSecretRequest {
            v: 1,
            id: "capture".to_owned(),
            origin: "https://capture.example.com".to_owned(),
            frame_origin: "https://capture.example.com".to_owned(),
            session_id: "s-run".to_owned(),
            tab_id: "tab-1".to_owned(),
            label: Some("api token".to_owned()),
            value: RUN_CAPTURE_SECRET.to_owned(),
        }))?
        .as_bytes(),
    )?;
    let mut line = String::new();
    std::io::BufReader::new(stream).read_line(&mut line)?;
    let CaptureSecretResponse::Ok(captured) = decode_ndjson_line(&line)? else {
        return Err(format!("capture failed: {line}").into());
    };

    let uid = latch_platform::current_uid();
    let sock = daemon.agent_socket_path().display().to_string();
    let run = |out: &Path, source: &[&str], cmd: &[&str]| -> TestResult<Output> {
        std::fs::create_dir_all(out)?;
        Ok(Command::new(LATCH_BIN)
            .env_remove("LATCH_LEASE_TOKEN")
            .env("OUT", out)
            .env("LATCH_BIN", LATCH_BIN)
            .env("SOCK", &sock)
            .args(["--agent-socket", &sock, "--session-id", "s-run", "run"])
            .args(source)
            .arg("--")
            .args(cmd)
            .output()?)
    };
    let child = |delivery: &'static str| ["/bin/sh", "-c", RELEASED_CHILD, "sh", delivery];

    for (name, source, delivery, secret) in [
        (
            "capture",
            vec![
                "--capture",
                captured.capture_id.as_str(),
                "--env",
                "CAP_SECRET",
            ],
            "CAP_SECRET",
            RUN_CAPTURE_SECRET,
        ),
        (
            "item",
            vec!["--item", "dyn-item", "--env", "ITEM_SECRET"],
            "ITEM_SECRET",
            RUN_ITEM_SECRET,
        ),
        (
            "item-stdin",
            vec!["--item", "dyn-item", "--stdin"],
            "stdin",
            RUN_ITEM_SECRET,
        ),
        (
            "cap-stdin",
            vec!["svc.exec", "--stdin"],
            "stdin",
            RUN_EXEC_SECRET,
        ),
    ] {
        let out = tmp.path().join(name);
        let output = run(&out, &source, &child(delivery))?;
        assert_eq!(output.status.code(), Some(0), "{name}: {output:?}");
        // The child got the secret, its echo was masked, and nothing else leaked.
        assert_eq!(
            std::fs::read_to_string(out.join("secret"))?,
            secret,
            "{name}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            stdout,
            format!("secret={}\n", "*".repeat(secret.len())),
            "{name}"
        );
        assert!(output.stderr.is_empty(), "{name}: {output:?}");
        // `run_begin` tainted the child's process tree: agent calls are refused inside it.
        assert_eq!(
            std::fs::read_to_string(out.join("catalog.rc"))?.trim(),
            "4",
            "{name}"
        );
        // `run_close` released the taint before `latch run` returned.
        assert!(
            !state.taint_table.has_active_for_uid(uid),
            "{name} left taint"
        );
    }

    // The capture was dropped over the same connection after `run_close`; a tainted
    // caller could not have dropped it.
    let list = Command::new(LATCH_BIN)
        .args([
            "--agent-socket",
            &sock,
            "--session-id",
            "s-run",
            "capture",
            "list",
        ])
        .output()?;
    assert_eq!(
        String::from_utf8_lossy(&list.stdout),
        "no active captures\n",
        "{list:?}"
    );

    // A command that cannot spawn still closes its run and leaves no taint behind.
    let missing = tmp.path().join("no-such-binary");
    let missing = missing.display().to_string();
    let out = tmp.path().join("spawn-failure");
    let failed = run(
        &out,
        &["--item", "dyn-item", "--env", "ITEM_SECRET"],
        &[missing.as_str()],
    )?;
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(
        String::from_utf8(failed.stderr)?.contains("latch: command execution failed:"),
        "spawn failure not reported"
    );
    assert!(!state.taint_table.has_active_for_uid(uid));
    let catalog = Command::new(LATCH_BIN)
        .args(["--agent-socket", &sock, "catalog"])
        .output()?;
    assert!(catalog.status.success(), "{catalog:?}");

    daemon.shutdown().await;
    Ok(())
}

/// Serves one held `agent.sock` connection: answers each request line with the next canned
/// reply and records the op of every request.
fn spawn_held_agent_socket(
    path: &Path,
    replies: Vec<serde_json::Value>,
) -> TestResult<std::thread::JoinHandle<Vec<String>>> {
    use std::io::{BufRead as _, BufReader, Write as _};
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    Ok(std::thread::spawn(move || {
        let mut ops = Vec::new();
        let Ok((mut stream, _)) = listener.accept() else {
            return ops;
        };
        let Ok(reader) = stream.try_clone() else {
            return ops;
        };
        let mut replies = replies.into_iter();
        for line in BufReader::new(reader).lines() {
            let Ok(line) = line else { break };
            let request: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
            ops.push(request["op"].as_str().unwrap_or("?").to_owned());
            let Some(reply) = replies.next() else { break };
            if writeln!(stream, "{reply}").is_err() {
                break;
            }
        }
        ops
    }))
}

/// `run_close` follows every failure after `run_open`: a delivery the daemon did not honor
/// (wrong mode, or no secret at all from a daemon that predates released sources), a refused
/// `run_begin`, and a command that cannot spawn. A capture is dropped only
/// after `run_close` succeeds.
#[test]
fn run_close_is_sent_after_every_failure_once_a_run_is_open() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok = |payload: serde_json::Value| serde_json::json!({ "v": 1, "id": "r", "code": "ok", "payload": payload });
    let opened = |stdin_secret: Option<&str>| {
        let mut exec_env = serde_json::json!({ "env": {}, "scrub_values": ["s3cret"] });
        match stdin_secret {
            Some(secret) => exec_env["stdin_secret"] = serde_json::json!(secret),
            None => exec_env["env"] = serde_json::json!({ "TOKEN": "s3cret" }),
        }
        ok(serde_json::json!({
            "kind": "run_opened", "run_id": "run-1", "mode": "auto", "exec_env": exec_env,
        }))
    };
    let active =
        ok(serde_json::json!({ "kind": "run_active", "run_id": "run-1", "tainted_pid": 1 }));
    let closed = ok(serde_json::json!({ "kind": "run_closed", "run_id": "run-1" }));
    let dropped = ok(serde_json::json!({
        "kind": "capture_dropped", "capture_id": "cap-1", "dropped": true,
    }));
    let refused = serde_json::json!({
        "v": 1, "id": "r", "code": "forbidden", "message": "cannot verify run owner",
    });
    let missing = tmp.path().join("no-such-binary").display().to_string();

    // (case, `latch run` source flags, program, daemon replies, exit code, ops latchd saw)
    type Case<'a> = (
        &'a str,
        Vec<&'a str>,
        &'a str,
        Vec<serde_json::Value>,
        i32,
        Vec<&'a str>,
    );
    let cases: Vec<Case<'_>> = vec![
        (
            "spawn failure",
            vec!["--item", "it-1", "--env", "TOKEN"],
            missing.as_str(),
            vec![opened(None), active.clone(), closed.clone()],
            1,
            vec!["run_open", "run_begin", "run_close"],
        ),
        (
            "stdin requested, env released",
            vec!["--item", "it-1", "--stdin"],
            "true",
            vec![opened(None), closed.clone()],
            1,
            vec!["run_open", "run_close"],
        ),
        (
            "env requested, stdin released",
            vec!["--capture", "cap-1", "--env", "TOKEN"],
            "true",
            vec![opened(Some("s3cret")), closed.clone()],
            1,
            vec!["run_open", "run_close"],
        ),
        (
            "env requested, nothing released",
            vec!["--item", "it-1", "--env", "TOKEN"],
            "true",
            vec![
                ok(serde_json::json!({ "kind": "run_opened", "run_id": "run-1", "mode": "auto" })),
                closed.clone(),
            ],
            1,
            vec!["run_open", "run_close"],
        ),
        (
            "run_begin refused",
            vec!["svc.exec", "--stdin"],
            "true",
            vec![opened(Some("s3cret")), refused, closed.clone()],
            4,
            vec!["run_open", "run_begin", "run_close"],
        ),
        (
            "capture dropped after close",
            vec!["--capture", "cap-1", "--env", "TOKEN"],
            "true",
            vec![opened(None), active, closed, dropped],
            0,
            vec!["run_open", "run_begin", "run_close", "capture_drop"],
        ),
    ];
    for (index, (name, source, program, replies, code, ops)) in cases.into_iter().enumerate() {
        let socket = tmp.path().join(format!("agent-{index}.sock"));
        let server = spawn_held_agent_socket(&socket, replies)?;
        let out = Command::new(LATCH_BIN)
            .env_remove("LATCH_LEASE_TOKEN")
            .arg("--agent-socket")
            .arg(&socket)
            .args(["--session-id", "s-run", "run"])
            .args(source)
            .args(["--", program])
            .output()?;
        assert_eq!(out.status.code(), Some(code), "{name}: {out:?}");
        let seen = server.join().map_err(|_| "agent mock panicked")?;
        assert_eq!(seen, ops, "{name}");
    }
    Ok(())
}
