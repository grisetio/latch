use super::*;
use latch_daemon::ApproverConfig;
use latch_protocol::{HttpRunMode, InjectTarget, WebauthnBinding};
use p256::ecdsa::{Signature, signature::Verifier as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::time::Duration;

#[path = "vault_regressions.rs"]
mod vault_regressions;

fn relay(path: &Path) -> ApproverConfig {
    ApproverConfig::RelaySocket {
        name: "test".into(),
        socket: path.to_owned(),
    }
}

fn config(path: &Path) -> DaemonConfig {
    let mut daemon = base_daemon_section(path, &path.join("keys"), None);
    daemon.allow_vault_browser_fill = true;
    daemon.ssh_agent_socket = None;
    DaemonConfig {
        config_version: 2,
        daemon,
        approvers: vec![],
        vaults: vec![],
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![],
        alias_providers: vec![],
    }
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

type Wire = BufReader<UnixStream>;
pub(super) async fn send(stream: &mut Wire, request: Value) -> TestResult {
    stream
        .get_mut()
        .write_all(encode_ndjson_line(&request)?.as_bytes())
        .await?;
    Ok(())
}
pub(super) async fn read(stream: &mut Wire) -> TestResult<Value> {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_line(&mut line)).await??;
    Ok(decode_ndjson_line(&line)?)
}
pub(super) async fn exchange(stream: &mut Wire, request: Value) -> TestResult<Value> {
    send(stream, request).await?;
    read(stream).await
}

#[tokio::test]
async fn manual_unlock_reuses_the_configured_unsealer_for_an_age_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let sealed = tmp.path().join("master-key.age");
    std::fs::write(&sealed, "-----BEGIN AGE ENCRYPTED FILE-----\n")?;
    cfg.daemon.age_se_identity_path = Some(tmp.path().join("se-identity.txt"));
    cfg.daemon.sealed_master_key_path = Some(sealed);
    // The in-memory unsealer stands in for the hardware used at startup.
    let daemon = start(cfg).await?;
    let admin = daemon.admin_socket_path();
    assert!(!daemon.state().is_locked());
    for passphrase in ["", "unused"] {
        assert!(rpc_admin(admin, AdminRequest::Lock).await?.ok);
        assert!(daemon.state().is_locked());
        let reply = rpc_admin(
            admin,
            AdminRequest::Unlock {
                material: latch_protocol::UnlockMaterial {
                    passphrase: passphrase.into(),
                },
            },
        )
        .await?;
        assert!(reply.ok, "{:?}", reply.message);
        assert!(!daemon.state().is_locked());
    }
    daemon.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_stops_latchd_and_removes_its_sockets() -> TestResult {
    use std::process::Stdio;
    use tokio::process::Command;

    let tmp = tempfile::tempdir()?;
    let cfg = config(tmp.path());
    let path = tmp.path().join("latch.toml");
    std::fs::write(&path, toml::to_string_pretty(&cfg)?)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_latchd"))
        .arg("--config")
        .arg(path)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(child.stderr.take().ok_or("missing stderr")?).lines();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(line) = stderr.next_line().await? {
            if line.starts_with("latchd: listening") {
                return Ok::<(), std::io::Error>(());
            }
        }
        Err(std::io::Error::other("latchd exited before listening"))
    })
    .await??;
    let sockets = [&cfg.daemon.agent_socket, &cfg.daemon.admin_socket];
    assert!(sockets.iter().all(|path| path.exists()));
    let pid = child.id().ok_or("latchd exited early")?;
    let sent = Command::new("sh")
        .args(["-c", r#"kill -TERM "$1""#, "sh"])
        .arg(pid.to_string())
        .status()
        .await?;
    assert!(sent.success());
    let exit = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(exit.success(), "{exit}");
    assert!(sockets.iter().all(|path| !path.exists()));
    Ok(())
}

#[tokio::test]
async fn v2_toml_binds_only_core_listeners_and_rejects_unknown_settings() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let raw = format!(
        r#"
config_version=2
[daemon]
agent_socket="{0}/agent"
admin_socket="{0}/admin"
browser_socket="{0}/browser"
browser_allowed_uids=[19]
keys_dirs=["{0}/key"]
audit_log_path="{0}/audit"
audit_head_path="{0}/head"
vault_db_path="{0}/vault"
[[approvers]]
kind="relay_socket"
name="relay"
socket="{0}/relay"
[backup]
recipient="age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqq"
[[capabilities]]
id="api"
verb="http"
auth_scheme="oci.rsa_sha256"
approval_tier="signed_approval"
"#,
        tmp.path().display()
    );
    let mut cfg = DaemonConfig::load_from_str(&raw)?;
    assert_eq!(cfg.config_version, 2);
    assert_eq!(cfg.daemon.browser_allowed_uids, [19]);
    assert_eq!(cfg.daemon.keys_dirs, [tmp.path().join("key")]);
    assert_eq!(
        cfg.daemon.browser_socket.take(),
        Some(tmp.path().join("browser"))
    );
    assert!(
        matches!(&cfg.approvers[..],[ApproverConfig::RelaySocket{name,socket}] if name=="relay" && *socket==tmp.path().join("relay"))
    );
    assert_eq!(cfg.capabilities[0].verb, CapVerb::Http);
    assert_eq!(cfg.capabilities[0].auth_scheme, AuthScheme::OciRsaSha256);

    let dir = tmp.path().display();
    let invalid = [
        raw.replace("config_version=2", "config_version=1"),
        raw.replace("browser_socket=", "unknown_socket="),
        raw.replace("browser_allowed_uids=", "unknown_allowed_uids="),
        raw.replace(
            &format!(r#"keys_dirs=["{dir}/key"]"#),
            &format!(r#"keys_dir="{dir}/key""#),
        ),
        raw.replace(
            "[[approvers]]",
            &format!("unknown_relay_socket=\"{dir}/relay\"\n[[approvers]]"),
        ),
        raw.replace(
            "[[capabilities]]",
            &format!("unknown_profile_dir=\"{dir}/profile\"\n[[capabilities]]"),
        ),
        raw.replace(r#"verb="http""#, r#"verb="sign_oci""#),
        raw.replace(r#"verb="http""#, r#"verb="http_proxy""#),
        raw.replace(r#"auth_scheme="oci.rsa_sha256""#, r#"signer="oci""#),
        raw.replace(
            r#"auth_scheme="oci.rsa_sha256""#,
            r#"auth_scheme="oci.rsa_sha256"
signer="oci""#,
        ),
    ];
    for variant in invalid {
        assert_ne!(variant, raw);
        assert!(
            DaemonConfig::load_from_str(&variant).is_err(),
            "invalid config accepted:\n{variant}"
        );
    }

    let daemon = start(cfg).await?;
    assert!(daemon.browser_socket_path().is_none() && daemon.ssh_agent_socket_path().is_none());
    assert!(daemon.reverse_proxy_addr().is_none() && daemon.forward_proxy_addr().is_none());
    assert_eq!(
        rpc_agent(daemon.agent_socket_path(), AgentRequest::Status)
            .await?
            .code,
        DecisionCode::Ok
    );
    daemon.shutdown().await;
    Ok(())
}

#[test]
fn enrollment_is_strict_across_directories() -> TestResult {
    use latch_daemon::elevation::load_verified_enrolled_keys;
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    assert!(load_verified_enrolled_keys(&cfg).is_err());
    let keys = tmp.path().join("keys");
    let other = tmp.path().join("other");
    let (_, id) = setup_enrolled_key(&keys)?;
    let (other_key, _) = setup_enrolled_key(&other)?;
    cfg.daemon
        .keys_dirs
        .extend([other.clone(), tmp.path().join("missing")]);
    let name = format!("{id}.json");
    std::fs::copy(keys.join(&name), other.join(&name))?;
    assert_eq!(load_verified_enrolled_keys(&cfg)?.len(), 2);
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o777))?;
    assert!(load_verified_enrolled_keys(&cfg).is_err());
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755))?;
    let mut conflict: KeyFile = serde_json::from_slice(&std::fs::read(keys.join(&name))?)?;
    conflict.public_key = b64::encode(other_key.verifying_key().to_public_key_der()?.as_bytes());
    std::fs::write(other.join(&name), serde_json::to_vec(&conflict)?)?;
    assert!(load_verified_enrolled_keys(&cfg).is_err());
    Ok(())
}

#[tokio::test]
async fn assertion_verifies_and_approver_rp_is_reserved() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys)?;
    let socket = tmp.path().join("approval");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid.clone(), cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers = vec![relay(&socket)];
    cfg.daemon.keys_dirs.insert(0, tmp.path().join("missing"));
    let daemon = start(cfg).await?;
    let origin = "https://login.example.com";
    let mut item = fill_test_item(
        "test",
        origin,
        None,
        None,
        None,
        Some("example.com"),
        &[],
        true,
    );
    let pk = SigningKey::random(&mut OsRng);
    let private = b64::encode(pk.to_pkcs8_der()?.as_bytes());
    item.login.as_mut().ok_or("login")?.passkeys[0]
        .private_key_pkcs8
        .clone_from(&private);
    daemon.state().store_vault_item(&item)?;
    let mut wire =
        BufReader::new(UnixStream::connect(daemon.browser_socket_path().ok_or("browser")?).await?);
    let mut req = browser_passkey(&browser_fill(origin, "test", &[]), "example.com");
    req.wait_timeout_secs = Some(3);
    req.user_verification = "required".into();
    let unrestricted = serde_json::to_value(BrowserRequest::SignPasskey(req.clone()))?;
    item.login.as_mut().ok_or("login")?.passkeys[0].sign_count = 1;
    daemon.state().store_vault_item(&item)?;
    assert_eq!(
        exchange(&mut wire, unrestricted.clone()).await?["code"],
        "forbidden"
    );
    let passkeys = &mut item.login.as_mut().ok_or("login")?.passkeys;
    passkeys[0].sign_count = 0;
    req.allow_credential_ids_b64url
        .push(passkeys[0].credential_id.clone());
    let mut second = passkeys[0].clone();
    second.credential_id = b64::encode(b"second");
    passkeys.push(second);
    daemon.state().store_vault_item(&item)?;
    assert_eq!(
        exchange(&mut wire, unrestricted).await?["code"],
        "forbidden"
    );
    assert!(cards.lock().await.is_empty());
    let frame = serde_json::to_value(BrowserRequest::SignPasskey(req.clone()))?;
    let response = exchange(&mut wire, frame.clone()).await?;
    assert!(!response.to_string().contains(&private));
    assert!(!response.to_string().contains("pkcs8"));
    let SignPasskeyResponse::Ok(ok) = serde_json::from_value(response)? else {
        return Err("assertion failed".into());
    };
    let client = b64::decode(&ok.client_data_json_b64url).ok_or("client data")?;
    let mut signed = b64::decode(&ok.authenticator_data_b64url).ok_or("auth data")?;
    assert_eq!(signed[32], 0x1d);
    assert_eq!(signed.get(33..), Some([0_u8; 4].as_slice()));
    assert_eq!(
        serde_json::from_slice::<Value>(&client)?["challenge"],
        req.challenge_b64url
    );
    signed.extend_from_slice(&Sha256::digest(client));
    pk.verifying_key().verify(
        &signed,
        &Signature::from_der(&b64::decode(&ok.signature_der_b64url).ok_or("signature")?)?,
    )?;
    assert!(daemon.state().active_leases().is_empty());
    assert_eq!(exchange(&mut wire, frame.clone()).await?["ok"], true);
    assert_eq!(cards.lock().await.len(), 2);
    let key_file = keys.join(format!("{kid}.json"));
    let mut key: KeyFile = serde_json::from_slice(&std::fs::read(&key_file)?)?;
    key.alg = "webauthn-es256".into();
    key.webauthn = Some(WebauthnBinding {
        rp_id: "example.com".into(),
        origin: origin.into(),
        credential_id: b64::encode(b"device"),
    });
    std::fs::write(&key_file, serde_json::to_vec(&key)?)?;
    assert_eq!(exchange(&mut wire, frame).await?["code"], "forbidden");
    assert_eq!(cards.lock().await.len(), 2);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn child_probe() -> TestResult {
    let Some(dir) = std::env::var_os("LATCH_TEST_PROBE_DIR") else {
        return Ok(());
    };
    let path = Path::new(&dir);
    assert_eq!(
        rpc_agent(&path.join("agent.sock"), AgentRequest::Catalog)
            .await?
            .code,
        DecisionCode::Forbidden
    );
    assert_eq!(
        rpc_agent(&path.join("agent.sock"), AgentRequest::Status)
            .await?
            .code,
        DecisionCode::Ok
    );
    let resp: FillFailureResponse = rpc_browser(
        &path.join("browser.sock"),
        &BrowserRequest::ListForOrigin(browser_list("https://example.com", &[])),
    )
    .await?;
    assert_eq!(resp.code, FillFailureCode::Forbidden);
    assert_eq!(
        rpc_admin(&path.join("admin.sock"), AdminRequest::Lock)
            .await?
            .code,
        DecisionCode::Forbidden
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_taints_descendants_and_eof_revokes_proxy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let mut cap = service_proxy_cap("api", "service", "api.example.com");
    cap.auth_scheme = AuthScheme::Bearer;
    cap.service_prefix = Some("svc".into());
    cap.base_url_env = Some("API_URL".into());
    cap.env_var = Some("API_KEY".into());
    cap.placeholder_prefix = Some("key-".into());
    cap.upstream_base_path = "/v1".into();
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "service",
        "https://api.example.com",
        None,
        Some("fake-service-password"),
        None,
        None,
        &[],
        false,
    ))?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let open = json!({"v":1,"id":"o","op":"run_open","session_id":"s","cap_ids":["api"]});
    let res = exchange(&mut wire, open.clone()).await?;
    let p = &res["payload"];
    let run = p["run_id"].as_str().ok_or("missing run")?;
    let url = url::Url::parse(p["env"]["API_URL"].as_str().ok_or("missing URL")?)?;
    let marker = p["env"]["API_KEY"].as_str().ok_or("missing placeholder")?;
    assert!(marker.starts_with("key-") && marker.len() == 36);
    assert!(!res.to_string().contains("fake-service-password"));
    let registry = &daemon.state().run_registry;
    let (reverse, key, _) = registry.lookup_reverse(url.path()).ok_or("reverse route")?;
    assert_eq!(reverse.reverse_routes[key].upstream_base_path, "/v1");
    let begin = json!({"v":1,"id":"b","session_id":"s","op":"run_begin","run_id":run,"pid":1});
    let mut other = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    assert_eq!(
        exchange(&mut other, begin.clone()).await?["code"],
        "forbidden"
    );
    assert_eq!(
        exchange(&mut wire, begin).await?["payload"]["tainted_pid"],
        std::process::id()
    );
    let close = json!({"v":1,"id":"c","op":"run_close","session_id":"s","run_id":run});
    assert_eq!(exchange(&mut other, close).await?["code"], "forbidden");
    let probe = tokio::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "standard::child_probe"])
        .env("LATCH_TEST_PROBE_DIR", tmp.path())
        .output()
        .await?;
    assert!(
        probe.status.success() && String::from_utf8_lossy(&probe.stdout).contains("1 passed"),
        "{}",
        String::from_utf8_lossy(&probe.stdout)
    );
    drop(wire);
    tokio::time::timeout(Duration::from_secs(3), async {
        while registry.lookup_reverse(url.path()).is_some()
            || daemon
                .state()
                .taint_table
                .has_active_for_uid(latch_platform::current_uid())
        {
            tokio::task::yield_now().await
        }
    })
    .await?;
    assert_eq!(
        rpc_agent(daemon.agent_socket_path(), AgentRequest::Catalog)
            .await?
            .code,
        DecisionCode::Ok
    );
    let mut forward = open;
    forward["mode"] = json!(HttpRunMode::ForwardProxy);
    let opened = exchange(&mut other, forward).await?;
    let forward_url = url::Url::parse(opened["payload"]["proxy_url"].as_str().ok_or("proxy")?)?;
    assert_eq!(opened["payload"]["ca_cert_pem"], daemon.ca_cert_pem());
    let token = forward_url.password().ok_or("run token")?;
    assert_eq!(token.len(), 64);
    let forward_grant = registry.lookup_token(token).ok_or("forward grant")?;
    assert_eq!(forward_grant.forward_routes.len(), 1);
    assert!(
        forward_grant.forward_routes[0]
            .upstream_base_path
            .is_empty()
    );
    let revoked = exchange(
        &mut other,
        json!({"v":1,"id":"r","session_id":"s","op":"session_revoke"}),
    )
    .await?;
    assert_eq!(revoked["payload"]["kind"], "session_revoked");
    assert!(registry.lookup_token(token).is_none());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn relay_failures_leave_valid_candidate_and_cancel_losers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let mut cfg = config(tmp.path());
    let mut listeners = Vec::new();
    for key in ["offline", "invalid", "valid", "loser"] {
        let path = tmp.path().join(key);
        cfg.approvers.push(relay(&path));
        if key != "offline" {
            listeners.push(UnixListener::bind(path)?)
        }
    }
    cfg.approvers.push(ApproverConfig::Exec {
        name: "cancel".into(),
        command: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            r#"read -r request && printf '%s\n' '{"type":"cancel"}'"#.into(),
        ],
    });
    let mut cap = service_proxy_cap("sample", "service", "api.example.com");
    cap.approval_tier = ApprovalTier::SignedApproval;
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    let reply = rpc_agent(
        daemon.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("sample")?,
            verb: CapVerb::Http,
            purpose: "test".into(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    let id = reply.request_id.ok_or("no pending request")?;
    let mut streams = vec![];
    let canonical = daemon
        .state()
        .pending_payload_bytes(&id)
        .ok_or("no payload")?;
    for listener in listeners {
        let mut wire = BufReader::new(
            tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await??
                .0,
        );
        let request = read(&mut wire).await?;
        assert_eq!(request["payload"], b64::encode(&canonical));
        streams.push(wire);
    }
    let mut candidate = json!({"type":"response","decision":"approve","keyId":kid,"alg":"es256-der","signature":"bad"});
    assert_eq!(
        exchange(&mut streams[0], candidate.clone()).await?["outcome"],
        "bad_signature"
    );
    let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &canonical));
    candidate["signature"] = json!(b64::encode(sig.as_bytes()));
    candidate["extension"] = json!("a".repeat(90_000));
    streams[1]
        .get_mut()
        .write_all(format!("{candidate}\n").as_bytes())
        .await?;
    assert_eq!(read(&mut streams[1]).await?["outcome"], "approved");
    let mut last = String::new();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), streams[2].read_line(&mut last)).await??,
        0
    );
    assert_eq!(daemon.state().active_leases().len(), 1);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn push_fill_and_session_cookie_calls_share_one_connection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.vaults.push(latch_daemon::VaultProviderConfig::Local {
        id: "personal".into(),
        default: true,
    });
    let mut cap = service_proxy_cap("session", "service", "login.example.com");
    cap.verb = CapVerb::BrowserSession;
    cap.allowed_cookie_names = vec!["sid".into()];
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    let origin = "https://login.example.com";
    daemon.state().store_vault_item(&fill_test_item(
        "login",
        origin,
        Some("user"),
        Some("test-password"),
        Some("otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&period=5"),
        None,
        &[],
        true,
    ))?;
    let other = fill_test_item(
        "login",
        origin,
        Some("other"),
        Some("other-password"),
        None,
        None,
        &[],
        true,
    );
    let store = shared_store(&daemon)?;
    latch_vault::write_local_row(&*store.lock().map_err(|_| "poison")?, "work", &other.into())?;
    let mut host =
        BufReader::new(UnixStream::connect(daemon.browser_socket_path().ok_or("browser")?).await?);
    let hello=exchange(&mut host,json!({"op":"host.hello","v":1,"id":"h","host_name":"test","capabilities":["push_fill","browser_session"]})).await?;
    assert!(hello["host_id"].is_string());
    let mut agent = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    send(&mut agent,json!({"v":1,"op":"browser_fill","id":"a","session_id":"s","item":"login","origin":origin,"purpose":"test","wait_timeout_secs":5})).await?;
    let pre = read(&mut host).await?;
    assert_eq!(pre["op"], "browser.preflight");
    let request_id = &pre["request_id"];
    send(&mut host,json!({"v":1,"id":"tabs","op":"login.report","request_id":request_id,"state":"pending","candidates":[{"tab_id":"t","origin":origin,"status":"ready"}]})).await?;
    let mut msg = read(&mut host).await?;
    if msg["id"] == "tabs" {
        msg = read(&mut host).await?
    }
    assert_eq!(msg["op"], "browser.go");
    assert_eq!(msg["values"]["password"], "test-password");
    let totp = msg["values"]["totp"].as_str().ok_or("missing TOTP")?;
    assert_eq!(totp.len(), 6);
    assert!(totp.bytes().all(|b| b.is_ascii_digit()));
    assert!(
        msg["scrub_values"]
            .as_array()
            .is_some_and(|values| values.contains(&json!(totp)))
    );
    send(&mut host,json!({"v":1,"id":"done","op":"login.report","request_id":request_id,"state":"signed_in","reason":"test-password"})).await?;
    let result = read(&mut agent).await?;
    assert_eq!(result["payload"]["state"], "signed_in");
    assert!(!result.to_string().contains("test-password"));
    let state = Arc::clone(daemon.state());
    let reauth = tokio::spawn(async move {
        state
            .reauth_capability(42, "s", &CapId::new("session").map_err(|e| e.to_string())?)
            .await
            .map_err(|e| e.1)
    });
    let cookies = loop {
        let next = read(&mut host).await?;
        if next["op"] == "session.read_cookies" {
            break next;
        }
    };
    send(&mut host,json!({"v":1,"id":cookies["id"],"ok":true,"domain":cookies["domain"],"cookies":[{"name":"sid","value":"synthetic-cookie","path":"/","domain":"login.example.com","http_only":true,"secure":true}]})).await?;
    reauth.await??;
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn push_fill_uses_configured_default_vault_and_binds_resolution() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.vault = None;
    cfg.bitwarden = Some(serde_json::from_value(json!({
        "base_url": "https://vault.example",
        "device_identifier": "test",
        "include_personal_logins": true,
    }))?);
    cfg.vaults.push(latch_daemon::VaultProviderConfig::Local {
        id: "work".into(),
        default: true,
    });
    let daemon = start(cfg).await?;
    let origin = "https://login.example.com";
    // Primary vault holds a login WITH TOTP; secondary default vault `"work"` holds the same ID WITHOUT TOTP.
    let primary_login = fill_test_item(
        "shared",
        origin,
        Some("primary-user"),
        Some("primary-password"),
        Some("otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&period=5"),
        None,
        &[],
        true,
    );
    let work_login = fill_test_item(
        "shared",
        origin,
        Some("work-user"),
        Some("work-password"),
        None,
        None,
        &[],
        true,
    );
    let store = shared_store(&daemon)?;
    {
        let db = store.lock().map_err(|_| "poison")?;
        latch_vault::write_local_row(&db, "default", &primary_login.into())?;
        latch_vault::write_local_row(&db, "work", &work_login.into())?;
    }
    let mut host =
        BufReader::new(UnixStream::connect(daemon.browser_socket_path().ok_or("browser")?).await?);
    let hello = exchange(
        &mut host,
        json!({"op":"host.hello","v":1,"id":"h","host_name":"test","capabilities":["push_fill"]}),
    )
    .await?;
    assert!(hello["host_id"].is_string());
    let mut agent = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    send(
        &mut agent,
        json!({"v":1,"op":"browser_fill","id":"a","session_id":"s","item":"shared","origin":origin,"purpose":"test","wait_timeout_secs":5}),
    )
    .await?;
    let pre = read(&mut host).await?;
    assert_eq!(pre["op"], "browser.preflight");
    let request_id = &pre["request_id"];
    send(
        &mut host,
        json!({"v":1,"id":"tabs","op":"login.report","request_id":request_id,"state":"pending","candidates":[{"tab_id":"t","origin":origin,"status":"ready"}]}),
    )
    .await?;
    let mut msg = read(&mut host).await?;
    if msg["id"] == "tabs" {
        msg = read(&mut host).await?;
    }
    assert_eq!(msg["op"], "browser.go");
    assert_eq!(msg["values"]["username"], "work-user");
    assert_eq!(msg["values"]["password"], "work-password");
    assert!(msg["values"].get("totp").is_none());
    send(
        &mut host,
        json!({"v":1,"id":"done","op":"login.report","request_id":request_id,"state":"signed_in"}),
    )
    .await?;
    let result = read(&mut agent).await?;
    assert_eq!(result["payload"]["state"], "signed_in");
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn inject_binds_single_use_approvals_to_stdout_or_the_canonical_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let mut cfg = config(tmp.path());
    cfg.daemon.default_inject_file_tier = ApprovalTier::Auto;
    let audit = cfg.daemon.audit_log_path.clone();
    let daemon = start(cfg).await?;
    let state = daemon.state();
    state.store_vault_item(&fill_test_item(
        "login",
        "",
        None,
        Some("fixture-value"),
        None,
        None,
        &[],
        false,
    ))?;
    let socket = daemon.agent_socket_path();
    let reference = "latch://login/password";
    let inject = |output_path, lease_token| AgentRequest::InjectPrepare {
        refs: vec![reference.into()],
        output_path,
        lease_token,
        wait_timeout_secs: None,
    };
    let legacy = json!({
        "v":1, "id":"legacy", "session_id":"agent-inspection", "op":"inject_prepare",
        "refs":[reference], "output_path":"/dev/stdout"
    });
    let mut wire = BufReader::new(UnixStream::connect(socket).await?);
    let alias = tmp.path().join("alias");
    std::os::unix::fs::symlink(tmp.path(), &alias)?;
    let file = InjectTarget::new(alias.join("settings").to_string_lossy())?;
    let canonical = tmp
        .path()
        .canonicalize()?
        .join("settings")
        .display()
        .to_string();
    let pending = async |target| -> TestResult<String> {
        let reply = rpc_agent(socket, inject(target, None)).await?;
        assert_eq!(
            reply.code,
            DecisionCode::NeedsApproval,
            "{:?}",
            reply.message
        );
        reply
            .request_id
            .ok_or_else(|| "missing approval request".into())
    };
    let stdout_id = pending(InjectTarget::Stdout).await?;
    let file_id = pending(file.clone()).await?;
    assert_ne!(stdout_id, file_id);
    assert_eq!(
        exchange(&mut wire, legacy.clone()).await?["request_id"],
        stdout_id
    );
    assert_eq!(
        pending(InjectTarget::File(canonical.clone())).await?,
        file_id
    );

    let approve = async |id: &str, target: &str| -> TestResult<String> {
        let bytes = state.pending_payload_bytes(id).ok_or("missing challenge")?;
        let card = CapabilityApprovalPayload::from_canonical_bytes(&bytes)?;
        assert!(
            card.capability
                .target
                .starts_with(&format!("inject {target} ["))
        );
        assert_eq!(card.capability.max_uses, 1);
        let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &bytes));
        state.deliver_signed_approval(
            id,
            &b64::encode(&bytes),
            &ApprovalResponse {
                key_id: kid.clone(),
                alg: "es256-der".into(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        )?;
        let reply = rpc_agent(
            socket,
            AgentRequest::WaitApproval {
                request_id: id.into(),
                timeout_secs: 1,
            },
        )
        .await?;
        let Some(AgentResponsePayload::LeaseGranted {
            lease_token: Some(token),
            ..
        }) = reply.payload
        else {
            return Err("missing signed lease".into());
        };
        Ok(token)
    };
    let stdout_token = approve(&stdout_id, "stdout").await?;
    let file_token = approve(&file_id, &canonical).await?;
    // Both leases are live and unused. A mismatch must neither fall back to the
    // session's other lease nor debit the token supplied by the caller.
    for (target, wrong) in [
        (file.clone(), &stdout_token),
        (InjectTarget::Stdout, &file_token),
    ] {
        let reply = rpc_agent(socket, inject(target, Some(wrong.clone()))).await?;
        assert_eq!(reply.code, DecisionCode::NoCapability);
        assert!(reply.payload.is_none());
    }
    for (target, token) in [(InjectTarget::Stdout, stdout_token), (file, file_token)] {
        let request = inject(target, Some(token));
        let reply = rpc_agent(socket, request.clone()).await?;
        let Some(AgentResponsePayload::InjectResolved(values)) = reply.payload else {
            return Err("missing injection".into());
        };
        assert_eq!(values.values[reference], "fixture-value");
        assert_eq!(
            rpc_agent(socket, request).await?.code,
            DecisionCode::Expired
        );
    }

    // Legacy clients can also use a matching session lease without sending a token.
    let renewal = pending(InjectTarget::Stdout).await?;
    approve(&renewal, "stdout").await?;
    let reply = exchange(&mut wire, legacy).await?;
    assert_eq!(reply["payload"]["values"][reference], "fixture-value");
    let events = std::fs::read_to_string(audit)?
        .lines()
        .map(serde_json::from_str::<latch_policy::AuditEvent>)
        .collect::<Result<Vec<_>, _>>()?;
    let reveals = events
        .iter()
        .filter(|e| e.method.as_deref() == Some("inject"))
        .collect::<Vec<_>>();
    assert_eq!(
        reveals
            .iter()
            .filter_map(|e| e.dest_host.as_deref())
            .collect::<Vec<_>>(),
        ["stdout", &canonical, "stdout"]
    );
    assert_ne!(reveals[0].cap_id, reveals[1].cap_id);
    assert_eq!(reveals[0].cap_id, reveals[2].cap_id);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn template_and_helper_have_distinct_signed_reveal_leases() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approver");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid, cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers = vec![relay(&socket)];
    cfg.daemon.browser_socket = None;
    cfg.daemon.default_inject_file_tier = ApprovalTier::Auto;
    cfg.capabilities
        .push(service_proxy_cap("bound", "private", "vault.example.com"));
    let daemon = start(cfg).await?;
    let state = daemon.state();
    for id in ["personal", "private"] {
        state.store_vault_item(&fill_test_item(
            id,
            "https://vault.example.com/team",
            Some("alice"),
            Some("fake-password-value"),
            None,
            None,
            &[],
            true,
        ))?;
    }
    let target = InjectTarget::new(tmp.path().join("settings").to_string_lossy())?;
    let inject = |id: &str| AgentRequest::InjectPrepare {
        refs: vec![format!("deadbolt://{id}/password")],
        output_path: target.clone(),
        lease_token: None,
        wait_timeout_secs: Some(3),
    };
    let sock = daemon.agent_socket_path();
    assert_ne!(
        rpc_agent(sock, inject("private")).await?.code,
        DecisionCode::Ok
    );
    let result = rpc_agent(sock, inject("personal")).await?;
    let Some(AgentResponsePayload::InjectResolved(values)) = result.payload else {
        return Err(format!("inject failed {:?}", result.message).into());
    };
    assert_eq!(
        values.values["deadbolt://personal/password"],
        "fake-password-value"
    );
    for _ in 0..2 {
        let request = AgentRequest::CredentialHelper {
            protocol: "https".into(),
            host: "vault.example.com".into(),
            path: Some("team/project".into()),
            username: Some("alice".into()),
            lease_token: None,
            wait_timeout_secs: Some(3),
        };
        let response = rpc_agent(sock, request).await?;
        let Some(AgentResponsePayload::CredentialResolved(value)) = response.payload else {
            return Err(format!("lookup failed {:?}", response.message).into());
        };
        assert_eq!(value.secret, "fake-password-value");
    }
    {
        let cards = cards.lock().await;
        assert_eq!(cards.len(), 2);
        assert!(cards.iter().all(|c| c.capability.verb == "reveal"));
        assert_eq!(cards[0].capability.max_uses, 1);
        assert!(cards[0].capability.target.contains("settings"));
        assert!(
            cards[1]
                .capability
                .target
                .contains("vault.example.com/team/project")
        );
    }
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn adhoc_route_spends_once_per_matching_request() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approver");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid, cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers = vec![relay(&socket)];
    let daemon = start(cfg).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let app = Router::new().route(
            "/v1/items",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("Authorization")
                    .is_some_and(|v| v == "Bearer test-route-password")
                {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        );
        let _ = axum::serve(listener, app).await;
    });
    let state = daemon.state();
    state.store_vault_item(&fill_test_item(
        "login",
        &origin,
        None,
        Some("test-route-password"),
        None,
        None,
        &[],
        true,
    ))?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let mut request = json!({"v":1,"id":"run","op":"run_open","cap_ids":[],"session_id":"one","wait_timeout_secs":3,
        "adhoc_routes":[{"alias":"data","upstream_url":format!("{origin}/v1"),"auth_scheme":"bearer",
            "secret_ref":"latch://login/password","env_var":"SVC_TOKEN","base_url_env":"SVC_URL","methods":["GET"],"path_prefixes":["/items"]}]});
    let result = exchange(&mut wire, request.clone()).await?;
    assert_eq!(result["code"], "ok", "{:?}", result["message"]);
    let env = &result["payload"]["env"];
    let url = env["SVC_URL"].as_str().ok_or("missing base URL")?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    let get = |path: &str| {
        client
            .get(format!("{url}/{path}"))
            .bearer_auth(env["SVC_TOKEN"].as_str().unwrap_or_default())
            .send()
    };
    assert_eq!(get("other").await?.status(), 403);
    assert_eq!(state.active_leases()[0].remaining_uses, Some(100));
    let response = get("items").await?;
    assert_eq!(response.status(), 200, "{}", response.text().await?);
    assert_eq!(state.active_leases()[0].remaining_uses, Some(99));
    assert_eq!(exchange(&mut wire,json!({"v":1,"id":"end","op":"run_close","run_id":result["payload"]["run_id"],"session_id":"one"})).await?["code"],"ok");
    assert_eq!(get("items").await?.status(), 403);
    request["adhoc_routes"][0]["methods"] = json!(["POST"]);
    for path in ["/../admin", "/user/keys", "/x%2fy"] {
        request["adhoc_routes"][0]["path_prefixes"] = json!([path]);
        assert_eq!(
            exchange(&mut wire, request.clone()).await?["code"],
            "denied"
        );
    }
    assert_eq!(cards.lock().await.len(), 1);
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_provider_refs_and_exec_capability_share_a_run() -> TestResult {
    use latch_daemon::VaultProviderConfig;
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    cfg.daemon.default_browser_fill_tier = ApprovalTier::Auto;
    cfg.daemon.blocked_env_prefixes.push("PROJECT_".into());
    cfg.vaults.push(VaultProviderConfig::Exec {
        id:"helper".into(),
        command:"/bin/sh".into(),
        args:vec!["-c".into(),r#"read -r request
case "$request" in
  *'"op":"list"'*) printf '%s\n' '{"items":[{"id":"a","name":"login","fields":["password"],"kind":"login","browser_fillable":true,"uris":["https://live.example.com"]}]}' ;;
  *'"op":"resolve"'*) printf '%s\n' '{"value":"synthetic-exec-value","item_id":"a","name":"login"}' ;;
  *) exit 1 ;;
esac"#.into()],
        default:true
    });
    let deadbolt = tmp.path().join("deadbolt.sock");
    let listener = UnixListener::bind(&deadbolt)?;
    cfg.vaults.push(VaultProviderConfig::Deadbolt {
        id: "remote".into(),
        socket_path: Some(deadbolt),
        default: false,
    });
    let serve = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept().await else {
                return false;
            };
            let mut wire = BufReader::new(stream);
            let mut line = String::new();
            if wire.read_line(&mut line).await.is_err() {
                return false;
            }
            let reply = json!({"type":"ok","reply":{"reply":"secrets","secrets":[{"vault":"default","item":"b","title":"account","field":"password","value":"synthetic-deadbolt-value","file":false}]}});
            if wire
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .is_err()
                || !line.contains("resolve")
            {
                return false;
            }
        }
        true
    });
    let mut exec = static_browser_cap("tool.exec", "service", None, ApprovalTier::Auto);
    exec.verb = CapVerb::Exec;
    exec.env_var = Some("TOOL_VALUE".into());
    cfg.capabilities.push(exec);
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "service",
        "https://example.org",
        None,
        Some("synthetic-local-value"),
        None,
        None,
        &[],
        false,
    ))?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let req = json!({"v":1,"session_id":"s","id":"o","op":"run_open","cap_ids":["tool.exec"],"env_refs":[
        {"env_var":"TOOL_HELPER","secret_ref":"latch://a/password"},
        {"env_var":"TOOL_OTHER","secret_ref":"deadbolt://b/password"}]});
    let mut bad = req.clone();
    bad["cap_ids"] = json!([]);
    bad["env_refs"][0]["env_var"] = json!("PROJECT_RESERVED");
    assert_eq!(exchange(&mut wire, bad).await?["code"], "denied");
    let result = exchange(&mut wire, req).await?;
    assert_eq!(result["code"], "ok", "{:?}", result["message"]);
    let env = &result["payload"]["exec_env"]["env"];
    assert_eq!(env["TOOL_VALUE"], "synthetic-local-value");
    assert_eq!(env["TOOL_HELPER"], "synthetic-exec-value");
    assert_eq!(env["TOOL_OTHER"], "synthetic-deadbolt-value");
    assert_eq!(result["payload"]["env"], json!({}));
    for (vault, id, expected) in [
        ("helper", "a", "synthetic-exec-value"),
        ("remote", "b", "synthetic-deadbolt-value"),
    ] {
        // Each run is owned by its connection.
        let mut direct = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
        let reply = exchange(
            &mut direct,
            json!({"v":1,"id":"e","op":"run_open","cap_ids":[],
            "session_id":"ref","vault_id":vault,"item_id":id,"stdin":true,"command":["test"]}),
        )
        .await?;
        assert_eq!(
            reply["payload"]["exec_env"]["stdin_secret"], expected,
            "{:?}",
            reply["message"]
        );
    }
    assert!(serve.await?);
    let origin = "https://live.example.com";
    let items = browser_summaries(
        daemon.browser_socket_path().ok_or("browser")?,
        origin,
        &["password"],
    )
    .await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].vault_id.as_deref(), Some("helper"));
    let mut fill = browser_fill(origin, "a", &["password"]);
    fill.vault_id = items[0].vault_id.clone();
    let ResolveFillResponse::Ok(response) = daemon.state().browser_resolve_fill(42, &fill).await
    else {
        return Err("live fill denied".into());
    };
    assert_eq!(
        response.values.password.as_deref(),
        Some("synthetic-exec-value")
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn admin_delivery_and_denial_cancel_competing_transports() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let mut cfg = config(tmp.path());
    let a = tmp.path().join("first");
    let b = tmp.path().join("second");
    cfg.approvers = vec![relay(&a), relay(&b)];
    let listeners = [UnixListener::bind(a)?, UnixListener::bind(b)?];
    let daemon = start(cfg).await?;
    let admin = daemon.admin_socket_path();
    let request = || AdminRequest::RequestAdminApproval {
        action: DestructiveAction::HandoverExport,
        target: "test-destination".into(),
    };
    for deny in [false, true] {
        let reply = rpc_admin(admin, request()).await?;
        let Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) = reply.payload
        else {
            return Err("expected admin approval".into());
        };
        let canonical = daemon
            .state()
            .pending_payload_bytes(&request_id)
            .ok_or("missing challenge")?;
        let mut streams = vec![];
        for listener in &listeners {
            let (socket, _) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
            let mut wire = BufReader::new(socket);
            assert_eq!(read(&mut wire).await?["payload"], b64::encode(&canonical));
            streams.push(wire);
        }
        if deny {
            let mut winner = streams.pop().ok_or("missing relay")?;
            let result =
                exchange(&mut winner, json!({"type":"response","decision":"deny"})).await?;
            assert_eq!(result["outcome"], "denied");
        } else {
            let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &canonical));
            let delivered = rpc_admin(
                admin,
                AdminRequest::DeliverApproval {
                    request_id: request_id.clone(),
                    payload_b64url: b64::encode(&canonical),
                    response: ApprovalResponse {
                        key_id: kid.clone(),
                        alg: "es256-der".into(),
                        signature: b64::encode(sig.as_bytes()),
                        webauthn: None,
                    },
                },
            )
            .await?;
            assert!(delivered.ok);
        }
        for mut wire in streams {
            let mut line = String::new();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), wire.read_line(&mut line)).await??,
                0
            );
        }
        let result = rpc_admin(
            admin,
            AdminRequest::WaitAdminApproval {
                request_id,
                timeout_secs: 2,
            },
        )
        .await?;
        assert_eq!(result.ok, !deny);
    }
    assert_eq!(
        rpc_admin(admin, request()).await?.code,
        DecisionCode::Denied
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revocation_invalidates_a_run_waiting_on_a_provider() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    let path = tmp.path().join("remote");
    let listener = UnixListener::bind(&path)?;
    cfg.vaults
        .push(latch_daemon::VaultProviderConfig::Deadbolt {
            id: "external".into(),
            socket_path: Some(path),
            default: true,
        });
    let daemon = start(cfg).await?;
    let mut agent = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    send(
        &mut agent,
        json!({"v":1,"id":"run","op":"run_open","cap_ids":[],"session_id":"slow",
        "env_refs":[{"env_var":"TOOL_VALUE","secret_ref":"deadbolt://b/password"}]}),
    )
    .await?;
    let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let mut provider = BufReader::new(socket);
    let mut request = String::new();
    tokio::time::timeout(Duration::from_secs(3), provider.read_line(&mut request)).await??;
    assert!(request.contains("resolve"));
    let reply = rpc_agent_as(
        daemon.agent_socket_path(),
        "slow",
        AgentRequest::SessionRevoke,
    )
    .await?;
    assert_eq!(reply.code, DecisionCode::Ok);
    send(&mut provider, json!({"type":"ok","reply":{"reply":"secrets","secrets":[{
        "vault":"default","item":"b","title":"account","field":"password","value":"synthetic-late-value","file":false
    }]}})).await?;
    let result = read(&mut agent).await?;
    assert_eq!(result["code"], "denied");
    assert_eq!(result["message"], "session revoked during request");
    assert!(daemon.state().active_leases().is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn passkey_capability_does_not_grant_password_fill() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let origin = "https://login.example.com";
    let mut cfg = config(tmp.path());
    let mut cap = static_browser_cap("site.assertion", "site", Some(origin), ApprovalTier::Auto);
    cap.verb = CapVerb::BrowserPasskey;
    cfg.capabilities.push(cap);
    cfg.daemon.allow_vault_browser_fill = false;
    setup_enrolled_key(&tmp.path().join("keys"))?;
    let daemon = start(cfg).await?;
    let mut item = fill_test_item(
        "site",
        origin,
        Some("user"),
        Some("password"),
        None,
        Some("example.com"),
        &[],
        false,
    );
    let pk = SigningKey::random(&mut OsRng);
    item.login.as_mut().ok_or("login")?.passkeys[0].private_key_pkcs8 =
        b64::encode(pk.to_pkcs8_der()?.as_bytes());
    daemon.state().store_vault_item(&item)?;
    let socket = daemon.browser_socket_path().ok_or("browser")?;
    let entries = browser_summaries(socket, origin, &["passkey"]).await?;
    assert_eq!(entries.len(), 1);
    assert!(entries[0].has_passkey && entries[0].fields.is_empty());
    assert!(
        browser_summaries(socket, origin, &["password"])
            .await?
            .is_empty()
    );
    let fill = browser_fill(origin, "site", &["password"]);
    let denied: ResolveFillResponse =
        rpc_browser(socket, &BrowserRequest::ResolveFill(fill.clone())).await?;
    assert!(matches!(denied, ResolveFillResponse::Err(_)));
    let assertion: SignPasskeyResponse = rpc_browser(
        socket,
        &BrowserRequest::SignPasskey(browser_passkey(&fill, "example.com")),
    )
    .await?;
    let SignPasskeyResponse::Ok(ok) = assertion else {
        return Err("assertion denied".into());
    };
    let auth = b64::decode(&ok.authenticator_data_b64url).ok_or("auth data")?;
    assert_eq!(auth[32] & 0x04, 0);
    assert!(daemon.state().active_leases().is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn browser_pull_drains_after_client_half_close() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = start(config(tmp.path())).await?;
    let origin = "https://login.example.com";
    daemon.state().store_vault_item(&fill_test_item(
        "login",
        origin,
        Some("user"),
        Some("sample-password"),
        None,
        None,
        &[],
        true,
    ))?;
    let mut wire =
        BufReader::new(UnixStream::connect(daemon.browser_socket_path().ok_or("browser")?).await?);
    send(
        &mut wire,
        serde_json::to_value(BrowserRequest::ListForOrigin(browser_list(
            origin,
            &["password"],
        )))?,
    )
    .await?;
    wire.get_mut().shutdown().await?;
    let reply: ListForOriginResponse = serde_json::from_value(read(&mut wire).await?)?;
    assert!(reply.ok);
    assert_eq!(reply.id, "list");
    assert_eq!(reply.items.len(), 1);
    assert_eq!(reply.items[0].item_id, "login");
    let mut tail = String::new();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), wire.read_line(&mut tail)).await??,
        0
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn pending_payload_is_canonical_and_completion_precedes_first_poll() -> TestResult {
    use futures_util::FutureExt as _;
    use latch_daemon::state::PendingResolution;
    let tmp = tempfile::tempdir()?;
    setup_enrolled_key(&tmp.path().join("keys"))?;
    let daemon = start(config(tmp.path())).await?;
    let state = daemon.state();
    let admin = daemon.admin_socket_path();
    let get = |id: &str| AdminRequest::GetPendingApproval {
        request_id: id.to_owned(),
    };
    let unknown = rpc_admin(admin, get("unknown")).await?;
    assert_eq!(unknown.code, DecisionCode::NoCapability);
    assert!(unknown.message.is_some_and(|m| m.contains("not_found")));
    for expire in [true, false] {
        let reply = rpc_admin(
            admin,
            AdminRequest::RequestAdminApproval {
                action: DestructiveAction::HandoverExport,
                target: "test-destination".into(),
            },
        )
        .await?;
        let Some(AdminResponsePayload::AdminApprovalPending {
            request_id,
            expires_at,
        }) = reply.payload
        else {
            return Err("missing approval".into());
        };
        let canonical = state
            .pending_payload_bytes(&request_id)
            .ok_or("missing challenge")?;
        let response = rpc_admin(admin, get(&request_id)).await?;
        let Some(AdminResponsePayload::PendingApprovalPayload {
            request_id: returned,
            payload_b64url,
            expires_at: expiry,
        }) = response.payload
        else {
            return Err("missing payload".into());
        };
        assert_eq!(returned, request_id);
        assert_eq!(expiry, expires_at);
        assert_eq!(payload_b64url, b64::encode(&canonical));
        assert_eq!(
            CapabilityApprovalPayload::from_canonical_bytes(&canonical)?.to_canonical_bytes()?,
            canonical
        );
        let wait = state.wait_for_approval(
            latch_daemon::state::ApprovalPlane::Admin,
            latch_platform::current_uid(),
            &request_id,
            300,
        );
        if expire {
            state
                .pending_approvals
                .lock()
                .map_err(|_| "poison")?
                .get_mut(&request_id)
                .ok_or("request")?
                .expires_at = 0;
            assert_eq!(
                rpc_admin(admin, get(&request_id)).await?.code,
                DecisionCode::Expired
            );
            assert!(matches!(
                wait.now_or_never(),
                Some(PendingResolution::Expired)
            ));
        } else {
            assert!(state.deny_pending_approval(&request_id, "denied"));
            assert!(matches!(
                wait.now_or_never(),
                Some(PendingResolution::Denied(_))
            ));
        }
        let resolved = rpc_admin(admin, get(&request_id)).await?;
        assert_eq!(resolved.code, DecisionCode::Expired);
        assert!(resolved.payload.is_none());
    }
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn run_open_builds_oauth_exchangers_and_client_identity() -> TestResult {
    use latch_proxy::CredentialInjection;
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/token", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let app = Router::new().route("/token", post(|Form(form): Form<HashMap<String,String>>| async move {
            let client = form["grant_type"] == "client_credentials";
            assert_eq!(form["client_id"], if client { "config-id" } else { "login-id" });
            assert_eq!(form["client_secret"], if client { "fixture-secret" } else { "fixture-other-secret" });
            if client {
                assert_eq!(form["scope"], "profile");
                assert_eq!(form["audience"], "app");
            } else {
                assert_eq!(form["grant_type"], "refresh_token");
                assert_eq!(form["refresh_token"], "fixture-refresh");
            }
            Json(json!({"access_token": if client {"exchange-result"} else {"refresh-result"}, "expires_in":3600}))
        }));
        let _ = axum::serve(listener, app).await;
    });
    let mut client = service_proxy_cap("client", "app", "api.example.com");
    client.auth_scheme = AuthScheme::OAuth2ClientCredentials;
    client.oauth_token_url = Some(url.clone());
    client.oauth_client_id = Some("config-id".into());
    client.oauth_scope = Some("profile".into());
    client.oauth_audience = Some("app".into());
    client.header_prefix = Some("Token ".into());
    client.slot_header = "X-Access".into();
    let mut code = service_proxy_cap("code", "login", "user.example.com");
    code.auth_scheme = AuthScheme::OAuth2AuthorizationCode;
    code.slot_header = "X-User".into();
    code.header_prefix = Some(String::new());
    let mut mtls = service_proxy_cap("secure", "identity", "secure.example.com");
    mtls.auth_scheme = AuthScheme::Mtls;
    cfg.capabilities = vec![client, code, mtls];
    let cfg = DaemonConfig::load_from_str(&toml::to_string(&cfg)?)?;
    let daemon = start(cfg).await?;
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(Vec::new())?
        .self_signed(&key)?
        .pem();
    let pem = key.serialize_pem();
    let state = daemon.state();
    for item in [
        fill_test_item(
            "app",
            "",
            Some("unused"),
            Some("fixture-secret"),
            None,
            None,
            &[("scope", "unused"), ("token_url", "unused")],
            false,
        ),
        fill_test_item(
            "login",
            "",
            Some("login-id"),
            None,
            None,
            None,
            &[
                ("access_token", "fixture-expired"),
                ("expires_at", "1"),
                ("refresh_token", "fixture-refresh"),
                ("client_secret", "fixture-other-secret"),
                ("token_url", &url),
            ],
            false,
        ),
        fill_test_item(
            "identity",
            "",
            None,
            Some(&pem),
            None,
            None,
            &[("certificate", &cert)],
            false,
        ),
    ] {
        state.store_vault_item(&item)?;
    }
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let reply = exchange(
        &mut wire,
        json!({"v":1,"id":"o","op":"run_open","session_id":"s",
        "cap_ids":["client","code","secure"],"mode":"forward_proxy"}),
    )
    .await?;
    assert_eq!(reply["code"], "ok", "{:?}", reply["message"]);
    let proxy = url::Url::parse(reply["payload"]["proxy_url"].as_str().ok_or("proxy URL")?)?;
    let grant = state
        .run_registry
        .lookup_token(proxy.password().ok_or("token")?)
        .ok_or("missing grant")?;
    let [client, code, mtls] = grant.forward_routes.as_slice() else {
        return Err("missing routes".into());
    };
    let CredentialInjection::OAuth2ClientCredentials(client) = &client.injection else {
        return Err("missing client credentials".into());
    };
    assert_eq!(client.header_name, "X-Access");
    assert_eq!(client.prefix, "Token ");
    assert_eq!(client.get_access_token().await?.as_str(), "exchange-result");
    let CredentialInjection::OAuth2AuthorizationCode(code) = &code.injection else {
        return Err("missing authorization code".into());
    };
    assert_eq!(code.header_name, "X-User");
    assert!(code.prefix.is_empty());
    assert_eq!(code.get_access_token().await?.as_str(), "refresh-result");
    let db = shared_store(&daemon)?;
    let stored = cached_neutral(&*db.lock().map_err(|_| "poison")?, "login")?;
    for (name, value) in [
        ("access_token", "refresh-result"),
        ("refresh_token", "fixture-refresh"),
    ] {
        assert!(
            stored
                .fields
                .iter()
                .any(|f| f.name == name && f.value.as_str() == value)
        );
    }
    let CredentialInjection::Mtls {
        tls_config,
        cert_subject_hint,
    } = &mtls.injection
    else {
        return Err("missing mTLS".into());
    };
    assert_eq!(cert_subject_hint, "secure");
    assert!(tls_config.client_auth_cert_resolver.has_certs());
    let needles = state
        .secret_registry
        .read()
        .map_err(|_| "poison")?
        .all_needles();
    for secret in [
        "fixture-secret",
        "fixture-other-secret",
        "fixture-expired",
        "fixture-refresh",
        &pem,
    ] {
        assert!(needles.iter().any(|needle| needle == secret.as_bytes()));
        assert!(!reply.to_string().contains(secret));
    }
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn adhoc_cap_uses_static_approval_policy_and_credential() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approver");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid, cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers = vec![relay(&socket)];
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let app = Router::new().route(
            "/v1/items",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("x-configured")
                    .is_some_and(|v| v == "Key fixture-service-password")
                {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        );
        let _ = axum::serve(listener, app).await;
    });
    let mut cap = service_proxy_cap("api", "service", "127.0.0.1");
    cap.approval_tier = ApprovalTier::SignedApproval;
    cap.auth_scheme = AuthScheme::Header;
    cap.slot_header = "X-Configured".into();
    cap.header_prefix = Some("Key ".into());
    cap.scheme = "http".into();
    cap.port = Some(addr.port());
    cap.path_glob = "/v1/items".into();
    cap.upstream_base_path = "/v1".into();
    cap.methods = vec!["GET".into()];
    cap.allow_private_ip = true;
    cap.block_redirects = true;
    cap.max_request_body_bytes = Some(4096);
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "service",
        "",
        None,
        Some("fixture-service-password"),
        None,
        None,
        &[],
        false,
    ))?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let mut request = json!({"v":1,"id":"o","op":"run_open","session_id":"s","cap_ids":[],"wait_timeout_secs":3,
        "adhoc_routes":[{"alias":"data","upstream_url":format!("http://{addr}/v1"),"auth_scheme":"bearer",
            "secret_ref":"cap:missing","base_url_env":"SERVICE_URL","methods":["GET","POST"],"path_globs":["/**"]}]});
    let unknown = exchange(&mut wire, request.clone()).await?;
    assert_eq!(unknown["code"], "no_capability");
    assert!(
        unknown["message"]
            .as_str()
            .is_some_and(|msg| msg.contains("not_found"))
    );
    request["adhoc_routes"][0]["secret_ref"] = json!("cap:api");
    let mut redirected = request.clone();
    redirected["adhoc_routes"][0]["upstream_url"] = json!("https://other.example.com");
    assert_eq!(exchange(&mut wire, redirected).await?["code"], "denied");
    assert!(cards.lock().await.is_empty());
    let result = exchange(&mut wire, request).await?;
    assert_eq!(result["code"], "ok", "{:?}", result["message"]);
    assert!(!result.to_string().contains("fixture-service-password"));
    let base = result["payload"]["env"]["SERVICE_URL"]
        .as_str()
        .ok_or("base URL")?;
    let path = url::Url::parse(base)?;
    let (grant, key, _) = daemon
        .state()
        .run_registry
        .lookup_reverse(path.path())
        .ok_or("grant")?;
    let route = &grant.reverse_routes[key];
    assert_eq!(route.cap_id.as_str(), "api");
    assert!(route.block_redirects && route.allow_private_ip);
    assert_eq!(route.max_request_body_bytes, Some(4096));
    let client = reqwest::Client::builder().no_proxy().build()?;
    assert_eq!(
        client.get(format!("{base}/other")).send().await?.status(),
        403
    );
    assert_eq!(
        client.post(format!("{base}/items")).send().await?.status(),
        403
    );
    let allowed = client.get(format!("{base}/items")).send().await?;
    assert_eq!(allowed.status(), 200, "{}", allowed.text().await?);
    let observed = cards.lock().await;
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].capability.id.as_str(), "api");
    assert_eq!(observed[0].capability.methods, ["GET"]);
    drop(observed);
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

pub(super) fn seed_mirror_row(store: &VaultStore, id: &str) -> TestResult {
    let item = fill_test_item(
        id,
        "https://legacy.example.com",
        Some("login"),
        Some("legacy-fixture-password"),
        None,
        None,
        &[],
        false,
    );
    // A pre-existing row from an earlier sync. Its neutral metadata is the same four-field
    // `BitwardenItemMeta` the store projects from a pre-upgrade v1 row.
    latch_bitwarden::write_mirror_item(store, latch_bitwarden::LEGACY_STORE_VAULT, &item)?;
    Ok(())
}

pub(super) async fn neutral_secret(
    store: &latch_vault::SharedVaultStore,
    vault: &str,
    name: &str,
) -> TestResult<String> {
    use latch_vault::{CreateItemRequest, LocalVaultProvider, NeutralField};
    let provider = LocalVaultProvider::new(vault, store.clone())?;
    let item = provider
        .create_item(&CreateItemRequest {
            name: name.into(),
            kind: VaultItemKind::Secret,
            login: None,
            notes: None,
            fields: vec![NeutralField::new("token", "neutral-fixture-value", true)],
            browser_fillable: Some(false),
        })
        .await?;
    Ok(item.item_id.clone())
}

pub(super) fn shared_store(daemon: &DaemonHandle) -> TestResult<latch_vault::SharedVaultStore> {
    Ok(daemon
        .state()
        .vault_store
        .lock()
        .map_err(|_| "poison")?
        .clone()
        .ok_or("locked")?)
}

pub(super) fn check_copy(daemon: &DaemonHandle, copy: &VaultStore) -> TestResult {
    let shared = shared_store(daemon)?;
    let original = shared.lock().map_err(|_| "poison")?;
    assert_eq!(
        original.list_neutral_metadata(None)?,
        copy.list_neutral_metadata(None)?
    );
    for row in original.list_neutral_metadata(None)? {
        assert_eq!(
            original.get_neutral_item(&row.vault_id, &row.item_id)?,
            copy.get_neutral_item(&row.vault_id, &row.item_id)?
        );
    }
    Ok(())
}

#[tokio::test]
async fn local_creation_keeps_preexisting_mirror_rows_readable() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = config(tmp.path());
    let key = VaultMasterKey::generate()?;
    {
        let db = VaultStore::open_file(&cfg.daemon.vault_db_path, key.clone())?;
        seed_mirror_row(&db, "untouched")?;
        seed_mirror_row(&db, "updated")?;
    }
    let daemon =
        LatchDaemon::start(cfg, None, Some(Arc::new(MemoryUnsealer::new(key))), vec![]).await?;
    let state = daemon.state();
    let save = |name: &str| {
        state
            .secret_set(
                1,
                name.into(),
                Some(VaultItemKind::Login),
                vec![],
                None,
                Some("updated-fixture-password".into()),
                None,
                None,
                BTreeMap::new(),
                None,
                false,
            )
            .map_err(|e| e.1)
    };
    assert_eq!(state.secret_list().map_err(|e| e.1)?.len(), 2);
    let new = save("created")?;
    assert_eq!(save("updated")?.id, "updated");
    {
        let db = shared_store(&daemon)?;
        let db = db.lock().map_err(|_| "poison")?;
        assert_eq!(db.list_neutral_metadata(None)?.len(), 3);
        for id in ["untouched", "updated", &new.id] {
            let item = cached_neutral(&db, id)?;
            assert_eq!(
                item.provider_meta == latch_vault::LOCAL_PROVIDER_META,
                id != "untouched"
            );
            let login = item.login.as_ref().ok_or("missing login")?;
            assert_eq!(
                login.password.as_ref().map(|p| p.as_str()),
                Some(if id == "untouched" {
                    "legacy-fixture-password"
                } else {
                    "updated-fixture-password"
                })
            );
        }
    }
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn mixed_vault_discovery_and_backup_round_trip() -> TestResult {
    use latch_daemon::VaultProviderConfig;
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.vaults = vec![
        VaultProviderConfig::Local { id: "personal".into(), default: true },
        VaultProviderConfig::Local { id: "work".into(), default: false },
        VaultProviderConfig::Deadbolt { id: "remote".into(), socket_path: Some(tmp.path().join("remote")), default:false },
        VaultProviderConfig::Exec { id: "helper".into(), command: "/bin/sh".into(), args: vec!["-c".into(),
            r#"read -r request && printf '%s\n' '{"items":[{"id":"live","name":"Live","kind":"login","fields":["password","field:latch.private"]},{"id":"bound","name":"Service","fields":["password"]}]}'"#.into()], default: false },
    ];
    for vault in ["work", "helper"] {
        let mut cap = service_proxy_cap(&format!("service.{vault}"), "bound", "api.example.com");
        cap.vault_id = Some(vault.into());
        cfg.capabilities.push(cap);
    }
    let daemon = start(cfg).await?;
    let state = daemon.state();
    let shared = shared_store(&daemon)?;
    let default = neutral_secret(&shared, "default", "primary secret").await?;
    let work = neutral_secret(&shared, "work", "work secret").await?;
    {
        let db = shared.lock().map_err(|_| "poison")?;
        seed_mirror_row(&db, "legacy")?;
        for id in ["legacy", "bound"] {
            let item = fill_test_item(
                id,
                "https://work.example.com",
                None,
                Some("work-password"),
                None,
                None,
                &[],
                false,
            );
            latch_bitwarden::write_mirror_item(&db, "work", &item)?;
        }
    }
    let list = |query| AgentRequest::ListVaultItems {
        query,
        refresh: false,
    };
    let reply = rpc_agent(daemon.agent_socket_path(), list(None)).await?;
    assert!(!serde_json::to_string(&reply)?.contains("neutral-fixture-value"));
    let Some(AgentResponsePayload::VaultItems { items }) = reply.payload else {
        return Err(format!("missing list: {:?}", reply.message).into());
    };
    assert_eq!(items.len(), 5);
    assert_eq!(
        items.iter().filter(|item| item.item_id == "legacy").count(),
        2
    );
    assert!(!items.iter().any(|item| item.item_id == "bound"));
    for id in [&default, &work] {
        let item = items
            .iter()
            .find(|item| &item.item_id == id)
            .ok_or("missing neutral item")?;
        assert_eq!(item.kind, VaultItemKind::Secret);
        assert_eq!(item.fields, ["field:token"]);
    }
    assert_eq!(
        items
            .iter()
            .find(|item| item.item_id == "live")
            .ok_or("no exec metadata")?
            .fields,
        ["password"]
    );
    let query = rpc_agent(
        daemon.agent_socket_path(),
        list(Some("work.example.com".into())),
    )
    .await?;
    assert!(
        matches!(query.payload, Some(AgentResponsePayload::VaultItems { items }) if items.len() == 1 && items[0].hosts == ["work.example.com"])
    );

    let recovery = latch_protocol::BackupMaterial {
        raw_key_b64url: Some(b64::encode(&[0x42; 32])),
        passphrase: None,
    };
    let first = tmp.path().join("first.backup");
    let second = tmp.path().join("second.backup");
    assert!(state.export_backup(&first, &recovery)? > 0);
    let other = tempfile::tempdir()?;
    let restored = start(config(other.path())).await?;
    let target = restored.state();
    assert_eq!(target.import_backup(&first, &recovery)?, 5);
    assert!(target.export_backup(&second, &recovery)? > 0);
    let dest = shared_store(&restored)?;
    check_copy(&daemon, &*dest.lock().map_err(|_| "poison")?)?;
    restored.shutdown().await;
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn relay_gets_expired_for_a_late_signature_or_denial() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let path = tmp.path().join("relay");
    let listener = UnixListener::bind(&path)?;
    let mut cfg = config(tmp.path());
    cfg.approvers.push(relay(&path));
    let daemon = start(cfg).await?;
    for decision in ["approve", "deny"] {
        let reply = rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::RequestAdminApproval {
                action: DestructiveAction::HandoverExport,
                target: "test-destination".into(),
            },
        )
        .await?;
        let Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) = reply.payload
        else {
            return Err("missing approval".into());
        };
        let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
        let mut wire = BufReader::new(stream);
        let request = read(&mut wire).await?;
        let bytes =
            b64::decode(request["payload"].as_str().ok_or("challenge")?).ok_or("encoding")?;
        let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &bytes));
        // Expire the request after dispatch without cancelling the transport.
        daemon
            .state()
            .pending_approvals
            .lock()
            .map_err(|_| "poison")?
            .get_mut(&request_id)
            .ok_or("approval")?
            .expires_at = 0;
        let result = exchange(
            &mut wire,
            json!({"type":"response","decision":decision,
            "keyId":kid,"alg":"es256-der","signature":b64::encode(sig.as_bytes())}),
        )
        .await?;
        assert_eq!(result["outcome"], "expired");
    }
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn missing_or_invalid_totp_fails_before_run_or_inject_prompt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    setup_enrolled_key(&tmp.path().join("keys"))?;
    let daemon = start(config(tmp.path())).await?;
    let state = daemon.state();
    state.store_vault_item(&fill_test_item(
        "broken",
        "",
        None,
        None,
        Some("bad!secret"),
        None,
        &[],
        false,
    ))?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    for id in ["broken", "missing"] {
        let reference = format!("latch://{id}/totp");
        for request in [
            json!({"v":1,"id":"o","session_id":"s","op":"run_open","cap_ids":[],"env_refs":[{"env_var":"LOGIN_CODE","secret_ref":reference}]}),
            json!({"v":1,"id":"i","session_id":"s","op":"inject_prepare","refs":[reference],"output_path":tmp.path().join("config")}),
        ] {
            assert_eq!(exchange(&mut wire, request).await?["code"], "denied");
        }
    }
    assert!(
        state
            .pending_approvals
            .lock()
            .map_err(|_| "poison")?
            .is_empty()
    );
    assert!(state.active_leases().is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn discovery_checks_personal_folders_and_organization_collections() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.vault = Some(VaultConfig {
        backend: VaultBackend::Bitwarden,
    });
    cfg.bitwarden = Some(serde_json::from_value(json!({
        "base_url":"https://vault.example.com", "device_identifier":"test",
        "allowed_folder_ids":["personal"], "allowed_collection_ids":["shared"]
    }))?);
    let daemon = start(cfg).await?;
    for (id, org, folder, collection) in [
        ("visible-folder", None, Some("personal"), None),
        ("other-folder", None, Some("other"), None),
        (
            "org-with-personal-folder",
            Some("company"),
            Some("personal"),
            None,
        ),
        ("visible-collection", Some("company"), None, Some("shared")),
        ("other-collection", Some("company"), None, Some("other")),
    ] {
        let mut item = fill_test_item(
            id,
            "",
            None,
            Some("fixture-password"),
            None,
            None,
            &[],
            false,
        );
        item.organization_id = org.map(str::to_owned);
        item.folder_id = folder.map(str::to_owned);
        item.collection_ids = collection.into_iter().map(str::to_owned).collect();
        daemon.state().store_vault_item(&item)?;
    }
    let reply = rpc_agent(
        daemon.agent_socket_path(),
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        },
    )
    .await?;
    let Some(AgentResponsePayload::VaultItems { items }) = reply.payload else {
        return Err("missing inventory".into());
    };
    assert_eq!(
        items
            .into_iter()
            .map(|item| item.item_id)
            .collect::<Vec<_>>(),
        ["visible-collection", "visible-folder"]
    );
    daemon.shutdown().await;
    Ok(())
}

pub(super) async fn restore_local_backup(target: &DaemonHandle) -> TestResult<String> {
    let tmp = tempfile::tempdir()?;
    let local = start(config(tmp.path())).await?;
    let item = local
        .state()
        .secret_set(
            1,
            "local backup".into(),
            Some(VaultItemKind::Secret),
            vec![],
            None,
            None,
            None,
            Some("backup-fixture-value".into()),
            BTreeMap::new(),
            None,
            false,
        )
        .map_err(|e| e.1)?;
    assert_eq!(item.kind, VaultItemKind::Secret);
    let backup = tmp.path().join("vault.backup");
    let key = latch_protocol::BackupMaterial {
        raw_key_b64url: Some(b64::encode(&[0x25; 32])),
        passphrase: None,
    };
    local.state().export_backup(&backup, &key)?;
    local.shutdown().await;
    assert_eq!(target.state().import_backup(&backup, &key)?, 1);
    Ok(item.id)
}

#[tokio::test]
async fn denied_and_unapproved_deadbolt_requests_never_connect() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    setup_enrolled_key(&tmp.path().join("keys"))?;
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Deny;
    let path = tmp.path().join("deadbolt.sock");
    let listener = UnixListener::bind(&path)?;
    cfg.vaults
        .push(latch_daemon::VaultProviderConfig::Deadbolt {
            id: "remote".into(),
            socket_path: Some(path),
            default: false,
        });
    let daemon = start(cfg).await?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let mut attempts = 0;
    for field in ["username", "password", "field:otp"] {
        let reference = format!("deadbolt://account/{field}");
        let denied = json!({"v":1,"id":"o","op":"run_open","session_id":"deny","cap_ids":[],
            "env_refs":[{"env_var":"LOGIN_FIELD","secret_ref":reference}]});
        let pending = json!({"v":1,"id":"i","op":"inject_prepare","session_id":"pending",
            "output_path":tmp.path().join("test.env"),"refs":[reference]});
        for (request, code) in [(denied, "denied"), (pending, "needs_approval")] {
            let response = tokio::select! {
                result = exchange(&mut wire, request) => result?,
                _ = listener.accept() => return Err("preflight contacted Deadbolt".into()),
            };
            assert_eq!(response["code"], code, "{:?}", response["message"]);
            attempts += 1;
        }
    }
    assert_eq!(attempts, 6);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn named_vault_ids_bind_discovery_delivery_and_approvals() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approval");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid, cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers = vec![relay(&socket)];
    for id in ["personal", "work"] {
        cfg.vaults.push(latch_daemon::VaultProviderConfig::Local {
            id: id.into(),
            default: false,
        });
    }
    let daemon = start(cfg).await?;
    let db = shared_store(&daemon)?;
    for (vault, password) in [("personal", "personal-value"), ("work", "work-value")] {
        let item = fill_test_item(
            "shared",
            "https://example.com",
            None,
            Some(password),
            None,
            None,
            &[],
            false,
        );
        latch_vault::write_local_row(&*db.lock().map_err(|_| "poison")?, vault, &item.into())?;
    }
    let sock = daemon.agent_socket_path();
    let items = rpc_agent(
        sock,
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        },
    )
    .await?;
    let Some(AgentResponsePayload::VaultItems { items }) = items.payload else {
        return Err("list".into());
    };
    assert_eq!(
        items
            .iter()
            .map(|i| (i.vault_id.as_deref(), i.item_id.as_str()))
            .collect::<Vec<_>>(),
        [(Some("personal"), "shared"), (Some("work"), "shared")]
    );
    let manifest = daemon.state().handover_manifest().await.map_err(|e| e.1)?;
    assert_eq!(manifest.items.len(), 2);
    assert_ne!(manifest.items[0].id, manifest.items[1].id);
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut exec = json!({"v":1,"session_id":"vault","id":"e","op":"run_open","cap_ids":[],"item_id":"shared","stdin":true,"command":["test"],"wait_timeout_secs":3});
    let ambiguous = exchange(&mut wire, exec.clone()).await?;
    assert_eq!(ambiguous["code"], "denied");
    assert!(
        ambiguous["message"]
            .as_str()
            .is_some_and(|m| m.contains("ambiguous"))
    );
    let fill = browser_fill("https://example.com", "shared", &["password"]);
    assert!(
        matches!(daemon.state().browser_resolve_fill(42, &fill).await,
        ResolveFillResponse::Err(err) if err.code == FillFailureCode::Denied)
    );
    let bare = exec.clone();
    exec["vault_id"] = json!("missing");
    assert_eq!(exchange(&mut wire, exec.clone()).await?["code"], "denied");
    exec["vault_id"] = json!("work");
    let work = exchange(&mut wire, exec.clone()).await?;
    assert_eq!(
        work["payload"]["exec_env"]["stdin_secret"], "work-value",
        "{:?}",
        work["message"]
    );
    // The work run belongs to `wire`; open the next run on its own connection.
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    exec["vault_id"] = json!("personal");
    let other = exchange(&mut wire, exec).await?;
    assert_eq!(
        other["payload"]["exec_env"]["stdin_secret"], "personal-value",
        "{:?}",
        other["message"]
    );
    let seen = cards.lock().await;
    assert_eq!(seen.len(), 2);
    assert_ne!(seen[0].capability.id, seen[1].capability.id);
    assert!(seen[0].capability.target.contains("vault=work"));
    assert!(seen[1].capability.target.contains("vault=personal"));
    drop(seen);
    daemon.state().store_vault_item(&fill_test_item(
        "shared",
        "https://example.com",
        None,
        Some("default-value"),
        None,
        None,
        &[],
        false,
    ))?;
    let mut direct = BufReader::new(UnixStream::connect(sock).await?);
    let reply = exchange(&mut direct, bare).await?;
    assert_eq!(
        reply["payload"]["exec_env"]["stdin_secret"], "default-value",
        "{:?}",
        reply["message"]
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn named_neutral_login_fills_and_signs_after_rp_filtering() -> TestResult {
    let tmp = tempfile::tempdir()?;
    setup_enrolled_key(&tmp.path().join("keys"))?;
    let mut cfg = config(tmp.path());
    cfg.vaults.push(latch_daemon::VaultProviderConfig::Local {
        id: "work".into(),
        default: false,
    });
    let daemon = start(cfg).await?;
    let origin = "https://app.example.com";
    daemon.state().store_vault_item(&fill_test_item(
        "exact",
        origin,
        None,
        Some("exact-pass"),
        None,
        None,
        &[],
        true,
    ))?;
    let mut item = fill_test_item(
        "parent",
        "https://example.com",
        Some("user"),
        Some("work-password"),
        None,
        Some("example.com"),
        &[],
        true,
    );
    let login = item.login.as_mut().ok_or("login")?;
    for (name, rp) in [
        ("other", "other.example.com"),
        ("specific", "app.example.com"),
    ] {
        let mut pk = login.passkeys[0].clone();
        pk.rp_id = rp.into();
        pk.credential_id = b64::encode(name.as_bytes());
        login.passkeys.push(pk);
    }
    let shared = shared_store(&daemon)?;
    latch_vault::write_local_row(&*shared.lock().map_err(|_| "poison")?, "work", &item.into())?;
    let socket = daemon.browser_socket_path().ok_or("browser")?;
    let entries = browser_summaries(socket, origin, &["passkey"]).await?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].item_id, "parent");
    assert_eq!(entries[0].vault_id.as_deref(), Some("work"));
    assert_eq!(entries[0].passkeys.len(), 2);
    let mut list = browser_list(origin, &[]);
    list.rp_id = Some("example.com".into());
    let response: ListForOriginResponse =
        rpc_browser(socket, &BrowserRequest::ListForOrigin(list.clone())).await?;
    assert_eq!(response.items.len(), 1);
    let credential = b64::encode(b"parent");
    assert_eq!(
        response.items[0].passkeys,
        [latch_protocol::OriginPasskeySummary {
            credential_id: credential.clone(),
            rp_id: "example.com".into(),
        }]
    );
    assert_eq!(
        response.items[0].passkey_credential_ids,
        std::slice::from_ref(&credential)
    );
    list.rp_id = Some("other.example.com".into());
    assert!(
        daemon
            .state()
            .browser_list_for_origin(&list)
            .await
            .map_err(|e| e.message)?
            .items
            .is_empty()
    );
    let mut fill = browser_fill(origin, "parent", &["password"]);
    fill.vault_id = Some("work".into());
    let response: ResolveFillResponse =
        rpc_browser(socket, &BrowserRequest::ResolveFill(fill.clone())).await?;
    let ResolveFillResponse::Ok(response) = response else {
        return Err("fill denied".into());
    };
    assert_eq!(response.values.password.as_deref(), Some("work-password"));
    let assertion: SignPasskeyResponse = rpc_browser(
        socket,
        &BrowserRequest::SignPasskey(browser_passkey(&fill, "example.com")),
    )
    .await?;
    let SignPasskeyResponse::Ok(assertion) = assertion else {
        return Err("signing denied".into());
    };
    assert_eq!(assertion.credential_id_b64url, credential);
    daemon.shutdown().await;
    Ok(())
}

fn loopback_cap(port: u16, scheme: AuthScheme) -> CapabilityConfig {
    let mut cap = service_proxy_cap("service", "login", "127.0.0.1");
    cap.auth_scheme = scheme;
    cap.scheme = "http".into();
    cap.port = Some(port);
    cap.methods = vec!["GET".into()];
    cap.path_glob = "/data".into();
    cap.allow_private_ip = true;
    cap.service_prefix = Some("svc".into());
    cap.base_url_env = Some("SERVICE_URL".into());
    cap
}

async fn open_service(daemon: &DaemonHandle) -> TestResult<(Wire, String)> {
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let response = exchange(
        &mut wire,
        json!({
            "op":"run_open", "v":1, "id":"o", "session_id":"service", "cap_ids":["service"]
        }),
    )
    .await?;
    assert_eq!(response["code"], "ok", "{:?}", response["message"]);
    Ok((
        wire,
        response["payload"]["env"]["SERVICE_URL"]
            .as_str()
            .ok_or("service URL")?
            .into(),
    ))
}

#[tokio::test]
async fn static_basic_injects_encoded_login_and_redacts_both_forms() -> TestResult {
    use base64::Engine as _;
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut cap = loopback_cap(listener.local_addr()?.port(), AuthScheme::Basic);
    cap.default_max_uses = Some(2);
    cfg.capabilities.push(cap);
    let encoded = base64::engine::general_purpose::STANDARD.encode("demo:fixture-password");
    let expected = encoded.clone();
    let app = Router::new().route(
        "/data",
        get(move |headers: HeaderMap| {
            let expected = expected.clone();
            async move {
                if headers.get("authorization").and_then(|v| v.to_str().ok())
                    == Some(&format!("Basic {expected}"))
                {
                    (StatusCode::OK, format!("echo fixture-password {expected}"))
                } else {
                    (StatusCode::UNAUTHORIZED, "invalid header".to_owned())
                }
            }
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "login",
        "",
        Some("demo"),
        Some("fixture-password"),
        None,
        None,
        &[("custom", "demo:fixture-password")],
        false,
    ))?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for field in [None, Some("custom"), Some("password")] {
        daemon
            .state()
            .config
            .write()
            .map_err(|_| "config")?
            .capabilities[0]
            .vault_field = field.map(str::to_owned);
        daemon.state().reload_policy()?;
        let (_wire, base) = open_service(&daemon).await?;
        let response = client.get(format!("{base}/data")).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.text().await?;
        assert!(body.contains("echo"));
        assert!(!body.contains("fixture-password") && !body.contains(&encoded));
    }
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn oauth_single_use_refresh_rotates_across_runs_and_restart() -> TestResult {
    use latch_proxy::CredentialInjection;
    for mirror in [false, true] {
        let tmp = tempfile::tempdir()?;
        let mut cfg = config(tmp.path());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let counter = Arc::new(Mutex::new(0_u32));
        let app = Router::new()
            .route(
                "/token",
                post(
                    |State(sequence): State<Arc<Mutex<u32>>>,
                     Form(form): Form<HashMap<String, String>>| async move {
                        let mut current = sequence.lock().await;
                        let next = *current + 1;
                        if form.get("refresh_token") != Some(&format!("fixture-rt-{next}")) {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        *current = next;
                        Ok(Json(json!({"access_token":format!("fixture-at-{next}"),
                    "refresh_token":format!("fixture-rt-{}",next+1), "expires_in":15})))
                    },
                ),
            )
            .route(
                "/data",
                get(
                    |State(sequence): State<Arc<Mutex<u32>>>, headers: HeaderMap| async move {
                        let value = format!("Bearer fixture-at-{}", *sequence.lock().await);
                        if headers.get("authorization").and_then(|v| v.to_str().ok())
                            == Some(&value)
                        {
                            StatusCode::OK
                        } else {
                            StatusCode::UNAUTHORIZED
                        }
                    },
                ),
            )
            .with_state(counter.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mut cap = loopback_cap(addr.port(), AuthScheme::OAuth2AuthorizationCode);
        cap.oauth_token_url = Some(format!("http://{addr}/token"));
        cfg.capabilities.push(cap);
        let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
        let mut daemon =
            LatchDaemon::start(cfg.clone(), None, Some(unsealer.clone()), Vec::new()).await?;
        let mut item = fill_test_item(
            "login",
            "",
            Some("client"),
            None,
            None,
            None,
            &[("refresh_token", "fixture-rt-1"), ("unrelated", "keep")],
            false,
        );
        if mirror {
            item.folder_id = Some("personal".into());
        }
        daemon.state().store_vault_item(&item)?;
        let client = reqwest::Client::builder().no_proxy().build()?;
        for next in 1..=3 {
            if next == 3 {
                daemon.shutdown().await;
                daemon = LatchDaemon::start(cfg.clone(), None, Some(unsealer.clone()), Vec::new())
                    .await?;
            }
            let (_wire, base) = open_service(&daemon).await?;
            let url = url::Url::parse(&base)?;
            let (grant, key, _) = daemon
                .state()
                .run_registry
                .lookup_reverse(url.path())
                .ok_or("grant")?;
            let CredentialInjection::OAuth2AuthorizationCode(run) =
                &grant.reverse_routes[key].injection
            else {
                return Err("run exchanger".into());
            };
            {
                let routes = daemon.state().proxy_routing.read().map_err(|_| "routes")?;
                let CredentialInjection::OAuth2AuthorizationCode(configured) =
                    &routes.reverse_routes["svc"].injection
                else {
                    return Err("static exchanger".into());
                };
                assert!(Arc::ptr_eq(configured, run));
            }
            let response = client.get(format!("{base}/data")).send().await?;
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{}",
                response.text().await?
            );
            assert_eq!(*counter.lock().await, next);
            let db = shared_store(&daemon)?;
            let stored = cached_neutral(&*db.lock().map_err(|_| "poison")?, "login")?;
            assert_eq!(
                stored.provider_meta == latch_vault::LOCAL_PROVIDER_META,
                !mirror
            );
            let field = |name| {
                stored
                    .fields
                    .iter()
                    .find(|f| f.name == name)
                    .map(|f| f.value.as_str())
            };
            let access = format!("fixture-at-{next}");
            let refresh = format!("fixture-rt-{}", next + 1);
            assert_eq!(field("access_token"), Some(access.as_str()));
            assert_eq!(field("refresh_token"), Some(refresh.as_str()));
            assert!(
                field("expires_at").ok_or("expiry")?.parse::<i64>()?
                    > chrono::Utc::now().timestamp()
            );
            assert_eq!(field("unrelated"), Some("keep"));
            let needles = daemon
                .state()
                .secret_registry
                .read()
                .map_err(|_| "registry")?
                .all_needles();
            for value in [access, refresh] {
                assert!(needles.contains(&value.into_bytes()));
            }
        }
        server.abort();
        daemon.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn supplied_lease_applies_only_to_the_requested_signed_capability() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approval");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid, cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers = vec![relay(&socket)];
    let auto = service_proxy_cap("auto", "first", "a.example.com");
    let mut signed = service_proxy_cap("signed", "second", "b.example.com");
    signed.approval_tier = ApprovalTier::SignedApproval;
    cfg.capabilities = vec![auto, signed];
    let daemon = start(cfg).await?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut request =
        json!({"op":"run_open","id":"o","v":1,"session_id":"mixed","cap_ids":["auto","signed"]});
    let pending = exchange(&mut wire, request.clone()).await?;
    assert_eq!(pending["code"], "needs_approval");
    let grant = rpc_agent_as(
        sock,
        "mixed",
        AgentRequest::WaitApproval {
            request_id: pending["request_id"].as_str().ok_or("no approval")?.into(),
            timeout_secs: 5,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease,
        lease_token: Some(token),
    }) = grant.payload
    else {
        return Err("missing lease".into());
    };
    assert_eq!(lease.cap_id.as_str(), "signed");
    request["lease_token"] = json!(token);
    let mut foreign = request.clone();
    foreign["cap_ids"] = json!(["auto"]);
    assert_eq!(exchange(&mut wire, foreign).await?["code"], "denied");
    let opened = exchange(&mut wire, request).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    let proxy = url::Url::parse(opened["payload"]["proxy_url"].as_str().ok_or("proxy")?)?;
    let run = daemon
        .state()
        .run_registry
        .lookup_token(proxy.password().ok_or("token")?)
        .ok_or("run")?;
    assert_eq!(run.forward_routes.len(), 2);
    assert_eq!(run.forward_routes[0].cap_id.as_str(), "auto");
    assert_ne!(run.forward_routes[0].lease_token, token);
    assert_eq!(run.forward_routes[1].lease_token, token);
    assert_eq!(cards.lock().await.len(), 1);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn static_totp_materializes_in_env_and_stdin_with_literal_fallback() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let mut cap = static_browser_cap("code", "login", None, ApprovalTier::Auto);
    cap.verb = CapVerb::Exec;
    cap.vault_field = Some("totp".into());
    cap.env_var = Some("LOGIN_CODE".into());
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    let seed = "JBSWY3DPEHPK3PXP";
    let config = latch_crypto::totp::TotpConfig::parse(seed)?;
    for totp in [Some(seed), None] {
        daemon.state().store_vault_item(&fill_test_item(
            "login",
            "",
            None,
            None,
            totp,
            None,
            &[("totp", "literal")],
            false,
        ))?;
        for stdin in [false, true] {
            let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
            let now = || u64::try_from(chrono::Utc::now().timestamp()).unwrap_or_default();
            let before = now();
            let opened = exchange(&mut wire,json!({"v":1,"id":"o","op":"run_open","session_id":"totp","cap_ids":["code"],"stdin":stdin,"command":["test"]})).await?;
            assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
            let exec = &opened["payload"]["exec_env"];
            let value = if stdin {
                &exec["stdin_secret"]
            } else {
                &exec["env"]["LOGIN_CODE"]
            };
            let value = value.as_str().ok_or("missing value")?;
            if totp.is_some() {
                assert_eq!(value.len(), 6);
                assert!(value.bytes().all(|b| b.is_ascii_digit()));
                assert!(
                    value == config.generate_at(before)? || value == config.generate_at(now())?
                );
            } else {
                assert_eq!(value, "literal");
            }
        }
    }
    daemon.shutdown().await;
    Ok(())
}
