use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use latch_bitwarden::{
    BitwardenClient, CipherLogin, CipherLoginUri, DecryptedField, DecryptedLogin, DecryptedPasskey,
    DecryptedUri, PreloginRequest, PreloginResponse, SyncCipher, SyncCollection, SyncFolder,
    SyncOptions, SyncOrganization, SyncProfile, SyncResponse, TokenResponse, VaultItem,
    load_cached_item,
};
use latch_crypto::bitwarden::{RsaCipherType, SymmetricKey, encrypt_type2, wrap_rsa_key};
use latch_crypto::kdf::{
    KdfPolicy, KdfSpec, derive_master_key_with_policy, derive_master_password_hash,
    stretch_master_key,
};
use latch_crypto::store::{VaultMasterKey, VaultStore};
use latch_daemon::elevation::build_capability_approval_payload;
use latch_daemon::state::ApprovalPlane;
use latch_daemon::{
    AuthScheme, BitwardenConfig, CapabilityConfig, DaemonConfig, DaemonHandle, DaemonSection,
    ElevationSocketRequest, ElevationSocketResult, LatchDaemon, VaultBackend, VaultConfig,
    canonicalize_handover_output_path, format_handover_export_target,
};
use latch_platform::MemoryUnsealer;
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, AgentEnvelope, AgentRequest,
    AgentResponse, AgentResponsePayload, ApprovalResponse, ApprovalTier, BitwardenSyncCredentials,
    BrowserRequest, CapId, CapVerb, CapabilityApprovalPayload, CapabilityApprovalSpec,
    CaptureCheckRequest, CaptureCheckResponse, CaptureSecretRequest, CaptureSecretResponse,
    CaptureSummary, DecisionCode, DestructiveAction, FillFailureCode, FillFailureResponse,
    HttpRunMode, KeyFile, LATCH_CAPABILITY_CONTEXT, ListForOriginRequest, ListForOriginResponse,
    OriginItemSummary, PendingState, RedactedExecEnv, ResolveFillRequest, ResolveFillResponse,
    SignPasskeyRequest, SignPasskeyResponse, VaultItemKind, b64, decode_ndjson_line,
    encode_ndjson_line, key_id, signed_message,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use rsa::pkcs8::EncodePrivateKey as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{Mutex, oneshot};

#[path = "v2_e2e/generate_e2e.rs"]
mod generate_e2e;
#[path = "v2_e2e/vault_exec.rs"]
mod vault_exec;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

async fn rpc_agent(
    sock: &Path,
    request: AgentRequest,
) -> Result<AgentResponse, Box<dyn std::error::Error>> {
    rpc_agent_as(sock, "agent-inspection", request).await
}

async fn rpc_agent_as(
    sock: &Path,
    session: &str,
    request: AgentRequest,
) -> Result<AgentResponse, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    let line = encode_ndjson_line(&AgentEnvelope {
        v: 1,
        id: "agent-v2".to_owned(),
        session_id: session.to_owned(),
        request,
    })?;
    stream.write_all(line.as_bytes()).await?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).await?;
    Ok(decode_ndjson_line(&reply)?)
}

/// `run_open` that releases one blind capture or one vault item field to a child process.
fn release_request(
    capture_id: Option<&str>,
    item_id: Option<&str>,
    field: Option<&str>,
    env_var: Option<&str>,
    stdin: bool,
) -> AgentRequest {
    AgentRequest::RunOpen {
        cap_ids: Vec::new(),
        adhoc_routes: Vec::new(),
        mode: HttpRunMode::Auto,
        env_refs: Vec::new(),
        lease_token: None,
        wait_timeout_secs: None,
        capture_id: capture_id.map(str::to_owned),
        item_id: item_id.map(str::to_owned),
        field: field.map(str::to_owned),
        env_var: env_var.map(str::to_owned),
        stdin,
        command: vec![
            "demo\n\u{202e}program".to_owned(),
            "private-argument".to_owned(),
        ],
        vault_id: None,
    }
}

/// The secret a `run_open` released to the child process.
fn released_exec_env(reply: AgentResponse) -> TestResult<RedactedExecEnv> {
    match reply.payload {
        Some(AgentResponsePayload::RunOpened(mut opened)) => opened
            .exec_env
            .take()
            .ok_or_else(|| "run_open released no secret".into()),
        _ => Err(format!(
            "expected run_opened, got {:?} {:?}",
            reply.code, reply.message
        )
        .into()),
    }
}

async fn last_sync(sock: &Path) -> Result<Option<i64>, Box<dyn std::error::Error>> {
    let response = rpc_agent(sock, AgentRequest::Status).await?;
    let Some(AgentResponsePayload::Status { last_sync_unix, .. }) = response.payload else {
        return Err("missing agent status".into());
    };
    Ok(last_sync_unix)
}

async fn rpc_admin(
    sock: &Path,
    request: AdminRequest,
) -> Result<AdminResponse, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    let line = encode_ndjson_line(&AdminEnvelope {
        v: 1,
        id: "adm-v2".to_owned(),
        request,
    })?;
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    Ok(decode_ndjson_line(&resp_line)?)
}

async fn rpc_browser<Resp: serde::de::DeserializeOwned>(
    sock: &Path,
    req: &BrowserRequest,
) -> Result<Resp, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    let line = encode_ndjson_line(req)?;
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    Ok(decode_ndjson_line(&resp_line)?)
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
        label: "Test Hardware Key".to_owned(),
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

fn base_daemon_section(tmp: &Path, keys_dir: &Path, profile: Option<&str>) -> DaemonSection {
    DaemonSection {
        agent_socket: tmp.join("agent.sock"),
        browser_socket: Some(tmp.join("browser.sock")),
        admin_socket: tmp.join("admin.sock"),
        ssh_agent_socket: Some(tmp.join("ssh-agent.sock")),
        reverse_proxy_addr: Some("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())),
        forward_proxy_addr: Some("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())),
        vault_db_path: tmp.join("vault.sqlite"),
        audit_log_path: tmp.join("audit.jsonl"),
        audit_head_path: tmp.join("audit.head"),
        keys_dirs: vec![keys_dir.to_path_buf()],
        backup_dir: None,
        user: "alice".to_owned(),
        hostname: "workstation".to_owned(),
        machine_id: b64::encode(&[0x33u8; 32]),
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
        profile: profile.map(str::to_owned),
        allow_vault_browser_fill: false,
        default_browser_fill_tier: ApprovalTier::SignedApproval,
        default_vault_exec_tier: ApprovalTier::SignedApproval,
        capture_exec_approval_tier: ApprovalTier::Auto,
        capture_save_approval_tier: ApprovalTier::Auto,
        generate_login_approval_tier: ApprovalTier::Auto,
        generate_alias_approval_tier: ApprovalTier::Auto,
        auto_sync_interval_secs: None,
    }
}

/// Spawns a mock `elevation.sock` relay that verifies canonical payload structure, records
/// every received `CapabilityApprovalPayload`, signs with `LATCH_CAPABILITY_CONTEXT`, and reads
/// back `ElevationSocketResult`.
async fn spawn_mock_relay(
    sock_path: &Path,
    signing_key: SigningKey,
    approver_key_id: String,
    observed: Arc<Mutex<Vec<CapabilityApprovalPayload>>>,
) -> Result<oneshot::Sender<()>, Box<dyn std::error::Error>> {
    let listener = UnixListener::bind(sock_path)?;
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let sk = signing_key.clone();
                    let kid = approver_key_id.clone();
                    let obs = Arc::clone(&observed);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let Ok(req) = decode_ndjson_line::<ElevationSocketRequest>(&line) else {
                            return;
                        };
                        let Some(payload_bytes) = b64::decode(&req.payload) else {
                            return;
                        };
                        let Ok(parsed) = CapabilityApprovalPayload::from_canonical_bytes(&payload_bytes) else {
                            return;
                        };
                        obs.lock().await.push(parsed);

                        let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
                        let resp_json = serde_json::json!({
                            "type": "response",
                            "decision": "approve",
                            "keyId": kid,
                            "alg": "es256-der",
                            "signature": b64::encode(sig.as_bytes()),
                        });
                        if let Ok(resp_line) = encode_ndjson_line(&resp_json) {
                            let _ = w.write_all(resp_line.as_bytes()).await;
                            let _ = w.flush().await;
                        }
                        let mut res_line = String::new();
                        if reader.read_line(&mut res_line).await.unwrap_or(0) > 0 {
                            let _ = decode_ndjson_line::<ElevationSocketResult>(&res_line);
                        }
                    });
                }
            }
        }
    });
    Ok(tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dynamic_vault_browser_fill_psl_signed_approval_and_auto_opt_in() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let relay_sock = tmp.path().join("elevation.sock");
    let observed_payloads = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown =
        spawn_mock_relay(&relay_sock, sk, kid, Arc::clone(&observed_payloads)).await?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, Some("work"));
    daemon_sec.allow_vault_browser_fill = true;

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![latch_daemon::ApproverConfig::RelaySocket {
            name: "relay".into(),
            socket: relay_sock,
        }],
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;

    // 1. Login item with saved URI `https://samsonite.com` (default SignedApproval, browser_fillable=true)
    daemon.state().store_vault_item(&VaultItem {
        id: "uuid-samsonite-001".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "MY SAMSONITE".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("traveler@example.com".to_owned()),
            password: Some("luggage-secret-777".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::domain_default("https://samsonite.com")],
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    // 2. Login item with `latch.approval_tier = auto` opt-in
    daemon.state().store_vault_item(&VaultItem {
        id: "uuid-auto-002".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "Auto Demo".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("auto@example.com".to_owned()),
            password: Some("auto-secret-123".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::domain_default("https://www.autodemo.com")],
            passkeys: Vec::new(),
        }),
        fields: vec![DecryptedField {
            name: "latch.approval_tier".to_owned(),
            value: " auto ".to_owned(),
            field_type: 0,
        }],
    })?;

    // 3. Public-suffix shared hosting item (`a.github.io`) must NEVER match `b.github.io`
    daemon.state().store_vault_item(&VaultItem {
        id: "uuid-ghpages-003".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "Tenant A".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("a".to_owned()),
            password: Some("tenant-a-secret".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::domain_default("https://a.github.io")],
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    // ListForOrigin on `https://my.samsonite.com` matches `https://samsonite.com` via PSL and returns canonical `page_origin`!
    let list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-1".to_owned(),
            origin: "https://my.samsonite.com".to_owned(),
            frame_origin: "https://my.samsonite.com".to_owned(),
            session_id: "sess-1".to_owned(),
        }),
    )
    .await?;
    assert!(list.ok);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].item_id, "uuid-samsonite-001");
    assert_eq!(list.items[0].origin, "https://my.samsonite.com");
    assert!(list.items[0].requires_approval);

    // `b.github.io` MUST NOT match `a.github.io`!
    let gh_list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-gh".to_owned(),
            origin: "https://b.github.io".to_owned(),
            frame_origin: "https://b.github.io".to_owned(),
            session_id: "sess-1".to_owned(),
        }),
    )
    .await?;
    assert!(gh_list.items.is_empty());

    // ResolveFill with mismatched form_action_origin MUST fail OriginMismatch even on same base domain!
    let bad_form: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "rf-bad-form".to_owned(),
            origin: "https://my.samsonite.com".to_owned(),
            frame_origin: "https://my.samsonite.com".to_owned(),
            form_action_origin: "https://samsonite.com".to_owned(),
            item_id: "uuid-samsonite-001".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "sign in".to_owned(),
            session_id: "sess-1".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: b64::encode(&[0x10u8; 32]),
        }),
    )
    .await?;
    assert!(matches!(
        bad_form,
        ResolveFillResponse::Err(ref e) if e.code == FillFailureCode::OriginMismatch
    ));

    // First ResolveFill for Samsonite triggers Tier 2 SignedApproval via mock relay!
    let nonce = b64::encode(&[0x44u8; 32]);
    let fill_req = ResolveFillRequest {
        vault_id: None,
        wait_timeout_secs: None,
        v: 1,
        id: "rf-1".to_owned(),
        origin: "https://my.samsonite.com".to_owned(),
        frame_origin: "https://my.samsonite.com".to_owned(),
        form_action_origin: "https://my.samsonite.com".to_owned(),
        item_id: "uuid-samsonite-001".to_owned(),
        fields: vec!["username".to_owned(), "password".to_owned()],
        purpose: "sign in to account".to_owned(),
        session_id: "sess-1".to_owned(),
        tab_id: "tab-1".to_owned(),
        nonce: nonce.clone(),
    };
    let first: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(fill_req.clone()),
    )
    .await?;
    let req_id = match first {
        ResolveFillResponse::Err(e) => {
            assert_eq!(e.code, FillFailureCode::NeedsApproval);
            e.request_id.ok_or("missing request_id on NeedsApproval")?
        }
        ResolveFillResponse::Ok(_) => return Err("expected NeedsApproval on first call".into()),
    };

    // Wait for mock relay to sign and deliver the hardware approval
    let _ = daemon
        .state()
        .wait_for_approval(
            ApprovalPlane::Agent,
            latch_platform::current_uid(),
            &req_id,
            10,
        )
        .await;

    // Verify approval payload: host.name has `[work]` profile label and target has `via samsonite.com`!
    {
        let obs = observed_payloads.lock().await;
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].host.name, "workstation [work]");
        assert_eq!(
            obs[0].capability.id.as_str(),
            "latch.browser_fill.uuid-samsonite-001"
        );
        assert_eq!(
            obs[0].capability.target,
            "https://my.samsonite.com login fill (item: MY SAMSONITE, via samsonite.com)"
        );
        assert_eq!(obs[0].capability.max_uses, 100);
    }

    // Retry with same `(origin, item_id, nonce)` immediately succeeds and returns canonical `page_origin`!
    let second: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(fill_req.clone()),
    )
    .await?;
    match second {
        ResolveFillResponse::Ok(ok) => {
            assert_eq!(ok.origin, "https://my.samsonite.com");
            assert_eq!(ok.values.username.as_deref(), Some("traveler@example.com"));
            assert_eq!(ok.values.password.as_deref(), Some("luggage-secret-777"));
        }
        ResolveFillResponse::Err(e) => return Err(format!("expected ok retry, got {e:?}").into()),
    }

    // Third attempt with the SAME nonce reuses the 5-use lease without another approval!
    let third: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(fill_req),
    )
    .await?;
    assert!(matches!(third, ResolveFillResponse::Ok(_)));
    assert_eq!(observed_payloads.lock().await.len(), 1);

    // Item with `latch.approval_tier = auto` works immediately without approval!
    let auto_list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-auto".to_owned(),
            origin: "https://login.autodemo.com".to_owned(),
            frame_origin: "https://login.autodemo.com".to_owned(),
            session_id: "sess-1".to_owned(),
        }),
    )
    .await?;
    assert_eq!(auto_list.items.len(), 1);
    assert!(!auto_list.items[0].requires_approval);
    assert_eq!(auto_list.items[0].origin, "https://login.autodemo.com");

    let auto_fill: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "rf-auto".to_owned(),
            origin: "https://login.autodemo.com".to_owned(),
            frame_origin: "https://login.autodemo.com".to_owned(),
            form_action_origin: "https://login.autodemo.com".to_owned(),
            item_id: "uuid-auto-002".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "auto sign in".to_owned(),
            session_id: "sess-1".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: b64::encode(&[0x55u8; 32]),
        }),
    )
    .await?;
    match auto_fill {
        ResolveFillResponse::Ok(ok) => {
            assert_eq!(ok.origin, "https://login.autodemo.com");
            assert_eq!(ok.values.password.as_deref(), Some("auto-secret-123"));
        }
        ResolveFillResponse::Err(e) => {
            return Err(format!("expected auto fill ok, got {e:?}").into());
        }
    }

    let _ = relay_shutdown.send(());
    daemon.shutdown().await;
    Ok(())
}

async fn fill_as(
    sock: &Path,
    session_id: &str,
    origin: &str,
    item_id: &str,
    fields: &[&str],
    nonce_byte: u8,
) -> Result<ResolveFillResponse, Box<dyn std::error::Error>> {
    rpc_browser(
        sock,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: format!("rf-{session_id}-{item_id}-{nonce_byte}"),
            origin: origin.to_owned(),
            frame_origin: origin.to_owned(),
            form_action_origin: origin.to_owned(),
            item_id: item_id.to_owned(),
            fields: fields.iter().map(|f| (*f).to_owned()).collect(),
            purpose: "sign in".to_owned(),
            session_id: session_id.to_owned(),
            tab_id: "tab-multi".to_owned(),
            nonce: b64::encode(&[nonce_byte; 32]),
        }),
    )
    .await
}

fn expect_needs_approval(resp: ResolveFillResponse, what: &str) -> Result<String, String> {
    match resp {
        ResolveFillResponse::Err(e) if e.code == FillFailureCode::NeedsApproval => e
            .request_id
            .ok_or_else(|| format!("{what}: NeedsApproval without request_id")),
        other @ (ResolveFillResponse::Ok(_) | ResolveFillResponse::Err(_)) => {
            Err(format!("{what}: expected NeedsApproval, got {other:?}"))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dynamic_browser_fill_approval_covers_100_fills_on_one_binding() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let relay_sock = tmp.path().join("elevation.sock");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown = spawn_mock_relay(&relay_sock, sk, kid, Arc::clone(&observed)).await?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    daemon_sec.allow_vault_browser_fill = true;

    let mut static_cap = static_browser_cap(
        "test.static.three",
        "item-static",
        Some("https://static.example"),
        ApprovalTier::SignedApproval,
    );
    static_cap.default_max_uses = Some(3);
    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![latch_daemon::ApproverConfig::RelaySocket {
            name: "relay".into(),
            socket: relay_sock,
        }],
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: vec![static_cap],
    };
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    for item in [
        fill_test_item(
            "item-a",
            "https://example.com",
            Some("alice@example.com"),
            Some("alice-pw"),
            Some("JBSWY3DPEHPK3PXP"),
            None,
            &[],
            false,
        ),
        fill_test_item(
            "item-b",
            "https://example.com",
            Some("bob@example.com"),
            Some("bob-pw"),
            None,
            None,
            &[],
            false,
        ),
        fill_test_item(
            "item-static",
            "https://static.example",
            Some("static@example.com"),
            Some("static-pw"),
            None,
            None,
            &[],
            false,
        ),
    ] {
        daemon.state().store_vault_item(&item)?;
    }
    let sock = daemon.browser_socket_path().ok_or("listener disabled")?;
    let login = "https://login.example.com";

    let req_id = expect_needs_approval(
        fill_as(sock, "sess-a", login, "item-a", &["username"], 0x61).await?,
        "first fill",
    )?;
    let _ = daemon
        .state()
        .wait_for_approval(
            ApprovalPlane::Agent,
            latch_platform::current_uid(),
            &req_id,
            10,
        )
        .await;
    {
        let obs = observed.lock().await;
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].capability.id.as_str(), "latch.browser_fill.item-a");
        assert_eq!(obs[0].capability.max_uses, 100);
    }

    let username = fill_as(sock, "sess-a", login, "item-a", &["username"], 0x61).await?;
    assert!(matches!(
        username,
        ResolveFillResponse::Ok(ref ok) if ok.values.username.as_deref() == Some("alice@example.com")
            && ok.values.password.is_none()
    ));
    let password = fill_as(sock, "sess-a", login, "item-a", &["password"], 0x61).await?;
    assert!(matches!(
        password,
        ResolveFillResponse::Ok(ref ok) if ok.values.password.as_deref() == Some("alice-pw")
            && ok.values.username.is_none()
    ));
    assert_eq!(observed.lock().await.len(), 1);

    let other_origin = expect_needs_approval(
        fill_as(
            sock,
            "sess-a",
            "https://www.example.com",
            "item-a",
            &["password"],
            0x61,
        )
        .await?,
        "different origin",
    )?;
    let other_item = expect_needs_approval(
        fill_as(sock, "sess-a", login, "item-b", &["password"], 0x61).await?,
        "different item",
    )?;
    let other_session = expect_needs_approval(
        fill_as(sock, "sess-b", login, "item-a", &["password"], 0x61).await?,
        "different session",
    )?;
    let other_nonce = expect_needs_approval(
        fill_as(sock, "sess-a", login, "item-a", &["password"], 0x62).await?,
        "different nonce",
    )?;
    let fresh_ids: HashSet<&String> = [
        &req_id,
        &other_origin,
        &other_item,
        &other_session,
        &other_nonce,
    ]
    .into_iter()
    .collect();
    assert_eq!(fresh_ids.len(), 5);
    for id in [&other_origin, &other_item, &other_session, &other_nonce] {
        let _ = daemon
            .state()
            .wait_for_approval(ApprovalPlane::Agent, latch_platform::current_uid(), id, 10)
            .await;
    }
    assert_eq!(observed.lock().await.len(), 5);

    let totp = fill_as(sock, "sess-a", login, "item-a", &["totp"], 0x61).await?;
    assert!(matches!(
        totp,
        ResolveFillResponse::Ok(ref ok) if ok.values.totp.as_deref().is_some_and(|c| c.len() == 6)
    ));
    for fields in [&["username", "password"][..], &["password"][..]] {
        let retry = fill_as(sock, "sess-a", login, "item-a", fields, 0x61).await?;
        assert!(
            matches!(retry, ResolveFillResponse::Ok(_)),
            "fill {fields:?} should reuse the lease, got {retry:?}"
        );
    }
    assert_eq!(observed.lock().await.len(), 5);

    for _ in 5..100 {
        assert!(matches!(
            fill_as(sock, "sess-a", login, "item-a", &["password"], 0x61).await?,
            ResolveFillResponse::Ok(_)
        ));
    }
    assert_eq!(observed.lock().await.len(), 5);
    let renewal = expect_needs_approval(
        fill_as(sock, "sess-a", login, "item-a", &["password"], 0x61).await?,
        "101st fill",
    )?;
    assert!(!fresh_ids.contains(&renewal));
    let _ = daemon
        .state()
        .wait_for_approval(
            ApprovalPlane::Agent,
            latch_platform::current_uid(),
            &renewal,
            10,
        )
        .await;
    {
        let obs = observed.lock().await;
        assert_eq!(obs.len(), 6);
        assert_eq!(obs[5].capability.id.as_str(), "latch.browser_fill.item-a");
        assert_eq!(obs[5].capability.max_uses, 100);
    }
    let renewed = fill_as(sock, "sess-a", login, "item-a", &["password"], 0x61).await?;
    assert!(matches!(
        renewed,
        ResolveFillResponse::Ok(ref ok) if ok.values.password.as_deref() == Some("alice-pw")
    ));

    let static_req = expect_needs_approval(
        fill_as(
            sock,
            "sess-a",
            "https://static.example",
            "item-static",
            &["password"],
            0x63,
        )
        .await?,
        "static fill",
    )?;
    let _ = daemon
        .state()
        .wait_for_approval(
            ApprovalPlane::Agent,
            latch_platform::current_uid(),
            &static_req,
            10,
        )
        .await;
    {
        let obs = observed.lock().await;
        let last = obs.last().ok_or("missing static payload")?;
        assert_eq!(last.capability.id.as_str(), "test.static.three");
        assert_eq!(last.capability.max_uses, 3);
    }

    let _ = relay_shutdown.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bitwarden_on_demand_auto_sync_uses_user_key_without_storing_master_password() -> TestResult
{
    struct MutableBwState {
        expected_pw_hash: String,
        api_client_id: String,
        api_client_secret: String,
        sync_response: SyncResponse,
        client_cred_grants: usize,
        password_grants: usize,
    }

    let email = "alice@example.com";
    let master_pw = "bw-auto-sync-never-stored-pw-999";
    let test_kdf = KdfPolicy::custom_for_tests(1_000, 1024, 1);
    let master_key = derive_master_key_with_policy(
        master_pw.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf,
    )?;
    let pw_hash = derive_master_password_hash(&master_key, master_pw.as_bytes())?;
    let stretched = stretch_master_key(&master_key)?;
    let user_key = SymmetricKey::generate_v1()?;
    let protected_user_key = encrypt_type2(
        stretched.enc_key(),
        stretched.mac_key(),
        user_key.to_secret_bytes().as_slice(),
    )?;

    let mut rng = OsRng;
    let user_rsa = RsaPrivateKey::new(&mut rng, 2048)?;
    let user_rsa_pub = RsaPublicKey::from(&user_rsa);
    let protected_priv = user_key.encrypt(user_rsa.to_pkcs8_der()?.as_bytes())?;
    let org_key = SymmetricKey::generate_v1()?;
    let wrapped_org_key = wrap_rsa_key(
        &user_rsa_pub,
        RsaCipherType::OaepSha256,
        org_key.to_secret_bytes().as_slice(),
    )?;

    let initial_sync = SyncResponse {
        profile: SyncProfile {
            id: "u-auto-1".to_owned(),
            email: email.to_owned(),
            key: protected_user_key,
            private_key: Some(protected_priv),
            organizations: vec![SyncOrganization {
                id: "org-1".to_owned(),
                name: "Org".to_owned(),
                key: wrapped_org_key,
            }],
        },
        folders: Vec::new(),
        collections: vec![SyncCollection {
            id: "col-agents".to_owned(),
            organization_id: "org-1".to_owned(),
            name: org_key.encrypt(b"Agents")?,
        }],
        ciphers: Vec::new(),
    };

    let bw_state = Arc::new(Mutex::new(MutableBwState {
        expected_pw_hash: pw_hash,
        api_client_id: "user.auto-id".to_owned(),
        api_client_secret: "auto-api-secret".to_owned(),
        sync_response: initial_sync,
        client_cred_grants: 0,
        password_grants: 0,
    }));

    let app = Router::new()
        .route(
            "/identity/accounts/prelogin",
            post(|Json(_req): Json<PreloginRequest>| async {
                Json(PreloginResponse {
                    kdf: 1,
                    kdf_iterations: 2,
                    kdf_memory: Some(4),
                    kdf_parallelism: Some(1),
                })
            }),
        )
        .route(
            "/identity/connect/token",
            post(
                |State(st): State<Arc<Mutex<MutableBwState>>>,
                 Form(form): Form<HashMap<String, String>>| async move {
                    let mut g = st.lock().await;
                    match form.get("grant_type").map(String::as_str) {
                        Some("client_credentials") => {
                            if form.get("client_id").map(String::as_str)
                                != Some(g.api_client_id.as_str())
                                || form.get("client_secret").map(String::as_str)
                                    != Some(g.api_client_secret.as_str())
                            {
                                return Err(StatusCode::UNAUTHORIZED);
                            }
                            g.client_cred_grants += 1;
                        }
                        Some("password") => {
                            if form.get("password").map(String::as_str)
                                != Some(g.expected_pw_hash.as_str())
                            {
                                return Err(StatusCode::UNAUTHORIZED);
                            }
                            g.password_grants += 1;
                        }
                        _ => return Err(StatusCode::BAD_REQUEST),
                    }
                    Ok(Json(TokenResponse {
                        access_token: "auto-bearer-tok".to_owned(),
                        expires_in: 3600,
                        token_type: "Bearer".to_owned(),
                        refresh_token: None,
                        key: Some(g.sync_response.profile.key.clone()),
                        private_key: g.sync_response.profile.private_key.clone(),
                        kdf: Some(1),
                        kdf_iterations: Some(2),
                        kdf_memory: Some(4),
                        kdf_parallelism: Some(1),
                    }))
                },
            ),
        )
        .route(
            "/api/sync",
            get(
                |State(st): State<Arc<Mutex<MutableBwState>>>, headers: HeaderMap| async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer auto-bearer-tok")
                    {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    let g = st.lock().await;
                    Ok(Json(g.sync_response.clone()))
                },
            ),
        )
        .with_state(Arc::clone(&bw_state));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (bw_tx, bw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = bw_rx.await;
            })
            .await;
    });

    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let _ = setup_enrolled_key(&keys_dir)?;
    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    daemon_sec.allow_vault_browser_fill = true;
    let db_path = daemon_sec.vault_db_path.clone();

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: daemon_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
            capture_folder_id: None,
            login_folder_id: None,
            base_url: format!("http://{addr}"),
            device_identifier: "latch-auto-sync-dev".to_owned(),
            allowed_collection_ids: vec!["col-agents".to_owned()],
            allowed_folder_ids: Vec::new(),
            include_personal_logins: false,
            email: Some(email.to_owned()),
            api_client_id: Some("user.auto-id".to_owned()),
            test_kdf_policy: true,
        }),
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg.clone(), None, Some(unsealer.clone()), Vec::new()).await?;
    assert_eq!(last_sync(daemon.agent_socket_path()).await?, None);

    let local_id = standard::restore_local_backup(&daemon).await?;

    // 1. Initial sync with API key + master password (`save_credentials = true`)
    let sync_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: Some(BitwardenSyncCredentials {
                master_password: Some(master_pw.to_owned()),
                api_client_id: Some("user.auto-id".to_owned()),
                api_client_secret: Some("auto-api-secret".to_owned()),
            }),
            save_credentials: true,
        },
    )
    .await?;
    assert_eq!(sync_resp.code, DecisionCode::Ok);
    assert!(last_sync(daemon.agent_socket_path()).await?.is_some());

    // The empty Bitwarden snapshot prunes missing mirror rows, never restored local rows.
    {
        let shared = standard::shared_store(&daemon)?;
        let db = shared.lock().map_err(|_| "poison")?;
        let local = cached_neutral(&db, &local_id)?;
        assert_eq!(local.provider_meta, latch_vault::LOCAL_PROVIDER_META);
        assert_eq!(
            local.notes.as_ref().map(|n| n.as_str()),
            Some("backup-fixture-value")
        );
    }

    // Master password must NEVER appear anywhere in SQLite on disk OR in sealed metadata!
    let db_bytes = std::fs::read(&db_path)?;
    assert!(
        !db_bytes
            .windows(master_pw.len())
            .any(|w| w == master_pw.as_bytes())
    );
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        let sealed = store
            .get_sealed_meta("bitwarden_auto_sync_v2")?
            .ok_or("missing sealed auto sync meta")?;
        let sealed_text = String::from_utf8_lossy(sealed.as_slice());
        assert!(!sealed_text.contains(master_pw));
        assert!(sealed_text.contains("user_key_b64"));
    }

    // 2. Mutate mock Bitwarden server to add a new Samsonite Login item (`https://samsonite.com`)
    {
        let mut g = bw_state.lock().await;
        g.sync_response.ciphers.push(SyncCipher {
            reprompt: 0,
            attachments: Vec::new(),
            id: "bw-samsonite-new".to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T05:00:00Z".to_owned(),
            deleted_date: None,
            organization_id: Some("org-1".to_owned()),
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            key: None,
            data: None,
            name: Some(org_key.encrypt(b"MY SAMSONITE")?),
            notes: None,
            login: Some(CipherLogin {
                username: Some(org_key.encrypt(b"samsonite-user")?),
                password: Some(org_key.encrypt(b"samsonite-pw")?),
                totp: None,
                uris: vec![CipherLoginUri {
                    uri: Some(org_key.encrypt(b"https://samsonite.com")?),
                    r#match: Some(0),
                }],
                fido2_credentials: Vec::new(),
            }),
            fields: Vec::new(),
        });
    }

    // 3. Query `browser_list_for_origin("https://my.samsonite.com")`: misses local cache ->
    //    triggers on-demand sync via `client_credentials` + cached `UserKey` (zero master password!)
    //    and immediately returns the newly added item with canonical `page_origin`!
    let list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-miss".to_owned(),
            origin: "https://my.samsonite.com".to_owned(),
            frame_origin: "https://my.samsonite.com".to_owned(),
            session_id: "sess-auto".to_owned(),
        }),
    )
    .await?;
    assert!(list.ok);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].item_id, "bw-samsonite-new");
    assert_eq!(list.items[0].name, "MY SAMSONITE");
    assert_eq!(list.items[0].origin, "https://my.samsonite.com");

    {
        let g = bw_state.lock().await;
        assert_eq!(g.password_grants, 0);
        assert_eq!(g.client_cred_grants, 2);
    }

    // Start with a stale cached item and no in-process freshness or throttle history.
    daemon.shutdown().await;
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    let agent = daemon.agent_socket_path();
    assert_eq!(last_sync(agent).await?, None);
    let origin = "https://my.samsonite.com";
    let inspect = |field: &str, refresh| AgentRequest::ListOriginLogins {
        origin: "https://MY.samsonite.com:443/".to_owned(),
        fields: vec![field.to_owned()],
        refresh,
    };
    let stale = rpc_agent(agent, inspect("totp", false)).await?;
    assert!(
        matches!(stale.payload, Some(AgentResponsePayload::OriginLogins { items, .. }) if items.is_empty())
    );
    let invalid = rpc_agent(
        agent,
        AgentRequest::ListOriginLogins {
            origin: "https://my.samsonite.com/login?private".to_owned(),
            fields: Vec::new(),
            refresh: true,
        },
    )
    .await?;
    assert_eq!(invalid.code, DecisionCode::OriginMismatch);
    assert_eq!(bw_state.lock().await.client_cred_grants, 2);

    {
        // Hold the mock server until both requests have read the stale item.
        let mut server = bw_state.lock().await;
        let item = &mut server.sync_response.ciphers[0];
        item.revision_date = "2026-12-11T06:00:00Z".to_owned();
        item.login.as_mut().ok_or("missing login")?.totp =
            Some(org_key.encrypt(b"JBSWY3DPEHPK3PXP")?);
        item.fields.push(latch_bitwarden::CipherField {
            name: Some(org_key.encrypt(b"latch.approval_tier")?),
            value: Some(org_key.encrypt(b"auto")?),
            field_type: 0,
        });
        let fill = browser_fill(origin, "bw-samsonite-new", &["totp"]);
        let list = browser_list(origin, &["totp"]);
        let mut resolving = std::pin::pin!(daemon.state().browser_resolve_fill(42, &fill));
        let mut listing = std::pin::pin!(daemon.state().browser_list_for_origin(&list));
        assert_pending(resolving.as_mut());
        assert_pending(listing.as_mut());
        assert_eq!(daemon.state().last_sync_unix(), None);
        drop(server);
        let (resolved, results) = tokio::join!(resolving, listing);
        assert!(
            matches!(resolved, ResolveFillResponse::Ok(ref ok) if ok.values.totp.as_ref().is_some_and(|code| code.len() == 6)),
            "{resolved:?}"
        );
        let refreshed = results.map_err(|e| e.message)?;
        assert_eq!(summary_ids(&refreshed.items), ["bw-samsonite-new"]);
    }
    let fresh = last_sync(agent)
        .await?
        .ok_or("missing successful auto-sync timestamp")?;
    let audit_before = daemon.state().audit_verify()?.entries_verified;
    let response = rpc_agent(agent, inspect("totp", true)).await?;
    assert_eq!(response.code, DecisionCode::Ok);
    let Some(AgentResponsePayload::OriginLogins {
        origin: canonical,
        items,
    }) = response.payload
    else {
        return Err("agent did not return origin logins".into());
    };
    assert_eq!(canonical, origin);
    assert_eq!(summary_ids(&items), ["bw-samsonite-new"]);
    assert_eq!(items[0].fields, ["username", "password", "totp"]);
    assert_eq!(
        daemon.state().audit_verify()?.entries_verified,
        audit_before + 1
    );
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    let event: serde_json::Value =
        serde_json::from_str(audit.lines().last().ok_or("missing audit event")?)?;
    assert_eq!(event["dest_host"], origin);
    assert_eq!(event["caller_uid"], latch_platform::current_uid());
    assert_eq!(event["session_id"], "agent-inspection");
    assert_eq!(bw_state.lock().await.client_cred_grants, 3);

    // 4. Local secret mutations MUST be refused on Bitwarden backend!
    let refused = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SecretSet {
            name: "should-fail".to_owned(),
            kind: Some(VaultItemKind::Secret),
            uris: Vec::new(),
            username: None,
            password: None,
            totp: None,
            secret_value: Some("nope".to_owned()),
            fields: BTreeMap::new(),
            browser_fillable: None,
            replace: false,
        },
    )
    .await?;
    assert_eq!(refused.code, DecisionCode::Denied);

    // 5. ForgetSyncCredentials removes cached creds so credential-less Sync fails cleanly
    let forgot = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::ForgetSyncCredentials,
    )
    .await?;
    assert_eq!(forgot.code, DecisionCode::Ok);
    let sync_after_forget = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: None,
            save_credentials: false,
        },
    )
    .await?;
    assert_ne!(sync_after_forget.code, DecisionCode::Ok);
    assert_eq!(last_sync(agent).await?, Some(fresh));

    let _ = bw_tx.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_backend_crud_handover_manifest_and_approval_profile_host_name() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (_sk, kid) = setup_enrolled_key(&keys_dir)?;

    // Verify `host.name` rendering & strict canonical byte roundtrip for personal vs named profile
    let personal_cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: base_daemon_section(tmp.path(), &keys_dir, None),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let named_cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: base_daemon_section(tmp.path(), &keys_dir, Some("client-acme")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let spec = CapabilityApprovalSpec {
        id: CapId::new("latch.admin.destroy_profile")?,
        verb: "admin".to_owned(),
        target: "profile:client-acme".to_owned(),
        methods: Vec::new(),
        lease_ttl_secs: 120,
        max_uses: 1,
    };
    let (p_payload, p_bytes) = build_capability_approval_payload(
        &personal_cfg,
        &kid,
        502,
        "admin",
        spec.clone(),
        vec![kid.clone()],
        120,
    )?;
    assert_eq!(p_payload.host.name, "workstation");
    assert_eq!(
        CapabilityApprovalPayload::from_canonical_bytes(&p_bytes)?,
        p_payload
    );

    let (n_payload, n_bytes) = build_capability_approval_payload(
        &named_cfg,
        &kid,
        502,
        "admin",
        spec,
        vec![kid.clone()],
        120,
    )?;
    assert_eq!(n_payload.host.name, "workstation [client-acme]");
    assert_eq!(
        CapabilityApprovalPayload::from_canonical_bytes(&n_bytes)?,
        n_payload
    );

    // Start local-backend daemon and exercise SecretSet / SecretList / HandoverManifest / SecretDelete
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(named_cfg, None, Some(unsealer), Vec::new()).await?;

    let super_secret = "ULTRA_SECRET_LOCAL_TOKEN_424242";
    let set_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SecretSet {
            name: "stripe-api".to_owned(),
            kind: Some(VaultItemKind::Secret),
            uris: Vec::new(),
            username: None,
            password: None,
            totp: None,
            secret_value: Some(super_secret.to_owned()),
            fields: BTreeMap::from([("env".to_owned(), "prod-secret-val".to_owned())]),
            browser_fillable: Some(false),
            replace: false,
        },
    )
    .await?;
    assert_eq!(set_resp.code, DecisionCode::Ok);
    let saved_id = match set_resp.payload {
        Some(AdminResponsePayload::SecretSaved { item }) => {
            assert_eq!(item.name, "stripe-api");
            assert!(!item.browser_fillable);
            item.id
        }
        other => return Err(format!("unexpected SecretSaved payload: {other:?}").into()),
    };

    // SecretList is strictly value-free
    let list_resp = rpc_admin(daemon.admin_socket_path(), AdminRequest::SecretList).await?;
    let list_json = serde_json::to_string(&list_resp)?;
    assert!(!list_json.contains(super_secret));
    assert!(!list_json.contains("prod-secret-val"));
    match list_resp.payload {
        Some(AdminResponsePayload::SecretList { items }) => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, saved_id);
            assert_eq!(items[0].field_names, vec!["env".to_owned()]);
        }
        other => return Err(format!("unexpected SecretList payload: {other:?}").into()),
    }

    // HandoverManifest is strictly value-free
    let manifest_resp =
        rpc_admin(daemon.admin_socket_path(), AdminRequest::HandoverManifest).await?;
    let manifest_json = serde_json::to_string(&manifest_resp)?;
    assert!(!manifest_json.contains(super_secret));
    assert!(!manifest_json.contains("prod-secret-val"));
    match manifest_resp.payload {
        Some(AdminResponsePayload::HandoverManifest(m)) => {
            assert_eq!(m.profile, "client-acme");
            assert_eq!(m.backend, "local");
            assert_eq!(m.items.len(), 1);
            assert!(m.audit_entries >= 1);
        }
        other => return Err(format!("unexpected HandoverManifest payload: {other:?}").into()),
    }

    // SecretDelete removes the item
    let del_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SecretDelete {
            id_or_name: "stripe-api".to_owned(),
        },
    )
    .await?;
    assert_eq!(del_resp.code, DecisionCode::Ok);

    let list_after = rpc_admin(daemon.admin_socket_path(), AdminRequest::SecretList).await?;
    match list_after.payload {
        Some(AdminResponsePayload::SecretList { items }) => assert!(items.is_empty()),
        other => return Err(format!("unexpected SecretList after delete: {other:?}").into()),
    }

    daemon.shutdown().await;
    Ok(())
}

fn static_browser_cap(
    id: &str,
    item_id: &str,
    target: Option<&str>,
    tier: ApprovalTier,
) -> CapabilityConfig {
    CapabilityConfig {
        id: id.to_owned(),
        verb: CapVerb::BrowserFill,
        description: format!("static browser cap {id}"),
        target: target.map(str::to_owned),
        methods: Vec::new(),
        approval_tier: tier,
        state: PendingState::Active,
        default_ttl_secs: 300,
        default_max_uses: Some(1),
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
        oauth_token_url: None,
        oauth_scope: None,
        oauth_audience: None,
        oauth_client_id: None,
        block_redirects: false,
        allow_private_ip: false,
        max_request_body_bytes: None,
        base_url_env: None,
        placeholder_prefix: None,
        auth_scheme: AuthScheme::None,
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
        env_var: None,
        ssh_allow_sshsig: false,
        ssh_allow_login: false,
        ssh_require_session_bind: false,
        ssh_allowed_host_keys_b64: Vec::new(),
        ssh_allow_forwarding: false,
        browser_fillable: true,
        cookie_domain: None,
        allowed_cookie_names: Vec::new(),
        upstream_base_path: String::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_s4_s12_static_target_enforcement_uri_match_types_and_target_sanitization() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let relay_sock = tmp.path().join("elevation.sock");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown = spawn_mock_relay(&relay_sock, sk, kid, Arc::clone(&observed)).await?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    daemon_sec.allow_vault_browser_fill = true;

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![latch_daemon::ApproverConfig::RelaySocket {
            name: "relay".into(),
            socket: relay_sock,
        }],
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: vec![
            static_browser_cap(
                "test.reddit.signed",
                "item-reddit-signed",
                Some("https://www.reddit.com"),
                ApprovalTier::SignedApproval,
            ),
            static_browser_cap(
                "test.reddit.auto",
                "item-reddit-auto",
                Some("https://www.reddit.com"),
                ApprovalTier::Auto,
            ),
        ],
    };
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;

    // Static SignedApproval Reddit item
    daemon.state().store_vault_item(&VaultItem {
        id: "item-reddit-signed".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "Reddit Signed".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("rs".to_owned()),
            password: Some("rs-pw".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::new("https://reddit.com", Some(0))],
            passkeys: vec![DecryptedPasskey {
                key_algorithm: Some("ECDSA".into()),
                key_curve: Some("P-256".into()),
                credential_id: "pk-reddit".to_owned(),
                rp_id: "reddit.com".to_owned(),
                user_handle: b64::encode(b"user"),
                private_key_pkcs8: SigningKey::random(&mut OsRng)
                    .to_pkcs8_der()
                    .map(|der| b64::encode(der.as_bytes()))
                    .unwrap_or_default(),
                sign_count: 0,
            }],
        }),
        fields: Vec::new(),
    })?;

    // Static Auto Reddit item
    daemon.state().store_vault_item(&VaultItem {
        id: "item-reddit-auto".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "Reddit Auto".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("ra".to_owned()),
            password: Some("ra-pw".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::new("https://reddit.com", Some(0))],
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    // S4 items on samsonite.com with different Bitwarden URI match types:
    // 0/None (Domain), 1 (Host), 3 (Exact), 5 (Never)
    for (id, name, match_type) in [
        ("item-sam-domain", "Sam Domain", Some(0)),
        ("item-sam-host", "Sam Host", Some(1)),
        ("item-sam-exact", "Sam Exact", Some(3)),
        ("item-sam-never", "Sam Never", Some(5)),
    ] {
        daemon.state().store_vault_item(&VaultItem {
            id: id.to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: true,
            name: name.to_owned(),
            notes: None,
            login: Some(DecryptedLogin {
                username: Some(format!("u-{id}")),
                password: Some(format!("p-{id}")),
                totp: None,
                uris: vec![DecryptedUri::new("https://samsonite.com", match_type)],
                passkeys: Vec::new(),
            }),
            fields: Vec::new(),
        })?;
    }

    // S12: Item with control chars, newlines, bidi overrides, and >100 chars in name
    let evil_name = format!(
        "Bad\nName\r\x1b[31m\u{202E}\u{2066}\u{200E}\u{061C}{}",
        "A".repeat(90)
    );
    daemon.state().store_vault_item(&VaultItem {
        id: "item-evil-name".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: evil_name,
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("u".to_owned()),
            password: Some("p".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::domain_default("https://sanitize.example")],
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    // S2: `https://old.reddit.com` MUST NOT list or fill either static Reddit capability!
    let old_list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "s2-old-list".to_owned(),
            origin: "https://old.reddit.com".to_owned(),
            frame_origin: "https://old.reddit.com".to_owned(),
            session_id: "sess".to_owned(),
        }),
    )
    .await?;
    assert!(old_list.items.is_empty());

    for item_id in ["item-reddit-signed", "item-reddit-auto"] {
        let resp: ResolveFillResponse = rpc_browser(
            daemon.browser_socket_path().ok_or("listener disabled")?,
            &BrowserRequest::ResolveFill(ResolveFillRequest {
                vault_id: None,
                wait_timeout_secs: None,
                v: 1,
                id: format!("s2-old-fill-{item_id}"),
                origin: "https://old.reddit.com".to_owned(),
                frame_origin: "https://old.reddit.com".to_owned(),
                form_action_origin: "https://old.reddit.com".to_owned(),
                item_id: item_id.to_owned(),
                fields: vec!["password".to_owned()],
                purpose: "login".to_owned(),
                session_id: "sess".to_owned(),
                tab_id: "t1".to_owned(),
                nonce: b64::encode(&[0x11u8; 32]),
            }),
        )
        .await?;
        assert!(
            matches!(resp, ResolveFillResponse::Err(ref e) if e.code == FillFailureCode::OriginMismatch),
            "expected OriginMismatch for {item_id} on old.reddit.com, got {resp:?}"
        );
    }

    // S2: `browser_sign_passkey` on `https://old.reddit.com` MUST also fail OriginMismatch!
    let old_pk: SignPasskeyResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::SignPasskey(SignPasskeyRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s2-old-pk".to_owned(),
            origin: "https://old.reddit.com".to_owned(),
            frame_origin: "https://old.reddit.com".to_owned(),
            allow_credential_ids_b64url: vec![],
            challenge_b64url: b64::encode(b"test challenge"),
            user_verification: "preferred".into(),
            rp_id: "reddit.com".to_owned(),
            item_id: "item-reddit-signed".to_owned(),
            purpose: "passkey".to_owned(),
            session_id: "sess".to_owned(),
            nonce: b64::encode(&[0x12u8; 32]),
        }),
    )
    .await?;
    assert!(matches!(
        old_pk,
        SignPasskeyResponse::Err(ref e) if e.code == FillFailureCode::OriginMismatch
    ));

    // S2: `https://www.reddit.com` matches both static caps, and Auto fills immediately!
    let www_list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "s2-www-list".to_owned(),
            origin: "https://www.reddit.com".to_owned(),
            frame_origin: "https://www.reddit.com".to_owned(),
            session_id: "sess".to_owned(),
        }),
    )
    .await?;
    assert_eq!(www_list.items.len(), 2);

    let www_auto: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s2-www-auto".to_owned(),
            origin: "https://www.reddit.com".to_owned(),
            frame_origin: "https://www.reddit.com".to_owned(),
            form_action_origin: "https://www.reddit.com".to_owned(),
            item_id: "item-reddit-auto".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "login".to_owned(),
            session_id: "sess".to_owned(),
            tab_id: "t1".to_owned(),
            nonce: b64::encode(&[0x13u8; 32]),
        }),
    )
    .await?;
    assert!(matches!(www_auto, ResolveFillResponse::Ok(_)));

    // S4: `https://my.samsonite.com` matches ONLY `match=0` (Domain), NOT Host(1), Exact(3), or Never(5)!
    let sub_list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "s4-sub-list".to_owned(),
            origin: "https://my.samsonite.com".to_owned(),
            frame_origin: "https://my.samsonite.com".to_owned(),
            session_id: "sess".to_owned(),
        }),
    )
    .await?;
    let sub_ids: Vec<&str> = sub_list.items.iter().map(|i| i.item_id.as_str()).collect();
    assert_eq!(sub_ids, vec!["item-sam-domain"]);

    for rejected_id in ["item-sam-host", "item-sam-exact", "item-sam-never"] {
        let resp: ResolveFillResponse = rpc_browser(
            daemon.browser_socket_path().ok_or("listener disabled")?,
            &BrowserRequest::ResolveFill(ResolveFillRequest {
                vault_id: None,
                wait_timeout_secs: None,
                v: 1,
                id: format!("s4-sub-{rejected_id}"),
                origin: "https://my.samsonite.com".to_owned(),
                frame_origin: "https://my.samsonite.com".to_owned(),
                form_action_origin: "https://my.samsonite.com".to_owned(),
                item_id: rejected_id.to_owned(),
                fields: vec!["password".to_owned()],
                purpose: "login".to_owned(),
                session_id: "sess".to_owned(),
                tab_id: "t1".to_owned(),
                nonce: b64::encode(&[0x14u8; 32]),
            }),
        )
        .await?;
        assert!(matches!(
            resp,
            ResolveFillResponse::Err(ref e) if e.code == FillFailureCode::OriginMismatch
        ));
    }

    // S4: Exact `https://samsonite.com` matches Domain(0), Host(1), Exact(3) — NEVER Never(5)!
    let exact_list: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "s4-exact-list".to_owned(),
            origin: "https://samsonite.com".to_owned(),
            frame_origin: "https://samsonite.com".to_owned(),
            session_id: "sess".to_owned(),
        }),
    )
    .await?;
    let mut exact_ids: Vec<&str> = exact_list
        .items
        .iter()
        .map(|i| i.item_id.as_str())
        .collect();
    exact_ids.sort_unstable();
    assert_eq!(
        exact_ids,
        vec!["item-sam-domain", "item-sam-exact", "item-sam-host"]
    );

    let never_exact: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s4-never-exact".to_owned(),
            origin: "https://samsonite.com".to_owned(),
            frame_origin: "https://samsonite.com".to_owned(),
            form_action_origin: "https://samsonite.com".to_owned(),
            item_id: "item-sam-never".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "login".to_owned(),
            session_id: "sess".to_owned(),
            tab_id: "t1".to_owned(),
            nonce: b64::encode(&[0x15u8; 32]),
        }),
    )
    .await?;
    assert!(matches!(
        never_exact,
        ResolveFillResponse::Err(ref e) if e.code == FillFailureCode::OriginMismatch
    ));

    // S12: Trigger SignedApproval for item with evil name and verify target sanitization!
    let evil_fill: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s12-evil".to_owned(),
            origin: "https://sanitize.example".to_owned(),
            frame_origin: "https://sanitize.example".to_owned(),
            form_action_origin: "https://sanitize.example".to_owned(),
            item_id: "item-evil-name".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "login".to_owned(),
            session_id: "sess".to_owned(),
            tab_id: "t1".to_owned(),
            nonce: b64::encode(&[0x16u8; 32]),
        }),
    )
    .await?;
    let req_id = match evil_fill {
        ResolveFillResponse::Err(e) if e.code == FillFailureCode::NeedsApproval => {
            e.request_id.ok_or("missing request_id")?
        }
        ResolveFillResponse::Err(e) => {
            return Err(format!("expected NeedsApproval, got Err({e:?})").into());
        }
        ResolveFillResponse::Ok(ok) => {
            return Err(format!("expected NeedsApproval, got Ok({ok:?})").into());
        }
    };
    let _ = daemon
        .state()
        .wait_for_approval(
            ApprovalPlane::Agent,
            latch_platform::current_uid(),
            &req_id,
            10,
        )
        .await;
    {
        let obs = observed.lock().await;
        let last = obs.last().ok_or("missing observed payload")?;
        let target = &last.capability.target;
        assert!(!target.chars().any(char::is_control));
        for ch in ['\u{061C}', '\u{200E}', '\u{200F}', '\u{202E}', '\u{2066}'] {
            assert!(!target.contains(ch), "target leaked bidi char {ch:?}");
        }
        let item_part = target
            .strip_prefix("https://sanitize.example login fill (item: ")
            .and_then(|s| s.strip_suffix(')'))
            .ok_or("unexpected target format")?;
        assert_eq!(item_part.chars().count(), 64);
    }

    let _ = relay_shutdown.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_s11_handover_export_large_payload_lock_order_path_binding_and_pq_default() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let relay_sock = tmp.path().join("elevation.sock");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown = spawn_mock_relay(&relay_sock, sk, kid, Arc::clone(&observed)).await?;

    // Write an `age` shim supporting `-e -r <recipient> -o <outpath>`
    let age_shim = tmp.path().join("fake-age");
    std::fs::write(
        &age_shim,
        r#"#!/bin/sh
if [ "$1" = "-e" ] && [ "$2" = "-r" ] && [ "$4" = "-o" ]; then
  recipient="$3"
  out="$5"
  {
    printf 'age-encryption.org/v1\n'
    case "$recipient" in
      age1pq1*|age1tagpq1*)
        printf -- '-> mlkem768x25519 fakepqstanza\n'
        ;;
      *)
        printf -- '-> X25519 fakeclassicalstanza\n'
        ;;
    esac
    printf 'AAAA\n'
    printf -- '--- FAKEMACVALUE\n'
    cat
  } > "$out"
  exit 0
fi
echo "bad args: $*" >&2
exit 1
"#,
    )?;
    std::fs::set_permissions(&age_shim, std::fs::Permissions::from_mode(0o755))?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, Some("handover-test"));

    daemon_sec.age_bin = Some(age_shim);

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![latch_daemon::ApproverConfig::RelaySocket {
            name: "relay".into(),
            socket: relay_sock,
        }],
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let mk = VaultMasterKey::generate()?;
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(mk.clone()))),
        Vec::new(),
    )
    .await?;

    let shared = standard::shared_store(&daemon)?;
    {
        let store = shared.lock().map_err(|_| "poison")?;
        standard::seed_mirror_row(&store, "old")?;
    }
    standard::neutral_secret(&shared, "work", "team secret").await?;
    drop(shared);
    // S3: Store >300 KiB payload in vault to verify zero pipe deadlock on `handover_export`!
    let big_payload = "X".repeat(320 * 1024);
    daemon.state().store_vault_item(&VaultItem {
        id: "big-item-1".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Big Secret".to_owned(),
        notes: Some(big_payload),
        login: None,
        fields: Vec::new(),
    })?;

    let pq_recipient = "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    let classical_recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    let out_a = tmp.path().join("export-a.age");
    let out_b = tmp.path().join("export-b.age");
    let canonical_a = canonicalize_handover_output_path(&out_a)?;

    let mint_token = |target: String| {
        let sock = daemon.admin_socket_path().clone();
        async move {
            let req = rpc_admin(
                &sock,
                AdminRequest::RequestAdminApproval {
                    action: DestructiveAction::HandoverExport,
                    target,
                },
            )
            .await?;
            let req_id = match req.payload {
                Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) => request_id,
                other => return Err(format!("expected pending, got {other:?}").into()),
            };
            let wait = rpc_admin(
                &sock,
                AdminRequest::WaitAdminApproval {
                    request_id: req_id,
                    timeout_secs: 10,
                },
            )
            .await?;
            match wait.payload {
                Some(AdminResponsePayload::AdminApprovalGranted { approval_token, .. }) => {
                    Ok::<String, Box<dyn std::error::Error>>(approval_token)
                }
                other => Err(format!("expected granted, got {other:?}").into()),
            }
        }
    };

    // S11a: Classical recipient MUST be rejected by default (`allow_classical_recipient: false`),
    // and flag-like recipient (`-i`) MUST be rejected even with `allow_classical_recipient: true`.
    let classical_target = format_handover_export_target(classical_recipient, &canonical_a);
    let tok_classical = mint_token(classical_target).await?;
    let classical_denied = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::HandoverExport {
            approval_token: tok_classical.clone(),
            recipient_age_pubkey: classical_recipient.to_owned(),
            output_path: out_a.display().to_string(),
            allow_classical_recipient: false,
        },
    )
    .await?;
    assert_eq!(classical_denied.code, DecisionCode::Denied);

    let flag_denied = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::HandoverExport {
            approval_token: tok_classical.clone(),
            recipient_age_pubkey: "-i".to_owned(),
            output_path: out_a.display().to_string(),
            allow_classical_recipient: true,
        },
    )
    .await?;
    assert_eq!(flag_denied.code, DecisionCode::Denied);

    // S11b: Explicit `allow_classical_recipient: true` succeeds with the still-unconsumed token!
    let classical_ok = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::HandoverExport {
            approval_token: tok_classical,
            recipient_age_pubkey: classical_recipient.to_owned(),
            output_path: out_a.display().to_string(),
            allow_classical_recipient: true,
        },
    )
    .await?;
    assert_eq!(classical_ok.code, DecisionCode::Ok);
    assert!(out_a.exists());
    std::fs::remove_file(&out_a)?;

    // S11c: Path binding mismatch (token approved for `out_a`, caller requests `out_b`) MUST fail!
    let pq_target_a = format_handover_export_target(pq_recipient, &canonical_a);
    let tok_pq = mint_token(pq_target_a).await?;
    let wrong_path = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::HandoverExport {
            approval_token: tok_pq.clone(),
            recipient_age_pubkey: pq_recipient.to_owned(),
            output_path: out_b.display().to_string(),
            allow_classical_recipient: false,
        },
    )
    .await?;
    assert_eq!(wrong_path.code, DecisionCode::Denied);
    assert!(!out_b.exists());

    // S11d: Locked vault check happens BEFORE consuming the single-use `approval_token`!
    let _ = daemon.state().lock_vault();
    let locked_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::HandoverExport {
            approval_token: tok_pq.clone(),
            recipient_age_pubkey: pq_recipient.to_owned(),
            output_path: out_a.display().to_string(),
            allow_classical_recipient: false,
        },
    )
    .await?;
    assert_eq!(locked_resp.code, DecisionCode::BrokerDown);
    assert!(!out_a.exists());

    // Unlock and retry with the EXACT SAME token — MUST succeed and export >320 KiB without hanging!
    daemon.state().unlock_with_master_key(mk)?;
    let pq_ok = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::HandoverExport {
                approval_token: tok_pq,
                recipient_age_pubkey: pq_recipient.to_owned(),
                output_path: out_a.display().to_string(),
                allow_classical_recipient: false,
            },
        ),
    )
    .await??;
    assert_eq!(pq_ok.code, DecisionCode::Ok);
    match pq_ok.payload {
        Some(AdminResponsePayload::HandoverExported {
            items_exported,
            bytes_written,
            ..
        }) => {
            assert_eq!(items_exported, 3);
            assert!(bytes_written > 256 * 1024);
        }
        other => return Err(format!("unexpected payload: {other:?}").into()),
    }
    // The test age shim leaves the JSON after its synthetic header.
    let output = std::fs::read_to_string(&out_a)?;
    let (_, json) = output
        .split_once("--- FAKEMACVALUE\n")
        .ok_or("missing age body")?;
    let bundle: serde_json::Value = serde_json::from_str(json)?;
    assert_eq!(bundle["format_version"], 2);
    let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    for entry in bundle["items"].as_array().ok_or("missing items")? {
        use base64::Engine as _;
        let meta = serde_json::from_value(entry["meta"].clone())?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(entry["plaintext_b64"].as_str().ok_or("payload")?)?;
        restored.put_neutral_item(&meta, &data)?;
    }
    standard::check_copy(&daemon, &restored)?;
    let manifest = daemon.state().handover_manifest().await.map_err(|e| e.1)?;
    assert_eq!(manifest.items.len(), 3);
    assert!(manifest.items.iter().any(|item| item.name == "team secret"));
    assert_eq!(
        std::fs::metadata(&out_a)?.permissions().mode() & 0o777,
        0o600
    );

    let _ = relay_shutdown.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_s7_s8_s9_s19_legacy_v1_migration_server_binding_and_bounded_sync_timeout() -> TestResult
{
    struct BwMock {
        sync_response: SyncResponse,
        hits: usize,
        delay_ms: u64,
    }

    let email = "migrate@example.com";
    let master_pw = "legacy-v1-master-password-must-be-deleted";
    let test_kdf = KdfPolicy::custom_for_tests(1_000, 1024, 1);
    let master_key = derive_master_key_with_policy(
        master_pw.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf,
    )?;
    let stretched = stretch_master_key(&master_key)?;
    let user_key = SymmetricKey::generate_v1()?;
    let protected_user_key = encrypt_type2(
        stretched.enc_key(),
        stretched.mac_key(),
        user_key.to_secret_bytes().as_slice(),
    )?;
    let mut rng = OsRng;
    let user_rsa = RsaPrivateKey::new(&mut rng, 2048)?;
    let user_rsa_pub = RsaPublicKey::from(&user_rsa);
    let protected_priv = user_key.encrypt(user_rsa.to_pkcs8_der()?.as_bytes())?;
    let org_key = SymmetricKey::generate_v1()?;
    let wrapped_org_key = wrap_rsa_key(
        &user_rsa_pub,
        RsaCipherType::OaepSha256,
        org_key.to_secret_bytes().as_slice(),
    )?;

    let make_sync =
        |cipher_id: &str, col_id: &str| -> Result<SyncResponse, Box<dyn std::error::Error>> {
            Ok(SyncResponse {
                profile: SyncProfile {
                    id: "u-mig-1".to_owned(),
                    email: email.to_owned(),
                    key: protected_user_key.clone(),
                    private_key: Some(protected_priv.clone()),
                    organizations: vec![SyncOrganization {
                        id: "org-1".to_owned(),
                        name: "Org".to_owned(),
                        key: wrapped_org_key.clone(),
                    }],
                },
                folders: Vec::new(),
                collections: vec![
                    SyncCollection {
                        id: "col-a".to_owned(),
                        organization_id: "org-1".to_owned(),
                        name: org_key.encrypt(b"ColA")?,
                    },
                    SyncCollection {
                        id: "col-b".to_owned(),
                        organization_id: "org-1".to_owned(),
                        name: org_key.encrypt(b"ColB")?,
                    },
                ],
                ciphers: vec![SyncCipher {
                    reprompt: 0,
                    attachments: Vec::new(),
                    id: cipher_id.to_owned(),
                    cipher_type: 1,
                    revision_date: "2026-12-11T00:00:00Z".to_owned(),
                    deleted_date: None,
                    organization_id: Some("org-1".to_owned()),
                    folder_id: None,
                    collection_ids: vec![col_id.to_owned()],
                    key: None,
                    data: None,
                    name: Some(org_key.encrypt(b"Synced Item")?),
                    notes: None,
                    login: Some(CipherLogin {
                        username: Some(org_key.encrypt(b"u")?),
                        password: Some(org_key.encrypt(b"p")?),
                        totp: None,
                        uris: vec![CipherLoginUri {
                            uri: Some(org_key.encrypt(b"https://example.org")?),
                            r#match: Some(0),
                        }],
                        fido2_credentials: Vec::new(),
                    }),
                    fields: Vec::new(),
                }],
            })
        };

    let spawn_bw = |st: Arc<Mutex<BwMock>>| async move {
        let app = Router::new()
            .route(
                "/identity/accounts/prelogin",
                post(|| async {
                    Json(PreloginResponse {
                        kdf: 1,
                        kdf_iterations: 2,
                        kdf_memory: Some(4),
                        kdf_parallelism: Some(1),
                    })
                }),
            )
            .route(
                "/identity/connect/token",
                post(
                    |State(s): State<Arc<Mutex<BwMock>>>,
                     Form(_form): Form<HashMap<String, String>>| async move {
                        let delay = s.lock().await.delay_ms;
                        if delay > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                        let mut g = s.lock().await;
                        g.hits += 1;
                        Ok::<_, StatusCode>(Json(TokenResponse {
                            access_token: "tok".to_owned(),
                            expires_in: 3600,
                            token_type: "Bearer".to_owned(),
                            refresh_token: None,
                            key: Some(g.sync_response.profile.key.clone()),
                            private_key: g.sync_response.profile.private_key.clone(),
                            kdf: Some(1),
                            kdf_iterations: Some(2),
                            kdf_memory: Some(4),
                            kdf_parallelism: Some(1),
                        }))
                    },
                ),
            )
            .route(
                "/api/sync",
                get(|State(s): State<Arc<Mutex<BwMock>>>| async move {
                    let g = s.lock().await;
                    Json(g.sync_response.clone())
                }),
            )
            .with_state(st);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        Ok::<_, Box<dyn std::error::Error>>((addr, tx))
    };

    let st_a = Arc::new(Mutex::new(BwMock {
        sync_response: make_sync("item-from-a", "col-a")?,
        hits: 0,
        delay_ms: 0,
    }));
    let (addr_a, stop_a) = spawn_bw(Arc::clone(&st_a)).await?;

    let st_b = Arc::new(Mutex::new(BwMock {
        sync_response: make_sync("item-from-b", "col-b")?,
        hits: 0,
        delay_ms: 0,
    }));
    let (addr_b, stop_b) = spawn_bw(Arc::clone(&st_b)).await?;

    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let _ = setup_enrolled_key(&keys_dir)?;
    let daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    let db_path = daemon_sec.vault_db_path.clone();
    let mk = VaultMasterKey::generate()?;

    // S5 Case A: Seed legacy `bitwarden_sync_creds_v1` with API key + master password in SQLite BEFORE unlock.
    {
        let pre_store = latch_crypto::store::VaultStore::open_file(&db_path, mk.clone())?;
        let legacy_v1 = BitwardenSyncCredentials {
            master_password: Some(master_pw.to_owned()),
            api_client_id: Some("user.v1".to_owned()),
            api_client_secret: Some("v1-secret".to_owned()),
        };
        pre_store.set_sealed_meta("bitwarden_sync_creds_v1", &serde_json::to_vec(&legacy_v1)?)?;
    }

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: daemon_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
            capture_folder_id: None,
            login_folder_id: None,
            base_url: format!("http://{addr_a}"),
            device_identifier: "dev-mig".to_owned(),
            allowed_collection_ids: vec!["col-a".to_owned()],
            allowed_folder_ids: Vec::new(),
            include_personal_logins: false,
            email: Some(email.to_owned()),
            api_client_id: Some("user.v1".to_owned()),
            test_kdf_policy: true,
        }),
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(mk.clone()))),
        Vec::new(),
    )
    .await?;

    // Credential-less sync migrates v1 -> v2, deletes v1 (no master password left sealed!), and syncs item-from-a!
    let mig_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: None,
            save_credentials: false,
        },
    )
    .await?;
    assert_eq!(mig_resp.code, DecisionCode::Ok);
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        assert!(store.get_sealed_meta("bitwarden_sync_creds_v1")?.is_none());
        let v2 = store
            .get_sealed_meta("bitwarden_auto_sync_v2")?
            .ok_or("missing v2")?;
        assert!(!String::from_utf8_lossy(v2.as_slice()).contains(master_pw));
        assert!(load_cached_item(store, "item-from-a")?.is_some());
    }

    // S19: Pointing bitwarden.base_url at server B MUST refuse auto-sync with the UserKey sealed
    // for server A, both on the timer path and on a credential-less `latch vault sync`.
    {
        let mut cfg_w = daemon.state().config.write().map_err(|_| "poison")?;
        if let Some(bw) = cfg_w.bitwarden.as_mut() {
            bw.base_url = format!("http://{addr_b}");
        }
    }
    let refused = daemon
        .state()
        .try_auto_sync_if_configured(std::time::Duration::ZERO)
        .await;
    let refused_msg = match refused {
        Err(e) => e.to_string(),
        Ok(ran) => return Err(format!("auto-sync against a new server ran: {ran}").into()),
    };
    assert!(refused_msg.contains("refusing auto-sync"), "{refused_msg}");
    assert!(refused_msg.contains("latch vault sync"), "{refused_msg}");
    let refused_rpc = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: None,
            save_credentials: false,
        },
    )
    .await?;
    assert_ne!(refused_rpc.code, DecisionCode::Ok);
    assert_eq!(st_a.lock().await.hits, 1);
    assert_eq!(st_b.lock().await.hits, 0);

    // S8 & S9 & S19: The same server spelled with a trailing slash and uppercase scheme is still
    // server A, and auto-sync MUST use the current config's collections (col-b, not cached col-a).
    {
        let mut cfg_w = daemon.state().config.write().map_err(|_| "poison")?;
        if let Some(bw) = cfg_w.bitwarden.as_mut() {
            bw.base_url = format!("HTTP://{addr_a}/");
            bw.allowed_collection_ids = vec!["col-b".to_owned()];
        }
    }
    st_a.lock().await.sync_response = make_sync("item-from-a-col-b", "col-b")?;
    let ran = daemon
        .state()
        .try_auto_sync_if_configured(std::time::Duration::ZERO)
        .await?;
    assert!(ran);
    assert_eq!(st_a.lock().await.hits, 2);
    assert_eq!(st_b.lock().await.hits, 0);
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        assert!(load_cached_item(store, "item-from-a-col-b")?.is_some());
        assert!(load_cached_item(store, "item-from-a")?.is_none());
    }

    // S8: Monotonic cooldown skips immediate re-call within `min_interval`!
    let skipped = daemon
        .state()
        .try_auto_sync_if_configured(std::time::Duration::from_secs(60))
        .await?;
    assert!(!skipped);
    assert_eq!(st_a.lock().await.hits, 2);

    // S7: Bounded inline on-demand sync timeout prevents slow Bitwarden server from stalling browser!
    let tmp_slow = tempfile::tempdir()?;
    let keys_slow = tmp_slow.path().join("keys");
    let _ = setup_enrolled_key(&keys_slow)?;
    let mut slow_sec = base_daemon_section(tmp_slow.path(), &keys_slow, None);
    slow_sec.allow_vault_browser_fill = true;
    let slow_cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: slow_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
            capture_folder_id: None,
            login_folder_id: None,
            base_url: format!("http://{addr_a}"),
            device_identifier: "dev-slow".to_owned(),
            allowed_collection_ids: vec!["col-b".to_owned()],
            allowed_folder_ids: Vec::new(),
            include_personal_logins: false,
            email: Some(email.to_owned()),
            api_client_id: Some("user.v1".to_owned()),
            test_kdf_policy: true,
        }),
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let slow_daemon = LatchDaemon::start(
        slow_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    // Seed v2 creds (bound to server A) in slow_daemon and make server A stall for 5 seconds
    {
        let v2_bytes = {
            let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
            let guard = guard
                .as_ref()
                .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
            let store = guard.as_deref().ok_or("locked")?;
            store
                .get_sealed_meta("bitwarden_auto_sync_v2")?
                .ok_or("missing v2")?
                .as_slice()
                .to_vec()
        };
        let guard = slow_daemon
            .state()
            .vault_store
            .lock()
            .map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        store.set_sealed_meta("bitwarden_auto_sync_v2", &v2_bytes)?;
    }
    st_a.lock().await.delay_ms = 5_000;
    let t0 = tokio::time::Instant::now();
    let slow_res = slow_daemon
        .state()
        .browser_list_for_origin_with_sync_timeout(
            &ListForOriginRequest {
                rp_id: None,
                fields: Vec::new(),
                v: 1,
                id: "s7-slow".to_owned(),
                origin: "https://never-cached.example".to_owned(),
                frame_origin: "https://never-cached.example".to_owned(),
                session_id: "sess".to_owned(),
            },
            std::time::Duration::from_millis(150),
        )
        .await
        .map_err(|e| format!("unexpected browser list failure: {e:?}"))?;
    assert!(slow_res.ok);
    assert!(slow_res.items.is_empty());
    assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    st_a.lock().await.delay_ms = 0;
    slow_daemon.shutdown().await;

    // S9: When `vault.backend == Local`, auto-sync MUST refuse and NOT hit the server!
    let hits_before_local = st_a.lock().await.hits;
    {
        let mut cfg_w = daemon.state().config.write().map_err(|_| "poison")?;
        cfg_w.vault = Some(VaultConfig {
            backend: VaultBackend::Local,
        });
    }
    assert!(!daemon.state().has_stored_auto_sync_creds());
    let local_ran = daemon
        .state()
        .try_auto_sync_if_configured(std::time::Duration::ZERO)
        .await?;
    assert!(!local_ran);
    assert_eq!(st_a.lock().await.hits, hits_before_local);

    // S5 Case B: Password-only `bitwarden_sync_creds_v1` (no API key) is deleted immediately on unlock!
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        let _ = store.delete_sealed_meta("bitwarden_auto_sync_v2")?;
        let pw_only = BitwardenSyncCredentials {
            master_password: Some(master_pw.to_owned()),
            api_client_id: None,
            api_client_secret: None,
        };
        store.set_sealed_meta("bitwarden_sync_creds_v1", &serde_json::to_vec(&pw_only)?)?;
    }
    let _ = daemon.state().lock_vault();
    daemon.state().unlock_with_master_key(mk)?;
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        assert!(store.get_sealed_meta("bitwarden_sync_creds_v1")?.is_none());
    }

    let _ = stop_a.send(());
    let _ = stop_b.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s15_secret_set_merges_omitted_fields_and_supports_replace() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let _ = setup_enrolled_key(&keys_dir)?;
    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: base_daemon_section(tmp.path(), &keys_dir, Some("merge-test")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;

    // 1. Create initial Login item with username, password, totp, uri, and custom field
    let create = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SecretSet {
            name: "github-work".to_owned(),
            kind: Some(VaultItemKind::Login),
            uris: vec!["https://github.com".to_owned()],
            username: Some("octocat".to_owned()),
            password: Some("initial-pw".to_owned()),
            totp: Some("JBSWY3DPEHPK3PXP".to_owned()),
            secret_value: None,
            fields: BTreeMap::from([("recovery_code".to_owned(), "rec-1".to_owned())]),
            browser_fillable: Some(true),
            replace: false,
        },
    )
    .await?;
    assert_eq!(create.code, DecisionCode::Ok);
    let item_id = match create.payload {
        Some(AdminResponsePayload::SecretSaved { item }) => item.id,
        other => return Err(format!("unexpected: {other:?}").into()),
    };

    // 2. Partial update adding only a new custom field (`replace: false`) MUST preserve all omitted fields!
    let merged = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SecretSet {
            name: "github-work".to_owned(),
            kind: None,
            uris: Vec::new(),
            username: None,
            password: None,
            totp: None,
            secret_value: None,
            fields: BTreeMap::from([("api_key".to_owned(), "ghp_secret".to_owned())]),
            browser_fillable: None,
            replace: false,
        },
    )
    .await?;
    assert_eq!(merged.code, DecisionCode::Ok);
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        let stored = cached_neutral(store, &item_id)?;
        assert!(stored.browser_fillable);
        let login = stored.login.as_ref().ok_or("missing login")?;
        assert_eq!(login.username.as_deref(), Some("octocat"));
        assert_eq!(
            login.password.as_ref().map(|p| p.as_str()),
            Some("initial-pw")
        );
        assert_eq!(
            login.totp.as_ref().map(|p| p.as_str()),
            Some("JBSWY3DPEHPK3PXP")
        );
        assert_eq!(login.uris.len(), 1);
        assert_eq!(login.uris[0], "https://github.com");
        assert!(
            stored
                .fields
                .iter()
                .any(|f| f.name == "recovery_code" && f.value.as_str() == "rec-1")
        );
        assert!(
            stored
                .fields
                .iter()
                .any(|f| f.name == "api_key" && f.value.as_str() == "ghp_secret")
        );
    }

    // 3. Full replace (`replace: true`) clears omitted fields!
    let replaced = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SecretSet {
            name: "github-work".to_owned(),
            kind: Some(VaultItemKind::Login),
            uris: Vec::new(),
            username: Some("new-user".to_owned()),
            password: None,
            totp: None,
            secret_value: None,
            fields: BTreeMap::new(),
            browser_fillable: Some(false),
            replace: true,
        },
    )
    .await?;
    assert_eq!(replaced.code, DecisionCode::Ok);
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        let stored = cached_neutral(store, &item_id)?;
        assert!(!stored.browser_fillable);
        assert!(stored.fields.is_empty());
        let login = stored.login.as_ref().ok_or("missing login")?;
        assert_eq!(login.username.as_deref(), Some("new-user"));
        assert!(login.password.is_none());
        assert!(login.totp.is_none());
        assert!(login.uris.is_empty());
    }

    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s17_s18_secret_set_by_id_keeps_name_and_corrupt_v1_does_not_block_unlock() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let _ = setup_enrolled_key(&keys_dir)?;
    let mk = VaultMasterKey::generate()?;
    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: base_daemon_section(tmp.path(), &keys_dir, Some("rename-test")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(mk.clone()))),
        Vec::new(),
    )
    .await?;

    let secret_set = |name: &str, value: &str, replace: bool| AdminRequest::SecretSet {
        name: name.to_owned(),
        kind: None,
        uris: Vec::new(),
        username: None,
        password: None,
        totp: None,
        secret_value: Some(value.to_owned()),
        fields: BTreeMap::new(),
        browser_fillable: None,
        replace,
    };

    let created = rpc_admin(
        daemon.admin_socket_path(),
        secret_set("stripe-live", "sk_live_one", false),
    )
    .await?;
    let item_id = match created.payload {
        Some(AdminResponsePayload::SecretSaved { item }) => item.id,
        other => return Err(format!("unexpected: {other:?}").into()),
    };

    // S17: Updating by item ID MUST keep the display name, with and without `replace`.
    for (value, replace) in [("sk_live_two", false), ("sk_live_three", true)] {
        let updated = rpc_admin(
            daemon.admin_socket_path(),
            secret_set(&item_id, value, replace),
        )
        .await?;
        assert_eq!(updated.code, DecisionCode::Ok);
        match updated.payload {
            Some(AdminResponsePayload::SecretSaved { item }) => {
                assert_eq!(item.id, item_id);
                assert_eq!(item.name, "stripe-live");
            }
            other => return Err(format!("unexpected: {other:?}").into()),
        }
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        let stored = cached_neutral(store, &item_id)?;
        assert_eq!(stored.name, "stripe-live");
        assert_eq!(stored.notes.as_ref().map(|p| p.as_str()), Some(value));
        assert_eq!(store.list_neutral_metadata(None)?.len(), 1);
    }

    // Updating by name still works and keeps the same ID.
    let by_name = rpc_admin(
        daemon.admin_socket_path(),
        secret_set("stripe-live", "sk_live_four", false),
    )
    .await?;
    match by_name.payload {
        Some(AdminResponsePayload::SecretSaved { item }) => {
            assert_eq!(item.id, item_id);
            assert_eq!(item.name, "stripe-live");
        }
        other => return Err(format!("unexpected: {other:?}").into()),
    }

    // S18: A corrupted legacy `bitwarden_sync_creds_v1` row (undecryptable, or sealed under
    // another key) MUST NOT fail unlock; it is deleted instead.
    let foreign_mk = VaultMasterKey::generate()?;
    let foreign_db = tmp.path().join("foreign.sqlite");
    let foreign_row = {
        let foreign = latch_crypto::store::VaultStore::open_file(&foreign_db, foreign_mk)?;
        foreign.set_sealed_meta("bitwarden_sync_creds_v1", b"{\"master_password\":\"x\"}")?;
        foreign
            .get_sync_meta("bitwarden_sync_creds_v1")?
            .ok_or("missing foreign row")?
    };
    for corrupt in ["not-base64-and-no-colon", "AAAA:BBBB", foreign_row.as_str()] {
        {
            let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
            let guard = guard
                .as_ref()
                .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
            let store = guard.as_deref().ok_or("locked")?;
            store.set_sync_meta("bitwarden_sync_creds_v1", corrupt)?;
            assert!(store.get_sealed_meta("bitwarden_sync_creds_v1").is_err());
        }
        let _ = daemon.state().lock_vault();
        daemon.state().unlock_with_master_key(mk.clone())?;
        assert!(!daemon.state().is_locked());
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        assert!(store.get_sync_meta("bitwarden_sync_creds_v1")?.is_none());
        assert_eq!(cached_neutral(store, &item_id)?.item_id, item_id);
    }

    daemon.shutdown().await;
    Ok(())
}

async fn listed_item_ids(
    sock: &Path,
    origin: &str,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let list: ListForOriginResponse = rpc_browser(
        sock,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: format!("list-{origin}"),
            origin: origin.to_owned(),
            frame_origin: origin.to_owned(),
            session_id: "sess-personal".to_owned(),
        }),
    )
    .await?;
    assert!(list.ok, "{origin}");
    Ok(list
        .items
        .into_iter()
        .map(|i| (i.item_id, i.origin))
        .collect())
}

fn service_proxy_cap(id: &str, item_id: &str, host: &str) -> CapabilityConfig {
    let mut cap = static_browser_cap(id, item_id, None, ApprovalTier::Auto);
    cap.verb = CapVerb::Http;
    cap.description = format!("static http_proxy cap {id}");
    cap.host = Some(host.to_owned());
    cap.browser_fillable = false;
    cap
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture spells out every login field that the listing guards inspect"
)]
fn fill_test_item(
    id: &str,
    uri: &str,
    username: Option<&str>,
    password: Option<&str>,
    totp: Option<&str>,
    passkey_rp_id: Option<&str>,
    extra_fields: &[(&str, &str)],
    auto_tier: bool,
) -> VaultItem {
    let mut fields: Vec<DecryptedField> = extra_fields
        .iter()
        .map(|(name, value)| DecryptedField {
            name: (*name).to_owned(),
            value: (*value).to_owned(),
            field_type: 0,
        })
        .collect();
    if auto_tier {
        fields.push(DecryptedField {
            name: "latch.approval_tier".to_owned(),
            value: "auto".to_owned(),
            field_type: 0,
        });
    }
    VaultItem {
        id: id.to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: id.to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: username.map(str::to_owned),
            password: password.map(str::to_owned),
            totp: totp.map(str::to_owned),
            uris: vec![DecryptedUri::domain_default(uri)],
            passkeys: passkey_rp_id
                .map(|rp_id| DecryptedPasskey {
                    key_algorithm: Some("ECDSA".into()),
                    key_curve: Some("P-256".into()),
                    credential_id: b64::encode(id.as_bytes()),
                    rp_id: rp_id.to_owned(),
                    user_handle: b64::encode(b"user"),
                    private_key_pkcs8: SigningKey::random(&mut OsRng)
                        .to_pkcs8_der()
                        .map(|der| b64::encode(der.as_bytes()))
                        .unwrap_or_default(),
                    sign_count: 0,
                })
                .into_iter()
                .collect(),
        }),
        fields,
    }
}

// Drive a request to its first wait before changing the mock server or vault.
fn assert_pending(future: std::pin::Pin<&mut impl Future>) {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(future.poll(&mut cx).is_pending());
}

async fn browser_daemon(
    tmp: &Path,
    capabilities: Vec<CapabilityConfig>,
) -> Result<DaemonHandle, Box<dyn std::error::Error>> {
    let mut daemon = base_daemon_section(tmp, &tmp.join("keys"), None);
    daemon.allow_vault_browser_fill = true;

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![latch_daemon::ApproverConfig::RelaySocket {
            name: "relay".into(),
            socket: tmp.join("elevation.sock"),
        }],
        daemon,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities,
    };
    Ok(LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?)
}

fn cached_neutral(store: &VaultStore, id: &str) -> TestResult<latch_vault::NeutralItem> {
    let (meta, data) = store
        .get_neutral_item("default", id)?
        .ok_or("missing item")?;
    Ok(latch_vault::decode_row(&meta, &data, "default")?)
}

fn browser_list(origin: &str, fields: &[&str]) -> ListForOriginRequest {
    ListForOriginRequest {
        rp_id: None,
        v: 1,
        id: "list".to_owned(),
        origin: origin.to_owned(),
        frame_origin: origin.to_owned(),
        session_id: "browser-session".to_owned(),
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
    }
}

fn browser_fill(origin: &str, item_id: &str, fields: &[&str]) -> ResolveFillRequest {
    ResolveFillRequest {
        vault_id: None,
        v: 1,
        id: "fill".to_owned(),
        origin: origin.to_owned(),
        frame_origin: origin.to_owned(),
        form_action_origin: origin.to_owned(),
        item_id: item_id.to_owned(),
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
        purpose: "untrusted\n\u{202e}purpose".to_owned(),
        session_id: "browser-session".to_owned(),
        tab_id: "tab".to_owned(),
        nonce: b64::encode(&[0x15; 32]),
        wait_timeout_secs: None,
    }
}

fn browser_passkey(fill: &ResolveFillRequest, rp_id: &str) -> SignPasskeyRequest {
    SignPasskeyRequest {
        vault_id: fill.vault_id.clone(),
        v: 1,
        id: "passkey".to_owned(),
        origin: fill.origin.clone(),
        frame_origin: fill.origin.clone(),
        allow_credential_ids_b64url: vec![],
        challenge_b64url: b64::encode(b"test challenge"),
        user_verification: "preferred".into(),
        item_id: fill.item_id.clone(),
        rp_id: rp_id.to_owned(),
        purpose: fill.purpose.clone(),
        session_id: fill.session_id.clone(),
        nonce: fill.nonce.clone(),
        wait_timeout_secs: fill.wait_timeout_secs,
    }
}

async fn browser_summaries(
    sock: &Path,
    origin: &str,
    fields: &[&str],
) -> Result<Vec<OriginItemSummary>, Box<dyn std::error::Error>> {
    let list: ListForOriginResponse = rpc_browser(
        sock,
        &BrowserRequest::ListForOrigin(browser_list(origin, fields)),
    )
    .await?;
    Ok(list.items)
}

fn summary_ids(items: &[OriginItemSummary]) -> Vec<&str> {
    items.iter().map(|item| item.item_id.as_str()).collect()
}

async fn assert_agent_fill_denied(sock: &Path, id: &str) -> TestResult {
    let response = rpc_agent(
        sock,
        AgentRequest::RequestApproval {
            cap_id: CapId::new(id)?,
            verb: CapVerb::BrowserFill,
            purpose: "browser".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(response.code, DecisionCode::Denied);
    assert!(
        response
            .message
            .is_some_and(|msg| msg.contains("browser plane"))
    );
    Ok(())
}

#[tokio::test]
async fn cloudflare_discovery_totp_candidates_and_inline_fill() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        Arc::clone(&observed),
    )
    .await?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let state = daemon.state();
    let sock = daemon.browser_socket_path().ok_or("listener disabled")?;
    let dash = "https://dash.cloudflare.com";
    let sibling = "https://community.cloudflare.com";
    let seed = "JBSWY3DPEHPK3PXP";
    let mut parent = fill_test_item(
        "parent",
        sibling,
        Some("user"),
        Some("pw"),
        Some(seed),
        Some("cloudflare.com"),
        &[("pin", "1234"), ("latch.private", "hidden")],
        false,
    );
    parent.fields[0].field_type = 1; // Hidden PIN, unlike a public Text field.
    parent
        .login
        .as_mut()
        .ok_or("missing login")?
        .uris
        .push(DecryptedUri::domain_default(
            "https://cloudflare.com/login?private",
        ));
    for item in [
        fill_test_item(
            "dash",
            dash,
            Some("user"),
            Some(""),
            Some("!broken!"),
            None,
            &[("blank", ""), ("latch.approval_tier", "signed")],
            false,
        ),
        fill_test_item(
            "community",
            sibling,
            Some("community"),
            Some("pw"),
            Some(seed),
            Some("community.cloudflare.com"),
            &[("only-sibling", "1")],
            false,
        ),
        fill_test_item(
            "parent-pk",
            "https://cloudflare.com",
            None,
            None,
            None,
            Some("cloudflare.com"),
            &[],
            false,
        ),
        parent.clone(),
    ] {
        state.store_vault_item(&item)?;
    }
    let items = browser_summaries(sock, dash, &[]).await?;
    assert_eq!(summary_ids(&items), ["dash", "parent"]);
    assert_eq!(items[0].fields, ["username"]);
    assert_eq!(items[0].match_kind.as_deref(), Some("exact"));
    assert_eq!(items[1].match_kind.as_deref(), Some("parent"));
    assert_eq!(items[1].saved_host.as_deref(), Some("cloudflare.com"));
    assert_eq!(items[1].source.as_deref(), Some("dynamic"));
    assert_eq!(
        items[1].revision_date.as_deref(),
        Some("2026-12-11T00:00:00Z")
    );
    assert_eq!(
        items[1].fields,
        ["username", "password", "totp", "field:pin"]
    );
    assert_eq!(
        summary_ids(&browser_summaries(sock, dash, &["username"]).await?),
        ["dash"]
    );
    assert_eq!(
        summary_ids(&browser_summaries(sock, dash, &["TOTP", "password", "field:pin"]).await?),
        ["parent"]
    );
    assert_eq!(
        summary_ids(&browser_summaries(sock, dash, &["passkey"]).await?),
        ["parent", "parent-pk"]
    );
    for field in [
        "field:only-sibling",
        "latch.private",
        "field:latch.approval_tier",
    ] {
        assert!(browser_summaries(sock, dash, &[field]).await?.is_empty());
    }
    let wrong = browser_fill(dash, "dash", &[" TOTP "]);
    let ResolveFillResponse::Err(err) = state.browser_resolve_fill(42, &wrong).await else {
        return Err("wrong item filled".into());
    };
    assert_eq!(err.code, FillFailureCode::NotFound);
    assert_eq!(err.candidates.len(), 1);
    assert_eq!(err.candidates[0].item_id, "parent");
    assert_eq!(err.candidates[0].name, "parent");
    // S3: when exact is empty, parent matches suppress sibling subdomains for both
    // unfiltered and filtered discovery.
    let billing = "https://billing.cloudflare.com";
    assert_eq!(
        summary_ids(&browser_summaries(sock, billing, &[]).await?),
        ["parent", "parent-pk"]
    );
    assert_eq!(
        summary_ids(&browser_summaries(sock, billing, &["password"]).await?),
        ["parent"]
    );
    // S1: requesting ["username", "totp"] on a TOTP-only item still authorizes and returns TOTP.
    let totp_only = fill_test_item(
        "totp-only",
        "https://totp-only.example",
        None,
        None,
        Some("JBSWY3DPEHPK3PXP"),
        None,
        &[("latch.approval_tier", "auto")],
        true,
    );
    state.store_vault_item(&totp_only)?;
    let totp_only_fill = browser_fill(
        "https://totp-only.example",
        "totp-only",
        &["username", "totp"],
    );
    let ResolveFillResponse::Ok(totp_only_ok) =
        state.browser_resolve_fill(42, &totp_only_fill).await
    else {
        return Err("totp-only mixed request failed".into());
    };
    assert!(totp_only_ok.values.username.is_none());
    let totp_only_code = totp_only_ok
        .values
        .totp
        .as_deref()
        .ok_or("totp-only request dropped valid totp")?;
    assert_eq!(totp_only_code.len(), 6);
    assert_eq!(totp_only_ok.scrub_values, [totp_only_code]);
    let mixed = browser_fill(dash, "dash", &["username", "totp"]);
    assert!(
        matches!(state.browser_resolve_fill(42, &mixed).await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::NoTotp && e.candidates.is_empty())
    );
    let empty = browser_fill(
        dash,
        "dash",
        &[
            "password",
            "blank",
            "field:missing",
            "field:latch.approval_tier",
        ],
    );
    let audit_count = state.audit_verify()?.entries_verified;
    assert!(
        matches!(state.browser_resolve_fill(42, &empty).await, ResolveFillResponse::Ok(ok)
        if ok.values.password.is_none() && ok.values.custom.is_empty() && ok.scrub_values.is_empty())
    );
    assert_eq!(state.audit_verify()?.entries_verified, audit_count);
    assert!(
        state
            .pending_approvals
            .lock()
            .map_err(|_| "poison")?
            .is_empty()
    );
    assert!(state.active_leases().is_empty());
    assert!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .get_rule(&CapId::new("latch.browser_fill.dash")?)
            .is_none()
    );

    let mut fill = browser_fill(
        dash,
        "parent",
        &["username", "password", "totp", "pin", "field:latch.private"],
    );
    fill.wait_timeout_secs = Some(10);
    let response: ResolveFillResponse =
        rpc_browser(sock, &BrowserRequest::ResolveFill(fill)).await?;
    let ResolveFillResponse::Ok(ok) = response else {
        return Err(format!("inline fill failed: {response:?}").into());
    };
    let code = ok.values.totp.as_ref().ok_or("missing code")?;
    assert_eq!(code.len(), 6);
    assert_eq!(ok.values.username.as_deref(), Some("user"));
    assert_eq!(ok.values.custom.len(), 1);
    assert_eq!(ok.scrub_values, ["pw", code, "1234"]);
    assert_eq!(state.active_leases()[0].remaining_uses, Some(99));
    {
        let cards = observed.lock().await;
        assert_eq!(cards.len(), 1);
        assert_eq!(
            cards[0].capability.target,
            "https://dash.cloudflare.com login fill (item: parent, via cloudflare.com)"
        );
        assert_eq!(cards[0].capability.max_uses, 100);
    }
    parent.login.as_mut().ok_or("missing login")?.totp = None;
    state.store_vault_item(&parent)?;
    assert_eq!(
        summary_ids(&browser_summaries(sock, dash, &[]).await?),
        ["dash"]
    );
    assert!(browser_summaries(sock, dash, &["totp"]).await?.is_empty());
    assert!(
        matches!(state.browser_resolve_fill(42, &wrong).await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::NoTotp && e.candidates.is_empty())
    );
    let missing = browser_fill(dash, "parent", &["totp"]);
    assert!(
        matches!(state.browser_resolve_fill(42, &missing).await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::NoTotp)
    );
    assert_eq!(state.active_leases()[0].remaining_uses, Some(99));
    assert_eq!(observed.lock().await.len(), 1);
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn static_policy_precedes_origin_fallback_and_listing_is_bounded() -> TestResult {
    let tmp = tempfile::tempdir()?;
    setup_enrolled_key(&tmp.path().join("keys"))?;
    let denied = static_browser_cap("static.denied", "blocked", None, ApprovalTier::Deny);
    let mut pending = static_browser_cap("static.pending", "pending", None, ApprovalTier::Auto);
    pending.state = PendingState::PendingOnboarding;
    let active = static_browser_cap("static.active", "older", None, ApprovalTier::Auto);
    let daemon = browser_daemon(tmp.path(), vec![denied, pending, active]).await?;
    let state = daemon.state();
    let sock = daemon.browser_socket_path().ok_or("listener disabled")?;
    let page = "https://dash.cloudflare.com";

    for (id, code) in [
        ("blocked", FillFailureCode::Denied),
        ("pending", FillFailureCode::Forbidden),
    ] {
        state.store_vault_item(&fill_test_item(
            id,
            page,
            Some("user"),
            None,
            None,
            None,
            &[],
            true,
        ))?;
        let req = browser_fill(page, id, &["totp"]);
        assert!(
            matches!(state.browser_resolve_fill(42, &req).await, ResolveFillResponse::Err(e) if e.code == code)
        );
    }
    for (id, date) in [
        ("older", "2026-12-01T00:00:00Z"),
        ("new", "2026-12-01T00:00:00.500Z"),
        ("a", "2026-12-01T01:00:00.500+01:00"),
        ("undated", ""),
    ] {
        let mut item = fill_test_item(
            id,
            "https://cloudflare.com",
            Some("user"),
            None,
            None,
            Some("other.cloudflare.com"),
            &[],
            false,
        );
        item.revision_date = date.to_owned();
        state.store_vault_item(&item)?;
    }
    let items = browser_summaries(sock, page, &[]).await?;
    assert_eq!(summary_ids(&items), ["a", "new", "older", "undated"]);
    assert_eq!(items[2].source.as_deref(), Some("static"));
    assert!(items[3].revision_date.is_none());
    assert!(
        browser_summaries(sock, page, &["passkey"])
            .await?
            .is_empty()
    );
    assert_agent_fill_denied(daemon.agent_socket_path(), "static.active").await?;
    assert!(state.active_leases().is_empty());
    assert!(
        state
            .pending_approvals
            .lock()
            .map_err(|_| "poison")?
            .is_empty()
    );

    // A broker setup error must never look like an actionable approval request.
    state.config.write().map_err(|_| "poison")?.daemon.keys_dirs =
        vec![tmp.path().join("not-enrolled")];
    let req = browser_fill(page, "new", &["username"]);
    assert!(
        matches!(state.browser_resolve_fill(42, &req).await, ResolveFillResponse::Err(e)
        if e.code == FillFailureCode::BrokerError && e.request_id.is_none())
    );

    let large = "https://large.example";
    let mut item = fill_test_item("fields", large, Some("user"), None, None, None, &[], false);
    item.fields = (0..100)
        .map(|i| DecryptedField {
            name: format!("custom-{i}"),
            value: "nonempty".to_owned(),
            field_type: 0,
        })
        .collect();
    state.store_vault_item(&item)?;
    let fields = browser_summaries(sock, large, &["custom-99"]).await?;
    assert_eq!(fields[0].fields.len(), 33);
    assert!(fields[0].fields.iter().any(|f| f == "field:custom-99"));
    for id in ["first", "second"] {
        let mut big = fill_test_item(id, large, None, Some("pw"), None, None, &[], false);
        big.name = "\"".repeat(16 * 1024);
        state.store_vault_item(&big)?;
    }
    let error: FillFailureResponse = rpc_browser(
        sock,
        &BrowserRequest::ListForOrigin(browser_list(large, &["password"])),
    )
    .await?;
    assert_eq!(error.code, FillFailureCode::BrokerError);
    assert!(error.candidates.is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn pending_browser_requests_deduplicate_wait_and_report_cooldown() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    // Keep the mock relay connected but unanswered until this test resolves each card.
    let _relay = UnixListener::bind(tmp.path().join("elevation.sock"))?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let state = daemon.state();
    let origin = "https://dash.cloudflare.com";
    let mut item = fill_test_item(
        "shared",
        origin,
        Some("user"),
        Some("pw"),
        None,
        Some("cloudflare.com"),
        &[],
        false,
    );
    state.store_vault_item(&item)?;
    let mut fill = browser_fill(origin, "shared", &["password"]);
    let mut pk = browser_passkey(&fill, "dash.cloudflare.com");
    assert!(
        matches!(state.browser_sign_passkey(42, &pk).await, SignPasskeyResponse::Err(e) if e.code == FillFailureCode::NotFound)
    );
    assert!(
        state
            .pending_approvals
            .lock()
            .map_err(|_| "poison")?
            .is_empty()
    );
    assert!(state.active_leases().is_empty());
    let cap = CapId::new("latch.browser_fill.shared")?;
    assert!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .get_rule(&cap)
            .is_none()
    );
    let id = expect_needs_approval(state.browser_resolve_fill(42, &fill).await, "initial")?;
    fill.wait_timeout_secs = Some(0);
    assert_eq!(
        expect_needs_approval(state.browser_resolve_fill(42, &fill).await, "timeout")?,
        id
    );
    assert_eq!(
        state.pending_approvals.lock().map_err(|_| "poison")?.len(),
        1
    );
    fill.wait_timeout_secs = Some(10);
    let approve = |id: &str| -> TestResult {
        let payload = state.pending_payload_bytes(id).ok_or("missing payload")?;
        let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload));
        state.deliver_signed_approval(
            id,
            &b64::encode(&payload),
            &ApprovalResponse {
                key_id: kid.clone(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        )?;
        Ok(())
    };
    // A changed item must be re-read after approval without consuming a use on a miss.
    {
        let mut wait = std::pin::pin!(state.browser_resolve_fill(42, &fill));
        assert_pending(wait.as_mut());
        item.login.as_mut().ok_or("missing login")?.password = Some(String::new());
        state.store_vault_item(&item)?;
        approve(&id)?;
        assert!(
            matches!(wait.await, ResolveFillResponse::Ok(ok) if ok.values.password.is_none() && ok.scrub_values.is_empty())
        );
    }
    assert_eq!(state.active_leases()[0].remaining_uses, Some(100));
    item.login.as_mut().ok_or("missing login")?.password = Some("new".to_owned());
    state.store_vault_item(&item)?;
    assert!(
        matches!(state.browser_resolve_fill(42, &fill).await, ResolveFillResponse::Ok(ok) if ok.values.password.as_deref() == Some("new"))
    );
    assert!(
        matches!(state.browser_sign_passkey(42, &pk).await, SignPasskeyResponse::Err(e) if e.code == FillFailureCode::NotFound)
    );
    pk.rp_id = "cloudflare.com".to_owned();
    let SignPasskeyResponse::Err(pending) = state.browser_sign_passkey(42, &pk).await else {
        return Err("login lease authorized passkey".into());
    };
    assert_eq!(pending.code, FillFailureCode::NeedsApproval);
    let pk_id = pending.request_id.ok_or("missing passkey request id")?;
    assert_ne!(pk_id, id);
    assert_eq!(state.active_leases()[0].remaining_uses, Some(99));
    let payload = CapabilityApprovalPayload::from_canonical_bytes(
        &state.pending_payload_bytes(&pk_id).ok_or("missing card")?,
    )?;
    assert_eq!(
        payload.capability.target,
        "https://dash.cloudflare.com passkey (item: shared)"
    );
    pk.wait_timeout_secs = Some(10);
    {
        let mut wait = std::pin::pin!(state.browser_sign_passkey(42, &pk));
        assert_pending(wait.as_mut());
        approve(&pk_id)?;
        assert!(matches!(wait.await, SignPasskeyResponse::Ok(_)));
    }
    assert_eq!(state.active_leases().len(), 1);
    assert_eq!(state.active_leases()[0].verb, CapVerb::BrowserFill);

    // The passkey was spent. Revoke the remaining login lease.
    state
        .cap_table
        .lock()
        .map_err(|_| "poison")?
        .revoke_leases_for_cap(&cap);
    fill.nonce = b64::encode(&[0x76; 32]);
    fill.wait_timeout_secs = None;
    let other_pk = browser_passkey(&fill, "cloudflare.com");
    let SignPasskeyResponse::Err(pending) = state.browser_sign_passkey(42, &other_pk).await else {
        return Err("expected passkey approval".into());
    };
    approve(&pending.request_id.ok_or("missing passkey request id")?)?;
    let other = expect_needs_approval(
        state.browser_resolve_fill(42, &fill).await,
        "passkey cannot fill",
    )?;
    assert_eq!(state.active_leases()[0].remaining_uses, Some(1));

    fill.wait_timeout_secs = Some(10);
    {
        let mut wait = std::pin::pin!(state.browser_resolve_fill(42, &fill));
        assert_pending(wait.as_mut());
        state.expire_pending_approval(&other, "test expiry");
        assert!(
            matches!(wait.await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::Denied && e.message.contains("expired"))
        );
    }
    fill.wait_timeout_secs = None;
    let denial = expect_needs_approval(
        state.browser_resolve_fill(42, &fill).await,
        "fresh after expiry",
    )?;
    fill.wait_timeout_secs = Some(10);
    {
        let mut wait = std::pin::pin!(state.browser_resolve_fill(42, &fill));
        assert_pending(wait.as_mut());
        state.deny_pending_approval(&denial, "declined");
        assert!(
            matches!(wait.await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::Denied)
        );
    }
    fill.nonce = b64::encode(&[0x31; 32]);
    assert!(
        matches!(state.browser_resolve_fill(42, &fill).await, ResolveFillResponse::Err(e)
        if e.code == FillFailureCode::Forbidden && e.message.contains("retry after") && e.message.contains("seconds"))
    );
    let blocked = browser_passkey(&fill, "cloudflare.com");
    assert!(
        matches!(state.browser_sign_passkey(42, &blocked).await, SignPasskeyResponse::Err(e) if e.code == FillFailureCode::Forbidden)
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn dynamic_fill_rules_follow_policy_reload_item_eligibility_and_lock() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        Arc::new(Mutex::new(Vec::new())),
    )
    .await?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let state = daemon.state();
    let origin = "https://dash.cloudflare.com";
    let dynamic = |name: &str| -> Result<bool, Box<dyn std::error::Error>> {
        let cap = CapId::new(format!("latch.browser_fill.{name}"))?;
        Ok(state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .is_dynamic_rule(&cap))
    };
    for name in ["stay", "deleted", "service", "disabled", "static"] {
        state.store_vault_item(&fill_test_item(
            name,
            origin,
            None,
            Some("pw"),
            None,
            None,
            &[],
            false,
        ))?;
        let mut fill = browser_fill(origin, name, &["password"]);
        fill.wait_timeout_secs = Some(10);
        assert!(matches!(
            state.browser_resolve_fill(42, &fill).await,
            ResolveFillResponse::Ok(_)
        ));
        assert!(dynamic(name)?);
    }
    assert!(state.catalog().is_empty());
    assert_agent_fill_denied(daemon.agent_socket_path(), "latch.browser_fill.stay").await?;
    assert_eq!(state.reload_policy()?, 0);
    assert_eq!(state.active_leases().len(), 5);
    assert!(dynamic("stay")?);
    state
        .secret_delete(42, "deleted")
        .map_err(|(_, message)| message)?;
    let mut disabled = fill_test_item("disabled", origin, None, Some("pw"), None, None, &[], false);
    disabled.browser_fillable = false;
    state.store_vault_item(&disabled)?;
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.capabilities.push(service_proxy_cap(
            "service.http",
            "service",
            "service.example.com",
        ));
        cfg.capabilities.push(static_browser_cap(
            "static.fill",
            "static",
            None,
            ApprovalTier::Auto,
        ));
    }
    assert_eq!(state.reload_policy()?, 2);
    assert_eq!(state.catalog().len(), 2);
    for id in ["deleted", "service", "disabled", "static"] {
        assert!(!dynamic(id)?);
    }
    assert_eq!(state.active_leases().len(), 1);
    assert_eq!(
        state.active_leases()[0].cap_id.as_str(),
        "latch.browser_fill.stay"
    );

    state
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .allow_vault_browser_fill = false;
    state.reload_policy()?;
    assert!(!dynamic("stay")?);
    assert!(state.active_leases().is_empty());

    state
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .allow_vault_browser_fill = true;
    state.reload_policy()?;
    let mut fill = browser_fill(origin, "stay", &["password"]);
    fill.nonce = b64::encode(&[0x87; 32]);
    fill.wait_timeout_secs = Some(10);
    assert!(matches!(
        state.browser_resolve_fill(42, &fill).await,
        ResolveFillResponse::Ok(_)
    ));
    assert!(dynamic("stay")?);
    state.lock_vault();
    assert!(!dynamic("stay")?);
    assert!(state.active_leases().is_empty());
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

async fn sorted_listed_ids(
    sock: &Path,
    origin: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut ids: Vec<String> = listed_item_ids(sock, origin)
        .await?
        .into_iter()
        .map(|(id, listed_origin)| {
            assert_eq!(listed_origin, origin);
            id
        })
        .collect();
    ids.sort_unstable();
    Ok(ids)
}

async fn resolve_fill_at(
    sock: &Path,
    item_id: &str,
    origin: &str,
    nonce_byte: u8,
) -> Result<ResolveFillResponse, Box<dyn std::error::Error>> {
    rpc_browser(
        sock,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: format!("rf-{item_id}-{nonce_byte}"),
            origin: origin.to_owned(),
            frame_origin: origin.to_owned(),
            form_action_origin: origin.to_owned(),
            item_id: item_id.to_owned(),
            fields: vec!["username".to_owned(), "password".to_owned()],
            purpose: "sign in".to_owned(),
            session_id: "sess-guard".to_owned(),
            tab_id: "tab-guard".to_owned(),
            nonce: b64::encode(&[nonce_byte; 32]),
        }),
    )
    .await
}

async fn sign_passkey_at(
    sock: &Path,
    item_id: &str,
    origin: &str,
    rp_id: &str,
    nonce_byte: u8,
) -> Result<SignPasskeyResponse, Box<dyn std::error::Error>> {
    rpc_browser(
        sock,
        &BrowserRequest::SignPasskey(SignPasskeyRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: format!("rp-{item_id}-{nonce_byte}"),
            origin: origin.to_owned(),
            frame_origin: origin.to_owned(),
            allow_credential_ids_b64url: vec![],
            challenge_b64url: b64::encode(b"test challenge"),
            user_verification: "preferred".into(),
            rp_id: rp_id.to_owned(),
            item_id: item_id.to_owned(),
            purpose: "passkey".to_owned(),
            session_id: "sess-guard".to_owned(),
            nonce: b64::encode(&[nonce_byte; 32]),
        }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_credentials_empty_items_and_exact_origin_precedence_in_browser_fill() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    setup_enrolled_key(&keys_dir)?;
    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    daemon_sec.allow_vault_browser_fill = true;

    let mut dual_fill = static_browser_cap("test.dual", "item-dual", None, ApprovalTier::Auto);
    dual_fill.browser_fillable = true;
    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        alias_providers: Vec::new(),
        capabilities: vec![
            service_proxy_cap("cloudflare.dns.read", "item-cf-api", "api.cloudflare.com"),
            service_proxy_cap("cloudflare.dns.write", "item-cf-api", "api.cloudflare.com"),
            service_proxy_cap("dual.api", "item-dual", "api.dual.example.com"),
            dual_fill,
        ],
    };
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    let sock = daemon
        .browser_socket_path()
        .ok_or("listener disabled")?
        .to_path_buf();

    for item in [
        fill_test_item(
            "item-cf-api",
            "https://api.cloudflare.com",
            Some("api"),
            Some("cf-api-token"),
            None,
            Some("cloudflare.com"),
            &[],
            true,
        ),
        fill_test_item(
            "item-cf-dash",
            "https://dash.cloudflare.com",
            Some("me@example.com"),
            Some("dash-pw"),
            None,
            None,
            &[],
            true,
        ),
        fill_test_item(
            "item-cf-community",
            "https://community.cloudflare.com",
            Some("me@example.com"),
            Some("community-pw"),
            None,
            None,
            &[],
            true,
        ),
        fill_test_item(
            "item-dual",
            "https://dual.example.com",
            Some("dual-user"),
            Some("dual-pw"),
            None,
            Some("dual.example.com"),
            &[],
            false,
        ),
        fill_test_item(
            "item-empty",
            "https://empty-creds.example",
            Some(""),
            None,
            Some(""),
            None,
            &[("note", "")],
            true,
        ),
        fill_test_item(
            "item-passkey-only",
            "https://passkey-only.example",
            None,
            None,
            None,
            Some("passkey-only.example"),
            &[],
            true,
        ),
        fill_test_item(
            "item-custom-only",
            "https://custom-only.example",
            None,
            Some(""),
            None,
            None,
            &[("pin", "4321")],
            true,
        ),
    ] {
        daemon.state().store_vault_item(&item)?;
    }

    assert_eq!(
        sorted_listed_ids(&sock, "https://dash.cloudflare.com").await?,
        vec!["item-cf-dash"]
    );
    assert_eq!(
        sorted_listed_ids(&sock, "https://api.cloudflare.com").await?,
        vec!["item-cf-community", "item-cf-dash"]
    );
    assert_eq!(
        sorted_listed_ids(&sock, "https://www.cloudflare.com").await?,
        vec!["item-cf-community", "item-cf-dash"]
    );

    for (origin, nonce_byte) in [
        ("https://api.cloudflare.com", 0x61),
        ("https://dash.cloudflare.com", 0x62),
    ] {
        let fill = resolve_fill_at(&sock, "item-cf-api", origin, nonce_byte).await?;
        assert!(
            matches!(fill, ResolveFillResponse::Err(ref e) if e.code == FillFailureCode::Forbidden),
            "service credential fill on {origin}: {fill:?}"
        );
        let passkey =
            sign_passkey_at(&sock, "item-cf-api", origin, "cloudflare.com", nonce_byte).await?;
        assert!(
            matches!(passkey, SignPasskeyResponse::Err(ref e) if e.code == FillFailureCode::Forbidden),
            "service credential passkey on {origin}: {passkey:?}"
        );
    }

    let dash_fill =
        resolve_fill_at(&sock, "item-cf-dash", "https://dash.cloudflare.com", 0x63).await?;
    assert!(
        matches!(dash_fill, ResolveFillResponse::Ok(ref ok) if ok.values.password.as_deref() == Some("dash-pw")),
        "unbound web login still fills dynamically: {dash_fill:?}"
    );

    let dual_list: ListForOriginResponse = rpc_browser(
        &sock,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-dual".to_owned(),
            origin: "https://dual.example.com".to_owned(),
            frame_origin: "https://dual.example.com".to_owned(),
            session_id: "sess-guard".to_owned(),
        }),
    )
    .await?;
    assert_eq!(dual_list.items.len(), 1);
    assert_eq!(dual_list.items[0].item_id, "item-dual");
    assert!(!dual_list.items[0].requires_approval);
    assert!(dual_list.items[0].has_passkey);
    match resolve_fill_at(&sock, "item-dual", "https://dual.example.com", 0x64).await? {
        ResolveFillResponse::Ok(ok) => {
            assert_eq!(ok.values.username.as_deref(), Some("dual-user"));
            assert_eq!(ok.values.password.as_deref(), Some("dual-pw"));
        }
        ResolveFillResponse::Err(e) => {
            return Err(format!("dual-bound item must fill via browser_fill cap: {e:?}").into());
        }
    }
    match sign_passkey_at(
        &sock,
        "item-dual",
        "https://dual.example.com",
        "dual.example.com",
        0x65,
    )
    .await?
    {
        SignPasskeyResponse::Ok(ok) => {
            assert_eq!(ok.credential_id_b64url, b64::encode(b"item-dual"))
        }
        SignPasskeyResponse::Err(e) => {
            return Err(format!("dual-bound item must resolve passkey: {e:?}").into());
        }
    }

    assert!(
        sorted_listed_ids(&sock, "https://empty-creds.example")
            .await?
            .is_empty()
    );
    let passkey_list: ListForOriginResponse = rpc_browser(
        &sock,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-passkey".to_owned(),
            origin: "https://passkey-only.example".to_owned(),
            frame_origin: "https://passkey-only.example".to_owned(),
            session_id: "sess-guard".to_owned(),
        }),
    )
    .await?;
    assert_eq!(passkey_list.items.len(), 1);
    assert!(passkey_list.items[0].fields.is_empty());
    assert!(passkey_list.items[0].has_passkey);
    let custom_list: ListForOriginResponse = rpc_browser(
        &sock,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "l-custom".to_owned(),
            origin: "https://custom-only.example".to_owned(),
            frame_origin: "https://custom-only.example".to_owned(),
            session_id: "sess-guard".to_owned(),
        }),
    )
    .await?;
    assert_eq!(custom_list.items.len(), 1);
    assert_eq!(custom_list.items[0].fields, vec!["field:pin"]);

    daemon.shutdown().await;
    Ok(())
}

fn personal_sync_cipher(
    user_key: &SymmetricKey,
    id: &str,
    cipher_type: u8,
    uri: Option<(&str, Option<u8>)>,
    fillable_field: Option<&str>,
) -> Result<SyncCipher, Box<dyn std::error::Error>> {
    let login = match (cipher_type, uri) {
        (1, Some((uri, match_type))) => Some(CipherLogin {
            username: Some(user_key.encrypt(format!("{id}-user").as_bytes())?),
            password: Some(user_key.encrypt(format!("{id}-pw").as_bytes())?),
            totp: None,
            uris: vec![CipherLoginUri {
                uri: Some(user_key.encrypt(uri.as_bytes())?),
                r#match: match_type,
            }],
            fido2_credentials: Vec::new(),
        }),
        _ => None,
    };
    let fields = match fillable_field {
        Some(value) => vec![latch_bitwarden::CipherField {
            name: Some(user_key.encrypt(b"latch.browser_fillable")?),
            value: Some(user_key.encrypt(value.as_bytes())?),
            field_type: 0,
        }],
        None => Vec::new(),
    };
    Ok(SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: id.to_owned(),
        cipher_type,
        revision_date: "2026-12-11T09:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        key: None,
        data: None,
        name: Some(user_key.encrypt(id.as_bytes())?),
        notes: None,
        login,
        fields,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bitwarden_personal_logins_opt_in_sync_auto_sync_and_origin_matching() -> TestResult {
    struct PersonalBwState {
        api_client_id: String,
        api_client_secret: String,
        sync_response: SyncResponse,
        password_grants: usize,
    }

    let email = "personal@example.com";
    let master_pw = "personal-logins-master-pw";
    let test_kdf = KdfPolicy::custom_for_tests(1_000, 1024, 1);
    let master_key = derive_master_key_with_policy(
        master_pw.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf,
    )?;
    let stretched = stretch_master_key(&master_key)?;
    let user_key = SymmetricKey::generate_v1()?;
    let protected_user_key = encrypt_type2(
        stretched.enc_key(),
        stretched.mac_key(),
        user_key.to_secret_bytes().as_slice(),
    )?;
    let mut rng = OsRng;
    let user_rsa = RsaPrivateKey::new(&mut rng, 2048)?;
    let protected_priv = user_key.encrypt(user_rsa.to_pkcs8_der()?.as_bytes())?;
    let org_key = SymmetricKey::generate_v1()?;
    let wrapped_org_key = wrap_rsa_key(
        &RsaPublicKey::from(&user_rsa),
        RsaCipherType::OaepSha256,
        org_key.to_secret_bytes().as_slice(),
    )?;

    let org_login = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "org-agents".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T08:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_key.encrypt(b"Agents")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_key.encrypt(b"agent")?),
            password: Some(org_key.encrypt(b"agent-pw")?),
            totp: None,
            uris: vec![CipherLoginUri {
                uri: Some(org_key.encrypt(b"https://agents.acme-corp.com")?),
                r#match: Some(0),
            }],
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
    };
    let ciphers = vec![
        org_login,
        personal_sync_cipher(
            &user_key,
            "personal-doctolib",
            1,
            Some(("https://www.doctolib.fr", None)),
            None,
        )?,
        personal_sync_cipher(
            &user_key,
            "personal-ameli-host",
            1,
            Some(("https://login.ameli.fr", Some(1))),
            None,
        )?,
        personal_sync_cipher(
            &user_key,
            "personal-optout",
            1,
            Some(("https://optout.example.com", Some(0))),
            Some("false"),
        )?,
        personal_sync_cipher(
            &user_key,
            "personal-never",
            1,
            Some(("https://never.example.com", Some(5))),
            None,
        )?,
        personal_sync_cipher(&user_key, "personal-note", 2, None, Some("true"))?,
        personal_sync_cipher(&user_key, "personal-card", 3, None, None)?,
    ];
    let bw_state = Arc::new(Mutex::new(PersonalBwState {
        api_client_id: "user.personal".to_owned(),
        api_client_secret: "personal-api-secret".to_owned(),
        sync_response: SyncResponse {
            profile: SyncProfile {
                id: "u-personal".to_owned(),
                email: email.to_owned(),
                key: protected_user_key,
                private_key: Some(protected_priv),
                organizations: vec![SyncOrganization {
                    id: "org-1".to_owned(),
                    name: "Org".to_owned(),
                    key: wrapped_org_key,
                }],
            },
            folders: Vec::new(),
            collections: vec![SyncCollection {
                id: "col-agents".to_owned(),
                organization_id: "org-1".to_owned(),
                name: org_key.encrypt(b"Agents")?,
            }],
            ciphers,
        },
        password_grants: 0,
    }));

    let app = Router::new()
        .route(
            "/identity/accounts/prelogin",
            post(|Json(_req): Json<PreloginRequest>| async {
                Json(PreloginResponse {
                    kdf: 1,
                    kdf_iterations: 2,
                    kdf_memory: Some(4),
                    kdf_parallelism: Some(1),
                })
            }),
        )
        .route(
            "/identity/connect/token",
            post(
                |State(st): State<Arc<Mutex<PersonalBwState>>>,
                 Form(form): Form<HashMap<String, String>>| async move {
                    let mut g = st.lock().await;
                    match form.get("grant_type").map(String::as_str) {
                        Some("client_credentials") => {
                            if form.get("client_id").map(String::as_str)
                                != Some(g.api_client_id.as_str())
                                || form.get("client_secret").map(String::as_str)
                                    != Some(g.api_client_secret.as_str())
                            {
                                return Err(StatusCode::UNAUTHORIZED);
                            }
                        }
                        Some("password") => g.password_grants += 1,
                        _ => return Err(StatusCode::BAD_REQUEST),
                    }
                    Ok(Json(TokenResponse {
                        access_token: "personal-bearer".to_owned(),
                        expires_in: 3600,
                        token_type: "Bearer".to_owned(),
                        refresh_token: None,
                        key: Some(g.sync_response.profile.key.clone()),
                        private_key: g.sync_response.profile.private_key.clone(),
                        kdf: Some(1),
                        kdf_iterations: Some(2),
                        kdf_memory: Some(4),
                        kdf_parallelism: Some(1),
                    }))
                },
            ),
        )
        .route(
            "/api/sync",
            get(
                |State(st): State<Arc<Mutex<PersonalBwState>>>, headers: HeaderMap| async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer personal-bearer")
                    {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Ok(Json(st.lock().await.sync_response.clone()))
                },
            ),
        )
        .with_state(Arc::clone(&bw_state));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (bw_tx, bw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = bw_rx.await;
            })
            .await;
    });

    let start_daemon = |include_personal_logins: bool, dir: &Path| {
        let keys_dir = dir.join("keys");
        let mut daemon_sec = base_daemon_section(dir, &keys_dir, None);
        daemon_sec.allow_vault_browser_fill = true;
        let cfg = DaemonConfig {
            config_version: 2,
            vaults: vec![],
            approvers: vec![],
            daemon: daemon_sec,
            vault: None,
            bitwarden: Some(BitwardenConfig {
                capture_folder_id: None,
                login_folder_id: None,
                base_url: format!("http://{addr}"),
                device_identifier: "latch-personal-dev".to_owned(),
                allowed_collection_ids: vec!["col-agents".to_owned()],
                allowed_folder_ids: Vec::new(),
                include_personal_logins,
                email: Some(email.to_owned()),
                api_client_id: Some("user.personal".to_owned()),
                test_kdf_policy: true,
            }),
            backup: None,
            alias_providers: Vec::new(),
            capabilities: Vec::new(),
        };
        (cfg, keys_dir)
    };
    let credentialed_sync = AdminRequest::Sync {
        credentials: Some(BitwardenSyncCredentials {
            master_password: Some(master_pw.to_owned()),
            api_client_id: Some("user.personal".to_owned()),
            api_client_secret: Some("personal-api-secret".to_owned()),
        }),
        save_credentials: true,
    };

    let off_dir = tempfile::tempdir()?;
    let (off_cfg, off_keys) = start_daemon(false, off_dir.path());
    let _ = setup_enrolled_key(&off_keys)?;
    let off_unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let off = LatchDaemon::start(off_cfg, None, Some(off_unsealer), Vec::new()).await?;
    let off_sync = rpc_admin(off.admin_socket_path(), credentialed_sync.clone()).await?;
    assert_eq!(off_sync.code, DecisionCode::Ok, "{:?}", off_sync.message);
    assert_eq!(off_sync.details["items_synced"], serde_json::json!(1));
    assert_eq!(
        off_sync.details["items_skipped_out_of_scope"],
        serde_json::json!(6)
    );
    assert!(
        listed_item_ids(
            off.browser_socket_path().ok_or("listener disabled")?,
            "https://www.doctolib.fr"
        )
        .await?
        .is_empty()
    );
    {
        let guard = off.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        assert!(load_cached_item(store, "org-agents")?.is_some());
        assert!(load_cached_item(store, "personal-doctolib")?.is_none());
    }
    off.shutdown().await;

    let on_dir = tempfile::tempdir()?;
    let (on_cfg, on_keys) = start_daemon(true, on_dir.path());
    let _ = setup_enrolled_key(&on_keys)?;
    let on_unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let on = LatchDaemon::start(on_cfg, None, Some(on_unsealer), Vec::new()).await?;
    let browser = on
        .browser_socket_path()
        .ok_or("listener disabled")?
        .to_path_buf();
    let on_sync = rpc_admin(on.admin_socket_path(), credentialed_sync).await?;
    assert_eq!(on_sync.code, DecisionCode::Ok, "{:?}", on_sync.message);
    assert_eq!(on_sync.details["items_synced"], serde_json::json!(5));
    assert_eq!(
        on_sync.details["items_skipped_out_of_scope"],
        serde_json::json!(2)
    );

    let doctolib = |origin: &str| vec![("personal-doctolib".to_owned(), origin.to_owned())];
    assert_eq!(
        listed_item_ids(&browser, "https://www.doctolib.fr").await?,
        doctolib("https://www.doctolib.fr")
    );
    assert_eq!(
        listed_item_ids(&browser, "https://pro.doctolib.fr").await?,
        doctolib("https://pro.doctolib.fr")
    );
    assert_eq!(
        listed_item_ids(&browser, "https://login.ameli.fr").await?,
        vec![(
            "personal-ameli-host".to_owned(),
            "https://login.ameli.fr".to_owned()
        )]
    );

    {
        let mut g = bw_state.lock().await;
        g.sync_response.ciphers.push(personal_sync_cipher(
            &user_key,
            "personal-impots",
            1,
            Some(("https://www.impots.gouv.fr", None)),
            None,
        )?);
        g.sync_response.ciphers.push(personal_sync_cipher(
            &user_key,
            "personal-note-2",
            2,
            None,
            Some("true"),
        )?);
    }
    assert_eq!(
        listed_item_ids(&browser, "https://www.impots.gouv.fr").await?,
        vec![(
            "personal-impots".to_owned(),
            "https://www.impots.gouv.fr".to_owned()
        )]
    );

    {
        let mut g = bw_state.lock().await;
        g.sync_response.ciphers.push(personal_sync_cipher(
            &user_key,
            "personal-leboncoin",
            1,
            Some(("https://www.leboncoin.fr", Some(0))),
            None,
        )?);
        g.sync_response.ciphers.push(personal_sync_cipher(
            &user_key,
            "personal-card-2",
            3,
            None,
            None,
        )?);
    }
    assert!(
        on.state()
            .try_auto_sync_if_configured(std::time::Duration::ZERO)
            .await?
    );
    assert_eq!(
        listed_item_ids(&browser, "https://www.leboncoin.fr").await?,
        vec![(
            "personal-leboncoin".to_owned(),
            "https://www.leboncoin.fr".to_owned()
        )]
    );

    for origin in [
        "https://www.ameli.fr",
        "https://optout.example.com",
        "https://never.example.com",
    ] {
        assert!(
            listed_item_ids(&browser, origin).await?.is_empty(),
            "{origin}"
        );
    }
    {
        let guard = on.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let store = guard.as_deref().ok_or("locked")?;
        let doctolib_item = load_cached_item(store, "personal-doctolib")?.ok_or("doctolib")?;
        assert_eq!(doctolib_item.organization_id, None);
        assert!(doctolib_item.browser_fillable);
        assert_eq!(
            doctolib_item
                .login
                .as_ref()
                .and_then(|l| l.password.as_deref()),
            Some("personal-doctolib-pw")
        );
        let optout = load_cached_item(store, "personal-optout")?.ok_or("optout")?;
        assert!(!optout.browser_fillable);
        assert!(load_cached_item(store, "personal-never")?.is_some());
        for skipped in [
            "personal-note",
            "personal-card",
            "personal-note-2",
            "personal-card-2",
        ] {
            assert!(load_cached_item(store, skipped)?.is_none(), "{skipped}");
        }
    }
    assert_eq!(bw_state.lock().await.password_grants, 0);

    let _ = bw_tx.send(());
    on.shutdown().await;
    Ok(())
}

struct LoginFixture<'a> {
    username: &'a str,
    password: &'a str,
    totp: &'a str,
    uris: &'a [(&'a str, Option<u8>)],
}

struct OrgItemFixture<'a> {
    id: &'a str,
    cipher_type: u8,
    collection: &'a str,
    name: &'a str,
    notes: &'a str,
    login: Option<LoginFixture<'a>>,
    fields: &'a [(&'a str, Option<&'a str>, u8)],
}

fn org_v1_cipher(
    org_key: &SymmetricKey,
    item_key: Option<&SymmetricKey>,
    item: &OrgItemFixture<'_>,
) -> Result<SyncCipher, Box<dyn std::error::Error>> {
    let key = item_key.unwrap_or(org_key);
    let login = match &item.login {
        Some(login) => Some(CipherLogin {
            username: Some(key.encrypt(login.username.as_bytes())?),
            password: Some(key.encrypt(login.password.as_bytes())?),
            totp: Some(key.encrypt(login.totp.as_bytes())?),
            uris: login
                .uris
                .iter()
                .map(|(uri, match_type)| {
                    Ok(CipherLoginUri {
                        uri: Some(key.encrypt(uri.as_bytes())?),
                        r#match: *match_type,
                    })
                })
                .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?,
            fido2_credentials: Vec::new(),
        }),
        None => None,
    };
    let fields = item
        .fields
        .iter()
        .map(|(name, value, field_type)| {
            Ok(latch_bitwarden::CipherField {
                name: Some(key.encrypt(name.as_bytes())?),
                value: value.map(|v| key.encrypt(v.as_bytes())).transpose()?,
                field_type: *field_type,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    Ok(SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: item.id.to_owned(),
        cipher_type: item.cipher_type,
        revision_date: "2026-12-11T10:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-1".to_owned()),
        folder_id: None,
        collection_ids: vec![item.collection.to_owned()],
        key: item_key
            .map(|k| org_key.encrypt(k.to_secret_bytes().as_slice()))
            .transpose()?,
        data: None,
        name: Some(key.encrypt(item.name.as_bytes())?),
        notes: Some(key.encrypt(item.notes.as_bytes())?),
        login,
        fields,
    })
}

struct WriteApiState {
    sync_response: SyncResponse,
    folder_posts: Vec<serde_json::Value>,
    cipher_posts: Vec<serde_json::Value>,
    fail_after_create: bool,
    fail_before_create: bool,
    pause_sync: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

const BEARER: &str = "Bearer migrate-bearer";
const API_ID: &str = "user.migrate";
const API_SECRET: &str = "migrate-api-secret-value";

fn mock_write_api(bw_state: Arc<Mutex<WriteApiState>>) -> Router {
    let authorized = |headers: &HeaderMap| {
        headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(BEARER)
    };
    Router::new()
        .route(
            "/identity/accounts/prelogin",
            post(|Json(_req): Json<PreloginRequest>| async {
                Json(PreloginResponse {
                    kdf: 1,
                    kdf_iterations: 2,
                    kdf_memory: Some(4),
                    kdf_parallelism: Some(1),
                })
            }),
        )
        .route(
            "/identity/connect/token",
            post(
                |State(st): State<Arc<Mutex<WriteApiState>>>,
                 Form(form): Form<HashMap<String, String>>| async move {
                    let g = st.lock().await;
                    if form.get("grant_type").map(String::as_str) != Some("client_credentials")
                        || form.get("client_id").map(String::as_str) != Some(API_ID)
                        || form.get("client_secret").map(String::as_str) != Some(API_SECRET)
                    {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Ok(Json(TokenResponse {
                        access_token: "migrate-bearer".to_owned(),
                        expires_in: 3600,
                        token_type: "Bearer".to_owned(),
                        refresh_token: None,
                        key: Some(g.sync_response.profile.key.clone()),
                        private_key: g.sync_response.profile.private_key.clone(),
                        kdf: Some(1),
                        kdf_iterations: Some(2),
                        kdf_memory: Some(4),
                        kdf_parallelism: Some(1),
                    }))
                },
            ),
        )
        .route(
            "/api/sync",
            get(
                move |State(st): State<Arc<Mutex<WriteApiState>>>, headers: HeaderMap| async move {
                    if !authorized(&headers) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    let (snapshot, pause) = {
                        let mut g = st.lock().await;
                        (g.sync_response.clone(), g.pause_sync.take())
                    };
                    if let Some((started, resume)) = pause {
                        let _ = started.send(());
                        let _ = resume.await;
                    }
                    Ok(Json(snapshot))
                },
            ),
        )
        .route(
            "/api/folders",
            post(
                move |State(st): State<Arc<Mutex<WriteApiState>>>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| async move {
                    if !authorized(&headers) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    let mut g = st.lock().await;
                    let name = body
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(StatusCode::BAD_REQUEST)?
                        .to_owned();
                    let folder = SyncFolder {
                        id: format!("folder-new-{}", g.folder_posts.len() + 1),
                        name,
                        revision_date: "2026-12-11T12:00:00Z".to_owned(),
                    };
                    g.folder_posts.push(body);
                    g.sync_response.folders.push(folder.clone());
                    Ok(Json(folder))
                },
            ),
        )
        .route(
            "/api/ciphers",
            post(
                move |State(st): State<Arc<Mutex<WriteApiState>>>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| async move {
                    if !authorized(&headers) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    let mut g = st.lock().await;
                    if std::mem::take(&mut g.fail_before_create) {
                        return Err(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    let mut stored = body.clone();
                    // Vaultwarden can normalize the default URI match to Domain.
                    if stored["login"]["uris"][0].is_object()
                        && stored["login"]["uris"][0]["match"].is_null()
                    {
                        stored["login"]["uris"][0]["match"] = serde_json::json!(0);
                    }
                    stored["id"] =
                        serde_json::json!(format!("personal-copy-{}", g.cipher_posts.len() + 1));
                    stored["revisionDate"] = serde_json::json!("2026-12-11T12:00:00Z");
                    let cipher: SyncCipher =
                        serde_json::from_value(stored).map_err(|_| StatusCode::BAD_REQUEST)?;
                    g.cipher_posts.push(body);
                    g.sync_response.ciphers.push(cipher.clone());
                    if std::mem::take(&mut g.fail_after_create) {
                        return Err(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    Ok(Json(cipher))
                },
            ),
        )
        .with_state(bw_state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_collections_to_personal_folder_is_user_key_only_idempotent_and_value_free()
-> TestResult {
    let email = "migrate@example.com";
    let master_pw = "migrate-master-pw-never-sent";
    let test_kdf = KdfPolicy::custom_for_tests(1_000, 1024, 1);
    let master_key = derive_master_key_with_policy(
        master_pw.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf,
    )?;
    let stretched = stretch_master_key(&master_key)?;
    let user_key = SymmetricKey::generate_v1()?;
    let protected_user_key = encrypt_type2(
        stretched.enc_key(),
        stretched.mac_key(),
        user_key.to_secret_bytes().as_slice(),
    )?;
    let mut rng = OsRng;
    let user_rsa = RsaPrivateKey::new(&mut rng, 2048)?;
    let protected_priv = user_key.encrypt(user_rsa.to_pkcs8_der()?.as_bytes())?;
    let org_key = SymmetricKey::generate_v1()?;
    let wrapped_org_key = wrap_rsa_key(
        &RsaPublicKey::from(&user_rsa),
        RsaCipherType::OaepSha256,
        org_key.to_secret_bytes().as_slice(),
    )?;
    let cf_item_key = SymmetricKey::generate_v1()?;

    let secrets = [
        "hf-user-login",
        "hf-password-secret",
        "otpauth://totp/hf?secret=JBSWY3DPEHPK3PXP",
        "hf-notes-secret",
        "read-scope-value",
        "hf_token_secret_value",
        "cf-note-secret",
        "cf_token_secret_value",
        API_SECRET,
        master_pw,
    ];
    let hf = org_v1_cipher(
        &org_key,
        None,
        &OrgItemFixture {
            id: "org-hf",
            cipher_type: 1,
            collection: "col-agents",
            name: "latch: hf",
            notes: "hf-notes-secret",
            login: Some(LoginFixture {
                username: "hf-user-login",
                password: "hf-password-secret",
                totp: "otpauth://totp/hf?secret=JBSWY3DPEHPK3PXP",
                uris: &[
                    ("https://huggingface.co", Some(0)),
                    ("https://hf.co/api", None),
                    ("https://never.example.com", Some(5)),
                ],
            }),
            fields: &[
                ("token_scope", Some("read-scope-value"), 0),
                ("HF_TOKEN", Some("hf_token_secret_value"), 1),
                ("enabled", Some("true"), 2),
                ("linked_username", None, 3),
            ],
        },
    )?;
    let cf = org_v1_cipher(
        &org_key,
        Some(&cf_item_key),
        &OrgItemFixture {
            id: "org-cf",
            cipher_type: 2,
            collection: "col-agents",
            name: "latch: cloudflare.dns",
            notes: "cf-note-secret",
            login: None,
            fields: &[("CF_API_TOKEN", Some("cf_token_secret_value"), 1)],
        },
    )?;
    let mut trashed = org_v1_cipher(
        &org_key,
        None,
        &OrgItemFixture {
            id: "org-trashed",
            cipher_type: 2,
            collection: "col-agents",
            name: "latch: trashed",
            notes: "trashed",
            login: None,
            fields: &[],
        },
    )?;
    trashed.deleted_date = Some("2026-12-11T11:00:00Z".to_owned());
    let human = org_v1_cipher(
        &org_key,
        None,
        &OrgItemFixture {
            id: "org-human",
            cipher_type: 1,
            collection: "col-human",
            name: "human only",
            notes: "human",
            login: Some(LoginFixture {
                username: "h",
                password: "h-pw",
                totp: "",
                uris: &[],
            }),
            fields: &[],
        },
    )?;
    let mut unrelated = personal_sync_cipher(
        &user_key,
        "personal-other",
        1,
        Some(("https://other.example.com", None)),
        None,
    )?;
    unrelated.folder_id = Some("folder-other".to_owned());

    let bw_state = Arc::new(Mutex::new(WriteApiState {
        sync_response: SyncResponse {
            profile: SyncProfile {
                id: "u-migrate".to_owned(),
                email: email.to_owned(),
                key: protected_user_key,
                private_key: Some(protected_priv),
                organizations: vec![SyncOrganization {
                    id: "org-1".to_owned(),
                    name: "Org".to_owned(),
                    key: wrapped_org_key,
                }],
            },
            folders: vec![SyncFolder {
                id: "folder-other".to_owned(),
                name: user_key.encrypt(b"Other")?,
                revision_date: "2026-12-11T09:00:00Z".to_owned(),
            }],
            collections: vec![
                SyncCollection {
                    id: "col-agents".to_owned(),
                    organization_id: "org-1".to_owned(),
                    name: org_key.encrypt(b"latch")?,
                },
                SyncCollection {
                    id: "col-human".to_owned(),
                    organization_id: "org-1".to_owned(),
                    name: org_key.encrypt(b"human")?,
                },
            ],
            ciphers: vec![hf, cf, trashed, human, unrelated],
        },
        folder_posts: Vec::new(),
        cipher_posts: Vec::new(),
        fail_after_create: false,
        fail_before_create: false,
        pause_sync: None,
    }));

    let app = mock_write_api(Arc::clone(&bw_state));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (bw_tx, bw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = bw_rx.await;
            })
            .await;
    });

    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let _ = setup_enrolled_key(&keys_dir)?;
    let daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    let audit_path = daemon_sec.audit_log_path.clone();
    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: daemon_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
            capture_folder_id: None,
            login_folder_id: None,
            base_url: format!("http://{addr}"),
            device_identifier: "latch-migrate-dev".to_owned(),
            allowed_collection_ids: vec!["col-agents".to_owned()],
            allowed_folder_ids: Vec::new(),
            include_personal_logins: false,
            email: Some(email.to_owned()),
            api_client_id: Some(API_ID.to_owned()),
            test_kdf_policy: true,
        }),
        backup: None,
        alias_providers: Vec::new(),
        capabilities: Vec::new(),
    };
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    let admin = daemon.admin_socket_path().to_path_buf();
    let migrate = || AdminRequest::MigrateCollectionsToFolder {
        folder_name: " latch ".to_owned(),
    };

    let before_creds = rpc_admin(&admin, migrate()).await?;
    assert_eq!(before_creds.code, DecisionCode::Denied);
    assert!(
        before_creds
            .message
            .as_deref()
            .is_some_and(|m| m.contains("latch vault sync --api-client-id")),
        "{:?}",
        before_creds.message
    );

    let synced = rpc_admin(
        &admin,
        AdminRequest::Sync {
            credentials: Some(BitwardenSyncCredentials {
                master_password: Some(master_pw.to_owned()),
                api_client_id: Some(API_ID.to_owned()),
                api_client_secret: Some(API_SECRET.to_owned()),
            }),
            save_credentials: true,
        },
    )
    .await?;
    assert_eq!(synced.code, DecisionCode::Ok, "{:?}", synced.message);
    assert_eq!(synced.details["items_synced"], serde_json::json!(2));

    let blank = rpc_admin(
        &admin,
        AdminRequest::MigrateCollectionsToFolder {
            folder_name: "   ".to_owned(),
        },
    )
    .await?;
    assert_eq!(blank.code, DecisionCode::Denied);

    let first = rpc_admin(&admin, migrate()).await?;
    assert_eq!(first.code, DecisionCode::Ok, "{:?}", first.message);
    let Some(AdminResponsePayload::MigratedToFolder {
        folder_id,
        folder_name,
        items: first_items,
    }) = first.payload.clone()
    else {
        return Err(format!("unexpected payload {:?}", first.payload).into());
    };
    assert_eq!(folder_name, "latch");
    assert_eq!(folder_id, "folder-new-1");
    assert_eq!(first.details["created_count"], serde_json::json!(2));
    assert_eq!(first.details["reused_count"], serde_json::json!(0));
    let first_map: Vec<(&str, &str, bool)> = first_items
        .iter()
        .map(|i| (i.old_id.as_str(), i.name.as_str(), i.created))
        .collect();
    assert_eq!(
        first_map,
        vec![
            ("org-cf", "latch: cloudflare.dns", true),
            ("org-hf", "latch: hf", true),
        ]
    );

    let server_sync = {
        let g = bw_state.lock().await;
        assert_eq!(g.folder_posts.len(), 1);
        let folder_name_enc = g.folder_posts[0]["name"].as_str().ok_or("folder name")?;
        assert!(folder_name_enc.starts_with("2."));
        assert_eq!(user_key.decrypt(folder_name_enc)?.as_slice(), b"latch");
        assert_eq!(g.cipher_posts.len(), 2);
        for body in &g.cipher_posts {
            assert_eq!(body.get("organizationId"), Some(&serde_json::Value::Null));
            assert_eq!(body["folderId"], serde_json::json!(folder_id));
            assert!(body.get("collectionIds").is_none());
            assert!(body.get("key").is_none());
            let raw = body.to_string();
            for secret in secrets {
                assert!(!raw.contains(secret), "plaintext `{secret}` sent to server");
            }
        }
        let note_body = g
            .cipher_posts
            .iter()
            .find(|b| b["type"] == 2)
            .ok_or("note post")?;
        assert_eq!(note_body["secureNote"], serde_json::json!({"type": 0}));
        assert_eq!(note_body["login"], serde_json::Value::Null);
        let login_body = g
            .cipher_posts
            .iter()
            .find(|b| b["type"] == 1)
            .ok_or("login post")?;
        let matches: Vec<&serde_json::Value> = login_body["login"]["uris"]
            .as_array()
            .ok_or("uris")?
            .iter()
            .map(|u| &u["match"])
            .collect();
        assert_eq!(
            matches,
            vec![
                &serde_json::json!(0),
                &serde_json::Value::Null,
                &serde_json::json!(5)
            ]
        );
        g.sync_response.clone()
    };

    let mut rsa_free_sync = server_sync;
    rsa_free_sync.profile.private_key = None;
    let folder_store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let report = BitwardenClient::apply_sync_response_with_user_key(
        &rsa_free_sync,
        &user_key,
        &folder_store,
        &SyncOptions {
            allowed_collection_ids: HashSet::new(),
            allowed_folder_ids: HashSet::from([folder_id.clone()]),
            include_personal_logins: false,
        },
    )?;
    assert_eq!(report.org_keys_unwrapped, 0);
    assert_eq!(report.collections_decrypted, 0);
    assert_eq!(report.items_synced, 2);
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let guard = guard
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let daemon_store = guard.as_deref().ok_or("locked")?;
        for entry in &first_items {
            let original = load_cached_item(daemon_store, &entry.old_id)?.ok_or("original")?;
            let copy = load_cached_item(&folder_store, &entry.new_id)?.ok_or("copy")?;
            assert_eq!(copy.organization_id, None);
            assert_eq!(copy.folder_id.as_deref(), Some(folder_id.as_str()));
            assert!(copy.collection_ids.is_empty());
            assert_eq!(copy.cipher_type, original.cipher_type);
            assert_eq!(copy.browser_fillable, original.browser_fillable);
            assert_eq!(copy.name, original.name);
            assert_eq!(copy.notes, original.notes);
            assert_eq!(copy.login, original.login);
            assert_eq!(copy.fields, original.fields);
            assert!(load_cached_item(daemon_store, &entry.new_id)?.is_none());
        }
        let hf_copy = load_cached_item(&folder_store, "personal-copy-2")?.ok_or("hf copy")?;
        let login = hf_copy.login.as_ref().ok_or("hf login")?;
        assert_eq!(login.username.as_deref(), Some("hf-user-login"));
        assert_eq!(login.password.as_deref(), Some("hf-password-secret"));
        assert_eq!(
            login.totp.as_deref(),
            Some("otpauth://totp/hf?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(
            login.uris,
            vec![
                DecryptedUri::new("https://huggingface.co", Some(0)),
                DecryptedUri::new("https://hf.co/api", None),
                DecryptedUri::new("https://never.example.com", Some(5)),
            ]
        );
        let field_types: Vec<(&str, &str, u8)> = hf_copy
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str(), f.field_type))
            .collect();
        assert_eq!(
            field_types,
            vec![
                ("token_scope", "read-scope-value", 0),
                ("HF_TOKEN", "hf_token_secret_value", 1),
                ("enabled", "true", 2),
                ("linked_username", "", 3),
            ]
        );
        assert_eq!(hf_copy.notes.as_deref(), Some("hf-notes-secret"));
        let cf_copy = load_cached_item(&folder_store, "personal-copy-1")?.ok_or("cf copy")?;
        assert_eq!(cf_copy.cipher_type, 2);
        assert_eq!(cf_copy.notes.as_deref(), Some("cf-note-secret"));
        assert_eq!(cf_copy.fields[0].value, "cf_token_secret_value");
        assert_eq!(cf_copy.fields[0].field_type, 1);
    }

    let second = rpc_admin(&admin, migrate()).await?;
    assert_eq!(second.code, DecisionCode::Ok, "{:?}", second.message);
    let Some(AdminResponsePayload::MigratedToFolder {
        folder_id: second_folder,
        items: second_items,
        ..
    }) = second.payload.clone()
    else {
        return Err(format!("unexpected payload {:?}", second.payload).into());
    };
    assert_eq!(second_folder, folder_id);
    assert_eq!(second.details["created_count"], serde_json::json!(0));
    assert_eq!(second.details["reused_count"], serde_json::json!(2));
    assert_eq!(second_items.len(), first_items.len());
    for (a, b) in first_items.iter().zip(&second_items) {
        assert_eq!(
            (&a.old_id, &a.new_id, &a.name),
            (&b.old_id, &b.new_id, &b.name)
        );
        assert!(!b.created);
    }
    {
        let g = bw_state.lock().await;
        assert_eq!(g.folder_posts.len(), 1);
        assert_eq!(g.cipher_posts.len(), 2);
        let org_ciphers = g
            .sync_response
            .ciphers
            .iter()
            .filter(|c| c.organization_id.is_some())
            .count();
        assert_eq!(org_ciphers, 4);
    }

    let audit = std::fs::read_to_string(&audit_path)?;
    assert_eq!(audit.matches("admin.vault.migrate_to_folder").count(), 2);
    assert!(audit.contains("created_count=2 reused_count=0"));
    assert!(audit.contains("created_count=0 reused_count=2"));
    for resp in [&first, &second] {
        let json = serde_json::to_string(resp)?;
        for secret in secrets {
            assert!(
                !json.contains(secret),
                "secret `{secret}` leaked in response"
            );
        }
    }
    for secret in secrets {
        assert!(!audit.contains(secret), "secret `{secret}` leaked in audit");
    }

    let _ = bw_tx.send(());
    daemon.shutdown().await;
    Ok(())
}

const CAPTURE_ORIGIN: &str = "https://capture.example.com";
const CAPTURE_SESSION: &str = "agent-inspection";
const TEST_CAPTURE: &str = "synthetic-only-capture-value";

fn check_request(session: &str) -> CaptureCheckRequest {
    CaptureCheckRequest {
        v: 1,
        id: "capture-check".to_owned(),
        session_id: session.to_owned(),
        origin: "https://CAPTURE.example.com:443".to_owned(),
        frame_origin: CAPTURE_ORIGIN.to_owned(),
    }
}

fn capture_request(session: &str, value: &str) -> CaptureSecretRequest {
    let check = check_request(session);
    CaptureSecretRequest {
        v: check.v,
        id: "capture-secret".to_owned(),
        session_id: check.session_id,
        origin: check.origin,
        frame_origin: check.frame_origin,
        tab_id: "example-tab".to_owned(),
        label: Some("demo\n\u{202e}label".to_owned()),
        value: value.to_owned(),
    }
}

async fn capture_fixture(daemon: &DaemonHandle) -> Result<String, Box<dyn std::error::Error>> {
    let reply: CaptureSecretResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::CaptureSecret(capture_request(CAPTURE_SESSION, TEST_CAPTURE)),
    )
    .await?;
    assert!(!serde_json::to_string(&reply)?.contains(TEST_CAPTURE));
    let CaptureSecretResponse::Ok(ok) = reply else {
        return Err(format!("capture failed: {reply:?}").into());
    };
    assert!(ok.ok);
    assert_eq!(ok.id, "capture-secret");
    assert_eq!(ok.origin, CAPTURE_ORIGIN);
    assert_eq!(ok.byte_len, TEST_CAPTURE.len());
    assert!(ok.capture_id.starts_with("cap_"));
    assert_eq!(ok.capture_id.len(), 36);
    Ok(ok.capture_id)
}

async fn listed_captures(
    daemon: &DaemonHandle,
) -> Result<Vec<CaptureSummary>, Box<dyn std::error::Error>> {
    let reply = rpc_agent(daemon.agent_socket_path(), AgentRequest::CaptureList).await?;
    assert!(!serde_json::to_string(&reply)?.contains(TEST_CAPTURE));
    let Some(AgentResponsePayload::Captures { captures }) = reply.payload else {
        return Err("missing capture list".into());
    };
    Ok(captures)
}

fn exec_capture(id: &str, var: Option<&str>, stdin: bool) -> AgentRequest {
    release_request(Some(id), None, None, var, stdin)
}

fn save_capture(id: &str, name: &str, field: Option<&str>, drop_after: bool) -> AgentRequest {
    AgentRequest::CaptureSave {
        capture_id: id.to_owned(),
        name: name.to_owned(),
        field_name: field.map(str::to_owned),
        drop_after,
        lease_token: None,
        wait_timeout_secs: None,
    }
}

async fn raw_line(sock: &Path, line: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).await?;
    Ok(reply)
}

#[tokio::test]
async fn capture_check_limits_redaction_and_session_lifecycle() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let sock = daemon.browser_socket_path().ok_or("listener disabled")?;
    let agent = daemon.agent_socket_path();
    let state = daemon.state();
    let check = check_request(CAPTURE_SESSION);
    let response: CaptureCheckResponse =
        rpc_browser(sock, &BrowserRequest::CaptureCheck(check.clone())).await?;
    let CaptureCheckResponse::Ok(ok) = response else {
        return Err("preflight failed".into());
    };
    assert_eq!(ok.id, check.id);
    assert_eq!(
        (ok.min_bytes, ok.max_bytes, ok.ttl_secs, ok.available_slots),
        (8, 16_384, 600, 8)
    );

    for (version, session, frame, code) in [
        (
            1,
            CAPTURE_SESSION,
            "https://other.example.com",
            FillFailureCode::OriginMismatch,
        ),
        (
            1,
            CAPTURE_SESSION,
            "https://capture.example.com:444",
            FillFailureCode::OriginMismatch,
        ),
        (1, " ", CAPTURE_ORIGIN, FillFailureCode::Forbidden),
        (
            2,
            CAPTURE_SESSION,
            CAPTURE_ORIGIN,
            FillFailureCode::Forbidden,
        ),
    ] {
        let mut req = check_request(session);
        req.v = version;
        req.frame_origin = frame.to_owned();
        assert!(
            matches!(rpc_browser(sock, &BrowserRequest::CaptureCheck(req)).await?,
            CaptureCheckResponse::Err(e) if e.code == code)
        );
        let mut req = capture_request(session, TEST_CAPTURE);
        req.v = version;
        req.frame_origin = frame.to_owned();
        assert!(
            matches!(rpc_browser(sock, &BrowserRequest::CaptureSecret(req)).await?,
            CaptureSecretResponse::Err(e) if e.code == code)
        );
    }
    for value in [
        "1234567".to_owned(),
        "12345678\0".to_owned(),
        "x".repeat(16_385),
    ] {
        let req = capture_request(CAPTURE_SESSION, &value);
        assert!(
            matches!(rpc_browser(sock, &BrowserRequest::CaptureSecret(req)).await?,
            CaptureSecretResponse::Err(e) if e.code == FillFailureCode::Forbidden)
        );
    }

    let malformed = serde_json::json!({"op":"capture.submit", "id":"bad", "v":TEST_CAPTURE, "value":TEST_CAPTURE});
    let mut stream = UnixStream::connect(sock).await?;
    let next = encode_ndjson_line(&BrowserRequest::CaptureCheck(check.clone()))?;
    stream
        .write_all(format!("{malformed}\n{next}").as_bytes())
        .await?;
    let mut reader = BufReader::new(stream);
    let mut raw = String::new();
    reader.read_line(&mut raw).await?;
    assert!(!raw.contains(TEST_CAPTURE));
    let failure: FillFailureResponse = decode_ndjson_line(&raw)?;
    assert_eq!(failure.message, "browser request rejected");
    raw.clear();
    reader.read_line(&mut raw).await?;
    assert!(!raw.contains(TEST_CAPTURE));
    assert!(
        matches!(decode_ndjson_line(&raw)?, CaptureCheckResponse::Ok(ok) if ok.available_slots == 8)
    );

    for value in ["é".repeat(4), "x".repeat(16_384)] {
        let mut req = capture_request(CAPTURE_SESSION, &value);
        req.label = Some("\n\u{202e}".to_owned());
        assert!(
            matches!(rpc_browser(sock, &BrowserRequest::CaptureSecret(req)).await?,
            CaptureSecretResponse::Ok(ok) if ok.byte_len == value.len())
        );
    }
    for _ in 2..8 {
        capture_fixture(&daemon).await?;
    }
    let captures = listed_captures(&daemon).await?;
    assert_eq!(captures.len(), 8);
    assert!(
        captures
            .windows(2)
            .all(|p| p[0].capture_id < p[1].capture_id)
    );
    assert!(
        captures
            .iter()
            .all(|c| c.remaining_uses == 32 && (598..=600).contains(&c.remaining_ttl_secs))
    );
    assert_eq!(captures.iter().filter(|c| c.label.is_none()).count(), 2);
    assert_eq!(
        captures
            .iter()
            .filter(|c| c.label.as_deref() == Some("demolabel"))
            .count(),
        6
    );
    assert!(
        matches!(rpc_browser(sock, &BrowserRequest::CaptureCheck(check.clone())).await?,
        CaptureCheckResponse::Ok(ok) if ok.available_slots == 0)
    );
    assert!(
        matches!(rpc_browser(sock, &BrowserRequest::CaptureSecret(capture_request(CAPTURE_SESSION, TEST_CAPTURE))).await?,
        CaptureSecretResponse::Err(e) if e.code == FillFailureCode::Forbidden)
    );
    let legacy = serde_json::json!({"v":1, "op":"revoke_thread", "id":"settle", "thread_id": CAPTURE_SESSION});
    let reply: serde_json::Value =
        decode_ndjson_line(&raw_line(agent, &legacy.to_string()).await?)?;
    assert_eq!(reply["code"], "denied");
    assert_eq!(listed_captures(&daemon).await?.len(), 8);
    let revoke = serde_json::json!({"v":1, "op":"session_revoke", "id":"settle", "session_id": CAPTURE_SESSION});
    let reply: serde_json::Value =
        decode_ndjson_line(&raw_line(agent, &revoke.to_string()).await?)?;
    assert_eq!(reply["code"], "ok");
    assert_eq!(reply["payload"]["kind"], "session_revoked");
    assert!(listed_captures(&daemon).await?.is_empty());
    capture_fixture(&daemon).await?;
    assert_eq!(
        rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::SessionRevoke {
                session_id: CAPTURE_SESSION.to_owned()
            }
        )
        .await?
        .code,
        DecisionCode::Ok
    );
    assert!(listed_captures(&daemon).await?.is_empty());

    // Fill the global quota from distinct sessions without relying on process UID changes.
    for i in 0..64 {
        let mut req = capture_request(&format!("session-{}", i / 8), TEST_CAPTURE);
        assert!(matches!(
            state.browser_capture_secret(99, &mut req),
            CaptureSecretResponse::Ok(_)
        ));
        assert!(req.value.is_empty());
    }
    assert!(
        matches!(state.browser_capture_check(99, &check), CaptureCheckResponse::Ok(ok) if ok.available_slots == 0)
    );
    assert!(
        matches!(state.browser_capture_secret(99, &mut capture_request("overflow", TEST_CAPTURE)),
        CaptureSecretResponse::Err(e) if e.code == FillFailureCode::Forbidden)
    );
    state.revoke_thread("session-0");
    let id = capture_fixture(&daemon).await?;
    assert_eq!(
        rpc_admin(daemon.admin_socket_path(), AdminRequest::Lock)
            .await?
            .code,
        DecisionCode::Ok
    );
    assert!(
        matches!(rpc_browser(sock, &BrowserRequest::CaptureCheck(check.clone())).await?,
        CaptureCheckResponse::Err(e) if e.code == FillFailureCode::Locked)
    );
    assert!(
        matches!(rpc_browser(sock, &BrowserRequest::CaptureSecret(capture_request(CAPTURE_SESSION, TEST_CAPTURE))).await?,
        CaptureSecretResponse::Err(e) if e.code == FillFailureCode::Locked)
    );
    for op in [
        AgentRequest::CaptureList,
        AgentRequest::CaptureDrop {
            capture_id: id.clone(),
        },
        exec_capture(&id, None, true),
        save_capture(&id, "name", None, false),
    ] {
        assert_eq!(rpc_agent(agent, op).await?.code, DecisionCode::BrokerDown);
    }
    state.unlock_with_master_key(
        state
            .unsealer
            .as_ref()
            .ok_or("missing test key")?
            .unseal()?,
    )?;
    assert!(listed_captures(&daemon).await?.is_empty());
    assert!(
        matches!(state.browser_capture_check(99, &check), CaptureCheckResponse::Ok(ok) if ok.available_slots == 8)
    );
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("browser.capture") && audit.contains(CAPTURE_ORIGIN));
    assert!(!audit.contains(TEST_CAPTURE));
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn capture_delivery_validates_owner_mode_environment_and_use_limit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let sock = daemon.agent_socket_path();
    let id = capture_fixture(&daemon).await?;
    let drop_request = AgentRequest::CaptureDrop {
        capture_id: id.clone(),
    };
    let deny = [
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "ZDOTDIR",
        "FPATH",
        "CDPATH",
        "GLOBIGNORE",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "PROMPT_COMMAND",
        "LD_PRELOAD",
        "DYLD_FRAMEWORK_PATH",
        "PERL5OPT",
        "PERL5LIB",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "SHELL",
        "HOME",
        "TMPDIR",
        "LATCH_AGENT",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "SSH_AUTH_SOCK",
        "",
        "2BAD",
        "HAS-DASH",
        "NON_ÅSCII",
        "SPACE VAR",
        "KEY=VAL",
        &"X".repeat(129),
    ];
    for var in deny {
        let req = exec_capture(&id, Some(&var.to_ascii_lowercase()), false);
        assert_eq!(
            rpc_agent(sock, req).await?.code,
            DecisionCode::Denied,
            "{var}"
        );
    }
    for req in [
        exec_capture(&id, None, false),
        exec_capture(&id, Some("TEST_TOKEN"), true),
    ] {
        assert_eq!(rpc_agent(sock, req).await?.code, DecisionCode::Denied);
    }
    for cmd in [Vec::new(), vec![String::new()]] {
        let mut req = exec_capture(&id, None, true);
        if let AgentRequest::RunOpen { command, .. } = &mut req {
            *command = cmd;
        }
        assert_eq!(rpc_agent(sock, req).await?.code, DecisionCode::Denied);
    }
    assert_eq!(
        rpc_agent_as(sock, " ", AgentRequest::CaptureList)
            .await?
            .code,
        DecisionCode::Denied
    );
    assert!(
        matches!(rpc_agent_as(sock, "other", AgentRequest::CaptureList).await?.payload, Some(AgentResponsePayload::Captures {captures}) if captures.is_empty())
    );
    assert!(matches!(
        rpc_agent_as(sock, "other", drop_request.clone())
            .await?
            .payload,
        Some(AgentResponsePayload::CaptureDropped { dropped: false, .. })
    ));
    for op in [
        exec_capture(&id, None, true),
        save_capture(&id, "test", None, false),
    ] {
        assert_eq!(
            rpc_agent_as(sock, "other", op).await?.code,
            DecisionCode::Denied
        );
    }
    let mut foreign = capture_request(CAPTURE_SESSION, TEST_CAPTURE);
    let CaptureSecretResponse::Ok(other) = daemon
        .state()
        .browser_capture_secret(latch_platform::current_uid().wrapping_add(1), &mut foreign)
    else {
        return Err("foreign capture".into());
    };
    assert_eq!(
        rpc_agent(sock, exec_capture(&other.capture_id, None, true))
            .await?
            .code,
        DecisionCode::Denied
    );
    assert_eq!(listed_captures(&daemon).await?.len(), 1);
    daemon
        .state()
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .capture_exec_approval_tier = ApprovalTier::Deny;
    assert_eq!(
        rpc_agent(sock, exec_capture(&id, None, true)).await?.code,
        DecisionCode::Denied
    );
    daemon
        .state()
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .capture_exec_approval_tier = ApprovalTier::Auto;
    for i in 0..31 {
        let stdin = i % 2 == 0;
        let req = exec_capture(&id, (!stdin).then_some("_TOKEN2"), stdin);
        let exec = released_exec_env(rpc_agent(sock, req).await?)?;
        assert_eq!(exec.scrub_values, [TEST_CAPTURE]);
        assert_eq!(exec.stdin_secret.as_deref(), stdin.then_some(TEST_CAPTURE));
        assert_eq!(
            exec.env.get("_TOKEN2").map(String::as_str),
            (!stdin).then_some(TEST_CAPTURE)
        );
        assert_eq!(exec.env.is_empty(), stdin);
        assert!(!format!("{exec:?}").contains(TEST_CAPTURE));
    }
    let (a, b) = tokio::join!(
        rpc_agent(sock, exec_capture(&id, None, true)),
        rpc_agent(sock, exec_capture(&id, None, true))
    );
    let codes = [a?.code, b?.code];
    assert!(codes.contains(&DecisionCode::Ok) && codes.contains(&DecisionCode::Denied));
    assert_eq!(listed_captures(&daemon).await?[0].remaining_uses, 0);
    for expected in [true, false] {
        assert!(
            matches!(rpc_agent(sock, drop_request.clone()).await?.payload,
            Some(AgentResponsePayload::CaptureDropped { dropped, .. }) if dropped == expected)
        );
    }
    assert!(listed_captures(&daemon).await?.is_empty());
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("latch.capture.drop"));
    assert_eq!(audit.matches("latch.capture.exec").count(), 32);
    assert!(!audit.contains(TEST_CAPTURE));
    daemon.shutdown().await;
    Ok(())
}

fn signed_capture_policy(daemon: &DaemonHandle) -> TestResult {
    let mut cfg = daemon.state().config.write().map_err(|_| "poison")?;
    cfg.daemon.allow_vault_browser_fill = false;
    cfg.daemon.capture_exec_approval_tier = ApprovalTier::SignedApproval;
    cfg.daemon.capture_save_approval_tier = ApprovalTier::SignedApproval;
    Ok(())
}

#[tokio::test]
async fn capture_signed_wait_uses_one_approval_per_action_and_no_catalog_entries() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        Arc::clone(&observed),
    )
    .await?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    signed_capture_policy(&daemon)?;
    let id = capture_fixture(&daemon).await?;
    let sock = daemon.agent_socket_path();
    let mut req = exec_capture(&id, Some("TOKEN"), false);
    if let AgentRequest::RunOpen {
        wait_timeout_secs, ..
    } = &mut req
    {
        *wait_timeout_secs = Some(10);
    }
    for _ in 0..8 {
        let exec = released_exec_env(rpc_agent(sock, req.clone()).await?)?;
        assert_eq!(exec.env["TOKEN"], TEST_CAPTURE);
    }
    let mut save = save_capture(&id, "signed note", None, true);
    if let AgentRequest::CaptureSave {
        wait_timeout_secs, ..
    } = &mut save
    {
        *wait_timeout_secs = Some(10);
    }
    assert!(matches!(
        rpc_agent(sock, save).await?.payload,
        Some(AgentResponsePayload::CaptureSaved { dropped: true, .. })
    ));
    let cards = observed.lock().await.clone();
    assert_eq!(cards.len(), 2);
    assert_eq!(cards[0].capability.max_uses, 100);
    assert_eq!(cards[1].capability.max_uses, 1);
    for card in &cards {
        let spec = &card.capability;
        assert_eq!(spec.lease_ttl_secs, 300);
        assert!(spec.target.contains(CAPTURE_ORIGIN));
        assert!(!spec.target.contains(TEST_CAPTURE));
        assert!(!spec.target.contains("private-argument"));
        assert!(!spec.target.contains(['\n', '\u{202e}']));
    }
    assert_eq!(
        cards[0].capability.id.as_str(),
        format!("latch.capture.exec.{id}")
    );
    assert_eq!(cards[0].capability.verb, "exec");
    assert!(cards[0].capability.target.contains("env:TOKEN"));
    assert!(cards[0].capability.target.contains("demoprogram"));
    assert_eq!(
        cards[1].capability.id.as_str(),
        format!("latch.capture.save.{id}")
    );
    assert_eq!(cards[1].capability.verb, "browser_capture");
    assert!(cards[1].capability.target.contains("signed note"));
    assert!(daemon.state().catalog().is_empty());
    assert!(
        daemon
            .state()
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .dynamic_rule_ids()
            .is_empty()
    );
    assert!(daemon.state().active_leases().is_empty());
    assert!(listed_captures(&daemon).await?.is_empty());
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn capture_approvals_deduplicate_bind_and_expire_on_drop_or_revoke() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let _relay = UnixListener::bind(tmp.path().join("elevation.sock"))?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    signed_capture_policy(&daemon)?;
    let id = capture_fixture(&daemon).await?;
    let sock = daemon.agent_socket_path();
    let state = daemon.state();
    let env = exec_capture(&id, Some("API_TOKEN"), false);
    let stdin = exec_capture(&id, None, true);
    let save = save_capture(&id, "a:b", Some("c"), false);
    let other = save_capture(&id, "a", Some("b:c"), false);
    let mut ids = Vec::new();
    for req in [env.clone(), stdin.clone(), save.clone(), other.clone()] {
        let (first, retry) = tokio::join!(rpc_agent(sock, req.clone()), rpc_agent(sock, req));
        let first = first?;
        assert_eq!(first.code, DecisionCode::NeedsApproval);
        assert_eq!(first.request_id, retry?.request_id);
        ids.push(first.request_id.ok_or("no pending request")?);
    }
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), 4);
    assert_eq!(
        state.pending_approvals.lock().map_err(|_| "poison")?.len(),
        4
    );
    assert!(state.catalog().is_empty());
    let unbound = AgentRequest::RequestApproval {
        cap_id: CapId::new(format!("latch.capture.exec.{id}"))?,
        verb: CapVerb::Exec,
        purpose: "test".to_owned(),
        host: None,
        methods: None,
        ttl_secs: None,
        max_uses: None,
    };
    assert_eq!(rpc_agent(sock, unbound).await?.code, DecisionCode::Denied);
    let approve = |rid: &str| -> TestResult {
        let payload = state.pending_payload_bytes(rid).ok_or("no card")?;
        let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload));
        state.deliver_signed_approval(
            rid,
            &b64::encode(&payload),
            &ApprovalResponse {
                key_id: kid.clone(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        )?;
        Ok(())
    };
    approve(&ids[0])?;
    approve(&ids[2])?;
    state.reload_policy()?;
    assert_eq!(state.active_leases().len(), 2);
    assert_eq!(
        rpc_agent(sock, stdin.clone()).await?.request_id.as_ref(),
        Some(&ids[1])
    );
    assert_eq!(
        rpc_agent(sock, other).await?.request_id.as_ref(),
        Some(&ids[3])
    );
    let wait = rpc_agent(
        sock,
        AgentRequest::WaitApproval {
            request_id: ids[0].clone(),
            timeout_secs: 1,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease_token: Some(token),
        ..
    }) = wait.payload
    else {
        return Err("missing signed capture token".into());
    };
    for (mut req, allowed) in [
        (stdin, false),
        (exec_capture(&id, Some("OTHER"), false), false),
        (env.clone(), true),
        (env, true),
    ] {
        if let AgentRequest::RunOpen { lease_token, .. } = &mut req {
            *lease_token = Some(token.clone());
        }
        assert_eq!(
            rpc_agent(sock, req).await?.code == DecisionCode::Ok,
            allowed
        );
    }
    assert_eq!(listed_captures(&daemon).await?[0].remaining_uses, 30);
    assert_eq!(state.active_leases().len(), 2);
    let drop_result = rpc_agent(sock, AgentRequest::CaptureDrop { capture_id: id }).await?;
    assert_eq!(drop_result.code, DecisionCode::Ok);
    assert!(state.active_leases().is_empty());
    assert!(approve(&ids[1]).is_err());
    assert!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .dynamic_rule_ids()
            .is_empty()
    );
    let next = capture_fixture(&daemon).await?;
    let pending = rpc_agent(sock, exec_capture(&next, None, true))
        .await?
        .request_id
        .ok_or("missing pending")?;
    state.revoke_thread(CAPTURE_SESSION);
    assert!(state.pending_payload_bytes(&pending).is_none());
    assert!(listed_captures(&daemon).await?.is_empty());
    assert!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .dynamic_rule_ids()
            .is_empty()
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn capture_local_create_only_idempotent_save_limits_and_metadata_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let agent = daemon.agent_socket_path();
    let state = daemon.state();
    let id = capture_fixture(&daemon).await?;
    assert!(
        state
            .secret_registry
            .read()
            .map_err(|_| "poison")?
            .all_needles()
            .is_empty()
    );
    for name in [" ", "new\nline", "\nleading", &"x".repeat(257)] {
        assert_eq!(
            rpc_agent(agent, save_capture(&id, name, None, true))
                .await?
                .code,
            DecisionCode::Denied
        );
    }
    for field in [
        "",
        "  ",
        "x\ny",
        " NoTeS ",
        " USERNAME",
        "password",
        "totp",
        " LaTCh.approval_tier ",
        "latch.unknown",
        &"x".repeat(129),
    ] {
        assert_eq!(
            rpc_agent(agent, save_capture(&id, "test", Some(field), true))
                .await?
                .code,
            DecisionCode::Denied
        );
    }
    for field in [
        " LaTcH.approval_tier",
        "latch.browser_fillable ",
        " LATCH.capture_id ",
        "latch.anything",
    ] {
        let set = AdminRequest::SecretSet {
            name: "test".to_owned(),
            kind: None,
            uris: Vec::new(),
            username: None,
            password: None,
            totp: None,
            secret_value: None,
            fields: BTreeMap::from([(field.to_owned(), "auto".to_owned())]),
            browser_fillable: None,
            replace: false,
        };
        assert_eq!(
            rpc_admin(daemon.admin_socket_path(), set).await?.code,
            DecisionCode::Denied
        );
    }
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .capture_save_approval_tier = ApprovalTier::Deny;
    assert_eq!(
        rpc_agent(agent, save_capture(&id, "test", None, true))
            .await?
            .code,
        DecisionCode::Denied
    );
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .capture_save_approval_tier = ApprovalTier::Auto;
    let req = save_capture(&id, "  New Note ", Some(" Token  "), false);
    let (a, b) = tokio::join!(rpc_agent(agent, req.clone()), rpc_agent(agent, req));
    let first = a?;
    assert_eq!(first.payload, b?.payload);
    assert!(!serde_json::to_string(&first)?.contains(TEST_CAPTURE));
    let Some(AgentResponsePayload::CaptureSaved {
        item,
        field_name,
        backend,
        dropped,
    }) = first.payload
    else {
        return Err("missing saved note".into());
    };
    assert_eq!(field_name, "Token");
    assert!(!dropped);
    assert_eq!(backend, "local");
    assert!(item.id.starts_with("local-") && item.id.len() == 38);
    assert_eq!(item.name, "New Note");
    assert_eq!(item.kind, VaultItemKind::SecureNote);
    assert!(!item.browser_fillable && item.uris.is_empty());
    assert_eq!(
        item.field_names,
        [
            "Token",
            "latch.capture_id",
            "latch.captured_origin",
            "latch.captured_label"
        ]
    );
    let second = capture_fixture(&daemon).await?;
    for op in [
        save_capture(&second, " new NOTE ", Some("Token"), true),
        save_capture(&id, "new note", None, true),
    ] {
        assert_eq!(rpc_agent(agent, op).await?.code, DecisionCode::Denied);
    }
    assert_eq!(listed_captures(&daemon).await?.len(), 2);
    for i in 1..16 {
        let saved = rpc_agent(agent, save_capture(&id, &format!("note-{i}"), None, false)).await?;
        assert!(
            matches!(saved.payload, Some(AgentResponsePayload::CaptureSaved {field_name, ..}) if field_name == "value")
        );
    }
    assert_eq!(
        rpc_agent(agent, save_capture(&second, "overflow", None, true))
            .await?
            .code,
        DecisionCode::Denied
    );
    let retry = rpc_agent(agent, save_capture(&id, " new note ", Some("Token"), true)).await?;
    assert!(
        matches!(retry.payload, Some(AgentResponsePayload::CaptureSaved { item: existing, dropped:true, ..}) if existing.id == item.id)
    );
    assert_eq!(listed_captures(&daemon).await?[0].capture_id, second);
    assert_eq!(state.secret_list().map_err(|(_, msg)| msg)?.len(), 16);
    state.lock_vault();
    state.unlock_with_master_key(state.unsealer.as_ref().ok_or("test key")?.unseal()?)?;
    let fresh = capture_fixture(&daemon).await?;
    assert_eq!(
        rpc_agent(agent, save_capture(&fresh, "overflow", None, true))
            .await?
            .code,
        DecisionCode::Ok
    );
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("latch.capture.save"));
    assert!(!audit.contains(TEST_CAPTURE));
    daemon.shutdown().await;
    Ok(())
}

fn personal_write_fixture(
    email: &str,
    master: &str,
    folder_id: &str,
) -> TestResult<(SymmetricKey, Arc<Mutex<WriteApiState>>)> {
    let mk = derive_master_key_with_policy(
        master.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4096,
            parallelism: 1,
        },
        KdfPolicy::custom_for_tests(1_000, 1024, 1),
    )?;
    let stretched = stretch_master_key(&mk)?;
    let key = SymmetricKey::generate_v1()?;
    let profile = SyncProfile {
        id: "capture-test".to_owned(),
        email: email.to_owned(),
        key: encrypt_type2(
            stretched.enc_key(),
            stretched.mac_key(),
            key.to_secret_bytes().as_slice(),
        )?,
        private_key: None,
        organizations: vec![],
    };
    let remote = Arc::new(Mutex::new(WriteApiState {
        sync_response: SyncResponse {
            profile,
            folders: vec![SyncFolder {
                id: folder_id.to_owned(),
                name: key.encrypt(b"Notes")?,
                revision_date: String::new(),
            }],
            collections: vec![],
            ciphers: vec![],
        },
        folder_posts: vec![],
        cipher_posts: vec![],
        fail_after_create: false,
        fail_before_create: false,
        pause_sync: None,
    }));
    Ok((key, remote))
}

#[tokio::test]
async fn capture_bitwarden_create_only_fresh_folder_snapshot_and_lost_reply_retry() -> TestResult {
    let email = "capture@example.com";
    let master = "synthetic-master";
    let folder_id = "personal-notes";
    let (key, remote) = personal_write_fixture(email, master, folder_id)?;
    let app = mock_write_api(Arc::clone(&remote));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let agent = daemon.agent_socket_path();
    let state = daemon.state();
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.vault = Some(VaultConfig {
            backend: VaultBackend::Bitwarden,
        });
        cfg.bitwarden = Some(BitwardenConfig {
            base_url: format!("http://{addr}"),
            device_identifier: "capture-test".to_owned(),
            allowed_collection_ids: vec![],
            allowed_folder_ids: vec!["other".to_owned(), "another".to_owned()],
            capture_folder_id: None,
            login_folder_id: None,
            include_personal_logins: false,
            email: Some(email.to_owned()),
            api_client_id: None,
            test_kdf_policy: true,
        });
    }
    let id = capture_fixture(&daemon).await?;
    let save = save_capture(&id, " new note ", Some("key"), false);
    let ambiguous = rpc_agent(agent, save.clone()).await?;
    assert_eq!(ambiguous.code, DecisionCode::Denied);
    assert!(
        ambiguous
            .message
            .as_deref()
            .is_some_and(|s| s.contains("capture_folder_id"))
    );
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .bitwarden
        .as_mut()
        .ok_or("config")?
        .capture_folder_id = Some(folder_id.to_owned());
    let missing_creds = rpc_agent(agent, save.clone()).await?;
    assert_eq!(missing_creds.code, DecisionCode::Denied);
    assert!(
        missing_creds
            .message
            .as_deref()
            .is_some_and(|s| s.contains("credentials"))
    );
    let sync = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: Some(BitwardenSyncCredentials {
                master_password: Some(master.to_owned()),
                api_client_id: Some(API_ID.to_owned()),
                api_client_secret: Some(API_SECRET.to_owned()),
            }),
            save_credentials: true,
        },
    )
    .await?;
    assert_eq!(sync.code, DecisionCode::Ok, "{:?}", sync.message);

    // Introduce a conflicting Login after sync. A cached duplicate check would miss it.
    let mut login = personal_sync_cipher(&key, "conflict", 1, None, None)?;
    login.folder_id = Some(folder_id.to_owned());
    login.name = Some(key.encrypt(b" New NOTE ")?);
    remote.lock().await.sync_response.ciphers.push(login);
    assert_eq!(
        rpc_agent(agent, save.clone()).await?.code,
        DecisionCode::Denied
    );
    {
        let mut st = remote.lock().await;
        assert!(st.cipher_posts.is_empty());
        st.sync_response.ciphers[0].folder_id = Some("other".to_owned());
    }
    let first = rpc_agent(agent, save.clone()).await?;
    assert!(!serde_json::to_string(&first)?.contains(TEST_CAPTURE));
    let Some(AgentResponsePayload::CaptureSaved {
        ref item,
        ref backend,
        dropped: false,
        ..
    }) = first.payload
    else {
        return Err(format!("save failed: {:?}", first.message).into());
    };
    assert_eq!(backend, "bitwarden");
    assert_eq!(item.id, "personal-copy-1");
    assert_eq!(item.kind, VaultItemKind::SecureNote);
    assert!(!item.browser_fillable);
    assert_eq!(
        state.secret_list().map_err(|(_, msg)| msg)?,
        vec![item.clone()]
    );
    assert_eq!(rpc_agent(agent, save).await?.payload, first.payload);
    {
        let st = remote.lock().await;
        assert_eq!(st.cipher_posts.len(), 1);
        let post = &st.cipher_posts[0];
        assert!(!post.to_string().contains(TEST_CAPTURE));
        assert_eq!(post["type"], 2);
        assert!(post["login"].is_null() && post["organizationId"].is_null());
        assert_eq!(post["folderId"], folder_id);
        assert_eq!(post["secureNote"], serde_json::json!({"type":0}));
        let decrypt = |v: &serde_json::Value| -> Result<String, Box<dyn std::error::Error>> {
            Ok(String::from_utf8(
                key.decrypt(v.as_str().ok_or("missing encrypted value")?)?
                    .into_vec(),
            )?)
        };
        assert_eq!(decrypt(&post["name"])?, "new note");
        assert_eq!(
            decrypt(&post["notes"])?,
            format!("captured_origin={CAPTURE_ORIGIN}")
        );
        let fields = post["fields"].as_array().ok_or("missing fields")?;
        for (i, (name, value)) in [
            ("key", TEST_CAPTURE),
            ("latch.capture_id", id.as_str()),
            ("latch.captured_origin", CAPTURE_ORIGIN),
            ("latch.captured_label", "demolabel"),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(decrypt(&fields[i]["name"])?, *name);
            assert_eq!(decrypt(&fields[i]["value"])?, *value);
            assert_eq!(fields[i]["type"], u8::from(i == 0));
        }
    }
    let second = capture_fixture(&daemon).await?;
    assert_eq!(
        rpc_agent(agent, save_capture(&second, "New Note", Some("key"), true))
            .await?
            .code,
        DecisionCode::Denied
    );
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        let bw = cfg.bitwarden.as_mut().ok_or("config")?;
        bw.capture_folder_id = None;
        bw.allowed_folder_ids = vec![folder_id.to_owned()];
    }
    remote.lock().await.fail_after_create = true;
    let retry = save_capture(&second, "lost reply", None, true);
    assert_eq!(
        rpc_agent(agent, retry.clone()).await?.code,
        DecisionCode::BrokerDown
    );
    assert_eq!(listed_captures(&daemon).await?.len(), 2);
    assert!(matches!(rpc_agent(agent, retry).await?.payload,
        Some(AgentResponsePayload::CaptureSaved {item, dropped:true, ..}) if item.id == "personal-copy-2"));
    assert_eq!(remote.lock().await.cipher_posts.len(), 2);
    assert_eq!(listed_captures(&daemon).await?[0].capture_id, id);
    assert!(!std::fs::read_to_string(tmp.path().join("audit.jsonl"))?.contains(TEST_CAPTURE));
    daemon.shutdown().await;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn dynamic_fill_policy_defaults_overrides_passkeys_and_reconciliation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let _relay = UnixListener::bind(tmp.path().join("elevation.sock"))?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let state = daemon.state();
    let sock = daemon.browser_socket_path().ok_or("listener disabled")?;
    let origin = "https://login.example.com";
    let make = |name, fields: &[(&str, &str)]| {
        fill_test_item(
            name,
            origin,
            None,
            Some("pw"),
            None,
            Some("example.com"),
            fields,
            false,
        )
    };
    let set_default = |tier| -> TestResult {
        state
            .config
            .write()
            .map_err(|_| "poison")?
            .daemon
            .default_browser_fill_tier = tier;
        state.reload_policy()?;
        Ok(())
    };
    let tier = "latch.approval_tier";
    let alt = "  LATCH.approval_TIER ";
    let plain = make("plain", &[]);
    for item in [
        plain,
        make("auto", &[(alt, " AUTO ")]),
        make("signed", &[(tier, "signed_approval"), (alt, "auto")]),
        make("unknown", &[(tier, "autoo"), (alt, "auto")]),
        make(
            "denied",
            &[(tier, "auto"), (alt, " Deny "), (tier, "signed_approval")],
        ),
    ] {
        state.store_vault_item(&item)?;
    }
    let login = browser_fill(origin, "plain", &["password"]);
    let passkey = browser_passkey(&login, "example.com");
    let explicit = browser_fill(origin, "auto", &["password"]);
    let denied = browser_fill(origin, "denied", &["password"]);
    let listed = browser_summaries(sock, origin, &["password"]).await?;
    assert_eq!(summary_ids(&listed), ["auto", "plain", "signed", "unknown"]);
    assert!(
        listed
            .iter()
            .all(|i| i.requires_approval == (i.item_id != "auto"))
    );
    assert!(
        matches!(state.browser_resolve_fill(42, &denied).await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::Denied)
    );
    set_default(ApprovalTier::Auto)?;
    let listed = browser_summaries(sock, origin, &["password"]).await?;
    assert_eq!(summary_ids(&listed), ["auto", "plain", "signed", "unknown"]);
    assert!(
        listed
            .iter()
            .all(|i| i.requires_approval == matches!(i.item_id.as_str(), "signed" | "unknown"))
    );
    for name in ["signed", "unknown"] {
        let fill = browser_fill(origin, name, &["password"]);
        expect_needs_approval(state.browser_resolve_fill(42, &fill).await, name)?;
    }
    assert!(matches!(
        state.browser_resolve_fill(42, &login).await,
        ResolveFillResponse::Ok(_)
    ));
    state.store_vault_item(&fill_test_item(
        "only-key",
        origin,
        None,
        None,
        None,
        Some("example.com"),
        &[],
        false,
    ))?;
    assert!(
        browser_summaries(sock, origin, &[])
            .await?
            .iter()
            .any(|item| item.item_id == "only-key" && item.requires_approval)
    );
    let keys = browser_summaries(sock, origin, &["passkey"]).await?;
    assert!(
        keys.iter()
            .all(|i| i.requires_approval == (i.item_id != "auto"))
    );
    assert!(matches!(
        state
            .browser_sign_passkey(42, &browser_passkey(&explicit, "example.com"))
            .await,
        SignPasskeyResponse::Ok(_)
    ));
    let SignPasskeyResponse::Err(pending) = state.browser_sign_passkey(42, &passkey).await else {
        return Err("unapproved passkey".into());
    };
    assert_eq!(pending.code, FillFailureCode::NeedsApproval);
    let rid = pending.request_id.ok_or("missing request")?;
    // A login fill while the passkey is pending must leave the approval intact.
    assert!(matches!(
        state.browser_resolve_fill(42, &login).await,
        ResolveFillResponse::Ok(_)
    ));
    let payload = state.pending_payload_bytes(&rid).ok_or("missing payload")?;
    let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload));
    state.deliver_signed_approval(
        &rid,
        &b64::encode(&payload),
        &ApprovalResponse {
            key_id: kid,
            alg: "es256-der".to_owned(),
            signature: b64::encode(sig.as_bytes()),
            webauthn: None,
        },
    )?;
    assert!(matches!(
        state.browser_sign_passkey(42, &passkey).await,
        SignPasskeyResponse::Ok(_)
    ));
    assert!(state.active_leases().is_empty());
    // The passkey lease was spent. Exercise a retained Auto rule.
    state.store_vault_item(&fill_test_item(
        "login-only",
        origin,
        None,
        Some("pw"),
        None,
        None,
        &[],
        false,
    ))?;
    let auto_cap = CapId::new("latch.browser_fill.login-only")?;
    let auto_fill = browser_fill(origin, "login-only", &["password"]);
    assert!(matches!(
        state.browser_resolve_fill(42, &auto_fill).await,
        ResolveFillResponse::Ok(_)
    ));
    state.request_capability(
        42,
        &auto_fill.session_id,
        auto_cap.clone(),
        CapVerb::BrowserFill,
        None,
        None,
        None,
        None,
        None,
    )?;
    assert_eq!(state.active_leases().len(), 1);
    set_default(ApprovalTier::SignedApproval)?;
    assert_eq!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .get_rule(&auto_cap)
            .map(|r| r.approval_tier),
        Some(ApprovalTier::SignedApproval)
    );
    assert!(state.active_leases().is_empty());
    let pending = expect_needs_approval(
        state.browser_resolve_fill(42, &login).await,
        "tightened login",
    )?;
    set_default(ApprovalTier::Deny)?;
    assert!(matches!(
        state
            .wait_for_approval(ApprovalPlane::Agent, 42, &pending, 1)
            .await,
        latch_daemon::state::PendingResolution::Expired
    ));
    assert!(
        matches!(state.browser_resolve_fill(42, &login).await, ResolveFillResponse::Err(e) if e.code == FillFailureCode::Denied)
    );
    assert!(
        matches!(state.browser_sign_passkey(42, &passkey).await, SignPasskeyResponse::Err(e) if e.code == FillFailureCode::Denied)
    );
    assert_eq!(
        summary_ids(&browser_summaries(sock, origin, &[]).await?),
        ["auto", "signed"]
    );
    assert!(matches!(
        state.browser_resolve_fill(42, &explicit).await,
        ResolveFillResponse::Ok(_)
    ));
    let cap = CapId::new("latch.browser_fill.auto")?;
    let active_tier = || -> Result<Option<ApprovalTier>, String> {
        Ok(state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .get_rule(&cap)
            .map(|rule| rule.approval_tier))
    };
    assert_eq!(active_tier()?, Some(ApprovalTier::Auto));
    state.store_vault_item(&make("auto", &[(tier, "signed_approval")]))?;
    assert_eq!(active_tier()?, Some(ApprovalTier::SignedApproval));
    let pending = expect_needs_approval(
        state.browser_resolve_fill(42, &explicit).await,
        "item tightened",
    )?;
    state.store_vault_item(&make("auto", &[(tier, "deny")]))?;
    assert_eq!(active_tier()?, None);
    assert!(matches!(
        state
            .wait_for_approval(ApprovalPlane::Agent, 42, &pending, 1)
            .await,
        latch_daemon::state::PendingResolution::Expired
    ));
    for id in ["latch.capture.save.item", "latch.capture.exec.item"] {
        assert!(
            static_browser_cap(id, "plain", None, ApprovalTier::Auto)
                .validate()
                .is_err()
        );
    }
    daemon.shutdown().await;
    Ok(())
}

#[path = "v2_e2e/standard.rs"]
mod standard;

#[path = "v2_e2e/vault_delete.rs"]
mod vault_delete;
