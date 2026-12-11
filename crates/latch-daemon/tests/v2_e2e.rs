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
use latch_daemon::{
    BitwardenConfig, CapabilityConfig, DaemonConfig, DaemonSection, ElevationSocketRequest,
    ElevationSocketResult, LatchDaemon, SignerKind, VaultBackend, VaultConfig,
    canonicalize_handover_output_path, format_handover_export_target,
};
use latch_platform::MemoryUnsealer;
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, ApprovalTier, BetakeRequest,
    BitwardenSyncCredentials, CapId, CapVerb, CapabilityApprovalPayload, CapabilityApprovalSpec,
    DecisionCode, DestructiveAction, FillFailureCode, KeyFile, LATCH_CAPABILITY_CONTEXT,
    ListForOriginRequest, ListForOriginResponse, PendingState, ResolveFillRequest,
    ResolveFillResponse, ResolvePasskeyRequest, ResolvePasskeyResponse, VaultItemKind, b64,
    decode_ndjson_line, encode_ndjson_line, key_id, signed_message,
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

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

async fn rpc_betake<Resp: serde::de::DeserializeOwned>(
    sock: &Path,
    req: &BetakeRequest,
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
        betake_socket: tmp.join("betake.sock"),
        admin_socket: tmp.join("admin.sock"),
        ssh_agent_socket: tmp.join("ssh-agent.sock"),
        reverse_proxy_addr: "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
        forward_proxy_addr: "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
        vault_db_path: tmp.join("vault.sqlite"),
        audit_log_path: tmp.join("audit.jsonl"),
        audit_head_path: tmp.join("audit.head"),
        keys_dir: keys_dir.to_path_buf(),
        backup_dir: None,
        user: "kgriset".to_owned(),
        hostname: "macbook-pro".to_owned(),
        machine_id: b64::encode(&[0x33u8; 32]),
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
        profile: profile.map(str::to_owned),
        allow_vault_browser_fill: false,
        auto_sync_interval_secs: None,
    }
}

/// Spawns a mock T3 `elevation.sock` relay that verifies canonical payload structure, records
/// every received `CapabilityApprovalPayload`, signs with `LATCH_CAPABILITY_CONTEXT`, and reads
/// back `ElevationSocketResult`.
async fn spawn_mock_t3_relay(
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
    let t3_sock = tmp.path().join("elevation.sock");
    let observed_payloads = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown =
        spawn_mock_t3_relay(&t3_sock, sk, kid, Arc::clone(&observed_payloads)).await?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, Some("work"));
    daemon_sec.allow_vault_browser_fill = true;
    daemon_sec.t3_elevation_socket = Some(t3_sock);

    let cfg = DaemonConfig {
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
    let list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
    let gh_list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
    let bad_form: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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

    // First ResolveFill for Samsonite triggers Tier 2 SignedApproval via mock T3 relay!
    let nonce = b64::encode(&[0x44u8; 32]);
    let fill_req = ResolveFillRequest {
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
    let first: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(fill_req.clone()),
    )
    .await?;
    let req_id = match first {
        ResolveFillResponse::Err(e) => {
            assert_eq!(e.code, FillFailureCode::NeedsApproval);
            e.request_id.ok_or("missing request_id on NeedsApproval")?
        }
        ResolveFillResponse::Ok(_) => return Err("expected NeedsApproval on first call".into()),
    };

    // Wait for mock T3 relay to sign and deliver the hardware approval
    let _ = daemon.state().wait_for_approval(&req_id, 10).await;

    // Verify T3 approval payload: host.name has `[work]` profile label and target has `via samsonite.com`!
    {
        let obs = observed_payloads.lock().await;
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].host.name, "macbook-pro [work]");
        assert_eq!(
            obs[0].capability.id.as_str(),
            "betake.vault.uuid-samsonite-001"
        );
        assert_eq!(
            obs[0].capability.target,
            "https://my.samsonite.com (item: MY SAMSONITE, via samsonite.com)"
        );
        assert_eq!(obs[0].capability.max_uses, 5);
    }

    // Retry with same `(origin, item_id, nonce)` immediately succeeds and returns canonical `page_origin`!
    let second: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(fill_req.clone()),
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
    let third: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(fill_req),
    )
    .await?;
    assert!(matches!(third, ResolveFillResponse::Ok(_)));
    assert_eq!(observed_payloads.lock().await.len(), 1);

    // Item with `latch.approval_tier = auto` works immediately without approval!
    let auto_list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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

    let auto_fill: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
    rpc_betake(
        sock,
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
async fn dynamic_browser_fill_approval_covers_five_fills_on_one_binding() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let t3_sock = tmp.path().join("elevation.sock");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown = spawn_mock_t3_relay(&t3_sock, sk, kid, Arc::clone(&observed)).await?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    daemon_sec.allow_vault_browser_fill = true;
    daemon_sec.t3_elevation_socket = Some(t3_sock);
    let mut static_cap = static_browser_cap(
        "betake.static.three",
        "item-static",
        Some("https://static.example"),
        ApprovalTier::SignedApproval,
    );
    static_cap.default_max_uses = Some(3);
    let cfg = DaemonConfig {
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
    let sock = daemon.betake_socket_path();
    let login = "https://login.example.com";

    let req_id = expect_needs_approval(
        fill_as(sock, "sess-a", login, "item-a", &["username"], 0x61).await?,
        "first fill",
    )?;
    let _ = daemon.state().wait_for_approval(&req_id, 10).await;
    {
        let obs = observed.lock().await;
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].capability.id.as_str(), "betake.vault.item-a");
        assert_eq!(obs[0].capability.max_uses, 5);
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
        let _ = daemon.state().wait_for_approval(id, 10).await;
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

    let sixth = expect_needs_approval(
        fill_as(sock, "sess-a", login, "item-a", &["password"], 0x61).await?,
        "sixth fill",
    )?;
    assert!(!fresh_ids.contains(&sixth));
    let _ = daemon.state().wait_for_approval(&sixth, 10).await;
    {
        let obs = observed.lock().await;
        assert_eq!(obs.len(), 6);
        assert_eq!(obs[5].capability.id.as_str(), "betake.vault.item-a");
        assert_eq!(obs[5].capability.max_uses, 5);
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
    let _ = daemon.state().wait_for_approval(&static_req, 10).await;
    {
        let obs = observed.lock().await;
        let last = obs.last().ok_or("missing static payload")?;
        assert_eq!(last.capability.id.as_str(), "betake.static.three");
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

    let email = "kgriset@example.com";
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
        daemon: daemon_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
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
        capabilities: Vec::new(),
    };
    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;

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

    // Master password must NEVER appear anywhere in SQLite on disk OR in sealed metadata!
    let db_bytes = std::fs::read(&db_path)?;
    assert!(
        !db_bytes
            .windows(master_pw.len())
            .any(|w| w == master_pw.as_bytes())
    );
    {
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let store = guard.as_ref().ok_or("locked")?;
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

    // 3. Query `betake_list_for_origin("https://my.samsonite.com")`: misses local cache ->
    //    triggers on-demand sync via `client_credentials` + cached `UserKey` (zero master password!)
    //    and immediately returns the newly added item with canonical `page_origin`!
    let list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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

    let _ = bw_tx.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_backend_crud_handover_manifest_and_t3_profile_host_name() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    let (_sk, kid) = setup_enrolled_key(&keys_dir)?;

    // Verify T3 `host.name` rendering & strict canonical byte roundtrip for personal vs named profile
    let personal_cfg = DaemonConfig {
        daemon: base_daemon_section(tmp.path(), &keys_dir, None),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: Vec::new(),
    };
    let named_cfg = DaemonConfig {
        daemon: base_daemon_section(tmp.path(), &keys_dir, Some("client-acme")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
    assert_eq!(p_payload.host.name, "macbook-pro");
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
    assert_eq!(n_payload.host.name, "macbook-pro [client-acme]");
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
    let t3_sock = tmp.path().join("elevation.sock");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown = spawn_mock_t3_relay(&t3_sock, sk, kid, Arc::clone(&observed)).await?;

    let mut daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    daemon_sec.allow_vault_browser_fill = true;
    daemon_sec.t3_elevation_socket = Some(t3_sock);

    let cfg = DaemonConfig {
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            static_browser_cap(
                "betake.reddit.signed",
                "item-reddit-signed",
                Some("https://www.reddit.com"),
                ApprovalTier::SignedApproval,
            ),
            static_browser_cap(
                "betake.reddit.auto",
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
                credential_id: "pk-reddit".to_owned(),
                rp_id: "reddit.com".to_owned(),
                user_handle: "uh".to_owned(),
                private_key_pkcs8: "pk".to_owned(),
                sign_count: 1,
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
    let old_list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
        let resp: ResolveFillResponse = rpc_betake(
            daemon.betake_socket_path(),
            &BetakeRequest::ResolveFill(ResolveFillRequest {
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

    // S2: `betake_resolve_passkey` on `https://old.reddit.com` MUST also fail OriginMismatch!
    let old_pk: ResolvePasskeyResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolvePasskey(ResolvePasskeyRequest {
            v: 1,
            id: "s2-old-pk".to_owned(),
            origin: "https://old.reddit.com".to_owned(),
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
        ResolvePasskeyResponse::Err(ref e) if e.code == FillFailureCode::OriginMismatch
    ));

    // S2: `https://www.reddit.com` matches both static caps, and Auto fills immediately!
    let www_list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
            v: 1,
            id: "s2-www-list".to_owned(),
            origin: "https://www.reddit.com".to_owned(),
            frame_origin: "https://www.reddit.com".to_owned(),
            session_id: "sess".to_owned(),
        }),
    )
    .await?;
    assert_eq!(www_list.items.len(), 2);

    let www_auto: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
    let sub_list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
        let resp: ResolveFillResponse = rpc_betake(
            daemon.betake_socket_path(),
            &BetakeRequest::ResolveFill(ResolveFillRequest {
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
    let exact_list: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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

    let never_exact: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
    let evil_fill: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
    let _ = daemon.state().wait_for_approval(&req_id, 10).await;
    {
        let obs = observed.lock().await;
        let last = obs.last().ok_or("missing observed payload")?;
        let target = &last.capability.target;
        assert!(!target.chars().any(char::is_control));
        for ch in ['\u{061C}', '\u{200E}', '\u{200F}', '\u{202E}', '\u{2066}'] {
            assert!(!target.contains(ch), "target leaked bidi char {ch:?}");
        }
        let item_part = target
            .strip_prefix("https://sanitize.example (item: ")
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
    let t3_sock = tmp.path().join("elevation.sock");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_shutdown = spawn_mock_t3_relay(&t3_sock, sk, kid, Arc::clone(&observed)).await?;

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
    daemon_sec.t3_elevation_socket = Some(t3_sock);
    daemon_sec.age_bin = Some(age_shim);

    let cfg = DaemonConfig {
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
            assert_eq!(items_exported, 1);
            assert!(bytes_written > 256 * 1024);
        }
        other => return Err(format!("unexpected payload: {other:?}").into()),
    }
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
        daemon: daemon_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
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
        let store = guard.as_ref().ok_or("locked")?;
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
        let store = guard.as_ref().ok_or("locked")?;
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

    // S7: Bounded inline on-demand sync timeout prevents slow Bitwarden server from stalling betake!
    let tmp_slow = tempfile::tempdir()?;
    let keys_slow = tmp_slow.path().join("keys");
    let _ = setup_enrolled_key(&keys_slow)?;
    let mut slow_sec = base_daemon_section(tmp_slow.path(), &keys_slow, None);
    slow_sec.allow_vault_browser_fill = true;
    let slow_cfg = DaemonConfig {
        daemon: slow_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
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
            let store = guard.as_ref().ok_or("locked")?;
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
        let store = guard.as_ref().ok_or("locked")?;
        store.set_sealed_meta("bitwarden_auto_sync_v2", &v2_bytes)?;
    }
    st_a.lock().await.delay_ms = 5_000;
    let t0 = tokio::time::Instant::now();
    let slow_res = slow_daemon
        .state()
        .betake_list_for_origin_with_sync_timeout(
            &ListForOriginRequest {
                v: 1,
                id: "s7-slow".to_owned(),
                origin: "https://never-cached.example".to_owned(),
                frame_origin: "https://never-cached.example".to_owned(),
                session_id: "sess".to_owned(),
            },
            std::time::Duration::from_millis(150),
        )
        .await
        .map_err(|e| format!("unexpected betake list failure: {e:?}"))?;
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
        let store = guard.as_ref().ok_or("locked")?;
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
        let store = guard.as_ref().ok_or("locked")?;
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
        daemon: base_daemon_section(tmp.path(), &keys_dir, Some("merge-test")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
        let store = guard.as_ref().ok_or("locked")?;
        let stored = load_cached_item(store, &item_id)?.ok_or("missing item")?;
        assert!(stored.browser_fillable);
        let login = stored.login.as_ref().ok_or("missing login")?;
        assert_eq!(login.username.as_deref(), Some("octocat"));
        assert_eq!(login.password.as_deref(), Some("initial-pw"));
        assert_eq!(login.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(login.uris.len(), 1);
        assert_eq!(login.uris[0].uri, "https://github.com");
        assert!(
            stored
                .fields
                .iter()
                .any(|f| f.name == "recovery_code" && f.value == "rec-1")
        );
        assert!(
            stored
                .fields
                .iter()
                .any(|f| f.name == "api_key" && f.value == "ghp_secret")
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
        let store = guard.as_ref().ok_or("locked")?;
        let stored = load_cached_item(store, &item_id)?.ok_or("missing item")?;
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
        daemon: base_daemon_section(tmp.path(), &keys_dir, Some("rename-test")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
        let store = guard.as_ref().ok_or("locked")?;
        let stored = load_cached_item(store, &item_id)?.ok_or("missing item")?;
        assert_eq!(stored.name, "stripe-live");
        assert_eq!(stored.notes.as_deref(), Some(value));
        assert_eq!(store.list_metadata()?.len(), 1);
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
            let store = guard.as_ref().ok_or("locked")?;
            store.set_sync_meta("bitwarden_sync_creds_v1", corrupt)?;
            assert!(store.get_sealed_meta("bitwarden_sync_creds_v1").is_err());
        }
        let _ = daemon.state().lock_vault();
        daemon.state().unlock_with_master_key(mk.clone())?;
        assert!(!daemon.state().is_locked());
        let guard = daemon.state().vault_store.lock().map_err(|_| "poison")?;
        let store = guard.as_ref().ok_or("locked")?;
        assert!(store.get_sync_meta("bitwarden_sync_creds_v1")?.is_none());
        assert!(load_cached_item(store, &item_id)?.is_some());
    }

    daemon.shutdown().await;
    Ok(())
}

async fn listed_item_ids(
    sock: &Path,
    origin: &str,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let list: ListForOriginResponse = rpc_betake(
        sock,
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
    cap.verb = CapVerb::HttpProxy;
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
                    credential_id: format!("pk-{id}"),
                    rp_id: rp_id.to_owned(),
                    user_handle: "uh".to_owned(),
                    private_key_pkcs8: "pk".to_owned(),
                    sign_count: 1,
                })
                .into_iter()
                .collect(),
        }),
        fields,
    }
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
    rpc_betake(
        sock,
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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

async fn resolve_passkey_at(
    sock: &Path,
    item_id: &str,
    origin: &str,
    rp_id: &str,
    nonce_byte: u8,
) -> Result<ResolvePasskeyResponse, Box<dyn std::error::Error>> {
    rpc_betake(
        sock,
        &BetakeRequest::ResolvePasskey(ResolvePasskeyRequest {
            v: 1,
            id: format!("rp-{item_id}-{nonce_byte}"),
            origin: origin.to_owned(),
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

    let mut dual_fill = static_browser_cap("betake.dual", "item-dual", None, ApprovalTier::Auto);
    dual_fill.browser_fillable = true;
    let cfg = DaemonConfig {
        daemon: daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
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
    let sock = daemon.betake_socket_path().to_path_buf();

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
            resolve_passkey_at(&sock, "item-cf-api", origin, "cloudflare.com", nonce_byte).await?;
        assert!(
            matches!(passkey, ResolvePasskeyResponse::Err(ref e) if e.code == FillFailureCode::Forbidden),
            "service credential passkey on {origin}: {passkey:?}"
        );
    }

    let dash_fill =
        resolve_fill_at(&sock, "item-cf-dash", "https://dash.cloudflare.com", 0x63).await?;
    assert!(
        matches!(dash_fill, ResolveFillResponse::Ok(ref ok) if ok.values.password.as_deref() == Some("dash-pw")),
        "unbound web login still fills dynamically: {dash_fill:?}"
    );

    let dual_list: ListForOriginResponse = rpc_betake(
        &sock,
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
    match resolve_passkey_at(
        &sock,
        "item-dual",
        "https://dual.example.com",
        "dual.example.com",
        0x65,
    )
    .await?
    {
        ResolvePasskeyResponse::Ok(ok) => assert_eq!(ok.credential_id_b64url, "pk-item-dual"),
        ResolvePasskeyResponse::Err(e) => {
            return Err(format!("dual-bound item must resolve passkey: {e:?}").into());
        }
    }

    assert!(
        sorted_listed_ids(&sock, "https://empty-creds.example")
            .await?
            .is_empty()
    );
    let passkey_list: ListForOriginResponse = rpc_betake(
        &sock,
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
    let custom_list: ListForOriginResponse = rpc_betake(
        &sock,
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
            daemon: daemon_sec,
            vault: None,
            bitwarden: Some(BitwardenConfig {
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
        listed_item_ids(off.betake_socket_path(), "https://www.doctolib.fr")
            .await?
            .is_empty()
    );
    {
        let guard = off.state().vault_store.lock().map_err(|_| "poison")?;
        let store = guard.as_ref().ok_or("locked")?;
        assert!(load_cached_item(store, "org-agents")?.is_some());
        assert!(load_cached_item(store, "personal-doctolib")?.is_none());
    }
    off.shutdown().await;

    let on_dir = tempfile::tempdir()?;
    let (on_cfg, on_keys) = start_daemon(true, on_dir.path());
    let _ = setup_enrolled_key(&on_keys)?;
    let on_unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let on = LatchDaemon::start(on_cfg, None, Some(on_unsealer), Vec::new()).await?;
    let betake = on.betake_socket_path().to_path_buf();
    let on_sync = rpc_admin(on.admin_socket_path(), credentialed_sync).await?;
    assert_eq!(on_sync.code, DecisionCode::Ok, "{:?}", on_sync.message);
    assert_eq!(on_sync.details["items_synced"], serde_json::json!(5));
    assert_eq!(
        on_sync.details["items_skipped_out_of_scope"],
        serde_json::json!(2)
    );

    let doctolib = |origin: &str| vec![("personal-doctolib".to_owned(), origin.to_owned())];
    assert_eq!(
        listed_item_ids(&betake, "https://www.doctolib.fr").await?,
        doctolib("https://www.doctolib.fr")
    );
    assert_eq!(
        listed_item_ids(&betake, "https://pro.doctolib.fr").await?,
        doctolib("https://pro.doctolib.fr")
    );
    assert_eq!(
        listed_item_ids(&betake, "https://login.ameli.fr").await?,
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
        listed_item_ids(&betake, "https://www.impots.gouv.fr").await?,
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
        listed_item_ids(&betake, "https://www.leboncoin.fr").await?,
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
            listed_item_ids(&betake, origin).await?.is_empty(),
            "{origin}"
        );
    }
    {
        let guard = on.state().vault_store.lock().map_err(|_| "poison")?;
        let store = guard.as_ref().ok_or("locked")?;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_collections_to_personal_folder_is_user_key_only_idempotent_and_value_free()
-> TestResult {
    struct MigrationBwState {
        sync_response: SyncResponse,
        folder_posts: Vec<serde_json::Value>,
        cipher_posts: Vec<serde_json::Value>,
    }

    const BEARER: &str = "Bearer migrate-bearer";
    const API_ID: &str = "user.migrate";
    const API_SECRET: &str = "migrate-api-secret-value";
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

    let bw_state = Arc::new(Mutex::new(MigrationBwState {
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
    }));

    let authorized = |headers: &HeaderMap| {
        headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(BEARER)
    };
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
                |State(st): State<Arc<Mutex<MigrationBwState>>>,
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
                move |State(st): State<Arc<Mutex<MigrationBwState>>>, headers: HeaderMap| async move {
                    if !authorized(&headers) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Ok(Json(st.lock().await.sync_response.clone()))
                },
            ),
        )
        .route(
            "/api/folders",
            post(
                move |State(st): State<Arc<Mutex<MigrationBwState>>>,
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
                move |State(st): State<Arc<Mutex<MigrationBwState>>>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| async move {
                    if !authorized(&headers) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    let mut g = st.lock().await;
                    let mut stored = body.clone();
                    stored["id"] = serde_json::json!(format!("personal-copy-{}", g.cipher_posts.len() + 1));
                    stored["revisionDate"] = serde_json::json!("2026-12-11T12:00:00Z");
                    let cipher: SyncCipher =
                        serde_json::from_value(stored).map_err(|_| StatusCode::BAD_REQUEST)?;
                    g.cipher_posts.push(body);
                    g.sync_response.ciphers.push(cipher.clone());
                    Ok(Json(cipher))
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
    let daemon_sec = base_daemon_section(tmp.path(), &keys_dir, None);
    let audit_path = daemon_sec.audit_log_path.clone();
    let cfg = DaemonConfig {
        daemon: daemon_sec,
        vault: None,
        bitwarden: Some(BitwardenConfig {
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
        let daemon_store = guard.as_ref().ok_or("locked")?;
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
