use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use latch_bitwarden::{
    CipherLogin, CipherLoginUri, DecryptedField, DecryptedLogin, PreloginRequest, PreloginResponse,
    SyncCipher, SyncCollection, SyncOrganization, SyncProfile, SyncResponse, TokenResponse,
    VaultItem,
};
use latch_crypto::bitwarden::{RsaCipherType, SymmetricKey, encrypt_type2, wrap_rsa_key};
use latch_crypto::kdf::{
    KdfPolicy, KdfSpec, derive_master_key_with_policy, derive_master_password_hash,
    stretch_master_key,
};
use latch_crypto::store::VaultMasterKey;
use latch_daemon::elevation::build_capability_approval_payload;
use latch_daemon::{
    BitwardenConfig, DaemonConfig, DaemonSection, ElevationSocketRequest, ElevationSocketResult,
    LatchDaemon, VaultBackend, VaultConfig,
};
use latch_platform::MemoryUnsealer;
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, BetakeRequest,
    BitwardenSyncCredentials, CapId, CapabilityApprovalPayload, CapabilityApprovalSpec,
    DecisionCode, FillFailureCode, KeyFile, LATCH_CAPABILITY_CONTEXT, ListForOriginRequest,
    ListForOriginResponse, ResolveFillRequest, ResolveFillResponse, VaultItemKind, b64,
    decode_ndjson_line, encode_ndjson_line, key_id, signed_message,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use rsa::pkcs8::EncodePrivateKey as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::collections::{BTreeMap, HashMap};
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
            uris: vec!["https://samsonite.com".to_owned()],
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
            uris: vec!["https://www.autodemo.com".to_owned()],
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
            uris: vec!["https://a.github.io".to_owned()],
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
        assert_eq!(obs[0].capability.max_uses, 1);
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

    // Third attempt with the SAME nonce must FAIL because the 1-use lease is exhausted!
    let third: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(fill_req),
    )
    .await?;
    assert!(matches!(
        third,
        ResolveFillResponse::Err(ref e) if e.code == FillFailureCode::Denied
    ));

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
            kind: VaultItemKind::Secret,
            uris: Vec::new(),
            username: None,
            password: None,
            totp: None,
            secret_value: Some("nope".to_owned()),
            fields: BTreeMap::new(),
            browser_fillable: None,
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
            kind: VaultItemKind::Secret,
            uris: Vec::new(),
            username: None,
            password: None,
            totp: None,
            secret_value: Some(super_secret.to_owned()),
            fields: BTreeMap::from([("env".to_owned(), "prod-secret-val".to_owned())]),
            browser_fillable: Some(false),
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
