use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch_bitwarden::{
    BitwardenClient, BitwardenError, CipherField, CipherLogin, CipherLoginUri, ClientConfig,
    CreateCipherRequest, CreatePersonalCipherRequest, DecryptedField, DecryptedLogin, DecryptedUri,
    PreloginRequest, PreloginResponse, SyncAttachment, SyncCipher, SyncCollection, SyncFolder,
    SyncOptions, SyncOrganization, SyncProfile, SyncResponse, TokenResponse, UpdateCipherRequest,
    VaultItem, decrypt_sync, load_cached_item, validate_cipher_id,
};
use latch_crypto::bitwarden::{
    RsaCipherType, SymmetricKey, encrypt_type2, encrypt_v2_data_envelope, wrap_rsa_key,
};
use latch_crypto::kdf::{
    KdfPolicy, KdfSpec, derive_master_key_with_policy, derive_master_password_hash,
    stretch_master_key,
};
use latch_crypto::secret::SecretString;
use latch_crypto::store::{VaultMasterKey, VaultStore};
use rand::rngs::OsRng;
use rsa::pkcs8::EncodePrivateKey as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct MockState {
    email: String,
    expected_password_hash: String,
    api_client_id: String,
    api_client_secret: String,
    expected_bearer: String,
    sync_response: SyncResponse,
    ciphers_by_id: HashMap<String, SyncCipher>,
    observed_auth_headers: Vec<(Option<String>, Option<String>, Option<String>)>,
    /// When set, `/api/sync` returns this JSON verbatim instead of `sync_response`.
    raw_sync: Option<serde_json::Value>,
    deletion: DeletionMock,
}

/// How the mock answers a delete for a cipher it does not hold.
#[derive(Clone, Copy, Debug)]
enum MissingCipherReply {
    /// Bitwarden server: `404 Not Found`.
    Bitwarden404,
    /// Vaultwarden: `400` with `{"message":"Cipher doesn't exist","object":"error"}`.
    Vaultwarden400,
}

struct DeletionMock {
    missing_reply: MissingCipherReply,
    /// Ciphers the caller may read but not delete; answered with a permissions `400`.
    forbidden_ids: HashSet<String>,
    success_status: StatusCode,
    success_body: String,
    requests: usize,
}

impl Default for DeletionMock {
    fn default() -> Self {
        Self {
            missing_reply: MissingCipherReply::Bitwarden404,
            forbidden_ids: HashSet::new(),
            success_status: StatusCode::OK,
            success_body: String::new(),
            requests: 0,
        }
    }
}

const VAULTWARDEN_CIPHER_MISSING: &str = r#"{"message":"Cipher doesn't exist","validationErrors":{"":["Cipher doesn't exist"]},"errorModel":{"message":"Cipher doesn't exist","object":"error"},"error":"","error_description":"","exceptionMessage":null,"exceptionStackTrace":null,"innerExceptionMessage":null,"object":"error"}"#;
const BITWARDEN_DELETE_FORBIDDEN: &str = r#"{"message":"You do not have permissions to delete this.","validationErrors":null,"exceptionMessage":null,"exceptionStackTrace":null,"innerExceptionMessage":null,"object":"error"}"#;

async fn handle_prelogin(
    State(_state): State<Arc<Mutex<MockState>>>,
    Json(_req): Json<PreloginRequest>,
) -> Json<PreloginResponse> {
    Json(PreloginResponse {
        kdf: 1, // Argon2id
        kdf_iterations: 2,
        kdf_memory: Some(4), // 4 MiB in fast test policy
        kdf_parallelism: Some(1),
    })
}

async fn handle_token(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<TokenResponse>, (StatusCode, String)> {
    let mut guard = state.lock().await;
    let client_name = headers
        .get("bitwarden-client-name")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let device_type = headers
        .get("device-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let auth_email = headers
        .get("auth-email")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    guard
        .observed_auth_headers
        .push((client_name, device_type, auth_email.clone()));

    let grant = form.get("grant_type").map(String::as_str).unwrap_or("");
    match grant {
        "password" => {
            let expected_b64 = URL_SAFE_NO_PAD.encode(guard.email.as_bytes());
            if auth_email.as_deref() != Some(expected_b64.as_str()) {
                return Err((StatusCode::BAD_REQUEST, "missing auth-email".to_owned()));
            }
            if form.get("password").map(String::as_str)
                != Some(guard.expected_password_hash.as_str())
            {
                return Err((StatusCode::UNAUTHORIZED, "bad password hash".to_owned()));
            }
        }
        "client_credentials" => {
            if form.get("client_id").map(String::as_str) != Some(guard.api_client_id.as_str())
                || form.get("client_secret").map(String::as_str)
                    != Some(guard.api_client_secret.as_str())
            {
                return Err((StatusCode::UNAUTHORIZED, "bad api key".to_owned()));
            }
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unsupported grant: {other}"),
            ));
        }
    }

    Ok(Json(TokenResponse {
        access_token: guard.expected_bearer.clone(),
        expires_in: 3600,
        token_type: "Bearer".to_owned(),
        refresh_token: Some("refresh-tok".to_owned()),
        key: Some(guard.sync_response.profile.key.clone()),
        private_key: guard.sync_response.profile.private_key.clone(),
        kdf: Some(1),
        kdf_iterations: Some(2),
        kdf_memory: Some(4),
        kdf_parallelism: Some(1),
    }))
}

async fn handle_sync(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let guard = state.lock().await;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", guard.expected_bearer) {
        return Err((StatusCode::UNAUTHORIZED, "bad bearer".to_owned()));
    }
    if let Some(raw) = &guard.raw_sync {
        return Ok(Json(raw.clone()));
    }
    serde_json::to_value(&guard.sync_response)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Shared gate for both delete routes: bearer check, request count, permission and missing
/// cipher replies. Returns the index of the cipher in the sync response when deletion may proceed.
fn delete_gate(
    guard: &mut MockState,
    headers: &HeaderMap,
    id: &str,
) -> Result<usize, (StatusCode, String)> {
    guard.deletion.requests += 1;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", guard.expected_bearer) {
        return Err((StatusCode::UNAUTHORIZED, "bad bearer".to_owned()));
    }
    let Some(index) = guard.sync_response.ciphers.iter().position(|c| c.id == id) else {
        return Err(match guard.deletion.missing_reply {
            MissingCipherReply::Bitwarden404 => (StatusCode::NOT_FOUND, String::new()),
            MissingCipherReply::Vaultwarden400 => (
                StatusCode::BAD_REQUEST,
                VAULTWARDEN_CIPHER_MISSING.to_owned(),
            ),
        });
    };
    if guard.deletion.forbidden_ids.contains(id) {
        return Err((
            StatusCode::BAD_REQUEST,
            BITWARDEN_DELETE_FORBIDDEN.to_owned(),
        ));
    }
    Ok(index)
}

/// `PUT /api/ciphers/{id}/delete`: moves the cipher to the trash, keeping its folder.
async fn handle_soft_delete_cipher(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, String) {
    let mut guard = state.lock().await;
    let index = match delete_gate(&mut guard, &headers, &id) {
        Ok(index) => index,
        Err(reply) => return reply,
    };
    if let Some(cipher) = guard.sync_response.ciphers.get_mut(index) {
        cipher.deleted_date = Some("2026-12-17T10:00:00Z".to_owned());
        cipher.revision_date = "2026-12-17T10:00:00Z".to_owned();
    }
    (
        guard.deletion.success_status,
        guard.deletion.success_body.clone(),
    )
}

/// `DELETE /api/ciphers/{id}`: removes the cipher and its attachments for good.
async fn handle_delete_cipher(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, String) {
    let mut guard = state.lock().await;
    let index = match delete_gate(&mut guard, &headers, &id) {
        Ok(index) => index,
        Err(reply) => return reply,
    };
    guard.sync_response.ciphers.remove(index);
    guard.ciphers_by_id.remove(&id);
    (
        guard.deletion.success_status,
        guard.deletion.success_body.clone(),
    )
}

async fn handle_create_cipher(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Json(req): Json<CreateCipherRequest>,
) -> Result<Json<SyncCipher>, (StatusCode, String)> {
    let mut guard = state.lock().await;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", guard.expected_bearer) {
        return Err((StatusCode::UNAUTHORIZED, "bad bearer".to_owned()));
    }
    if req.encrypted_for.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "missing encryptedFor".to_owned()));
    }
    let id = "cipher-created-1".to_owned();
    let created = SyncCipher {
        id: id.clone(),
        cipher_type: req.cipher_type,
        revision_date: "2026-12-11T01:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: req.organization_id,
        folder_id: req.folder_id,
        collection_ids: req.collection_ids,
        key: req.key,
        data: req.data,
        name: req.name,
        notes: req.notes,
        login: req.login,
        fields: req.fields,
        reprompt: 0,
        attachments: Vec::new(),
    };
    guard.ciphers_by_id.insert(id, created.clone());
    Ok(Json(created))
}

/// Personal v1 create: echoes the encrypted fields back as a stored cipher and adds it to the
/// next `/api/sync` response, like Vaultwarden does for `organizationId: null`.
async fn handle_create_personal_cipher(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Json(req): Json<CreatePersonalCipherRequest>,
) -> Result<Json<SyncCipher>, (StatusCode, String)> {
    let mut guard = state.lock().await;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", guard.expected_bearer) {
        return Err((StatusCode::UNAUTHORIZED, "bad bearer".to_owned()));
    }
    if req.organization_id.is_some() {
        return Err((StatusCode::BAD_REQUEST, "not personal".to_owned()));
    }
    let login = match req.login {
        Some(login) if login.fido2_credentials.is_empty() => Some(CipherLogin {
            username: login.username,
            password: login.password,
            totp: login.totp,
            uris: login.uris,
            fido2_credentials: Vec::new(),
        }),
        Some(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "mock does not store passkeys".to_owned(),
            ));
        }
        None => None,
    };
    let id = format!("personal-created-{}", guard.ciphers_by_id.len() + 1);
    let created = SyncCipher {
        id: id.clone(),
        cipher_type: req.cipher_type,
        revision_date: "2026-12-14T09:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: None,
        folder_id: req.folder_id,
        collection_ids: Vec::new(),
        key: None,
        data: None,
        name: Some(req.name),
        notes: req.notes,
        login,
        fields: req.fields,
        reprompt: 0,
        attachments: Vec::new(),
    };
    guard.ciphers_by_id.insert(id, created.clone());
    guard.sync_response.ciphers.push(created.clone());
    Ok(Json(created))
}

async fn handle_update_cipher(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateCipherRequest>,
) -> Result<Json<SyncCipher>, (StatusCode, String)> {
    let mut guard = state.lock().await;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", guard.expected_bearer) {
        return Err((StatusCode::UNAUTHORIZED, "bad bearer".to_owned()));
    }
    let Some(existing) = guard.ciphers_by_id.get(&id) else {
        return Err((StatusCode::NOT_FOUND, "not found".to_owned()));
    };
    if existing.revision_date != req.revision_date {
        return Err((
            StatusCode::CONFLICT,
            serde_json::json!({ "revisionDate": existing.revision_date }).to_string(),
        ));
    }
    let updated = SyncCipher {
        id: id.clone(),
        cipher_type: req.cipher_type,
        revision_date: "2026-12-11T02:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: req.organization_id,
        folder_id: req.folder_id,
        collection_ids: req.collection_ids,
        key: req.key,
        data: req.data,
        name: req.name,
        notes: req.notes,
        login: req.login,
        fields: req.fields,
        reprompt: 0,
        attachments: Vec::new(),
    };
    guard.ciphers_by_id.insert(id, updated.clone());
    Ok(Json(updated))
}

#[tokio::test]
async fn end_to_end_v1_v2_sync_scoping_tamper_offline_and_crud() -> TestResult {
    let email = "kgriset@example.com";
    let password = SecretString::from("master-pass-12345");
    let test_kdf_policy = KdfPolicy::custom_for_tests(1_000, 1024, 1);

    let master_key = derive_master_key_with_policy(
        password.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf_policy,
    )?;
    let password_hash = derive_master_password_hash(&master_key, password.as_bytes())?;
    let stretched = stretch_master_key(&master_key)?;

    // User v1 symmetric key (64 bytes) wrapped with stretched master key (Type 2)
    let user_key = SymmetricKey::generate_v1()?;
    let protected_user_key = encrypt_type2(
        stretched.enc_key(),
        stretched.mac_key(),
        user_key.to_secret_bytes().as_slice(),
    )?;

    // User RSA-2048 keypair; private key PKCS#8 DER encrypted with user_key
    let mut rng = OsRng;
    let rsa_priv = RsaPrivateKey::new(&mut rng, 2048)?;
    let rsa_pub = RsaPublicKey::from(&rsa_priv);
    let rsa_priv_der = rsa_priv.to_pkcs8_der()?;
    let protected_priv_key = user_key.encrypt(rsa_priv_der.as_bytes())?;

    // Organization symmetric key (v1 64-byte) wrapped with RSA OAEP-SHA256 (Type 6)
    let org_v1_key = SymmetricKey::generate_v1()?;
    let wrapped_org_v1_key = wrap_rsa_key(
        &rsa_pub,
        RsaCipherType::OaepSha256,
        org_v1_key.to_secret_bytes().as_slice(),
    )?;

    // Second organization symmetric key (v2 32-byte) wrapped with RSA OAEP-SHA1 (Type 4)
    let org_v2_key = SymmetricKey::generate_v2()?;
    let wrapped_org_v2_key = wrap_rsa_key(
        &rsa_pub,
        RsaCipherType::OaepSha1,
        org_v2_key.to_secret_bytes().as_slice(),
    )?;

    // Cipher 1: v1 login inside allowed collection `col-agents` with `browser_fillable`
    let cipher_v1 = SyncCipher {
        id: "cipher-v1-in-scope".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-10T10:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: Some("folder-1".to_owned()),
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1_key.encrypt(b"Cloudflare Console")?),
        notes: Some(org_v1_key.encrypt(b"billing account")?),
        login: Some(CipherLogin {
            username: Some(org_v1_key.encrypt(b"ops@example.com")?),
            password: Some(org_v1_key.encrypt(b"cf-password-v1")?),
            totp: Some(org_v1_key.encrypt(b"JBSWY3DPEHPK3PXP")?),
            uris: vec![CipherLoginUri {
                uri: Some(org_v1_key.encrypt(b"https://dash.cloudflare.com")?),
                r#match: Some(1),
            }],
            fido2_credentials: Vec::new(),
        }),
        fields: vec![CipherField {
            name: Some(org_v1_key.encrypt(b"latch.browser_fillable")?),
            value: Some(org_v1_key.encrypt(b"true")?),
            field_type: 0,
        }],
        reprompt: 0,
        attachments: Vec::new(),
    };

    // Cipher 2: v2 Type 7 COSE `data` envelope inside allowed collection `col-agents`
    let v2_payload = serde_json::json!({
        "name": "Prod API Token (v2)",
        "notes": "rotated monthly",
        "login": {
            "username": "svc-agent",
            "password": "v2-cose-secret-value",
            "totp": null,
            "uris": ["https://api.example.com"],
            "passkeys": []
        },
        "fields": []
    });
    let (v2_wrapped_item_key, v2_data_env) = encrypt_v2_data_envelope(
        &org_v2_key,
        b"cipher-v2-in-scope",
        &serde_json::to_vec(&v2_payload)?,
    )?;
    let cipher_v2 = SyncCipher {
        id: "cipher-v2-in-scope".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-10T11:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v2".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: Some(v2_wrapped_item_key),
        data: Some(v2_data_env),
        name: None,
        notes: None,
        login: None,
        fields: Vec::new(),
        reprompt: 0,
        attachments: Vec::new(),
    };

    // Cipher 3: OUT OF SCOPE personal/private collection — must NEVER be synced to agent store!
    let cipher_private = SyncCipher {
        id: "cipher-personal-secret".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-10T12:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-human-only".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1_key.encrypt(b"Bank Vault")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_v1_key.encrypt(b"human")?),
            password: Some(org_v1_key.encrypt(b"bank-secret")?),
            totp: None,
            uris: Vec::new(),
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
        reprompt: 0,
        attachments: Vec::new(),
    };

    let sync_response = SyncResponse {
        profile: SyncProfile {
            id: "user-uuid-1".to_owned(),
            email: email.to_owned(),
            key: protected_user_key,
            private_key: Some(protected_priv_key),
            organizations: vec![
                SyncOrganization {
                    id: "org-v1".to_owned(),
                    name: "Org V1".to_owned(),
                    key: wrapped_org_v1_key,
                },
                SyncOrganization {
                    id: "org-v2".to_owned(),
                    name: "Org V2".to_owned(),
                    key: wrapped_org_v2_key,
                },
            ],
        },
        folders: vec![SyncFolder {
            id: "folder-1".to_owned(),
            name: user_key.encrypt(b"Infrastructure")?,
            revision_date: "2026-12-10T09:00:00Z".to_owned(),
        }],
        collections: vec![
            SyncCollection {
                id: "col-agents".to_owned(),
                organization_id: "org-v1".to_owned(),
                name: org_v1_key.encrypt(b"Agent Secrets")?,
            },
            SyncCollection {
                id: "col-human-only".to_owned(),
                organization_id: "org-v1".to_owned(),
                name: org_v1_key.encrypt(b"Human Only")?,
            },
        ],
        ciphers: vec![cipher_v1, cipher_v2, cipher_private],
    };

    let state = Arc::new(Mutex::new(MockState {
        email: email.to_owned(),
        expected_password_hash: password_hash,
        api_client_id: "user.client-123".to_owned(),
        api_client_secret: "api-secret-xyz".to_owned(),
        expected_bearer: "mock-jwt-token".to_owned(),
        sync_response,
        ciphers_by_id: HashMap::new(),
        observed_auth_headers: Vec::new(),
        raw_sync: None,
        deletion: DeletionMock::default(),
    }));

    let app = Router::new()
        .route("/identity/accounts/prelogin", post(handle_prelogin))
        .route("/identity/connect/token", post(handle_token))
        .route("/api/sync", get(handle_sync))
        .route("/api/ciphers", post(handle_create_cipher))
        .route("/api/ciphers/{id}", put(handle_update_cipher))
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut cfg = ClientConfig::new(format!("http://{addr}"), "device-test-001");
    cfg.kdf_policy = test_kdf_policy;
    let mut client = BitwardenClient::new(cfg)?;

    // 1. Test personal API key login
    let api_tok = client
        .login_api_key("user.client-123", &SecretString::from("api-secret-xyz"))
        .await?;
    assert_eq!(api_tok.token_type, "Bearer");

    // 2. Test password grant login (verifies prelogin + auth-email + Bitwarden headers)
    let (_pw_tok, derived_mk) = client.login_password(email, &password).await?;
    assert_eq!(derived_mk, master_key);
    {
        let guard = state.lock().await;
        assert_eq!(guard.observed_auth_headers.len(), 2);
        let second = guard
            .observed_auth_headers
            .get(1)
            .ok_or("missing header log")?;
        assert_eq!(second.0.as_deref(), Some("cli"));
        assert_eq!(second.1.as_deref(), Some("21"));
        assert!(second.2.is_some());
    }

    // 3. Sync v1 & v2 items into encrypted SQLite VaultStore, strictly scoped to `col-agents`
    let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let options = SyncOptions {
        allowed_collection_ids: HashSet::from(["col-agents".to_owned()]),
        allowed_folder_ids: HashSet::new(),
        include_personal_logins: false,
    };
    let fetched_sync = client.fetch_sync().await?;
    let sync_res = BitwardenClient::apply_sync_response_returning_user_key(
        &fetched_sync,
        &derived_mk,
        &store,
        &options,
    )?;
    let report = sync_res.report;
    let derived_user_key = sync_res.user_key;
    assert_eq!(report.folders_decrypted, 1);
    assert_eq!(report.collections_decrypted, 2);
    assert_eq!(report.org_keys_unwrapped, 2);
    assert_eq!(report.items_synced, 2);
    assert_eq!(report.items_skipped_out_of_scope, 1);

    // 3b. Sync into a fresh store using ONLY client_credentials + derived UserKey (no master password!)
    let user_key_store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let uk_client_cfg = ClientConfig::new(format!("http://{addr}"), "device-test-002");
    let uk_client = BitwardenClient::new(uk_client_cfg)?;
    let uk_sync = uk_client
        .fetch_sync_with_client_credentials("user.client-123", "api-secret-xyz")
        .await?;
    let uk_report = BitwardenClient::apply_sync_response_with_user_key(
        &uk_sync,
        &derived_user_key,
        &user_key_store,
        &options,
    )?;
    assert_eq!(uk_report.items_synced, 2);
    assert!(load_cached_item(&user_key_store, "cipher-v1-in-scope")?.is_some());
    assert!(load_cached_item(&user_key_store, "cipher-v2-in-scope")?.is_some());
    assert!(load_cached_item(&user_key_store, "cipher-personal-secret")?.is_none());

    // 4. Test cipher creation + revisionDate conflict detection
    let new_item = VaultItem {
        id: "cipher-created-1".to_owned(),
        cipher_type: 1,
        revision_date: String::new(),
        organization_id: Some("org-v2".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        browser_fillable: false,
        name: "Onboarded Secret".to_owned(),
        notes: Some("zero-yaml".to_owned()),
        login: Some(DecryptedLogin {
            username: Some("bot".to_owned()),
            password: Some("onboarded-token".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::domain_default("https://api.github.com")],
            passkeys: Vec::new(),
        }),
        fields: vec![DecryptedField {
            name: "env".to_owned(),
            value: "prod".to_owned(),
            field_type: 0,
        }],
    };
    let created = client
        .create_cipher_v2(&org_v2_key, "user-uuid-1", &new_item)
        .await?;
    assert_eq!(created.revision_date, "2026-12-11T01:00:00Z");

    // Stale revisionDate must return RevisionConflict
    let conflict = client
        .update_cipher_v2(
            &org_v2_key,
            "user-uuid-1",
            "1999-01-01T00:00:00Z",
            &new_item,
        )
        .await;
    assert!(matches!(
        conflict,
        Err(BitwardenError::RevisionConflict { .. })
    ));

    // Matching revisionDate succeeds
    let updated = client
        .update_cipher_v2(
            &org_v2_key,
            "user-uuid-1",
            &created.revision_date,
            &new_item,
        )
        .await?;
    assert_eq!(updated.revision_date, "2026-12-11T02:00:00Z");

    // 5. Tamper rejection test: corrupt v2 ciphertext in mock server and verify sync rejects it
    let original_v2_data = {
        let mut guard = state.lock().await;
        let orig = guard
            .sync_response
            .ciphers
            .get(1)
            .and_then(|c| c.data.clone());
        if let Some(c) = guard.sync_response.ciphers.get_mut(1) {
            c.data = Some("7.AAAAAAAAAAAAAAAAAAAAAA==".to_owned());
        }
        orig
    };
    let tampered_sync_resp = client.fetch_sync().await?;
    let tampered_sync = BitwardenClient::apply_sync_response_returning_user_key(
        &tampered_sync_resp,
        &derived_mk,
        &store,
        &options,
    );
    assert!(matches!(tampered_sync, Err(BitwardenError::Crypto(_))));

    // Failed/tampered sync MUST NOT prune previously synced valid items
    assert!(load_cached_item(&store, "cipher-v1-in-scope")?.is_some());
    assert!(load_cached_item(&store, "cipher-v2-in-scope")?.is_some());

    // 5b. S13 regression: restore v2, mark v1 deleted and move v2 out of scope -> pruned on sync!
    {
        let mut guard = state.lock().await;
        if let Some(c) = guard.sync_response.ciphers.get_mut(1) {
            c.data = original_v2_data.clone();
        }
    }
    let clean_sync_resp = client.fetch_sync().await?;
    let clean_sync = BitwardenClient::apply_sync_response_returning_user_key(
        &clean_sync_resp,
        &derived_mk,
        &store,
        &options,
    )?
    .report;
    assert_eq!(clean_sync.items_synced, 2);
    assert_eq!(clean_sync.items_pruned, 0);

    // Now test pruning in a separate store clone so offline checks below still see v1+v2
    let prune_store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let initial_prune_resp = client.fetch_sync().await?;
    BitwardenClient::apply_sync_response_returning_user_key(
        &initial_prune_resp,
        &derived_mk,
        &prune_store,
        &options,
    )?;
    assert!(load_cached_item(&prune_store, "cipher-v1-in-scope")?.is_some());
    assert!(load_cached_item(&prune_store, "cipher-v2-in-scope")?.is_some());
    {
        let mut guard = state.lock().await;
        if let Some(c1) = guard.sync_response.ciphers.get_mut(0) {
            c1.deleted_date = Some("2026-12-11T03:00:00Z".to_owned());
        }
        if let Some(c2) = guard.sync_response.ciphers.get_mut(1) {
            c2.collection_ids = vec!["col-human-only".to_owned()];
        }
    }
    let pruned_sync_resp = client.fetch_sync().await?;
    let pruned_report = BitwardenClient::apply_sync_response_returning_user_key(
        &pruned_sync_resp,
        &derived_mk,
        &prune_store,
        &options,
    )?
    .report;
    assert_eq!(pruned_report.items_synced, 0);
    assert_eq!(pruned_report.items_skipped_deleted, 1);
    assert_eq!(pruned_report.items_pruned, 2);
    assert!(load_cached_item(&prune_store, "cipher-v1-in-scope")?.is_none());
    assert!(load_cached_item(&prune_store, "cipher-v2-in-scope")?.is_none());

    // 6. Shut down the server completely and prove offline cache reads work!
    let _ = shutdown_tx.send(());
    let _ = server.await;

    let cached_v1 = load_cached_item(&store, "cipher-v1-in-scope")?.ok_or("missing v1 item")?;
    assert_eq!(cached_v1.name, "Cloudflare Console");
    assert!(cached_v1.browser_fillable);
    assert_eq!(
        cached_v1.login.as_ref().and_then(|l| l.password.as_deref()),
        Some("cf-password-v1")
    );

    let cached_v2 = load_cached_item(&store, "cipher-v2-in-scope")?.ok_or("missing v2 item")?;
    assert_eq!(cached_v2.name, "Prod API Token (v2)");
    // Login items (cipher_type == 1) are browser_fillable by default unless explicitly opted out.
    assert!(cached_v2.browser_fillable);
    assert_eq!(
        cached_v2.login.as_ref().and_then(|l| l.password.as_deref()),
        Some("v2-cose-secret-value")
    );

    // Out-of-scope personal item MUST NOT exist in the agent cache!
    assert!(load_cached_item(&store, "cipher-personal-secret")?.is_none());
    Ok(())
}

#[test]
fn browser_fillable_defaults_for_login_and_non_login_items() {
    use latch_bitwarden::is_browser_fillable;

    // Login (type 1) is fillable by default
    assert!(is_browser_fillable(1, &[]));
    // Explicit opt-out (case-insensitive, trimmed) disables Login fillability
    assert!(!is_browser_fillable(
        1,
        &[DecryptedField {
            name: " latch.browser_fillable ".to_owned(),
            value: " FALSE ".to_owned(),
            field_type: 0,
        }]
    ));
    // Explicit true keeps Login fillable
    assert!(is_browser_fillable(
        1,
        &[DecryptedField {
            name: "latch.browser_fillable".to_owned(),
            value: "true".to_owned(),
            field_type: 0,
        }]
    ));
    // Secure Note (type 2) is NOT fillable by default
    assert!(!is_browser_fillable(2, &[]));
    // Explicit true enables Secure Note fillability
    assert!(is_browser_fillable(
        2,
        &[DecryptedField {
            name: "LATCH.BROWSER_FILLABLE".to_owned(),
            value: " true ".to_owned(),
            field_type: 0,
        }]
    ));
}

fn personal_cipher(
    user_key: &SymmetricKey,
    id: &str,
    cipher_type: u8,
    uri: Option<(&str, Option<u8>)>,
    fields: &[(&str, &str)],
) -> Result<SyncCipher, Box<dyn std::error::Error>> {
    let login = match (cipher_type, uri) {
        (1, Some((uri, match_type))) => Some(CipherLogin {
            username: Some(user_key.encrypt(format!("{id}-user").as_bytes())?),
            password: Some(user_key.encrypt(format!("{id}-password").as_bytes())?),
            totp: None,
            uris: vec![CipherLoginUri {
                uri: Some(user_key.encrypt(uri.as_bytes())?),
                r#match: match_type,
            }],
            fido2_credentials: Vec::new(),
        }),
        _ => None,
    };
    let fields = fields
        .iter()
        .map(|(name, value)| {
            Ok(CipherField {
                name: Some(user_key.encrypt(name.as_bytes())?),
                value: Some(user_key.encrypt(value.as_bytes())?),
                field_type: 0,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    Ok(SyncCipher {
        id: id.to_owned(),
        cipher_type,
        revision_date: "2026-12-11T08:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        key: None,
        data: None,
        name: Some(user_key.encrypt(id.as_bytes())?),
        notes: Some(user_key.encrypt(b"personal notes")?),
        login,
        fields,
        reprompt: 0,
        attachments: Vec::new(),
    })
}

#[tokio::test]
async fn personal_logins_sync_only_when_opted_in_and_never_other_personal_types() -> TestResult {
    let email = "personal@example.com";
    let password = SecretString::from("personal-master-pass");
    let test_kdf_policy = KdfPolicy::custom_for_tests(1_000, 1024, 1);
    let master_key = derive_master_key_with_policy(
        password.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf_policy,
    )?;
    let password_hash = derive_master_password_hash(&master_key, password.as_bytes())?;
    let stretched = stretch_master_key(&master_key)?;
    let user_key = SymmetricKey::generate_v1()?;
    let protected_user_key = encrypt_type2(
        stretched.enc_key(),
        stretched.mac_key(),
        user_key.to_secret_bytes().as_slice(),
    )?;
    let org_key = SymmetricKey::generate_v1()?;
    let mut rng = OsRng;
    let rsa_priv = RsaPrivateKey::new(&mut rng, 2048)?;
    let wrapped_org_key = wrap_rsa_key(
        &RsaPublicKey::from(&rsa_priv),
        RsaCipherType::OaepSha256,
        org_key.to_secret_bytes().as_slice(),
    )?;
    let protected_priv_key = user_key.encrypt(rsa_priv.to_pkcs8_der()?.as_bytes())?;

    let org_login = SyncCipher {
        id: "org-agents-login".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T07:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_key.encrypt(b"Agents Login")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_key.encrypt(b"agent")?),
            password: Some(org_key.encrypt(b"agent-pw")?),
            totp: None,
            uris: Vec::new(),
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
        reprompt: 0,
        attachments: Vec::new(),
    };
    let ciphers = vec![
        org_login,
        personal_cipher(
            &user_key,
            "personal-doctolib",
            1,
            Some(("https://www.doctolib.fr", None)),
            &[],
        )?,
        personal_cipher(
            &user_key,
            "personal-optout",
            1,
            Some(("https://optout.example.com", Some(0))),
            &[("latch.browser_fillable", "false")],
        )?,
        personal_cipher(
            &user_key,
            "personal-never",
            1,
            Some(("https://never.example.com", Some(5))),
            &[],
        )?,
        personal_cipher(
            &user_key,
            "personal-note",
            2,
            None,
            &[("latch.browser_fillable", "true")],
        )?,
        personal_cipher(&user_key, "personal-card", 3, None, &[])?,
        personal_cipher(&user_key, "personal-identity", 4, None, &[])?,
        personal_cipher(&user_key, "personal-ssh", 5, None, &[])?,
    ];
    let sync_response = SyncResponse {
        profile: SyncProfile {
            id: "user-personal".to_owned(),
            email: email.to_owned(),
            key: protected_user_key,
            private_key: Some(protected_priv_key),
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
    };

    let state = Arc::new(Mutex::new(MockState {
        email: email.to_owned(),
        expected_password_hash: password_hash,
        api_client_id: "user.personal".to_owned(),
        api_client_secret: "personal-api-secret".to_owned(),
        expected_bearer: "personal-bearer".to_owned(),
        sync_response,
        ciphers_by_id: HashMap::new(),
        observed_auth_headers: Vec::new(),
        raw_sync: None,
        deletion: DeletionMock::default(),
    }));
    let app = Router::new()
        .route("/identity/accounts/prelogin", post(handle_prelogin))
        .route("/identity/connect/token", post(handle_token))
        .route("/api/sync", get(handle_sync))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut cfg = ClientConfig::new(format!("http://{addr}"), "device-personal");
    cfg.kdf_policy = test_kdf_policy;
    let mut client = BitwardenClient::new(cfg)?;
    let (_tok, derived_mk) = client.login_password(email, &password).await?;
    let fetched = client.fetch_sync().await?;

    let collections_only = SyncOptions {
        allowed_collection_ids: HashSet::from(["col-agents".to_owned()]),
        allowed_folder_ids: HashSet::new(),
        include_personal_logins: false,
    };
    let scoped_store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let scoped = BitwardenClient::apply_sync_response_returning_user_key(
        &fetched,
        &derived_mk,
        &scoped_store,
        &collections_only,
    )?;
    assert_eq!(scoped.report.items_synced, 1);
    assert_eq!(scoped.report.items_skipped_out_of_scope, 7);
    assert!(load_cached_item(&scoped_store, "org-agents-login")?.is_some());
    assert!(load_cached_item(&scoped_store, "personal-doctolib")?.is_none());

    let with_personal = SyncOptions {
        include_personal_logins: true,
        ..collections_only
    };
    let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let initial = BitwardenClient::apply_sync_response_returning_user_key(
        &fetched,
        &derived_mk,
        &store,
        &with_personal,
    )?;
    assert_eq!(initial.report.items_synced, 4);
    assert_eq!(initial.report.items_skipped_out_of_scope, 4);

    let doctolib = load_cached_item(&store, "personal-doctolib")?.ok_or("missing doctolib")?;
    assert_eq!(doctolib.organization_id, None);
    assert!(doctolib.browser_fillable);
    let login = doctolib.login.as_ref().ok_or("missing login")?;
    assert_eq!(
        login.password.as_deref(),
        Some("personal-doctolib-password")
    );
    assert_eq!(
        login.uris.first().map(|u| u.uri.as_str()),
        Some("https://www.doctolib.fr")
    );
    let optout = load_cached_item(&store, "personal-optout")?.ok_or("missing optout")?;
    assert!(!optout.browser_fillable);
    let never = load_cached_item(&store, "personal-never")?.ok_or("missing never")?;
    assert_eq!(
        never
            .login
            .as_ref()
            .and_then(|l| l.uris.first())
            .and_then(|u| u.match_type),
        Some(5)
    );
    for skipped in [
        "personal-note",
        "personal-card",
        "personal-identity",
        "personal-ssh",
    ] {
        assert!(load_cached_item(&store, skipped)?.is_none(), "{skipped}");
    }

    let auto_client = BitwardenClient::new(ClientConfig::new(
        format!("http://{addr}"),
        "device-personal-auto",
    ))?;
    let auto_fetched = auto_client
        .fetch_sync_with_client_credentials("user.personal", "personal-api-secret")
        .await?;
    let auto_store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let auto_report = BitwardenClient::apply_sync_response_with_user_key(
        &auto_fetched,
        &initial.user_key,
        &auto_store,
        &with_personal,
    )?;
    assert_eq!(auto_report.items_synced, 4);
    assert!(load_cached_item(&auto_store, "personal-doctolib")?.is_some());
    assert!(load_cached_item(&auto_store, "personal-note")?.is_none());
    assert!(load_cached_item(&auto_store, "personal-card")?.is_none());

    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn personal_v1_login_create_round_trips_and_v2_user_key_is_refused() -> TestResult {
    let user_key = SymmetricKey::generate_v1()?;
    let folder_id = "folder-latch";
    let sync_response = SyncResponse {
        profile: SyncProfile {
            id: "user-gen".to_owned(),
            email: "gen@example.com".to_owned(),
            key: String::new(),
            private_key: None,
            organizations: Vec::new(),
        },
        folders: vec![SyncFolder {
            id: folder_id.to_owned(),
            name: user_key.encrypt(b"latch")?,
            revision_date: "2026-12-14T08:00:00Z".to_owned(),
        }],
        collections: Vec::new(),
        ciphers: Vec::new(),
    };
    let state = Arc::new(Mutex::new(MockState {
        email: "gen@example.com".to_owned(),
        expected_password_hash: String::new(),
        api_client_id: "user.gen".to_owned(),
        api_client_secret: "gen-api-secret".to_owned(),
        expected_bearer: "gen-bearer".to_owned(),
        sync_response,
        ciphers_by_id: HashMap::new(),
        observed_auth_headers: Vec::new(),
        raw_sync: None,
        deletion: DeletionMock::default(),
    }));
    let app = Router::new()
        .route("/identity/connect/token", post(handle_token))
        .route("/api/sync", get(handle_sync))
        .route("/api/ciphers", post(handle_create_personal_cipher))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut client = BitwardenClient::new(ClientConfig::new(format!("http://{addr}"), "dev-gen"))?;
    client
        .login_api_key("user.gen", &SecretString::from("gen-api-secret"))
        .await?;

    let item = VaultItem {
        id: String::new(),
        cipher_type: 1,
        revision_date: String::new(),
        organization_id: None,
        folder_id: Some(folder_id.to_owned()),
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "latch: login.example.com".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("quiet-otter-42".to_owned()),
            password: Some("G3n-erated!pass/word".to_owned()),
            totp: None,
            uris: vec![DecryptedUri::new("https://login.example.com", None)],
            passkeys: Vec::new(),
        }),
        fields: vec![
            DecryptedField {
                name: "email".to_owned(),
                value: "otter@alias.example.net".to_owned(),
                field_type: 0,
            },
            DecryptedField {
                name: "recovery_code".to_owned(),
                value: "rc-0123-4567".to_owned(),
                field_type: 1,
            },
        ],
    };

    // A v2 user key is refused before any request reaches the server.
    let v2_user_key = SymmetricKey::generate_v2()?;
    let refused = client
        .create_personal_cipher_v1(&v2_user_key, folder_id, &item)
        .await;
    assert!(
        matches!(refused, Err(BitwardenError::UnsupportedV2PersonalCreate)),
        "{refused:?}"
    );
    assert!(state.lock().await.ciphers_by_id.is_empty());

    let created = client
        .create_personal_cipher_v1(&user_key, folder_id, &item)
        .await?;
    assert_eq!(created.cipher_type, 1);
    assert_eq!(created.organization_id, None);
    assert_eq!(created.folder_id.as_deref(), Some(folder_id));
    assert!(created.key.is_none() && created.data.is_none());
    let login = created.login.as_ref().ok_or("missing encrypted login")?;
    for enc in [
        created.name.as_deref(),
        login.username.as_deref(),
        login.password.as_deref(),
        login.uris.first().and_then(|u| u.uri.as_deref()),
        created.fields.first().and_then(|f| f.value.as_deref()),
        created.fields.get(1).and_then(|f| f.value.as_deref()),
    ] {
        assert!(enc.is_some_and(|s| s.starts_with("2.")), "{enc:?}");
    }
    assert_eq!(
        created
            .fields
            .iter()
            .map(|f| f.field_type)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );

    let fetched = client.fetch_sync().await?;
    let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
    let report = BitwardenClient::apply_sync_response_with_user_key(
        &fetched,
        &user_key,
        &store,
        &SyncOptions {
            allowed_collection_ids: HashSet::new(),
            allowed_folder_ids: HashSet::from([folder_id.to_owned()]),
            include_personal_logins: false,
        },
    )?;
    assert_eq!(report.items_synced, 1);

    let cached = load_cached_item(&store, &created.id)?.ok_or("created login not synced")?;
    let mut expected = item.clone();
    expected.id = created.id.clone();
    expected.revision_date = created.revision_date.clone();
    assert!(cached.browser_fillable);
    assert_eq!(cached, expected);

    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[test]
fn validate_cipher_id_accepts_server_ids_and_rejects_path_injection() {
    for ok in [
        "3f1c2a7e-9b4d-4e1f-8a6b-0c2d3e4f5a6b",
        "3F1C2A7E-9B4D-4E1F-8A6B-0C2D3E4F5A6B",
        "cipher-created-1",
        "item_1",
        "c-1",
    ] {
        assert!(validate_cipher_id(ok).is_ok(), "{ok}");
    }
    let too_long = "a".repeat(129);
    for bad in [
        "",
        "../x",
        "..",
        ".",
        "a/b",
        "a\\b",
        "a?b",
        "a#b",
        "%2f",
        "a%2Fb",
        "a b",
        " a",
        "a ",
        "a\tb",
        "a\nb",
        "a\u{0}b",
        "a\u{7f}b",
        "a.b",
        "é",
        too_long.as_str(),
    ] {
        assert!(
            matches!(
                validate_cipher_id(bad),
                Err(BitwardenError::InvalidCipherId(_))
            ),
            "{bad:?} must be rejected"
        );
    }
    assert!(validate_cipher_id(&"a".repeat(128)).is_ok());
    // The echoed id is escaped so control characters cannot reach logs raw.
    let shown = validate_cipher_id("a\nb").map_err(|e| e.to_string());
    assert_eq!(shown, Err("invalid Bitwarden cipher id `a\\nb`".to_owned()));
}

#[test]
fn sync_cipher_parses_reprompt_and_attachments() -> TestResult {
    let bare: SyncCipher = serde_json::from_value(serde_json::json!({"id": "c1", "type": 1}))?;
    assert_eq!(bare.reprompt, 0);
    assert!(bare.attachments.is_empty());

    let null_fields: SyncCipher = serde_json::from_value(serde_json::json!({
        "id": "c2", "type": 1, "reprompt": null, "attachments": null
    }))?;
    assert_eq!(null_fields.reprompt, 0);
    assert!(null_fields.attachments.is_empty());

    let full: SyncCipher = serde_json::from_value(serde_json::json!({
        "id": "c3",
        "type": 2,
        "reprompt": 1,
        "attachments": [
            {"id": "att-1", "fileName": "2.a|b|c", "size": "12", "url": "https://x.invalid"},
            {"id": "att-2"}
        ]
    }))?;
    assert_eq!(full.reprompt, 1);
    assert_eq!(
        full.attachments
            .iter()
            .map(|a| a.id.as_str())
            .collect::<Vec<_>>(),
        vec!["att-1", "att-2"]
    );
    Ok(())
}

struct DeletionHarness {
    state: Arc<Mutex<MockState>>,
    client: BitwardenClient,
    user_key: SymmetricKey,
    options: SyncOptions,
    shutdown: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
}

async fn deletion_harness() -> Result<DeletionHarness, Box<dyn std::error::Error>> {
    let user_key = SymmetricKey::generate_v1()?;
    let folder_id = "folder-latch";
    let mut ciphers = Vec::new();
    for id in ["del-soft", "del-hard", "keep", "locked"] {
        let mut cipher = personal_cipher(
            &user_key,
            id,
            1,
            Some(("https://login.example.com", None)),
            &[],
        )?;
        cipher.folder_id = Some(folder_id.to_owned());
        ciphers.push(cipher);
    }
    if let Some(soft) = ciphers.first_mut() {
        soft.reprompt = 1;
        soft.attachments = vec![SyncAttachment {
            id: "att-soft".to_owned(),
        }];
    }
    if let Some(hard) = ciphers.get_mut(1) {
        hard.attachments = vec![
            SyncAttachment {
                id: "att-hard-1".to_owned(),
            },
            SyncAttachment {
                id: "att-hard-2".to_owned(),
            },
        ];
    }
    let sync_response = SyncResponse {
        profile: SyncProfile {
            id: "user-del".to_owned(),
            email: "del@example.com".to_owned(),
            key: String::new(),
            private_key: None,
            organizations: Vec::new(),
        },
        folders: vec![SyncFolder {
            id: folder_id.to_owned(),
            name: user_key.encrypt(b"latch")?,
            revision_date: "2026-12-14T08:00:00Z".to_owned(),
        }],
        collections: Vec::new(),
        ciphers,
    };
    let state = Arc::new(Mutex::new(MockState {
        email: "del@example.com".to_owned(),
        expected_password_hash: String::new(),
        api_client_id: "user.del".to_owned(),
        api_client_secret: "del-api-secret".to_owned(),
        expected_bearer: "del-bearer".to_owned(),
        sync_response,
        ciphers_by_id: HashMap::new(),
        observed_auth_headers: Vec::new(),
        raw_sync: None,
        deletion: DeletionMock {
            forbidden_ids: HashSet::from(["locked".to_owned()]),
            ..DeletionMock::default()
        },
    }));
    let app = Router::new()
        .route("/identity/connect/token", post(handle_token))
        .route("/api/sync", get(handle_sync))
        .route("/api/ciphers/{id}", delete(handle_delete_cipher))
        .route("/api/ciphers/{id}/delete", put(handle_soft_delete_cipher))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    let mut client = BitwardenClient::new(ClientConfig::new(format!("http://{addr}"), "dev-del"))?;
    client
        .login_api_key("user.del", &SecretString::from("del-api-secret"))
        .await?;
    Ok(DeletionHarness {
        state,
        client,
        user_key,
        options: SyncOptions {
            allowed_collection_ids: HashSet::new(),
            allowed_folder_ids: HashSet::from([folder_id.to_owned()]),
            include_personal_logins: false,
        },
        shutdown,
        server,
    })
}

fn sync_cipher<'a>(sync: &'a SyncResponse, id: &str) -> Option<&'a SyncCipher> {
    sync.ciphers.iter().find(|c| c.id == id)
}

#[tokio::test]
async fn soft_and_permanent_delete_update_sync_and_prune_the_mirror() -> TestResult {
    let h = deletion_harness().await?;
    let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;

    let initial = h.client.sync_strict().await?;
    let soft_before = sync_cipher(&initial, "del-soft").ok_or("missing del-soft")?;
    assert_eq!(soft_before.reprompt, 1);
    assert_eq!(soft_before.attachments.len(), 1);
    assert_eq!(
        sync_cipher(&initial, "del-hard").map(|c| c.attachments.len()),
        Some(2)
    );
    let report = BitwardenClient::apply_sync_response_with_user_key(
        &initial,
        &h.user_key,
        &store,
        &h.options,
    )?;
    assert_eq!(report.items_synced, 4);
    assert!(load_cached_item(&store, "del-soft")?.is_some());

    // Soft delete: 200 with an empty body, cipher stays in sync with deletedDate and its folder.
    h.client.soft_delete_cipher("del-soft").await?;
    let after_soft = h.client.sync_strict().await?;
    let trashed = sync_cipher(&after_soft, "del-soft").ok_or("soft-deleted cipher vanished")?;
    assert!(trashed.deleted_date.is_some());
    assert_eq!(trashed.folder_id.as_deref(), Some("folder-latch"));
    assert_eq!(trashed.attachments.len(), 1);

    let decrypted = decrypt_sync(&after_soft, &h.user_key, &h.options)?;
    assert!(decrypted.items.iter().all(|item| item.id != "del-soft"));
    assert_eq!(decrypted.report.items_skipped_deleted, 1);
    assert_eq!(decrypted.report.items_synced, 3);

    let report = BitwardenClient::apply_sync_response_with_user_key(
        &after_soft,
        &h.user_key,
        &store,
        &h.options,
    )?;
    assert_eq!(report.items_skipped_deleted, 1);
    assert_eq!(report.items_pruned, 1);
    assert!(load_cached_item(&store, "del-soft")?.is_none());
    assert!(load_cached_item(&store, "keep")?.is_some());

    // Permanent delete: the cipher and its attachments disappear from sync.
    h.client.delete_cipher_permanent("del-hard").await?;
    let after_hard = h.client.sync_strict().await?;
    assert!(sync_cipher(&after_hard, "del-hard").is_none());
    let report = BitwardenClient::apply_sync_response_with_user_key(
        &after_hard,
        &h.user_key,
        &store,
        &h.options,
    )?;
    assert_eq!(report.items_pruned, 1);
    assert!(load_cached_item(&store, "del-hard")?.is_none());
    assert!(load_cached_item(&store, "keep")?.is_some());

    // A soft-deleted cipher can still be purged for good.
    h.client.delete_cipher_permanent("del-soft").await?;
    assert!(sync_cipher(&h.client.sync_strict().await?, "del-soft").is_none());

    // 204 No Content is also success.
    h.state.lock().await.deletion.success_status = StatusCode::NO_CONTENT;
    h.client.soft_delete_cipher("keep").await?;
    let trashed = h.client.sync_strict().await?;
    assert!(sync_cipher(&trashed, "keep").is_some_and(|c| c.deleted_date.is_some()));

    let _ = h.shutdown.send(());
    let _ = h.server.await;
    Ok(())
}

#[tokio::test]
async fn delete_errors_map_missing_ciphers_and_keep_other_failures_distinct() -> TestResult {
    let h = deletion_harness().await?;

    for reply in [
        MissingCipherReply::Bitwarden404,
        MissingCipherReply::Vaultwarden400,
    ] {
        h.state.lock().await.deletion.missing_reply = reply;
        let soft = h.client.soft_delete_cipher("ghost").await;
        assert!(
            matches!(&soft, Err(BitwardenError::CipherNotFound(id)) if id == "ghost"),
            "{reply:?}: {soft:?}"
        );
        let hard = h.client.delete_cipher_permanent("ghost").await;
        assert!(
            matches!(&hard, Err(BitwardenError::CipherNotFound(id)) if id == "ghost"),
            "{reply:?}: {hard:?}"
        );

        // A permissions 400 never reads as "not found", whatever the server flavor.
        for result in [
            h.client.soft_delete_cipher("locked").await,
            h.client.delete_cipher_permanent("locked").await,
        ] {
            assert!(
                matches!(
                    &result,
                    Err(BitwardenError::ApiStatus { status: 400, body })
                        if body.contains("You do not have permissions to delete this.")
                ),
                "{reply:?}: expected ApiStatus 400, got {result:?}"
            );
        }
    }
    let locked = h.client.sync_strict().await?;
    assert!(sync_cipher(&locked, "locked").is_some_and(|c| c.deleted_date.is_none()));

    // A 2xx reply with an unexpected body is not treated as a clean success.
    h.state.lock().await.deletion.success_body = "{}".to_owned();
    let odd = h.client.soft_delete_cipher("keep").await;
    assert!(
        matches!(odd, Err(BitwardenError::ApiStatus { status: 200, .. })),
        "{odd:?}"
    );
    h.state.lock().await.deletion.success_body = " \n".to_owned();
    h.client.delete_cipher_permanent("keep").await?;

    // Invalid ids are refused before any request leaves the client.
    let sent_before = h.state.lock().await.deletion.requests;
    for bad in ["../x", "a/b", "a?b", "a#b", "%2f", "a b", "a\u{1}b", ""] {
        assert!(
            matches!(
                h.client.soft_delete_cipher(bad).await,
                Err(BitwardenError::InvalidCipherId(_))
            ),
            "{bad:?}"
        );
        assert!(
            matches!(
                h.client.delete_cipher_permanent(bad).await,
                Err(BitwardenError::InvalidCipherId(_))
            ),
            "{bad:?}"
        );
    }
    assert_eq!(h.state.lock().await.deletion.requests, sent_before);

    // Deleting without a bearer token fails locally as Unauthenticated.
    let anonymous = BitwardenClient::new(ClientConfig::new("http://127.0.0.1:9", "dev-anon"))?;
    assert!(matches!(
        anonymous.soft_delete_cipher("keep").await,
        Err(BitwardenError::Unauthenticated)
    ));

    let _ = h.shutdown.send(());
    let _ = h.server.await;
    Ok(())
}

#[tokio::test]
async fn sync_strict_refuses_missing_or_null_ciphers_that_fetch_sync_tolerates() -> TestResult {
    let h = deletion_harness().await?;
    let profile = serde_json::json!({
        "id": "user-del", "email": "del@example.com", "key": "2.a|b|c"
    });
    for raw in [
        serde_json::json!({ "profile": profile.clone(), "folders": [] }),
        serde_json::json!({ "profile": profile.clone(), "ciphers": null }),
        serde_json::json!({ "profile": profile.clone(), "ciphers": {} }),
    ] {
        h.state.lock().await.raw_sync = Some(raw.clone());
        let strict = h.client.sync_strict().await;
        assert!(
            matches!(strict, Err(BitwardenError::MalformedSyncResponse(_))),
            "{raw}: {strict:?}"
        );
    }
    // The lenient path still reads `"ciphers": null` as an empty vault.
    h.state.lock().await.raw_sync = Some(serde_json::json!({
        "profile": profile.clone(), "ciphers": null
    }));
    assert!(h.client.fetch_sync().await?.ciphers.is_empty());

    // An explicitly empty array is a valid, empty vault for the strict path too.
    h.state.lock().await.raw_sync = Some(serde_json::json!({
        "profile": profile, "ciphers": []
    }));
    assert!(h.client.sync_strict().await?.ciphers.is_empty());

    let _ = h.shutdown.send(());
    let _ = h.server.await;
    Ok(())
}
