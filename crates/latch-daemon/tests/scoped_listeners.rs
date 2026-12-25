use axum::Router;
use axum::http::HeaderMap;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use latch_bitwarden::{DecryptedLogin, DecryptedUri, VaultItem};
use latch_crypto::ssh_keys::SshPrivateKey;
use latch_crypto::store::VaultMasterKey;
use latch_daemon::{DaemonConfig, DaemonHandle, LatchDaemon};
use latch_platform::{MemoryUnsealer, current_uid};
use latch_policy::LeaseRequest;
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, BrowserRequest, CapId, CapVerb, FillFailureCode,
    FillFailureResponse, KeyFile, ListForOriginRequest, b64, decode_ndjson_line,
    encode_ndjson_line, key_id,
};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject as _};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const API_SECRET: &str = "scoped-api-secret-0123456789";
const PRIVATE_SECRET: &str = "private-api-secret-9876543210";
const EXEC_SECRET: &str = "scoped-exec-secret-abcdef";
const SSH_SIGN_REQUEST: u8 = 13;
const SSH_SIGN_RESPONSE: u8 = 14;
const SSH_REQUEST_IDENTITIES: u8 = 11;
const SSH_IDENTITIES_ANSWER: u8 = 12;
const SSH_FAILURE: u8 = 5;

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    config_path: PathBuf,
    upstream: SocketAddr,
    daemon: DaemonHandle,
    ssh_in: SshPrivateKey,
    ssh_out: SshPrivateKey,
    ssh_signed: SshPrivateKey,
}

struct Layout {
    root: PathBuf,
    upstream: SocketAddr,
}

impl Layout {
    fn primary(&self) -> PathBuf {
        self.root.join("primary")
    }
    fn vm1(&self) -> PathBuf {
        self.root.join("vm1")
    }
    fn vm2(&self) -> PathBuf {
        self.root.join("vm2")
    }
}

fn http_cap(id: &str, prefix: &str, base_env: &str, item: &str, tier: &str, port: u16) -> String {
    format!(
        r#"
[[capabilities]]
id = "{id}"
verb = "http"
approval_tier = "{tier}"
scheme = "http"
host = "127.0.0.1"
port = {port}
service_prefix = "{prefix}"
base_url_env = "{base_env}"
auth_scheme = "bearer"
vault_item_id = "{item}"
default_max_uses = 5
forward_mitm = {forward}
"#,
        forward = id == "api.scoped"
    )
}

fn ssh_cap(id: &str, item: &str, tier: &str) -> String {
    format!(
        r#"
[[capabilities]]
id = "{id}"
verb = "ssh"
approval_tier = "{tier}"
vault_item_id = "{item}"
ssh_allow_sshsig = true
"#
    )
}

fn render(layout: &Layout, vm1_caps: &[&str], vm1_agent: &str) -> String {
    let primary = layout.primary();
    let vm1 = layout.vm1();
    let vm2 = layout.vm2();
    let port = layout.upstream.port();
    let mut raw = format!(
        r#"
config_version = 2

[vault]
backend = "local"

[daemon]
agent_socket = "{p}/agent.sock"
browser_socket = "{p}/browser.sock"
admin_socket = "{p}/admin.sock"
ssh_agent_socket = "{p}/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{r}/vault.sqlite"
audit_log_path = "{r}/audit.jsonl"
audit_head_path = "{r}/audit.head"
keys_dirs = ["{r}/keys"]
allow_non_root_keys_dir = true
allow_debugger_attach = true
allow_loopback_proxy_targets = true
agent_socket_mode = 384
ssh_socket_mode = 384
"#,
        p = primary.display(),
        r = layout.root.display(),
    );
    raw.push_str(&http_cap(
        "api.scoped",
        "api",
        "API_URL",
        "api-item",
        "auto",
        port,
    ));
    raw.push_str(&http_cap(
        "api.private",
        "priv",
        "PRIV_URL",
        "private-item",
        "auto",
        port,
    ));
    raw.push_str(&http_cap(
        "api.signed",
        "signed",
        "SIGNED_URL",
        "api-item",
        "signed_approval",
        port,
    ));
    raw.push_str(
        r#"
[[capabilities]]
id = "tool.exec"
verb = "exec"
approval_tier = "auto"
vault_item_id = "exec-item"
env_var = "TOOL_TOKEN"
"#,
    );
    raw.push_str(&ssh_cap("ssh.scoped", "ssh-in", "auto"));
    raw.push_str(&ssh_cap("ssh.private", "ssh-out", "auto"));
    raw.push_str(&ssh_cap("ssh.signed", "ssh-signed", "signed_approval"));
    let caps = vm1_caps
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    raw.push_str(&format!(
        r#"
[[scoped_listeners]]
name = "vm-1"
agent_socket = "{vm1}/{vm1_agent}"
capabilities = [{caps}]
allow_exec = true
allow_signed_approval = true
reverse_proxy_addr = "127.0.0.1:0"
ssh_agent_socket = "{vm1}/ssh.sock"

[[scoped_listeners]]
name = "vm-2"
agent_socket = "{vm2}/agent.sock"
capabilities = ["api.scoped"]
reverse_proxy_socket = "{vm2}/proxy.sock"
advertised_reverse_proxy_addr = "127.0.0.1:18080"
"#,
        vm1 = vm1.display(),
        vm2 = vm2.display(),
    ));
    raw
}

const DEFAULT_VM1_CAPS: &[&str] = &[
    "api.scoped",
    "api.signed",
    "tool.exec",
    "ssh.scoped",
    "ssh.signed",
];

async fn spawn_upstream() -> TestResult<SocketAddr> {
    let app = Router::new().fallback(|headers: HeaderMap| async move {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if auth == format!("Bearer {API_SECRET}") {
            "auth=api"
        } else if auth == format!("Bearer {PRIVATE_SECRET}") {
            "auth=private"
        } else {
            "auth=none"
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

fn enroll_key(keys_dir: &Path) -> TestResult {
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
        label: "Scoped Test Key".to_owned(),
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
    Ok(())
}

fn login_item(id: &str, password: &str) -> VaultItem {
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
            uris: vec![DecryptedUri::domain_default("https://scoped.example")],
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    }
}

async fn fixture() -> TestResult<Fixture> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    let upstream = spawn_upstream().await?;
    let layout = Layout {
        root: root.clone(),
        upstream,
    };
    enroll_key(&root.join("keys"))?;
    let raw = render(&layout, DEFAULT_VM1_CAPS, "agent.sock");
    let config_path = root.join("latch.toml");
    std::fs::write(&config_path, &raw)?;
    let cfg = DaemonConfig::load_from_str(&raw)?;
    let daemon = LatchDaemon::start(
        cfg,
        Some(config_path.clone()),
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    let ssh_in = SshPrivateKey::generate_ed25519("scoped-key")?;
    let ssh_out = SshPrivateKey::generate_ed25519("private-key")?;
    let ssh_signed = SshPrivateKey::generate_ed25519("signed-key")?;
    let state = daemon.state();
    state.store_vault_item(&login_item("api-item", API_SECRET))?;
    state.store_vault_item(&login_item("private-item", PRIVATE_SECRET))?;
    state.store_vault_item(&login_item("exec-item", EXEC_SECRET))?;
    state.store_vault_item(&login_item("ssh-in", &ssh_in.to_openssh_pem()?))?;
    state.store_vault_item(&login_item("ssh-out", &ssh_out.to_openssh_pem()?))?;
    state.store_vault_item(&login_item("ssh-signed", &ssh_signed.to_openssh_pem()?))?;
    Ok(Fixture {
        _tmp: tmp,
        root,
        config_path,
        upstream,
        daemon,
        ssh_in,
        ssh_out,
        ssh_signed,
    })
}

impl Fixture {
    fn layout(&self) -> Layout {
        Layout {
            root: self.root.clone(),
            upstream: self.upstream,
        }
    }
    fn primary_agent(&self) -> PathBuf {
        self.daemon.agent_socket_path().clone()
    }
    fn vm1_agent(&self) -> TestResult<PathBuf> {
        Ok(self
            .daemon
            .scoped_agent_socket_path("vm-1")
            .ok_or("vm-1 agent socket")?
            .clone())
    }
    fn vm2_agent(&self) -> TestResult<PathBuf> {
        Ok(self
            .daemon
            .scoped_agent_socket_path("vm-2")
            .ok_or("vm-2 agent socket")?
            .clone())
    }
    fn vm1_proxy(&self) -> TestResult<SocketAddr> {
        Ok(self
            .daemon
            .scoped_reverse_proxy_addr("vm-1")
            .ok_or("vm-1 proxy")?)
    }
    fn primary_proxy(&self) -> TestResult<SocketAddr> {
        Ok(self.daemon.reverse_proxy_addr().ok_or("primary proxy")?)
    }
    fn lease_uses(&self, lease_id: &str) -> Option<u32> {
        self.daemon
            .state()
            .active_leases()
            .into_iter()
            .find(|l| l.lease_id == lease_id)
            .and_then(|l| l.remaining_uses)
    }
}

struct Wire(BufReader<UnixStream>);

impl Wire {
    async fn connect(path: &Path) -> TestResult<Self> {
        Ok(Self(BufReader::new(UnixStream::connect(path).await?)))
    }

    async fn call(&mut self, session: &str, request: Value) -> TestResult<Value> {
        let mut envelope = json!({"v": 1, "id": "t", "session_id": session});
        if let (Some(target), Some(fields)) = (envelope.as_object_mut(), request.as_object()) {
            target.extend(fields.clone());
        }
        self.0
            .get_mut()
            .write_all(encode_ndjson_line(&envelope)?.as_bytes())
            .await?;
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), self.0.read_line(&mut line)).await??;
        Ok(decode_ndjson_line(&line)?)
    }
}

async fn call(path: &Path, session: &str, request: Value) -> TestResult<Value> {
    Wire::connect(path).await?.call(session, request).await
}

async fn admin(path: &Path, request: AdminRequest) -> TestResult<AdminResponse> {
    let mut stream = BufReader::new(UnixStream::connect(path).await?);
    let envelope = AdminEnvelope {
        v: 1,
        id: "a".to_owned(),
        request,
    };
    stream
        .get_mut()
        .write_all(encode_ndjson_line(&envelope)?.as_bytes())
        .await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_line(&mut line)).await??;
    Ok(decode_ndjson_line(&line)?)
}

fn client() -> TestResult<reqwest::Client> {
    static CLIENT: LazyLock<reqwest::Result<reqwest::Client>> = LazyLock::new(|| {
        reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
    });
    CLIENT.as_ref().cloned().map_err(|e| e.to_string().into())
}

async fn get_with_lease(addr: SocketAddr, path: &str, lease: &str) -> TestResult<(u16, String)> {
    let resp = client()?
        .get(format!("http://{addr}{path}"))
        .header("x-latch-lease", lease)
        .send()
        .await?;
    let status = resp.status().as_u16();
    Ok((status, resp.text().await?))
}

async fn get_url(url: &str) -> TestResult<(u16, String)> {
    let resp = client()?.get(url).send().await?;
    let status = resp.status().as_u16();
    Ok((status, resp.text().await?))
}

fn run_token(url: &str) -> TestResult<String> {
    let parsed = url::Url::parse(url)?;
    let mut segments = parsed.path_segments().ok_or("path")?;
    if segments.next() != Some("_run") {
        return Err("not a run URL".into());
    }
    Ok(segments.next().ok_or("token")?.to_owned())
}

fn code(reply: &Value) -> &str {
    reply["code"].as_str().unwrap_or_default()
}

async fn grant(path: &Path, session: &str, cap: &str) -> TestResult<(String, String)> {
    let reply = call(
        path,
        session,
        json!({"op": "request_approval", "cap_id": cap, "verb": "http", "purpose": "test"}),
    )
    .await?;
    if code(&reply) != "ok" {
        return Err(format!("grant failed: {reply}").into());
    }
    let lease = &reply["payload"]["lease"];
    Ok((
        lease["lease_id"].as_str().ok_or("lease id")?.to_owned(),
        reply["payload"]["lease_token"]
            .as_str()
            .ok_or("token")?
            .to_owned(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_listener_serves_in_scope_runs_over_tcp_and_unix_proxies() -> TestResult {
    let fx = fixture().await?;
    let vm1 = fx.vm1_agent()?;
    let vm1_proxy = fx.vm1_proxy()?;

    let status = call(&vm1, "s1", json!({"op": "status"})).await?;
    assert_eq!(code(&status), "ok", "{status}");
    assert_eq!(
        status["payload"]["reverse_proxy_addr"],
        vm1_proxy.to_string()
    );
    assert!(status["payload"]["forward_proxy_addr"].is_null());
    assert!(status["payload"]["ca_cert_pem"].is_null());
    assert!(
        status["payload"]["ssh_agent_socket"]
            .as_str()
            .is_some_and(|s| s.ends_with("vm1/ssh.sock"))
    );

    let catalog = call(&vm1, "s1", json!({"op": "catalog"})).await?;
    let mut ids: Vec<&str> = catalog["payload"]["entries"]
        .as_array()
        .ok_or("entries")?
        .iter()
        .filter_map(|e| e["id"].as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "api.scoped",
            "api.signed",
            "ssh.scoped",
            "ssh.signed",
            "tool.exec"
        ]
    );

    let mut run_wire = Wire::connect(&vm1).await?;
    let opened = run_wire
        .call("s1", json!({"op": "run_open", "cap_ids": ["api.scoped"]}))
        .await?;
    assert_eq!(code(&opened), "ok", "{opened}");
    let api_url = opened["payload"]["env"]["API_URL"]
        .as_str()
        .ok_or("API_URL")?
        .to_owned();
    assert!(api_url.starts_with(&format!("http://{vm1_proxy}/_run/")));
    assert!(opened["payload"]["proxy_url"].is_null());
    assert!(opened["payload"]["ca_cert_pem"].is_null());
    let (status_code, body) = get_url(&format!("{api_url}/echo")).await?;
    assert_eq!(status_code, 200, "{body}");
    assert_eq!(body, "auth=api");

    let begin = run_wire
        .call(
            "s1",
            json!({"op": "run_begin", "run_id": opened["payload"]["run_id"]}),
        )
        .await?;
    assert_eq!(code(&begin), "ok", "{begin}");
    assert_eq!(begin["payload"]["tainted_pid"], 0);
    assert!(
        !fx.daemon
            .state()
            .taint_table
            .has_active_for_uid(current_uid())
    );
    assert_eq!(
        code(&call(&vm1, "s1", json!({"op": "catalog"})).await?),
        "forbidden"
    );
    assert_eq!(
        code(&call(&vm1, "other", json!({"op": "catalog"})).await?),
        "ok"
    );
    assert_eq!(
        code(&call(&fx.primary_agent(), "s1", json!({"op": "catalog"})).await?),
        "ok"
    );

    let exec = call(
        &vm1,
        "s2",
        json!({"op": "run_open", "cap_ids": ["tool.exec"]}),
    )
    .await?;
    assert_eq!(code(&exec), "ok", "{exec}");
    assert_eq!(
        exec["payload"]["exec_env"]["env"]["TOOL_TOKEN"],
        EXEC_SECRET
    );

    let leases = call(&vm1, "other", json!({"op": "lease_status"})).await?;
    let leases = leases["payload"]["leases"].as_array().ok_or("leases")?;
    assert!(!leases.is_empty());
    assert!(
        leases
            .iter()
            .all(|l| matches!(l["thread_id"].as_str(), Some("s1" | "s2")))
    );
    let primary_leases = call(&fx.primary_agent(), "p", json!({"op": "lease_status"})).await?;
    assert_eq!(primary_leases["payload"]["leases"], json!([]));
    let listed = admin(fx.daemon.admin_socket_path(), AdminRequest::ListLeases).await?;
    let listed = serde_json::to_string(&listed.details)?;
    assert!(listed.contains("scope:vm-1:s1"), "{listed}");
    let audit = std::fs::read_to_string(fx.root.join("audit.jsonl"))?;
    assert!(audit.contains("\"scope:vm-1:s1\""));

    let vm2 = fx.vm2_agent()?;
    let vm2_status = call(&vm2, "u", json!({"op": "status"})).await?;
    assert_eq!(
        vm2_status["payload"]["reverse_proxy_addr"],
        "127.0.0.1:18080"
    );
    let mut vm2_run = Wire::connect(&vm2).await?;
    let opened = vm2_run
        .call("u", json!({"op": "run_open", "cap_ids": ["api.scoped"]}))
        .await?;
    assert_eq!(code(&opened), "ok", "{opened}");
    let url = url::Url::parse(opened["payload"]["env"]["API_URL"].as_str().ok_or("url")?)?;
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert_eq!(url.port(), Some(18080));
    let socket = fx
        .daemon
        .scoped_reverse_proxy_socket_path("vm-2")
        .ok_or("vm-2 proxy socket")?;
    let mut stream = UnixStream::connect(socket).await?;
    stream
        .write_all(
            format!(
                "GET {}/echo HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nConnection: close\r\n\r\n",
                url.path()
            )
            .as_bytes(),
        )
        .await?;
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.read_to_string(&mut response),
    )
    .await??;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("auth=api"), "{response}");
    let (status_code, _) = get_url(&format!(
        "http://{}{}/echo",
        fx.primary_proxy()?,
        url.path()
    ))
    .await?;
    assert_eq!(status_code, 403);

    drop(vm2_run);
    drop(run_wire);
    fx.daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_listener_rejects_out_of_scope_and_personal_operations() -> TestResult {
    let fx = fixture().await?;
    let vm1 = fx.vm1_agent()?;
    let adhoc = json!([{
        "alias": "x",
        "upstream_url": format!("http://127.0.0.1:{}", fx.upstream.port()),
        "auth_scheme": "bearer",
        "secret_ref": "cap:api.scoped",
    }]);
    let denied = [
        json!({"op": "run_open", "cap_ids": ["api.private"]}),
        json!({"op": "run_open", "cap_ids": []}),
        json!({"op": "run_open", "cap_ids": [], "item_id": "api-item"}),
        json!({"op": "run_open", "cap_ids": [], "capture_id": "c"}),
        json!({"op": "run_open", "cap_ids": ["api.scoped"], "env_refs": [{"env_var": "X", "secret_ref": "latch://api-item/password"}]}),
        json!({"op": "run_open", "cap_ids": ["api.scoped"], "adhoc_routes": adhoc}),
        json!({"op": "run_open", "cap_ids": ["api.scoped"], "vault_id": "local"}),
        json!({"op": "run_open", "cap_ids": ["api.scoped"], "field": "password"}),
        json!({"op": "run_open", "cap_ids": ["api.scoped"], "mode": "forward_proxy"}),
        json!({"op": "run_open", "cap_ids": ["ssh.scoped"]}),
        json!({"op": "request_approval", "cap_id": "api.private", "verb": "http", "purpose": "x"}),
        json!({"op": "request_approval", "cap_id": "api.scoped", "verb": "exec", "purpose": "x"}),
        json!({"op": "browser_fill", "origin": "https://scoped.example", "purpose": "x"}),
        json!({"op": "list_origin_logins", "origin": "https://scoped.example"}),
        json!({"op": "reauth", "cap_id": "api.scoped"}),
        json!({"op": "list_vault_items"}),
        json!({"op": "inject_prepare", "refs": ["latch://api-item/password"], "output_path": "-"}),
        json!({"op": "credential_helper", "protocol": "https", "host": "scoped.example"}),
        json!({"op": "capture_list"}),
        json!({"op": "capture_drop", "capture_id": "c"}),
        json!({"op": "capture_save", "capture_id": "c", "name": "n"}),
        json!({"op": "capture_save_with_meta", "capture_id": "c", "name": "n", "meta": [{"name": "client_id", "value": "k1"}]}),
        json!({"op": "generate_login", "origin": "https://scoped.example", "name": "n"}),
        json!({"op": "generate_secret"}),
        json!({"op": "generate_alias"}),
        json!({"op": "list_generate_providers"}),
    ];
    for request in denied {
        let reply = call(&vm1, "s", request.clone()).await?;
        assert_eq!(code(&reply), "forbidden", "{request} -> {reply}");
        assert!(!reply.to_string().contains(API_SECRET));
        assert!(!reply.to_string().contains(PRIVATE_SECRET));
    }
    assert!(fx.daemon.state().active_leases().is_empty());

    let long = "x".repeat(300);
    assert_eq!(
        code(&call(&vm1, &long, json!({"op": "status"})).await?),
        "forbidden"
    );
    assert_eq!(
        code(
            &call(
                &fx.primary_agent(),
                "scope:vm-1:s",
                json!({"op": "catalog"})
            )
            .await?
        ),
        "forbidden"
    );
    let browser = fx
        .daemon
        .browser_socket_path()
        .ok_or("browser socket")?
        .clone();
    let mut stream = BufReader::new(UnixStream::connect(&browser).await?);
    let request = BrowserRequest::ListForOrigin(ListForOriginRequest {
        v: 1,
        id: "b".to_owned(),
        origin: "https://scoped.example".to_owned(),
        frame_origin: "https://scoped.example".to_owned(),
        session_id: "scope:vm-1:s".to_owned(),
        fields: Vec::new(),
        rp_id: None,
    });
    stream
        .get_mut()
        .write_all(encode_ndjson_line(&request)?.as_bytes())
        .await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_line(&mut line)).await??;
    let reply: FillFailureResponse = decode_ndjson_line(&line)?;
    assert_eq!(reply.code, FillFailureCode::Forbidden);

    let (_, token) = grant(&vm1, "s", "api.scoped").await?;
    let (status_code, body) = get_with_lease(fx.vm1_proxy()?, "/priv/echo", &token).await?;
    assert_eq!(status_code, 403, "{body}");
    assert!(!body.contains(PRIVATE_SECRET));
    let (status_code, body) = get_with_lease(fx.vm1_proxy()?, "/api/echo", &token).await?;
    assert_eq!(status_code, 200, "{body}");
    assert_eq!(body, "auth=api");

    fx.daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_scope_leases_runs_and_approvals_are_isolated() -> TestResult {
    let fx = fixture().await?;
    let vm1 = fx.vm1_agent()?;
    let primary = fx.primary_agent();
    let vm1_proxy = fx.vm1_proxy()?;
    let primary_proxy = fx.primary_proxy()?;
    let forward = fx.daemon.forward_proxy_addr().ok_or("forward proxy")?;

    let (p_lease, p_token) = grant(&primary, "p", "api.scoped").await?;
    let (s_lease, s_token) = grant(&vm1, "p", "api.scoped").await?;
    assert_eq!(fx.lease_uses(&p_lease), Some(5));
    assert_eq!(fx.lease_uses(&s_lease), Some(5));

    let (status_code, _) = get_with_lease(vm1_proxy, "/api/echo", &p_token).await?;
    assert_eq!(status_code, 403);
    assert_eq!(fx.lease_uses(&p_lease), Some(5));
    let (status_code, _) = get_with_lease(primary_proxy, "/api/echo", &s_token).await?;
    assert_eq!(status_code, 403);
    assert_eq!(fx.lease_uses(&s_lease), Some(5));
    let forward_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{forward}"))?)
        .build()?;
    let resp = forward_client
        .get(format!("http://127.0.0.1:{}/echo", fx.upstream.port()))
        .header("x-latch-lease", &s_token)
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 403);
    assert_eq!(fx.lease_uses(&s_lease), Some(5));
    let resp = forward_client
        .get(format!("http://127.0.0.1:{}/echo", fx.upstream.port()))
        .header("x-latch-lease", &p_token)
        .send()
        .await?;
    let status_code = resp.status().as_u16();
    let body = resp.text().await?;
    assert_eq!(status_code, 200, "{body}");
    assert_eq!(body, "auth=api");
    assert_eq!(fx.lease_uses(&p_lease), Some(4));

    let mut scoped_run = Wire::connect(&vm1).await?;
    let scoped_open = scoped_run
        .call("r", json!({"op": "run_open", "cap_ids": ["api.scoped"]}))
        .await?;
    assert_eq!(code(&scoped_open), "ok", "{scoped_open}");
    let scoped_url = scoped_open["payload"]["env"]["API_URL"]
        .as_str()
        .ok_or("url")?
        .to_owned();
    let scoped_token = run_token(&scoped_url)?;
    let scoped_run_lease = scoped_open["payload"]["lease_ids"][0]
        .as_str()
        .ok_or("lease")?
        .to_owned();
    let before = fx.lease_uses(&scoped_run_lease);
    let (status_code, _) = get_url(&format!(
        "http://{primary_proxy}/_run/{scoped_token}/api/echo"
    ))
    .await?;
    assert_eq!(status_code, 403);
    let proxied = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::http(format!("http://{forward}"))?.basic_auth("latch", &scoped_token),
        )
        .build()?;
    let resp = proxied
        .get(format!("http://127.0.0.1:{}/echo", fx.upstream.port()))
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 403);
    assert_eq!(fx.lease_uses(&scoped_run_lease), before);

    let mut primary_run = Wire::connect(&primary).await?;
    let primary_open = primary_run
        .call(
            "pr",
            json!({"op": "run_open", "cap_ids": ["api.scoped"], "mode": "base_url"}),
        )
        .await?;
    assert_eq!(code(&primary_open), "ok", "{primary_open}");
    let primary_token = run_token(
        primary_open["payload"]["env"]["API_URL"]
            .as_str()
            .ok_or("url")?,
    )?;
    let primary_run_lease = primary_open["payload"]["lease_ids"][0]
        .as_str()
        .ok_or("lease")?
        .to_owned();
    let before = fx.lease_uses(&primary_run_lease);
    let (status_code, _) =
        get_url(&format!("http://{vm1_proxy}/_run/{primary_token}/api/echo")).await?;
    assert_eq!(status_code, 403);
    assert_eq!(fx.lease_uses(&primary_run_lease), before);

    let reuse = call(
        &vm1,
        "p",
        json!({"op": "run_open", "cap_ids": ["api.scoped"], "lease_token": p_token}),
    )
    .await?;
    assert_ne!(code(&reuse), "ok", "{reuse}");
    assert_eq!(fx.lease_uses(&p_lease), Some(4));

    let scoped_view = call(&vm1, "p", json!({"op": "lease_status"})).await?;
    let scoped_view = scoped_view["payload"]["leases"]
        .as_array()
        .ok_or("leases")?
        .clone();
    assert!(
        scoped_view
            .iter()
            .all(|l| l["lease_id"] != p_lease.as_str())
    );
    assert!(
        scoped_view
            .iter()
            .any(|l| l["lease_id"] == s_lease.as_str())
    );
    let filtered = call(
        &vm1,
        "p",
        json!({"op": "lease_status", "lease_id": p_lease}),
    )
    .await?;
    assert_eq!(filtered["payload"]["leases"], json!([]));

    let revoked = call(&vm1, "p", json!({"op": "session_revoke"})).await?;
    assert_eq!(code(&revoked), "ok");
    assert!(fx.lease_uses(&p_lease).is_some());
    assert!(fx.lease_uses(&s_lease).is_none());

    let primary_pending = call(
        &primary,
        "p",
        json!({"op": "request_approval", "cap_id": "api.signed", "verb": "http", "purpose": "x"}),
    )
    .await?;
    assert_eq!(
        code(&primary_pending),
        "needs_approval",
        "{primary_pending}"
    );
    let primary_request = primary_pending["request_id"]
        .as_str()
        .ok_or("request id")?
        .to_owned();
    let waited = call(
        &vm1,
        "p",
        json!({"op": "wait_approval", "request_id": primary_request, "timeout_secs": 1}),
    )
    .await?;
    assert_eq!(code(&waited), "denied", "{waited}");
    assert!(
        fx.daemon
            .state()
            .pending_payload_bytes(&primary_request)
            .is_some()
    );

    let scoped_pending = call(
        &vm1,
        "q",
        json!({"op": "request_approval", "cap_id": "api.signed", "verb": "http", "purpose": "x"}),
    )
    .await?;
    assert_eq!(code(&scoped_pending), "needs_approval", "{scoped_pending}");
    let scoped_request = scoped_pending["request_id"]
        .as_str()
        .ok_or("request id")?
        .to_owned();
    let waited = call(
        &primary,
        "q",
        json!({"op": "wait_approval", "request_id": scoped_request, "timeout_secs": 1}),
    )
    .await?;
    assert_eq!(code(&waited), "denied", "{waited}");
    assert!(
        fx.daemon
            .state()
            .deny_pending_approval(&scoped_request, "no")
    );
    let again = call(
        &vm1,
        "q",
        json!({"op": "request_approval", "cap_id": "api.signed", "verb": "http", "purpose": "x"}),
    )
    .await?;
    assert!(
        again["message"]
            .as_str()
            .is_some_and(|m| m.contains("cooldown")),
        "{again}"
    );
    let primary_again = call(
        &primary,
        "q2",
        json!({"op": "request_approval", "cap_id": "api.signed", "verb": "http", "purpose": "x"}),
    )
    .await?;
    assert_eq!(code(&primary_again), "needs_approval", "{primary_again}");

    drop(scoped_run);
    drop(primary_run);
    fx.daemon.shutdown().await;
    Ok(())
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) -> TestResult {
    out.extend_from_slice(&u32::try_from(bytes.len())?.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

async fn ssh_roundtrip(stream: &mut UnixStream, payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut packet = Vec::new();
    ssh_string(&mut packet, payload)?;
    stream.write_all(&packet).await?;
    let mut len = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len)).await??;
    let mut reply = vec![0u8; usize::try_from(u32::from_be_bytes(len))?];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn ssh_identities(path: &Path) -> TestResult<Vec<u8>> {
    let mut stream = UnixStream::connect(path).await?;
    ssh_roundtrip(&mut stream, &[SSH_REQUEST_IDENTITIES]).await
}

async fn ssh_sign(path: &Path, key: &SshPrivateKey) -> TestResult<u8> {
    let mut stream = UnixStream::connect(path).await?;
    let mut request = vec![SSH_SIGN_REQUEST];
    ssh_string(&mut request, &key.public_key().to_ssh_wire_blob())?;
    ssh_string(&mut request, b"SSHSIG-scoped-test-payload")?;
    request.extend_from_slice(&0u32.to_be_bytes());
    let reply = ssh_roundtrip(&mut stream, &request).await?;
    Ok(reply.first().copied().unwrap_or(SSH_FAILURE))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn mint(fx: &Fixture, cap: &str, thread: &str) -> TestResult<String> {
    let mut table = fx
        .daemon
        .state()
        .cap_table
        .lock()
        .map_err(|_| "cap table")?;
    let grant = table.mint_lease(LeaseRequest {
        cap_id: CapId::new(cap)?,
        verb: CapVerb::Ssh,
        caller_uid: current_uid(),
        thread_id: thread.to_owned(),
        session_id: thread.to_owned(),
        target_scope: None,
        methods: Vec::new(),
        fill_binding: None,
        capture_binding: None,
        generate_binding: None,
        vault_exec_binding: None,
        http_route_binding: None,
        passkey_binding: None,
        reveal_binding: None,
        ttl_secs: 60,
        max_uses: Some(3),
        approved_by_key_id: Some("test".to_owned()),
    })?;
    Ok(grant.lease_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_ssh_agent_lists_and_signs_only_in_scope_keys() -> TestResult {
    let fx = fixture().await?;
    let scoped = fx
        .daemon
        .scoped_ssh_agent_socket_path("vm-1")
        .ok_or("scoped ssh")?
        .clone();
    let primary = fx
        .daemon
        .ssh_agent_socket_path()
        .ok_or("primary ssh")?
        .clone();
    let in_blob = fx.ssh_in.public_key().to_ssh_wire_blob();
    let out_blob = fx.ssh_out.public_key().to_ssh_wire_blob();
    let signed_blob = fx.ssh_signed.public_key().to_ssh_wire_blob();

    let listed = ssh_identities(&scoped).await?;
    assert_eq!(listed.first(), Some(&SSH_IDENTITIES_ANSWER));
    assert_eq!(listed.get(1..5), Some(2u32.to_be_bytes().as_slice()));
    assert!(contains(&listed, &in_blob));
    assert!(contains(&listed, &signed_blob));
    assert!(!contains(&listed, &out_blob));
    let all = ssh_identities(&primary).await?;
    assert!(contains(&all, &out_blob) && contains(&all, &in_blob));

    assert_eq!(ssh_sign(&scoped, &fx.ssh_in).await?, SSH_SIGN_RESPONSE);
    assert_eq!(ssh_sign(&scoped, &fx.ssh_out).await?, SSH_FAILURE);
    assert_eq!(ssh_sign(&primary, &fx.ssh_out).await?, SSH_SIGN_RESPONSE);

    let primary_lease = mint(&fx, "ssh.signed", "p")?;
    assert_eq!(ssh_sign(&scoped, &fx.ssh_signed).await?, SSH_FAILURE);
    assert_eq!(fx.lease_uses(&primary_lease), Some(3));
    let scoped_lease = mint(&fx, "ssh.signed", "scope:vm-1:s")?;
    assert_eq!(ssh_sign(&scoped, &fx.ssh_signed).await?, SSH_SIGN_RESPONSE);
    assert_eq!(fx.lease_uses(&scoped_lease), Some(2));
    assert_eq!(fx.lease_uses(&primary_lease), Some(3));
    assert_eq!(ssh_sign(&primary, &fx.ssh_signed).await?, SSH_SIGN_RESPONSE);
    assert_eq!(fx.lease_uses(&primary_lease), Some(2));
    assert_eq!(fx.lease_uses(&scoped_lease), Some(2));
    let audit = std::fs::read_to_string(fx.root.join("audit.jsonl"))?;
    assert!(audit.contains("\"scope:vm-1:ssh-agent\""));

    fx.daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_updates_scoped_allowlists_and_revokes_removed_caps() -> TestResult {
    let fx = fixture().await?;
    let vm1 = fx.vm1_agent()?;
    let admin_sock = fx.daemon.admin_socket_path().clone();
    let layout = fx.layout();

    let (lease, token) = grant(&vm1, "s", "api.scoped").await?;
    let (primary_lease, _) = grant(&fx.primary_agent(), "s", "api.scoped").await?;
    let mut run = Wire::connect(&vm1).await?;
    let opened = run
        .call("s", json!({"op": "run_open", "cap_ids": ["api.scoped"]}))
        .await?;
    assert_eq!(code(&opened), "ok", "{opened}");
    let url = opened["payload"]["env"]["API_URL"]
        .as_str()
        .ok_or("url")?
        .to_owned();
    assert_eq!(get_url(&format!("{url}/echo")).await?.0, 200);
    let pending = call(
        &vm1,
        "s",
        json!({"op": "request_approval", "cap_id": "api.signed", "verb": "http", "purpose": "x"}),
    )
    .await?;
    let pending_id = pending["request_id"].as_str().ok_or("pending")?.to_owned();

    std::fs::write(
        &fx.config_path,
        render(&layout, &["tool.exec", "ssh.scoped"], "agent.sock"),
    )?;
    let reloaded = admin(&admin_sock, AdminRequest::PolicyReload).await?;
    assert!(reloaded.ok, "{:?}", reloaded.message);
    assert!(fx.lease_uses(&lease).is_none());
    assert!(fx.lease_uses(&primary_lease).is_some());
    assert_eq!(get_url(&format!("{url}/echo")).await?.0, 403);
    assert_eq!(
        get_with_lease(fx.vm1_proxy()?, "/api/echo", &token)
            .await?
            .0,
        403
    );
    assert!(
        fx.daemon
            .state()
            .pending_payload_bytes(&pending_id)
            .is_none()
    );
    let catalog = call(&vm1, "s", json!({"op": "catalog"})).await?;
    let ids: Vec<&str> = catalog["payload"]["entries"]
        .as_array()
        .ok_or("entries")?
        .iter()
        .filter_map(|e| e["id"].as_str())
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(!ids.contains(&"api.scoped"));
    let denied = call(
        &vm1,
        "s2",
        json!({"op": "run_open", "cap_ids": ["api.scoped"]}),
    )
    .await?;
    assert_eq!(code(&denied), "forbidden");
    let listed = ssh_identities(
        fx.daemon
            .scoped_ssh_agent_socket_path("vm-1")
            .ok_or("ssh")?,
    )
    .await?;
    assert_eq!(listed.get(1..5), Some(1u32.to_be_bytes().as_slice()));

    std::fs::write(
        &fx.config_path,
        render(&layout, &["api.scoped"], "moved.sock"),
    )?;
    let rebind = admin(&admin_sock, AdminRequest::PolicyReload).await?;
    assert!(!rebind.ok);
    std::fs::write(
        &fx.config_path,
        render(&layout, &["api.private"], "agent.sock").replace("allow_exec = true\n", ""),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    std::fs::write(
        &fx.config_path,
        render(&layout, &["tool.exec"], "agent.sock").replace("allow_exec = true\n", ""),
    )?;
    let invalid = admin(&admin_sock, AdminRequest::PolicyReload).await?;
    assert!(!invalid.ok);
    assert!(
        invalid
            .message
            .as_deref()
            .is_some_and(|m| m.contains("allow_exec = true")),
        "{:?}",
        invalid.message
    );
    let catalog = call(&vm1, "s", json!({"op": "catalog"})).await?;
    assert_eq!(
        catalog["payload"]["entries"].as_array().map(Vec::len),
        Some(1)
    );

    let (evict_lease, evict_token) = grant(&vm1, "s", "api.private").await?;
    assert_eq!(
        get_with_lease(fx.vm1_proxy()?, "/priv/echo", &evict_token)
            .await?
            .0,
        200
    );
    let mut persistent = Wire::connect(&vm1).await?;
    assert_eq!(
        code(&persistent.call("s", json!({"op": "status"})).await?),
        "ok"
    );
    let disallow_uid = render(&layout, &["api.private"], "agent.sock")
        .replace("allow_exec = true\n", "")
        .replace(
            "name = \"vm-1\"\n",
            "name = \"vm-1\"\nallowed_uids = [4294967294]\n",
        );
    std::fs::write(&fx.config_path, disallow_uid)?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    let evicted = persistent.call("s", json!({"op": "status"})).await?;
    assert_eq!(code(&evicted), "forbidden", "{evicted}");
    assert!(fx.lease_uses(&evict_lease).is_none());
    assert_eq!(
        get_with_lease(fx.vm1_proxy()?, "/priv/echo", &evict_token)
            .await?
            .0,
        403
    );

    drop(persistent);
    drop(run);
    fx.daemon.shutdown().await;
    Ok(())
}

async fn spawn_https_upstream(
    expected_secret: &'static str,
    label: &'static str,
) -> TestResult<(SocketAddr, Vec<u8>)> {
    let mut ca_params = rcgen::CertificateParams::new(Vec::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_pem = ca_cert.pem().into_bytes();

    let mut leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])?;
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;

    #[expect(
        deprecated,
        reason = "ring provider matches workspace rustls config in integration test"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| async move {
                        let expected = format!("Bearer {expected_secret}");
                        let ok = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v == expected);
                        let body = if ok {
                            format!("https={label}")
                        } else {
                            "https=unauthorized".to_owned()
                        };
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from(body),
                        )))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Ok((addr, ca_pem))
}

async fn spawn_tcp_to_unix_bridge(
    listener: TcpListener,
    socket: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let socket = socket.clone();
            tokio::spawn(async move {
                let Ok(mut unix) = UnixStream::connect(&socket).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
            });
        }
    })
}

async fn connect_raw(
    proxy: SocketAddr,
    target: SocketAddr,
    proxy_auth: Option<&str>,
) -> TestResult<(u16, TcpStream)> {
    let mut tcp = TcpStream::connect(proxy).await?;
    let auth_hdr = proxy_auth
        .map(|h| format!("Proxy-Authorization: {h}\r\n"))
        .unwrap_or_default();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth_hdr}\r\n");
    tcp.write_all(req.as_bytes()).await?;
    tcp.flush().await?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut byte)).await??;
        if n == 0 {
            return Err("EOF reading CONNECT response".into());
        }
        buf.push(byte[0]);
    }
    let header = String::from_utf8_lossy(&buf);
    let status = header
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, tcp))
}

async fn open_mitm_client(
    proxy: SocketAddr,
    target: SocketAddr,
    ca_pem: &str,
    proxy_auth: Option<&str>,
) -> TestResult<Result<client_http1::SendRequest<Full<Bytes>>, u16>> {
    let (status, tcp) = connect_raw(proxy, target, proxy_auth).await?;
    if status != 200 {
        return Ok(Err(status));
    }
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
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
    let server_name = ServerName::from(target.ip());
    let tls = connector.connect(server_name, tcp).await?;
    let (sender, conn) = client_http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(Ok(sender))
}

async fn mitm_send(
    sender: &mut client_http1::SendRequest<Full<Bytes>>,
    target: SocketAddr,
    path: &str,
) -> TestResult<hyper::Response<hyper::body::Incoming>> {
    let req = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", target.to_string())
        .header("Authorization", "Bearer latch-proxy-placeholder")
        .body(Full::new(Bytes::new()))?;
    Ok(tokio::time::timeout(Duration::from_secs(5), sender.send_request(req)).await??)
}

async fn mitm_get(
    sender: &mut client_http1::SendRequest<Full<Bytes>>,
    target: SocketAddr,
    path: &str,
) -> TestResult<(u16, String)> {
    let resp = mitm_send(sender, target, path).await?;
    let status = resp.status().as_u16();
    let body = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
        .await??
        .to_bytes();
    Ok((status, String::from_utf8(body.to_vec())?))
}

async fn assert_mitm_revoked(
    sender: &mut client_http1::SendRequest<Full<Bytes>>,
    target: SocketAddr,
    path: &str,
    change: &str,
) {
    match mitm_send(sender, target, path).await {
        Ok(resp) => assert_eq!(
            resp.status().as_u16(),
            403,
            "active MITM connection survived {change}"
        ),
        Err(e) => assert!(
            !e.is::<tokio::time::error::Elapsed>(),
            "active MITM connection hung after {change}"
        ),
    }
}

fn basic_run_auth(run_token: &str) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("latch:{run_token}"))
    )
}

fn proxy_url_run_token(proxy_url: &str) -> TestResult<String> {
    let parsed = url::Url::parse(proxy_url)?;
    Ok(parsed
        .password()
        .ok_or("missing proxy password")?
        .to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_forward_proxy_serves_mitm_and_enforces_scope_and_tunnel_isolation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    enroll_key(&root.join("keys"))?;
    let (gh_upstream, gh_ca) = spawn_https_upstream(API_SECRET, "github").await?;
    let (priv_upstream, priv_ca) = spawn_https_upstream(PRIVATE_SECRET, "private").await?;
    let (tunnel_upstream, tunnel_ca) = spawn_https_upstream("unused", "tunnel").await?;
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bridge_addr = bridge_listener.local_addr()?;
    let uid = current_uid();

    let raw = format!(
        r#"
config_version = 2

[vault]
backend = "local"

[daemon]
agent_socket = "{p}/agent.sock"
admin_socket = "{p}/admin.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{r}/vault.sqlite"
audit_log_path = "{r}/audit.jsonl"
audit_head_path = "{r}/audit.head"
keys_dirs = ["{r}/keys"]
allow_non_root_keys_dir = true
allow_debugger_attach = true
allow_loopback_proxy_targets = true
strict_forward_proxy = false
allowlisted_tunnel_hosts = ["127.0.0.1"]
agent_socket_mode = 384

[[capabilities]]
id = "github.read"
verb = "http"
approval_tier = "auto"
scheme = "https"
host = "127.0.0.1"
port = {gh_port}
auth_scheme = "bearer"
vault_item_id = "gh-item"
default_max_uses = 5
forward_mitm = true

[[capabilities]]
id = "api.private"
verb = "http"
approval_tier = "auto"
scheme = "https"
host = "127.0.0.1"
port = {priv_port}
auth_scheme = "bearer"
vault_item_id = "priv-item"
default_max_uses = 5
forward_mitm = true

[[scoped_listeners]]
name = "vm-tcp"
agent_socket = "{r}/vm-tcp/agent.sock"
capabilities = ["github.read"]
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"

[[scoped_listeners]]
name = "vm-unix"
agent_socket = "{r}/vm-unix/agent.sock"
capabilities = ["github.read"]
allowed_uids = [{uid}]
forward_proxy_socket = "{r}/vm-unix/forward.sock"
advertised_forward_proxy_addr = "{bridge_addr}"

[[scoped_listeners]]
name = "vm-rev-only"
agent_socket = "{r}/vm-rev-only/agent.sock"
capabilities = ["github.read"]
reverse_proxy_addr = "127.0.0.1:0"

[[scoped_listeners]]
name = "vm-wrong-uid"
agent_socket = "{r}/vm-wrong-uid/agent.sock"
capabilities = ["github.read"]
allowed_uids = [4294967294]
forward_proxy_socket = "{r}/vm-wrong-uid/forward.sock"
advertised_forward_proxy_addr = "127.0.0.1:18199"
"#,
        p = root.join("primary").display(),
        r = root.display(),
        gh_port = gh_upstream.port(),
        priv_port = priv_upstream.port(),
    );
    let cfg = DaemonConfig::load_from_str(&raw)?;
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        vec![gh_ca, priv_ca, tunnel_ca],
    )
    .await?;
    daemon
        .state()
        .store_vault_item(&login_item("gh-item", API_SECRET))?;
    daemon
        .state()
        .store_vault_item(&login_item("priv-item", PRIVATE_SECRET))?;

    let vm_unix_fwd_sock = daemon
        .scoped_forward_proxy_socket_path("vm-unix")
        .ok_or("vm-unix forward socket")?
        .clone();
    let bridge = spawn_tcp_to_unix_bridge(bridge_listener, vm_unix_fwd_sock).await;

    let primary_agent = daemon.agent_socket_path().clone();
    let primary_fwd = daemon.forward_proxy_addr().ok_or("primary forward")?;
    let vm_tcp_agent = daemon
        .scoped_agent_socket_path("vm-tcp")
        .ok_or("vm-tcp agent")?
        .clone();
    let vm_tcp_fwd = daemon
        .scoped_forward_proxy_addr("vm-tcp")
        .ok_or("vm-tcp forward")?;
    let vm_unix_agent = daemon
        .scoped_agent_socket_path("vm-unix")
        .ok_or("vm-unix agent")?
        .clone();
    let vm_rev_agent = daemon
        .scoped_agent_socket_path("vm-rev-only")
        .ok_or("vm-rev-only agent")?
        .clone();
    let ca_pem = daemon.ca_cert_pem().to_owned();

    let st_tcp = call(&vm_tcp_agent, "s1", json!({"op": "status"})).await?;
    assert_eq!(
        st_tcp["payload"]["forward_proxy_addr"],
        vm_tcp_fwd.to_string()
    );
    assert_eq!(st_tcp["payload"]["ca_cert_pem"], ca_pem);

    let st_unix = call(&vm_unix_agent, "s1", json!({"op": "status"})).await?;
    assert!(st_unix["payload"]["reverse_proxy_addr"].is_null());
    assert_eq!(
        st_unix["payload"]["forward_proxy_addr"],
        bridge_addr.to_string()
    );
    assert_eq!(st_unix["payload"]["ca_cert_pem"], ca_pem);

    let st_rev = call(&vm_rev_agent, "s1", json!({"op": "status"})).await?;
    assert!(st_rev["payload"]["forward_proxy_addr"].is_null());
    assert!(st_rev["payload"]["ca_cert_pem"].is_null());
    assert_eq!(
        code(
            &call(
                &vm_rev_agent,
                "s1",
                json!({"op": "run_open", "cap_ids": ["github.read"], "mode": "forward_proxy"}),
            )
            .await?
        ),
        "forbidden"
    );
    assert_eq!(
        code(
            &call(
                &vm_rev_agent,
                "s1",
                json!({"op": "run_open", "cap_ids": ["github.read"]}),
            )
            .await?
        ),
        "forbidden"
    );
    assert_eq!(
        code(
            &call(
                &vm_unix_agent,
                "s1",
                json!({"op": "run_open", "cap_ids": ["github.read"], "mode": "base_url"}),
            )
            .await?
        ),
        "forbidden"
    );
    assert_eq!(
        code(
            &call(
                &vm_unix_agent,
                "s1",
                json!({"op": "run_open", "cap_ids": ["api.private"], "mode": "forward_proxy"}),
            )
            .await?
        ),
        "forbidden"
    );

    let mut unix_wire = Wire::connect(&vm_unix_agent).await?;
    let unix_open = unix_wire
        .call(
            "run-unix",
            json!({"op": "run_open", "cap_ids": ["github.read"], "mode": "forward_proxy"}),
        )
        .await?;
    assert_eq!(code(&unix_open), "ok", "{unix_open}");
    let unix_proxy_url = unix_open["payload"]["proxy_url"]
        .as_str()
        .ok_or("proxy_url")?;
    assert!(
        unix_proxy_url.ends_with(&format!("@{bridge_addr}")),
        "{unix_proxy_url}"
    );
    assert_eq!(unix_open["payload"]["ca_cert_pem"], ca_pem);
    let unix_run_tok = proxy_url_run_token(unix_proxy_url)?;
    let unix_run_auth = basic_run_auth(&unix_run_tok);
    let unix_run_lease = unix_open["payload"]["lease_ids"][0]
        .as_str()
        .ok_or("unix run lease")?
        .to_owned();

    let mut mitm = open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&unix_run_auth))
        .await?
        .map_err(|s| format!("unexpected CONNECT status {s}"))?;
    let (status, body) = mitm_get(&mut mitm, gh_upstream, "/repos/org/repo").await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, "https=github");

    for denied_target in [priv_upstream, tunnel_upstream] {
        for proxy_addr in [vm_tcp_fwd, bridge_addr] {
            let (st, _) = connect_raw(proxy_addr, denied_target, None).await?;
            assert_eq!(st, 403, "{proxy_addr} -> {denied_target}");
            let (st, _) = connect_raw(proxy_addr, denied_target, Some(&unix_run_auth)).await?;
            assert_eq!(st, 403, "{proxy_addr} -> {denied_target}");
        }
    }

    let lease_uses = |id: &str| {
        daemon
            .state()
            .active_leases()
            .into_iter()
            .find(|l| l.lease_id == id)
            .and_then(|l| l.remaining_uses)
    };
    let unix_uses_before = lease_uses(&unix_run_lease);
    for foreign_proxy in [primary_fwd, vm_tcp_fwd] {
        let (st, _) = connect_raw(foreign_proxy, gh_upstream, Some(&unix_run_auth)).await?;
        assert_eq!(st, 403);
    }
    assert_eq!(lease_uses(&unix_run_lease), unix_uses_before);

    let (p_lease, p_tok) = grant(&primary_agent, "p", "github.read").await?;
    let (t_lease, t_tok) = grant(&vm_tcp_agent, "t", "github.read").await?;
    let (u_lease, u_tok) = grant(&vm_unix_agent, "u", "github.read").await?;
    assert_eq!(lease_uses(&p_lease), Some(5));
    assert_eq!(lease_uses(&t_lease), Some(5));
    assert_eq!(lease_uses(&u_lease), Some(5));

    for (proxy_addr, foreign_tok) in [
        (vm_tcp_fwd, p_tok.as_str()),
        (bridge_addr, p_tok.as_str()),
        (primary_fwd, t_tok.as_str()),
        (bridge_addr, t_tok.as_str()),
        (vm_tcp_fwd, u_tok.as_str()),
    ] {
        let bearer = format!("Bearer {foreign_tok}");
        let mut c = open_mitm_client(proxy_addr, gh_upstream, &ca_pem, Some(&bearer))
            .await?
            .map_err(|s| format!("expected MITM handshake for in-scope host, got {s}"))?;
        let (st, _) = mitm_get(&mut c, gh_upstream, "/repos/a/b").await?;
        assert_eq!(st, 403);
    }
    assert_eq!(lease_uses(&p_lease), Some(5));
    assert_eq!(lease_uses(&t_lease), Some(5));
    assert_eq!(lease_uses(&u_lease), Some(5));

    let bearer_t = format!("Bearer {t_tok}");
    let mut tcp_client = open_mitm_client(vm_tcp_fwd, gh_upstream, &ca_pem, Some(&bearer_t))
        .await?
        .map_err(|s| format!("unexpected CONNECT status {s}"))?;
    let (st, body) = mitm_get(&mut tcp_client, gh_upstream, "/repos/a/b").await?;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body, "https=github");
    assert_eq!(lease_uses(&t_lease), Some(4));

    let wrong_uid_sock = daemon
        .scoped_forward_proxy_socket_path("vm-wrong-uid")
        .ok_or("vm-wrong-uid socket")?;
    let mut denied_stream = UnixStream::connect(wrong_uid_sock).await?;
    let _ = denied_stream
        .write_all(
            format!("CONNECT {gh_upstream} HTTP/1.1\r\nHost: {gh_upstream}\r\n\r\n").as_bytes(),
        )
        .await;
    let mut buf = [0u8; 64];
    let read_res =
        tokio::time::timeout(Duration::from_secs(3), denied_stream.read(&mut buf)).await?;
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected wrong-uid forward_proxy_socket connection to be dropped, got {read_res:?}"
    );

    drop(unix_wire);
    bridge.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_revokes_scoped_forward_proxy_leases_and_active_mitm_connections() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    enroll_key(&root.join("keys"))?;
    let (gh_upstream, gh_ca) = spawn_https_upstream(API_SECRET, "github").await?;
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bridge_addr = bridge_listener.local_addr()?;
    let uid = current_uid();

    let render_cfg =
        |caps: &[&str], tier: &str, forward_mitm: bool, allowed_uids: &str, fwd_sock: &str| {
            let cap_list = caps
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                r#"
config_version = 2

[vault]
backend = "local"

[daemon]
agent_socket = "{p}/agent.sock"
admin_socket = "{p}/admin.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{r}/vault.sqlite"
audit_log_path = "{r}/audit.jsonl"
audit_head_path = "{r}/audit.head"
keys_dirs = ["{r}/keys"]
allow_non_root_keys_dir = true
allow_debugger_attach = true
allow_loopback_proxy_targets = true
agent_socket_mode = 384

[[capabilities]]
id = "github.read"
verb = "http"
approval_tier = "{tier}"
scheme = "https"
host = "127.0.0.1"
port = {gh_port}
service_prefix = "gh"
base_url_env = "GH_API_URL"
auth_scheme = "bearer"
vault_item_id = "gh-item"
default_max_uses = 5
forward_mitm = {forward_mitm}

[[capabilities]]
id = "tool.exec"
verb = "exec"
approval_tier = "auto"
vault_item_id = "exec-item"
env_var = "TOOL_TOKEN"

[[scoped_listeners]]
name = "vm-fwd"
agent_socket = "{r}/vm-fwd/agent.sock"
capabilities = [{cap_list}]
allow_exec = true
allow_signed_approval = true
{allowed_uids}forward_proxy_socket = "{r}/vm-fwd/{fwd_sock}"
advertised_forward_proxy_addr = "{bridge_addr}"
"#,
                p = root.join("primary").display(),
                r = root.display(),
                gh_port = gh_upstream.port(),
            )
        };

    let config_path = root.join("latch.toml");
    let initial = render_cfg(
        &["github.read", "tool.exec"],
        "auto",
        true,
        &format!("allowed_uids = [{uid}]\n"),
        "forward.sock",
    );
    std::fs::write(&config_path, &initial)?;
    let cfg = DaemonConfig::load_from_str(&initial)?;
    let daemon = LatchDaemon::start(
        cfg,
        Some(config_path.clone()),
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        vec![gh_ca],
    )
    .await?;
    daemon
        .state()
        .store_vault_item(&login_item("gh-item", API_SECRET))?;
    daemon
        .state()
        .store_vault_item(&login_item("exec-item", EXEC_SECRET))?;

    let fwd_sock = daemon
        .scoped_forward_proxy_socket_path("vm-fwd")
        .ok_or("vm-fwd forward socket")?
        .clone();
    let bridge = spawn_tcp_to_unix_bridge(bridge_listener, fwd_sock).await;
    let vm_agent = daemon
        .scoped_agent_socket_path("vm-fwd")
        .ok_or("vm-fwd agent")?
        .clone();
    let primary_agent = daemon.agent_socket_path().clone();
    let primary_fwd = daemon.forward_proxy_addr().ok_or("primary forward")?;
    let admin_sock = daemon.admin_socket_path().clone();
    let ca_pem = daemon.ca_cert_pem().to_owned();

    let mut run_wire = Wire::connect(&vm_agent).await?;
    let opened = run_wire
        .call(
            "s-run",
            json!({"op": "run_open", "cap_ids": ["github.read"], "mode": "forward_proxy"}),
        )
        .await?;
    assert_eq!(code(&opened), "ok", "{opened}");
    let run_tok = proxy_url_run_token(opened["payload"]["proxy_url"].as_str().ok_or("url")?)?;
    let run_auth = basic_run_auth(&run_tok);
    let run_lease = opened["payload"]["lease_ids"][0]
        .as_str()
        .ok_or("run lease")?
        .to_owned();

    let (direct_lease, direct_tok) = grant(&vm_agent, "s-direct", "github.read").await?;
    let (primary_lease, primary_tok) = grant(&primary_agent, "s-primary", "github.read").await?;

    let mut active_run_mitm = open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&run_auth))
        .await?
        .map_err(|s| format!("run MITM failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut active_run_mitm, gh_upstream, "/repos/1")
            .await?
            .0,
        200
    );

    let direct_bearer = format!("Bearer {direct_tok}");
    let mut active_lease_mitm =
        open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&direct_bearer))
            .await?
            .map_err(|s| format!("lease MITM failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut active_lease_mitm, gh_upstream, "/repos/2")
            .await?
            .0,
        200
    );

    let primary_bearer = format!("Bearer {primary_tok}");
    let mut primary_mitm =
        open_mitm_client(primary_fwd, gh_upstream, &ca_pem, Some(&primary_bearer))
            .await?
            .map_err(|s| format!("primary MITM failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut primary_mitm, gh_upstream, "/repos/3")
            .await?
            .0,
        200
    );

    std::fs::write(
        &config_path,
        render_cfg(
            &["tool.exec"],
            "auto",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    let reloaded = admin(&admin_sock, AdminRequest::PolicyReload).await?;
    assert!(reloaded.ok, "{:?}", reloaded.message);

    let active_ids: Vec<String> = daemon
        .state()
        .active_leases()
        .into_iter()
        .map(|l| l.lease_id)
        .collect();
    assert!(!active_ids.contains(&run_lease));
    assert!(!active_ids.contains(&direct_lease));
    assert!(active_ids.contains(&primary_lease));

    assert_mitm_revoked(
        &mut active_run_mitm,
        gh_upstream,
        "/repos/after-1",
        "policy reload for a run",
    )
    .await;
    assert_mitm_revoked(
        &mut active_lease_mitm,
        gh_upstream,
        "/repos/after-2",
        "policy reload for a lease",
    )
    .await;
    let (new_connect_run, _) = connect_raw(bridge_addr, gh_upstream, Some(&run_auth)).await?;
    assert_eq!(new_connect_run, 403);
    let (new_connect_direct, _) =
        connect_raw(bridge_addr, gh_upstream, Some(&direct_bearer)).await?;
    assert_eq!(new_connect_direct, 403);
    assert_eq!(
        mitm_get(&mut primary_mitm, gh_upstream, "/repos/primary-still-ok")
            .await?
            .0,
        200
    );

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "moved-forward.sock",
        ),
    )?;
    let rebind = admin(&admin_sock, AdminRequest::PolicyReload).await?;
    assert!(!rebind.ok);

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);

    let (tighten_lease, tighten_tok) = grant(&vm_agent, "s-tighten", "github.read").await?;
    let tighten_bearer = format!("Bearer {tighten_tok}");
    let mut tighten_mitm =
        open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&tighten_bearer))
            .await?
            .map_err(|s| format!("tighten MITM failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut tighten_mitm, gh_upstream, "/repos/before-tighten")
            .await?
            .0,
        200
    );

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "signed_approval",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    assert!(
        daemon
            .state()
            .active_leases()
            .into_iter()
            .all(|l| l.lease_id != tighten_lease)
    );
    assert_mitm_revoked(
        &mut tighten_mitm,
        gh_upstream,
        "/repos/after-tighten",
        "approval tier tightening",
    )
    .await;
    let mut reuse_tightened =
        open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&tighten_bearer))
            .await?
            .map_err(|s| format!("unexpected CONNECT status {s}"))?;
    assert_eq!(
        mitm_get(&mut reuse_tightened, gh_upstream, "/repos/reuse-tightened")
            .await?
            .0,
        403
    );

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);

    let primary_rev = daemon.reverse_proxy_addr().ok_or("primary reverse")?;
    let (disable_mitm_primary_lease, disable_mitm_primary_tok) =
        grant(&primary_agent, "s-prim-rev", "github.read").await?;
    let (_, disable_mitm_scoped_tok) = grant(&vm_agent, "s-disable-mitm", "github.read").await?;
    let disable_mitm_bearer = format!("Bearer {disable_mitm_scoped_tok}");
    let mut disable_mitm_conn = open_mitm_client(
        bridge_addr,
        gh_upstream,
        &ca_pem,
        Some(&disable_mitm_bearer),
    )
    .await?
    .map_err(|s| format!("disable-mitm failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut disable_mitm_conn, gh_upstream, "/repos/before-disable")
            .await?
            .0,
        200
    );
    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            false,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    assert!(
        daemon
            .state()
            .active_leases()
            .into_iter()
            .any(|l| l.lease_id == disable_mitm_primary_lease)
    );
    assert_eq!(
        get_with_lease(primary_rev, "/gh/repos/rev-ok", &disable_mitm_primary_tok)
            .await?
            .0,
        200
    );
    assert_mitm_revoked(
        &mut disable_mitm_conn,
        gh_upstream,
        "/repos/after-disable",
        "forward_mitm=false reload",
    )
    .await;

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    let mut readded_wire = Wire::connect(&vm_agent).await?;
    let readded_open = readded_wire
        .call(
            "s-readded",
            json!({"op": "run_open", "cap_ids": ["github.read"], "mode": "forward_proxy"}),
        )
        .await?;
    assert_eq!(code(&readded_open), "ok", "{readded_open}");
    let readded_tok =
        proxy_url_run_token(readded_open["payload"]["proxy_url"].as_str().ok_or("url")?)?;
    let readded_auth = basic_run_auth(&readded_tok);
    let mut uid_mitm = open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&readded_auth))
        .await?
        .map_err(|s| format!("readded MITM failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut uid_mitm, gh_upstream, "/repos/readded")
            .await?
            .0,
        200
    );

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            true,
            "allowed_uids = [4294967294]\n",
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    assert_mitm_revoked(
        &mut uid_mitm,
        gh_upstream,
        "/repos/after-uid",
        "allowed_uids removal",
    )
    .await;

    std::fs::write(
        &config_path,
        render_cfg(
            &["github.read", "tool.exec"],
            "auto",
            true,
            &format!("allowed_uids = [{uid}]\n"),
            "forward.sock",
        ),
    )?;
    assert!(admin(&admin_sock, AdminRequest::PolicyReload).await?.ok);
    let (_, shutdown_tok) = grant(&vm_agent, "s-shutdown", "github.read").await?;
    let shutdown_bearer = format!("Bearer {shutdown_tok}");
    let mut shutdown_mitm =
        open_mitm_client(bridge_addr, gh_upstream, &ca_pem, Some(&shutdown_bearer))
            .await?
            .map_err(|s| format!("shutdown MITM failed: {s}"))?;
    assert_eq!(
        mitm_get(&mut shutdown_mitm, gh_upstream, "/repos/before-shutdown")
            .await?
            .0,
        200
    );

    drop(readded_wire);
    drop(run_wire);
    daemon.shutdown().await;
    let after_shutdown = mitm_send(&mut shutdown_mitm, gh_upstream, "/repos/after-shutdown").await;
    assert!(
        after_shutdown.is_err(),
        "direct MITM connection survived daemon shutdown: {after_shutdown:?}"
    );
    if let Err(e) = after_shutdown {
        assert!(
            !e.is::<tokio::time::error::Elapsed>(),
            "direct MITM connection hung after daemon shutdown"
        );
    }
    bridge.abort();
    Ok(())
}
