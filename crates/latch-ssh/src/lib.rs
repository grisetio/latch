//! OpenSSH `ssh-agent` protocol server (`SSH_AUTH_SOCK`) supporting `session-bind@openssh.com`,
//! destination host-key allowlists, `allow_sshsig` separation, `rsa-sha2-256`/`rsa-sha2-512`,
//! and post-quantum hybrid `ssh-mldsa44-ed25519` signing.

use latch_crypto::ssh_keys::{RsaHashAlg, SshPrivateKey, SshPublicKey};
use latch_platform::{PeerIdentity, bind_unix_socket_secure, peer_identity};
use latch_protocol::{CapId, DecisionCode};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH2_AGENTC_EXTENSION: u8 = 27;
pub const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;

pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

const MAX_AGENT_PACKET_BYTES: usize = 256 * 1024;
const SESSION_BIND_EXT: &str = "session-bind@openssh.com";
const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";

#[derive(Debug, Error)]
pub enum SshAgentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("platform error: {0}")]
    Platform(#[from] latch_platform::PlatformError),
    #[error("SSH protocol framing error: {0}")]
    Protocol(String),
    #[error("SSH crypto error: {0}")]
    Crypto(#[from] latch_crypto::CryptoError),
    #[error("SSH signing denied by policy: {0}")]
    Denied(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionBinding {
    pub host_key_blob: Vec<u8>,
    pub session_id: Vec<u8>,
    pub is_forwarding: bool,
}

#[derive(Clone, Debug)]
pub struct SshKeyPolicy {
    pub cap_id: CapId,
    /// If true, this key may sign `SSHSIG` blobs (git commits/tags).
    pub allow_sshsig: bool,
    /// If true, this key may sign SSH userauth login challenges.
    pub allow_login: bool,
    /// If true, SSH login signing requires a prior `session-bind@openssh.com` on the connection.
    pub require_session_bind: bool,
    /// If non-empty, bound `host_key_blob` must match one of these exact wire blobs.
    pub allowed_host_key_blobs: Vec<Vec<u8>>,
    /// If false, forwarded `session-bind` connections (`is_forwarding == true`) are rejected.
    pub allow_forwarding: bool,
}

pub struct ManagedSshKey {
    pub key: Arc<SshPrivateKey>,
    pub pub_blob: Vec<u8>,
    pub comment: String,
    pub policy: SshKeyPolicy,
}

impl ManagedSshKey {
    pub fn new(key: Arc<SshPrivateKey>, policy: SshKeyPolicy) -> Self {
        let pub_blob = key.public_key().to_ssh_wire_blob();
        let comment = key.comment().to_owned();
        Self {
            key,
            pub_blob,
            comment,
            policy,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SshSignDecision {
    pub allowed: bool,
    pub decision: DecisionCode,
    pub lease_id: Option<String>,
}

/// Backend hook implemented by `latchd` to supply permitted vault SSH keys, authorize signing
/// via `CapTable`, and append events to `AuditLedger`.
pub trait SshAgentBackend: Send + Sync {
    fn is_peer_allowed(&self, _peer: &PeerIdentity) -> bool {
        true
    }
    fn list_permitted_keys(&self, peer: &PeerIdentity) -> Vec<Arc<ManagedSshKey>>;
    fn authorize_sign(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        is_sshsig: bool,
        host_key_fp: Option<&str>,
    ) -> SshSignDecision;
    fn record_sign_audit(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        is_sshsig: bool,
        host_key_fp: Option<&str>,
        decision: DecisionCode,
        lease_id: Option<String>,
    );
}

pub struct RunningSshAgent {
    pub socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl RunningSshAgent {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

pub struct SshAgentServer;

impl SshAgentServer {
    pub async fn bind(
        socket_path: impl Into<PathBuf>,
        mode: u32,
        group_gid: Option<u32>,
        backend: Arc<dyn SshAgentBackend>,
    ) -> Result<RunningSshAgent, SshAgentError> {
        let socket_path = socket_path.into();
        let std_listener = bind_unix_socket_secure(&socket_path, mode, group_gid)?;
        let listener = UnixListener::from_std(std_listener)?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _addr)) = accept_res else {
                            continue;
                        };
                        let peer = match peer_identity(&stream) {
                            Ok(p) => p,
                            Err(_) => continue,
                        };
                        if !backend.is_peer_allowed(&peer) {
                            continue;
                        }
                        let be = Arc::clone(&backend);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, peer, be).await;
                        });
                    }
                }
            }
        });

        Ok(RunningSshAgent {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            join,
        })
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    peer: PeerIdentity,
    backend: Arc<dyn SshAgentBackend>,
) -> Result<(), SshAgentError> {
    let mut bindings: Vec<SessionBinding> = Vec::new();

    loop {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(SshAgentError::Io(e)),
        }
        let msg_len = usize::try_from(u32::from_be_bytes(len_buf))
            .map_err(|_| SshAgentError::Protocol("packet length overflow".to_owned()))?;
        if msg_len == 0 || msg_len > MAX_AGENT_PACKET_BYTES {
            write_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
            return Ok(());
        }

        let mut payload = vec![0u8; msg_len];
        stream.read_exact(&mut payload).await?;
        // The peer can become tainted while this connection is open or a packet is in flight.
        if !backend.is_peer_allowed(&peer) {
            write_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
            continue;
        }
        let Some(&msg_type) = payload.first() else {
            write_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
            continue;
        };
        let body = payload.get(1..).unwrap_or(&[]);

        let reply = match msg_type {
            SSH2_AGENTC_REQUEST_IDENTITIES => handle_request_identities(&peer, backend.as_ref()),
            SSH2_AGENTC_EXTENSION => handle_extension(body, &mut bindings),
            SSH2_AGENTC_SIGN_REQUEST => {
                handle_sign_request(body, &peer, &bindings, backend.as_ref())
            }
            _ => vec![SSH_AGENT_FAILURE],
        };
        write_packet(&mut stream, &reply).await?;
    }
}

fn handle_request_identities(peer: &PeerIdentity, backend: &dyn SshAgentBackend) -> Vec<u8> {
    let keys = backend.list_permitted_keys(peer);
    let mut out = Vec::new();
    out.push(SSH2_AGENT_IDENTITIES_ANSWER);
    let count = u32::try_from(keys.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in keys {
        write_ssh_bytes(&mut out, &entry.pub_blob);
        write_ssh_bytes(&mut out, entry.comment.as_bytes());
    }
    out
}

fn handle_extension(body: &[u8], bindings: &mut Vec<SessionBinding>) -> Vec<u8> {
    let mut reader = WireReader::new(body);
    let Ok(ext_name) = reader.read_str() else {
        return vec![SSH_AGENT_FAILURE];
    };
    if ext_name != SESSION_BIND_EXT {
        return vec![SSH_AGENT_EXTENSION_FAILURE];
    }
    let Ok(host_key_blob) = reader.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(session_id) = reader.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(signature) = reader.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(is_forwarding_byte) = reader.read_u8() else {
        return vec![SSH_AGENT_FAILURE];
    };
    if reader.expect_eof().is_err() {
        return vec![SSH_AGENT_FAILURE];
    }
    if host_key_blob.is_empty() || session_id.is_empty() || signature.is_empty() {
        return vec![SSH_AGENT_FAILURE];
    }
    // Per OpenSSH PROTOCOL.agent §4.8, once a connection is bound for authentication
    // (`is_forwarding == false`), it must never be rebound to another host/session.
    if bindings.iter().any(|b| !b.is_forwarding) {
        return vec![SSH_AGENT_FAILURE];
    }
    // S2: Cryptographically verify the host key signature over `session_id`!
    let Ok(host_key) = SshPublicKey::from_ssh_wire_blob(host_key_blob) else {
        return vec![SSH_AGENT_FAILURE];
    };
    if host_key
        .verify_ssh_signature(session_id, signature)
        .is_err()
    {
        return vec![SSH_AGENT_FAILURE];
    }
    bindings.push(SessionBinding {
        host_key_blob: host_key_blob.to_vec(),
        session_id: session_id.to_vec(),
        is_forwarding: is_forwarding_byte != 0,
    });
    vec![SSH_AGENT_SUCCESS]
}

fn handle_sign_request(
    body: &[u8],
    peer: &PeerIdentity,
    bindings: &[SessionBinding],
    backend: &dyn SshAgentBackend,
) -> Vec<u8> {
    let mut reader = WireReader::new(body);
    let Ok(key_blob) = reader.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(data) = reader.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(flags) = reader.read_u32() else {
        return vec![SSH_AGENT_FAILURE];
    };

    let keys = backend.list_permitted_keys(peer);
    let Some(managed) = keys.into_iter().find(|k| k.pub_blob.as_slice() == key_blob) else {
        return vec![SSH_AGENT_FAILURE];
    };

    let is_sshsig = data.starts_with(SSHSIG_MAGIC);
    let policy = &managed.policy;

    // Enforce separation between login keys and SSHSIG (git commit/tag signing) keys.
    if is_sshsig && !policy.allow_sshsig {
        backend.record_sign_audit(peer, &policy.cap_id, true, None, DecisionCode::Denied, None);
        return vec![SSH_AGENT_FAILURE];
    }
    if !is_sshsig && !policy.allow_login {
        backend.record_sign_audit(
            peer,
            &policy.cap_id,
            false,
            None,
            DecisionCode::Denied,
            None,
        );
        return vec![SSH_AGENT_FAILURE];
    }

    let host_key_fp: Option<String> = bindings
        .last()
        .map(|b| host_key_fingerprint(&b.host_key_blob));

    // Enforce session-bind@openssh.com & destination host-key allowlist for SSH login signing.
    if !is_sshsig && policy.require_session_bind {
        let Some(last_binding) = bindings.last() else {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                false,
                None,
                DecisionCode::Denied,
                None,
            );
            return vec![SSH_AGENT_FAILURE];
        };
        // S2: Check ALL recorded binds — reject if ANY bind in the chain has `is_forwarding == true`
        // (or if multiple hops exist) when `allow_forwarding == false`!
        if !policy.allow_forwarding
            && (bindings.iter().any(|b| b.is_forwarding) || bindings.len() > 1)
        {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                false,
                host_key_fp.as_deref(),
                DecisionCode::Denied,
                None,
            );
            return vec![SSH_AGENT_FAILURE];
        }
        // Check EVERY recorded bind against `allowed_host_key_blobs`
        if !policy.allowed_host_key_blobs.is_empty()
            && !bindings.iter().all(|b| {
                policy
                    .allowed_host_key_blobs
                    .iter()
                    .any(|allowed| allowed == &b.host_key_blob)
            })
        {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                false,
                host_key_fp.as_deref(),
                DecisionCode::Denied,
                None,
            );
            return vec![SSH_AGENT_FAILURE];
        }
        // S2: Strictly parse `data` as `SSH_MSG_USERAUTH_REQUEST` (reject arbitrary signing-oracle blobs!)
        // and require its embedded `session_id` and `public_key_blob` to match!
        let Some(parsed_userauth) = parse_userauth_sign_data(data) else {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                false,
                host_key_fp.as_deref(),
                DecisionCode::Denied,
                None,
            );
            return vec![SSH_AGENT_FAILURE];
        };
        if parsed_userauth.session_id != last_binding.session_id.as_slice()
            || parsed_userauth.public_key_blob != key_blob
        {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                false,
                host_key_fp.as_deref(),
                DecisionCode::Denied,
                None,
            );
            return vec![SSH_AGENT_FAILURE];
        }
        if let Some(bound_server_key) = parsed_userauth.hostbound_server_key
            && bound_server_key != last_binding.host_key_blob.as_slice()
        {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                false,
                host_key_fp.as_deref(),
                DecisionCode::Denied,
                None,
            );
            return vec![SSH_AGENT_FAILURE];
        }
    }

    let decision = backend.authorize_sign(peer, &policy.cap_id, is_sshsig, host_key_fp.as_deref());
    if !decision.allowed {
        backend.record_sign_audit(
            peer,
            &policy.cap_id,
            is_sshsig,
            host_key_fp.as_deref(),
            decision.decision,
            decision.lease_id,
        );
        return vec![SSH_AGENT_FAILURE];
    }

    let rsa_hash = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        RsaHashAlg::Sha512
    } else {
        RsaHashAlg::Sha256
    };

    let sig_blob = match managed.key.sign_ssh(data, rsa_hash) {
        Ok(s) => s,
        Err(_) => {
            backend.record_sign_audit(
                peer,
                &policy.cap_id,
                is_sshsig,
                host_key_fp.as_deref(),
                DecisionCode::BrokerDown,
                decision.lease_id,
            );
            return vec![SSH_AGENT_FAILURE];
        }
    };

    backend.record_sign_audit(
        peer,
        &policy.cap_id,
        is_sshsig,
        host_key_fp.as_deref(),
        DecisionCode::Ok,
        decision.lease_id,
    );

    let mut out = Vec::new();
    out.push(SSH2_AGENT_SIGN_RESPONSE);
    write_ssh_bytes(&mut out, &sig_blob);
    out
}

struct ParsedUserauth<'a> {
    session_id: &'a [u8],
    public_key_blob: &'a [u8],
    hostbound_server_key: Option<&'a [u8]>,
}

/// Strictly parses RFC 4252 §7 `SSH_MSG_USERAUTH_REQUEST` (or OpenSSH `publickey-hostbound-v00@openssh.com`)
/// signing input so `latch-ssh` can never be abused as an arbitrary signing oracle.
fn parse_userauth_sign_data(data: &[u8]) -> Option<ParsedUserauth<'_>> {
    let mut reader = WireReader::new(data);
    let session_id = reader.read_bytes().ok()?;
    if session_id.is_empty() {
        return None;
    }
    let msg_type = reader.read_u8().ok()?;
    if msg_type != 50 {
        return None;
    }
    let user_name = reader.read_str().ok()?;
    if user_name.is_empty() {
        return None;
    }
    let service_name = reader.read_str().ok()?;
    if service_name != "ssh-connection" {
        return None;
    }
    let method_name = reader.read_str().ok()?;
    let has_sig = reader.read_u8().ok()?;
    if has_sig != 1 {
        return None;
    }
    let pk_alg = reader.read_str().ok()?;
    if pk_alg.is_empty() {
        return None;
    }
    let public_key_blob = reader.read_bytes().ok()?;
    let hostbound_server_key = match method_name {
        "publickey" => None,
        "publickey-hostbound-v00@openssh.com" => Some(reader.read_bytes().ok()?),
        _ => return None,
    };
    reader.expect_eof().ok()?;
    Some(ParsedUserauth {
        session_id,
        public_key_blob,
        hostbound_server_key,
    })
}

/// Builds a canonical RFC 4252 §7 `SSH_MSG_USERAUTH_REQUEST` signing payload (useful in tests).
pub fn build_userauth_sign_payload(
    session_id: &[u8],
    user_name: &str,
    pk_alg: &str,
    public_key_blob: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    write_ssh_bytes(&mut out, session_id);
    out.push(50);
    write_ssh_bytes(&mut out, user_name.as_bytes());
    write_ssh_bytes(&mut out, b"ssh-connection");
    write_ssh_bytes(&mut out, b"publickey");
    out.push(1);
    write_ssh_bytes(&mut out, pk_alg.as_bytes());
    write_ssh_bytes(&mut out, public_key_blob);
    out
}

pub fn host_key_fingerprint(host_key_blob: &[u8]) -> String {
    let digest = Sha256::digest(host_key_blob);
    let hex_str = hex::encode(digest);
    let prefix = hex_str.get(..16).unwrap_or(&hex_str);
    format!("sha256:{prefix}")
}

async fn write_packet(stream: &mut UnixStream, payload: &[u8]) -> Result<(), SshAgentError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| SshAgentError::Protocol("reply too large".to_owned()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

pub fn write_ssh_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, SshAgentError> {
        let Some(&b) = self.data.get(self.pos) else {
            return Err(SshAgentError::Protocol(
                "unexpected EOF reading u8".to_owned(),
            ));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32, SshAgentError> {
        let slice = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| SshAgentError::Protocol("unexpected EOF reading u32".to_owned()))?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], SshAgentError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| SshAgentError::Protocol("length overflow".to_owned()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| SshAgentError::Protocol("length overflow".to_owned()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| SshAgentError::Protocol("unexpected EOF reading bytes".to_owned()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_str(&mut self) -> Result<&'a str, SshAgentError> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map_err(|_| SshAgentError::Protocol("invalid UTF-8 string".to_owned()))
    }

    fn expect_eof(&self) -> Result<(), SshAgentError> {
        if self.pos != self.data.len() {
            return Err(SshAgentError::Protocol(
                "trailing bytes in SSH agent message".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Async OpenSSH `ssh-agent` client helper for tests and diagnostics.
pub struct SshAgentClient {
    stream: UnixStream,
}

impl SshAgentClient {
    pub async fn connect(socket_path: &Path) -> Result<Self, SshAgentError> {
        let stream = UnixStream::connect(socket_path).await?;
        Ok(Self { stream })
    }

    async fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, SshAgentError> {
        write_packet(&mut self.stream, request).await?;
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = usize::try_from(u32::from_be_bytes(len_buf))
            .map_err(|_| SshAgentError::Protocol("response length overflow".to_owned()))?;
        if len == 0 || len > MAX_AGENT_PACKET_BYTES {
            return Err(SshAgentError::Protocol(
                "invalid response length".to_owned(),
            ));
        }
        let mut resp = vec![0u8; len];
        self.stream.read_exact(&mut resp).await?;
        Ok(resp)
    }

    pub async fn request_identities(&mut self) -> Result<Vec<(Vec<u8>, String)>, SshAgentError> {
        let resp = self.roundtrip(&[SSH2_AGENTC_REQUEST_IDENTITIES]).await?;
        if resp.first() != Some(&SSH2_AGENT_IDENTITIES_ANSWER) {
            return Err(SshAgentError::Denied(
                "request_identities failed".to_owned(),
            ));
        }
        let mut reader = WireReader::new(resp.get(1..).unwrap_or(&[]));
        let count = reader.read_u32()?;
        let mut out = Vec::new();
        for _ in 0..count {
            let blob = reader.read_bytes()?.to_vec();
            let comment = reader.read_str()?.to_owned();
            out.push((blob, comment));
        }
        Ok(out)
    }

    pub async fn session_bind(
        &mut self,
        host_key_blob: &[u8],
        session_id: &[u8],
        signature: &[u8],
        is_forwarding: bool,
    ) -> Result<(), SshAgentError> {
        let mut req = Vec::new();
        req.push(SSH2_AGENTC_EXTENSION);
        write_ssh_bytes(&mut req, SESSION_BIND_EXT.as_bytes());
        write_ssh_bytes(&mut req, host_key_blob);
        write_ssh_bytes(&mut req, session_id);
        write_ssh_bytes(&mut req, signature);
        req.push(u8::from(is_forwarding));

        let resp = self.roundtrip(&req).await?;
        if resp.first() != Some(&SSH_AGENT_SUCCESS) {
            return Err(SshAgentError::Denied("session-bind rejected".to_owned()));
        }
        Ok(())
    }

    pub async fn sign(
        &mut self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, SshAgentError> {
        let mut req = Vec::new();
        req.push(SSH2_AGENTC_SIGN_REQUEST);
        write_ssh_bytes(&mut req, key_blob);
        write_ssh_bytes(&mut req, data);
        req.extend_from_slice(&flags.to_be_bytes());

        let resp = self.roundtrip(&req).await?;
        if resp.first() != Some(&SSH2_AGENT_SIGN_RESPONSE) {
            return Err(SshAgentError::Denied("sign request denied".to_owned()));
        }
        let mut reader = WireReader::new(resp.get(1..).unwrap_or(&[]));
        Ok(reader.read_bytes()?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TestBackend {
        allowed: AtomicBool,
        keys: Vec<Arc<ManagedSshKey>>,
        audit_decisions: Mutex<Vec<DecisionCode>>,
    }

    impl SshAgentBackend for TestBackend {
        fn is_peer_allowed(&self, _peer: &PeerIdentity) -> bool {
            self.allowed.load(Ordering::SeqCst)
        }

        fn list_permitted_keys(&self, _peer: &PeerIdentity) -> Vec<Arc<ManagedSshKey>> {
            self.keys.clone()
        }

        fn authorize_sign(
            &self,
            _peer: &PeerIdentity,
            _cap_id: &CapId,
            _is_sshsig: bool,
            _host_key_fp: Option<&str>,
        ) -> SshSignDecision {
            SshSignDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: Some("lease_test".to_owned()),
            }
        }

        fn record_sign_audit(
            &self,
            _peer: &PeerIdentity,
            _cap_id: &CapId,
            _is_sshsig: bool,
            _host_key_fp: Option<&str>,
            decision: DecisionCode,
            _lease_id: Option<String>,
        ) {
            if let Ok(mut g) = self.audit_decisions.lock() {
                g.push(decision);
            }
        }
    }

    #[tokio::test]
    async fn rechecks_peer_before_listing_or_signing_on_an_open_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = ManagedSshKey::new(
            Arc::new(SshPrivateKey::generate_ed25519("test")?),
            SshKeyPolicy {
                cap_id: CapId::new("ssh.test")?,
                allow_sshsig: true,
                allow_login: false,
                require_session_bind: false,
                allowed_host_key_blobs: Vec::new(),
                allow_forwarding: false,
            },
        );
        let mut sign = vec![SSH2_AGENTC_SIGN_REQUEST];
        write_ssh_bytes(&mut sign, &key.pub_blob);
        write_ssh_bytes(&mut sign, b"SSHSIG\x00test");
        sign.extend_from_slice(&0u32.to_be_bytes());
        let backend = Arc::new(TestBackend {
            allowed: AtomicBool::new(true),
            keys: vec![Arc::new(key)],
            audit_decisions: Mutex::default(),
        });
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("ssh-agent.sock");
        let agent = SshAgentServer::bind(&sock, 0o600, None, backend.clone()).await?;
        let mut client = SshAgentClient::connect(&sock).await?;
        assert_eq!(client.request_identities().await?.len(), 1);
        assert_eq!(
            client.roundtrip(&sign).await?.first(),
            Some(&SSH2_AGENT_SIGN_RESPONSE)
        );

        backend.allowed.store(false, Ordering::SeqCst);
        assert_eq!(client.roundtrip(&sign).await?, [SSH_AGENT_FAILURE]);
        assert_eq!(
            client.roundtrip(&[SSH2_AGENTC_REQUEST_IDENTITIES]).await?,
            [SSH_AGENT_FAILURE]
        );
        backend.allowed.store(true, Ordering::SeqCst);
        assert_eq!(client.request_identities().await?.len(), 1);
        agent.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn enforces_session_bind_host_allowlist_sshsig_and_signs_hybrid_pq()
    -> Result<(), Box<dyn std::error::Error>> {
        let pq_key = Arc::new(SshPrivateKey::generate_hybrid_mldsa44_ed25519(
            "oracle-login",
        )?);
        let pub_key = pq_key.public_key();

        // Real Ed25519 and RSA host keys for cryptographic `session-bind@openssh.com` verification
        let allowed_host_sk = SshPrivateKey::generate_ed25519("allowed-oracle-host")?;
        let allowed_host_key = allowed_host_sk.public_key().to_ssh_wire_blob();
        let rogue_host_sk = SshPrivateKey::generate_ed25519("rogue-host")?;
        let rogue_host_key = rogue_host_sk.public_key().to_ssh_wire_blob();

        let managed = Arc::new(ManagedSshKey::new(
            Arc::clone(&pq_key),
            SshKeyPolicy {
                cap_id: CapId::new("ssh.oracle.login")?,
                allow_sshsig: false,
                allow_login: true,
                require_session_bind: true,
                allowed_host_key_blobs: vec![allowed_host_key.clone()],
                allow_forwarding: false,
            },
        ));

        let backend = Arc::new(TestBackend {
            allowed: AtomicBool::new(true),
            keys: vec![managed],
            audit_decisions: Mutex::new(Vec::new()),
        });

        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("ssh-agent.sock");
        let agent = SshAgentServer::bind(&sock, 0o600, None, backend.clone()).await?;

        let mut client = SshAgentClient::connect(&sock).await?;
        let idents = client.request_identities().await?;
        assert_eq!(idents.len(), 1);
        let (key_blob, comment) = idents.first().ok_or("missing key")?;
        assert_eq!(comment, "oracle-login");

        let session_id = b"sess-id-1234567890";
        let userauth =
            build_userauth_sign_payload(session_id, "alice", "ssh-mldsa44-ed25519", key_blob);

        // 1. Fails without session-bind
        assert!(client.sign(key_blob, &userauth, 0).await.is_err());

        // 2. Fails for SSHSIG because allow_sshsig == false
        assert!(
            client
                .sign(key_blob, b"SSHSIG\x00git-commit", 0)
                .await
                .is_err()
        );

        // 3. Forged session-bind signature MUST be rejected by `session-bind@openssh.com`!
        let forged_sig = rogue_host_sk.sign_ssh(session_id, RsaHashAlg::Sha256)?;
        assert!(
            client
                .session_bind(&allowed_host_key, session_id, &forged_sig, false)
                .await
                .is_err()
        );

        // 4. Valid signature for rogue host key binds, then signing is denied by allowlist
        {
            let mut rogue_client = SshAgentClient::connect(&sock).await?;
            let rogue_sig = rogue_host_sk.sign_ssh(session_id, RsaHashAlg::Sha256)?;
            rogue_client
                .session_bind(&rogue_host_key, session_id, &rogue_sig, false)
                .await?;
            assert!(rogue_client.sign(key_blob, &userauth, 0).await.is_err());
            // Rebinding a non-forwarding connection MUST also be rejected!
            let allowed_sig = allowed_host_sk.sign_ssh(session_id, RsaHashAlg::Sha256)?;
            assert!(
                rogue_client
                    .session_bind(&allowed_host_key, session_id, &allowed_sig, false)
                    .await
                    .is_err()
            );
        }

        // 5. Forwarding-hop bypass: bind with is_forwarding=true then is_forwarding=false MUST be denied!
        {
            let mut fwd_client = SshAgentClient::connect(&sock).await?;
            let hop1_sig = allowed_host_sk.sign_ssh(b"hop1-sess", RsaHashAlg::Sha256)?;
            fwd_client
                .session_bind(&allowed_host_key, b"hop1-sess", &hop1_sig, true)
                .await?;
            let hop2_sig = allowed_host_sk.sign_ssh(session_id, RsaHashAlg::Sha256)?;
            fwd_client
                .session_bind(&allowed_host_key, session_id, &hop2_sig, false)
                .await?;
            assert!(fwd_client.sign(key_blob, &userauth, 0).await.is_err());
        }

        // 6. Real valid session-bind on allowlisted host key succeeds for valid userauth,
        //    and rejects arbitrary non-userauth blobs (never a signing oracle!)
        let valid_sig = allowed_host_sk.sign_ssh(session_id, RsaHashAlg::Sha256)?;
        client
            .session_bind(&allowed_host_key, session_id, &valid_sig, false)
            .await?;
        assert!(
            client
                .sign(key_blob, b"arbitrary-non-userauth-blob", 0)
                .await
                .is_err()
        );
        let sig = client.sign(key_blob, &userauth, 0).await?;
        pub_key.verify_ssh_signature(&userauth, &sig)?;

        agent.shutdown().await;
        Ok(())
    }
}
