//! Chromium/Firefox Native Messaging host bridging Deadbolt protocol v6 onto `latchd`'s
//! full-duplex `browser.sock`.

use crate::browser_manifest::{
    Browser, BrowserSelection, ManifestLayout, format_manifest, parse_install_manifest_args,
    run_install_manifest,
};
use crate::client::{
    APPROVAL_READ_HEADROOM_SECS, ClientError, DEFAULT_READ_TIMEOUT, DEFAULT_WAIT_TIMEOUT_SECS,
    DEFAULT_WRITE_TIMEOUT, ZeroizingLineReader, is_loopback_host, next_request_id,
    resolve_browser_socket, resolve_session_id, strip_optional_port, verify_and_connect,
    write_ndjson_line,
};
use latch_protocol::{
    BrowserAckResponse, BrowserFillState, BrowserHostHelloRequest, BrowserHostHelloResponse,
    BrowserLoginReportRequest, BrowserRequest, BrowserServerMessage, BrowserTabCandidate,
    FillFailureCode, FillFailureResponse, ListForOriginRequest, ListForOriginResponse,
    MAX_RPC_RESPONSE_BYTES, OriginItemSummary, PROTOCOL_VERSION, ResolveFillRequest,
    ResolveFillResponse, ResolvedFillValues, SignPasskeyRequest, SignPasskeyResponse,
    SignPasskeySuccess, b64, decode_ndjson_line_with_limit, deserialize_ok_response, webauthn_site,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Native Messaging host identifier registered in Chromium/Firefox manifests.
/// Distinct from `anomaly.deadbolt.browser` so both hosts can coexist cleanly.
pub const NATIVE_HOST_NAME: &str = "dev.latch.browser";

/// Deadbolt Native Messaging protocol version implemented by this host.
pub const NATIVE_PROTOCOL_VERSION: u32 = 6;

/// Maximum accepted inbound Native Messaging frame payload size (`64 KiB`).
pub const MAX_INBOUND_FRAME_BYTES: usize = 64 * 1024;

/// Maximum emitted outbound Native Messaging frame payload size (`1 MiB`).
pub const MAX_OUTBOUND_FRAME_BYTES: usize = 1024 * 1024;

/// Upper bound drained from stdin when recovering from an oversized inbound frame (`16 MiB`).
const MAX_DRAIN_BYTES: usize = 16 * 1024 * 1024;

/// Maximum length of a string request ID accepted from non-Deadbolt callers.
const MAX_STRING_REQUEST_ID_BYTES: usize = 200;

/// Maximum concurrent in-flight daemon worker threads.
const MAX_CONCURRENT_WORKERS: usize = 32;

/// Capabilities advertised in `hello` responses (Deadbolt v6 `CAPABILITIES` subset).
pub const HELLO_CAPABILITIES: [&str; 4] = ["list", "fill", "passkeys", "agent-login"];

/// Errors produced by `latch-browser-host`. Never embeds secret values.
#[derive(Debug)]
pub enum BrowserHostError {
    Io(std::io::Error),
    Framing(String),
    OutboundTooLarge { len: usize, max: usize },
    InvalidArgument(String),
    UnauthorizedOrigin(String),
    Client(ClientError),
}

impl fmt::Display for BrowserHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Framing(msg) => write!(f, "native messaging framing error: {msg}"),
            Self::OutboundTooLarge { len, max } => {
                write!(f, "outbound frame size {len} exceeds {max} byte limit")
            }
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::UnauthorizedOrigin(msg) => write!(f, "unauthorized extension origin: {msg}"),
            Self::Client(err) => write!(f, "browser socket error: {err}"),
        }
    }
}

impl std::error::Error for BrowserHostError {}

impl From<std::io::Error> for BrowserHostError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ClientError> for BrowserHostError {
    fn from(value: ClientError) -> Self {
        Self::Client(value)
    }
}

/// Outcome of reading one 4-byte length-prefixed Native Messaging frame.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameRead {
    /// Clean EOF before the 4-byte length prefix.
    Eof,
    /// Valid UTF-8 JSON message payload within `MAX_INBOUND_FRAME_BYTES`.
    Message(Zeroizing<String>),
    /// Inbound frame length exceeded `MAX_INBOUND_FRAME_BYTES` and was drained cleanly.
    TooLarge { len: usize, max: usize },
    /// Inbound frame declared a zero-byte payload.
    Empty,
}

/// Reads one Chromium/Firefox Native Messaging frame (4-byte native-endian `u32` + UTF-8 JSON).
/// Frames larger than `MAX_INBOUND_FRAME_BYTES` (up to `MAX_DRAIN_BYTES`) are drained without
/// allocating the full payload so the host can reply with `bad_request` and stay alive.
pub fn read_native_frame<R: Read>(reader: &mut R) -> Result<FrameRead, BrowserHostError> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let Some(slice) = header.get_mut(read_so_far..) else {
            return Err(BrowserHostError::Framing(
                "header index out of bounds".to_owned(),
            ));
        };
        match reader.read(slice) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(FrameRead::Eof);
                }
                return Err(BrowserHostError::Framing(
                    "truncated 4-byte frame length header".to_owned(),
                ));
            }
            Ok(n) => {
                read_so_far = read_so_far.saturating_add(n);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(BrowserHostError::Io(err)),
        }
    }

    let len = u32::from_ne_bytes(header) as usize;
    if len == 0 {
        return Ok(FrameRead::Empty);
    }
    if len > MAX_INBOUND_FRAME_BYTES {
        if len > MAX_DRAIN_BYTES {
            return Err(BrowserHostError::Framing(format!(
                "inbound frame size {len} exceeds maximum drainable ceiling of {MAX_DRAIN_BYTES} bytes"
            )));
        }
        drain_exact(reader, len)?;
        return Ok(FrameRead::TooLarge {
            len,
            max: MAX_INBOUND_FRAME_BYTES,
        });
    }

    let mut payload = Zeroizing::new(vec![0u8; len]);
    read_exact_retry(reader, &mut payload)?;
    let text = String::from_utf8(std::mem::take(&mut *payload))
        .map_err(|_| BrowserHostError::Framing("inbound frame is not valid UTF-8".to_owned()))?;
    Ok(FrameRead::Message(Zeroizing::new(text)))
}

fn read_exact_retry<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> Result<(), BrowserHostError> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => {
                return Err(BrowserHostError::Framing(
                    "unexpected EOF while reading native messaging frame body".to_owned(),
                ));
            }
            Ok(n) => {
                buf = buf
                    .get_mut(n..)
                    .ok_or_else(|| BrowserHostError::Framing("buffer advance error".to_owned()))?;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(BrowserHostError::Io(err)),
        }
    }
    Ok(())
}

fn drain_exact<R: Read>(reader: &mut R, mut remaining: usize) -> Result<(), BrowserHostError> {
    let mut scratch = Zeroizing::new([0u8; 4096]);
    while remaining > 0 {
        let chunk_len = remaining.min(scratch.len());
        let Some(slice) = scratch.get_mut(..chunk_len) else {
            return Err(BrowserHostError::Framing(
                "drain slice bounds error".to_owned(),
            ));
        };
        read_exact_retry(reader, slice)?;
        remaining = remaining.saturating_sub(chunk_len);
    }
    Ok(())
}

/// Writes one Native Messaging frame (4-byte native-endian `u32` + UTF-8 JSON), capping
/// outbound frames at `MAX_OUTBOUND_FRAME_BYTES` (`1 MiB`).
pub fn write_native_frame<W: Write>(writer: &mut W, json: &str) -> Result<(), BrowserHostError> {
    let bytes = json.as_bytes();
    if bytes.len() > MAX_OUTBOUND_FRAME_BYTES {
        return Err(BrowserHostError::OutboundTooLarge {
            len: bytes.len(),
            max: MAX_OUTBOUND_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| BrowserHostError::OutboundTooLarge {
        len: bytes.len(),
        max: MAX_OUTBOUND_FRAME_BYTES,
    })?;
    writer.write_all(&len_u32.to_ne_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}

fn write_native_value<W: Write, T: Serialize>(
    writer: &Arc<Mutex<W>>,
    value: &T,
) -> Result<(), BrowserHostError> {
    let encoded = Zeroizing::new(
        serde_json::to_string(value)
            .map_err(|e| BrowserHostError::Framing(format!("JSON encode failed: {e}")))?,
    );
    let mut guard = writer
        .lock()
        .map_err(|_| BrowserHostError::Framing("stdout mutex poisoned".to_owned()))?;
    write_native_frame(&mut *guard, &encoded)
}

fn normalize_origin_token(raw: &str) -> &str {
    raw.trim().trim_end_matches('/')
}

/// Verifies the calling browser extension against `LATCH_ALLOWED_EXTENSION_ORIGINS` when
/// configured. Rejects unknown or missing caller origins before touching `browser.sock`.
///
/// When the variable is unset (or blank), this check is skipped and `latch-browser-host` relies
/// on the browser enforcing the Native Messaging manifest's `allowed_origins` (Chromium family)
/// or `allowed_extensions` (Firefox) allowlist.
pub fn verify_extension_origin(
    caller_args: &[String],
    allowed_origins_env: Option<&str>,
) -> Result<(), BrowserHostError> {
    let Some(raw_allowed) = allowed_origins_env else {
        return Ok(());
    };
    let allowlist: Vec<&str> = raw_allowed
        .split([',', ';', ' ', '\t', '\n'])
        .map(normalize_origin_token)
        .filter(|s| !s.is_empty())
        .collect();
    if allowlist.is_empty() {
        return Ok(());
    }

    if caller_args.is_empty() {
        return Err(BrowserHostError::UnauthorizedOrigin(
            "no browser extension origin argument provided while LATCH_ALLOWED_EXTENSION_ORIGINS is set"
                .to_owned(),
        ));
    }

    let matched = caller_args.iter().any(|arg| {
        let candidate = normalize_origin_token(arg);
        !candidate.is_empty() && allowlist.contains(&candidate)
    });
    if matched {
        Ok(())
    } else {
        Err(BrowserHostError::UnauthorizedOrigin(
            "calling extension origin is not in LATCH_ALLOWED_EXTENSION_ORIGINS".to_owned(),
        ))
    }
}

/// Formats a Deadbolt v6 `REF` identifier strictly matching `/^[0-9a-f]{64}:[0-9a-f]{32}$/`.
pub fn format_deadbolt_ref(vault_id: &str, item_id: &str) -> String {
    let vault_hash = Sha256::digest(vault_id.as_bytes());
    let item_hash = Sha256::digest(item_id.as_bytes());
    let item_prefix = item_hash.get(..16).unwrap_or(&[]);
    format!("{}:{}", hex::encode(vault_hash), hex::encode(item_prefix))
}

/// Formats a deterministic 32-lowercase-hex login request ID matching `/^[0-9a-f]{32}$/`.
pub fn format_login_request_id(daemon_request_id: &str) -> String {
    let digest = Sha256::digest(daemon_request_id.as_bytes());
    hex::encode(digest.get(..16).unwrap_or(&[]))
}

fn derive_synthetic_credential_id(vault_id: &str, item_id: &str) -> String {
    let digest = Sha256::digest(format!("latch-passkey-cred:{vault_id}:{item_id}").as_bytes());
    b64::encode(digest.get(..16).unwrap_or(&[]))
}

/// Validates a strict browser origin (`https://<host>[:port]` or loopback `http://`)
/// and returns its lowercased bare host.
fn validate_strict_origin(origin: &str) -> Result<String, (&'static str, String)> {
    if origin.is_empty() {
        return Err(("bad_request", "missing required `origin`".to_owned()));
    }
    if origin
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err((
            "bad_request",
            "origin contains whitespace or control characters".to_owned(),
        ));
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return Err((
            "bad_request",
            "origin must include scheme `https://`".to_owned(),
        ));
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err((
            "bad_request",
            "origin must be a bare scheme://host[:port] without path, query, fragment, or userinfo"
                .to_owned(),
        ));
    }
    let Some(bare_host) = strip_optional_port(authority) else {
        return Err((
            "bad_request",
            "origin must be a bare scheme://host[:port] without path, query, fragment, or userinfo"
                .to_owned(),
        ));
    };
    if scheme == "https" {
        return Ok(bare_host.to_ascii_lowercase());
    }
    if scheme == "http" && is_loopback_host(authority) {
        return Ok(bare_host.to_ascii_lowercase());
    }
    Err((
        "domain_mismatch",
        format!("refusing non-HTTPS origin `{origin}`"),
    ))
}

fn validate_optional_same_origin(
    field_name: &'static str,
    origin: &str,
    supplied: Option<&str>,
) -> Result<String, (&'static str, String)> {
    match supplied {
        None => Ok(origin.to_owned()),
        Some(other) if other == origin => Ok(other.to_owned()),
        Some(_) => Err((
            "domain_mismatch",
            format!("{field_name} does not match top-level origin"),
        )),
    }
}

fn make_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", next_request_id("nm"))
}

/// Maps `latch-protocol`'s `FillFailureCode` strictly into Deadbolt v6 `ErrorCode` values.
fn map_failure_code(code: FillFailureCode) -> &'static str {
    match code {
        FillFailureCode::OriginMismatch => "domain_mismatch",
        FillFailureCode::NotFound => "not_found",
        FillFailureCode::Locked => "locked",
        FillFailureCode::NeedsApproval => "forbidden",
        FillFailureCode::Denied => "forbidden",
        FillFailureCode::Forbidden => "forbidden",
        FillFailureCode::NoTotp => "not_found",
        FillFailureCode::BrokerError => "failed",
    }
}

fn passkey_uv_verified(authenticator_data_b64url: &str) -> bool {
    let Some(bytes) = b64::decode(authenticator_data_b64url) else {
        return false;
    };
    // WebAuthn authenticatorData layout: 32-byte rpIdHash || 1-byte flags || 4-byte signCount.
    // Bit 2 (0x04) of flags is User Verified (UV).
    bytes.get(32).is_some_and(|flags| (flags & 0x04) != 0)
}

#[derive(Serialize)]
struct WebauthnClientData<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

fn build_client_data_json_b64url(origin: &str, challenge: &str) -> Result<String, String> {
    let bytes = serde_json::to_vec(&WebauthnClientData {
        kind: "webauthn.get",
        challenge,
        origin,
        cross_origin: false,
    })
    .map_err(|e| format!("failed serializing clientDataJSON: {e}"))?;
    Ok(b64::encode(&bytes))
}

/// Ok-discriminated wrapper for `ListForOriginResponse` vs `FillFailureResponse`.
enum ListForOriginReply {
    Ok(ListForOriginResponse),
    Err(FillFailureResponse),
}

impl<'de> Deserialize<'de> for ListForOriginReply {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserialize_ok_response::<D, ListForOriginResponse, FillFailureResponse>(
            deserializer,
        )? {
            Ok(ok) => Ok(Self::Ok(ok)),
            Err(err) => Ok(Self::Err(err)),
        }
    }
}

// --- Request ID Handling (Deadbolt v6 numeric + string compatibility) ---

/// Native Messaging request ID: echoes numeric or string IDs verbatim, and emits `null` on
/// malformed parse errors.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RequestId {
    Number(serde_json::Number),
    String(String),
    Null,
}

impl RequestId {
    fn parse_raw(raw: Option<serde_json::Value>) -> Result<Option<Self>, &'static str> {
        match raw {
            None => Ok(None),
            Some(serde_json::Value::Null) => Ok(Some(Self::Null)),
            Some(serde_json::Value::Number(n)) => Ok(Some(Self::Number(n))),
            Some(serde_json::Value::String(s)) => {
                if s.len() > MAX_STRING_REQUEST_ID_BYTES {
                    Err("request `id` string exceeds 200 byte limit")
                } else {
                    Ok(Some(Self::String(s)))
                }
            }
            Some(
                serde_json::Value::Bool(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::Object(_),
            ) => Err("request `id` must be a number, string, or null"),
        }
    }
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Number(n) => n.serialize(serializer),
            Self::String(s) => serializer.serialize_str(s),
            Self::Null => serializer.serialize_none(),
        }
    }
}

// --- Session State (Ref Mapping, Ephemeral Go Fills, Push Sign-In Correlation) ---

#[derive(Clone, Debug)]
struct MappedItemRef {
    item_id: String,
    vault_id: Option<String>,
    real_credential_id: Option<String>,
    synthetic_credential_id: Option<String>,
}

struct ResolvedItemRef {
    item_id: String,
    vault_id: Option<String>,
    real_credential_id: Option<String>,
    synthetic_credential_id: Option<String>,
}

struct EphemeralFillEntry {
    request_id: String,
    origin: String,
    values: ResolvedFillValues,
}

impl Zeroize for EphemeralFillEntry {
    fn zeroize(&mut self) {
        self.request_id.zeroize();
        self.origin.zeroize();
        self.values.zeroize();
    }
}

impl Drop for EphemeralFillEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EphemeralFillEntry {}

struct BrowserHostSession {
    /// `<64hex>:<32hex>` -> `(item_id, optional synthetic credentialId)`
    item_refs: HashMap<String, MappedItemRef>,
    /// Ephemeral one-time `<64hex>:<32hex>` -> pre-approved push-fill values
    ephemeral_fills: HashMap<String, EphemeralFillEntry>,
    /// Daemon `request_id` -> Deadbolt 32-hex `request`
    daemon_to_ext_req: HashMap<String, String>,
    /// Deadbolt 32-hex `request` -> daemon `request_id`
    ext_to_daemon_req: HashMap<String, String>,
    /// Daemon `request_id` -> preflight `origin`
    req_origin: HashMap<String, String>,
    /// `(daemon_request_id, tab_id_str)` -> `(tab: i64, document: String)`
    tab_documents: HashMap<(String, String), (i64, String)>,
    next_conn_id: u64,
    ephemeral_seq: u64,
}

impl BrowserHostSession {
    fn new() -> Self {
        Self {
            item_refs: HashMap::new(),
            ephemeral_fills: HashMap::new(),
            daemon_to_ext_req: HashMap::new(),
            ext_to_daemon_req: HashMap::new(),
            req_origin: HashMap::new(),
            tab_documents: HashMap::new(),
            next_conn_id: 1,
            ephemeral_seq: 1,
        }
    }

    fn register_item_ref(
        &mut self,
        vault_label: &str,
        vault_id: Option<String>,
        item_id: &str,
        real_credential_id: Option<String>,
        synthetic_credential_id: Option<String>,
    ) -> String {
        let ref_key = match &real_credential_id {
            Some(cid) => format!("{item_id}:{cid}"),
            None => item_id.to_owned(),
        };
        let ref_id = format_deadbolt_ref(vault_label, &ref_key);
        self.item_refs.insert(
            ref_id.clone(),
            MappedItemRef {
                item_id: item_id.to_owned(),
                vault_id,
                real_credential_id,
                synthetic_credential_id,
            },
        );
        ref_id
    }

    fn resolve_item_ref(&self, raw_ref: &str) -> ResolvedItemRef {
        if let Some(mapped) = self.item_refs.get(raw_ref) {
            ResolvedItemRef {
                item_id: mapped.item_id.clone(),
                vault_id: mapped.vault_id.clone(),
                real_credential_id: mapped.real_credential_id.clone(),
                synthetic_credential_id: mapped.synthetic_credential_id.clone(),
            }
        } else {
            ResolvedItemRef {
                item_id: raw_ref.to_owned(),
                vault_id: None,
                real_credential_id: None,
                synthetic_credential_id: None,
            }
        }
    }

    fn map_daemon_request(&mut self, daemon_request_id: &str) -> String {
        if let Some(existing) = self.daemon_to_ext_req.get(daemon_request_id) {
            return existing.clone();
        }
        let ext_hex = format_login_request_id(daemon_request_id);
        self.daemon_to_ext_req
            .insert(daemon_request_id.to_owned(), ext_hex.clone());
        self.ext_to_daemon_req
            .insert(ext_hex.clone(), daemon_request_id.to_owned());
        ext_hex
    }

    fn resolve_daemon_request(&self, ext_request: &str) -> String {
        self.ext_to_daemon_req
            .get(ext_request)
            .cloned()
            .unwrap_or_else(|| ext_request.to_owned())
    }

    fn record_preflight(&mut self, daemon_request_id: &str, origin: &str) -> (String, u64) {
        let ext_hex = self.map_daemon_request(daemon_request_id);
        self.req_origin
            .insert(daemon_request_id.to_owned(), origin.to_owned());
        let conn = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.saturating_add(1).max(1);
        (ext_hex, conn)
    }

    fn record_tab_candidate(&mut self, daemon_request_id: &str, tab: i64, document: String) {
        self.tab_documents.insert(
            (daemon_request_id.to_owned(), tab.to_string()),
            (tab, document),
        );
    }

    fn resolve_tab_and_document(&self, daemon_request_id: &str, tab_id: &str) -> (i64, String) {
        if let Some((tab, doc)) = self
            .tab_documents
            .get(&(daemon_request_id.to_owned(), tab_id.to_owned()))
        {
            return (*tab, doc.clone());
        }
        if let Ok(parsed) = tab_id.parse::<i64>() {
            return (parsed, format!("doc-{parsed}"));
        }
        if let Some(stripped) = tab_id.strip_prefix("tab-")
            && let Ok(parsed) = stripped.parse::<i64>()
        {
            return (parsed, format!("doc-{tab_id}"));
        }
        (1, tab_id.to_owned())
    }

    fn mint_ephemeral_fill(
        &mut self,
        daemon_request_id: &str,
        origin: &str,
        item_id: &str,
        values: ResolvedFillValues,
    ) -> (String, String) {
        let ext_hex = self.map_daemon_request(daemon_request_id);
        let seq = self.ephemeral_seq;
        self.ephemeral_seq = self.ephemeral_seq.saturating_add(1);
        let ref_id = format_deadbolt_ref(
            &format!("ephemeral-go:{daemon_request_id}:{seq}"),
            &format!("ephemeral-item:{daemon_request_id}:{item_id}:{seq}"),
        );
        self.ephemeral_fills.insert(
            ref_id.clone(),
            EphemeralFillEntry {
                request_id: daemon_request_id.to_owned(),
                origin: origin.to_owned(),
                values,
            },
        );
        (ext_hex, ref_id)
    }

    fn take_ephemeral_fill(
        &mut self,
        ref_id: &str,
        expected_origin: &str,
    ) -> Result<Option<EphemeralFillEntry>, (&'static str, String)> {
        let Some(entry) = self.ephemeral_fills.get(ref_id) else {
            return Ok(None);
        };
        if entry.origin != expected_origin {
            return Err((
                "domain_mismatch",
                "ephemeral login fill origin does not match approved origin".to_owned(),
            ));
        }
        Ok(self.ephemeral_fills.remove(ref_id))
    }

    fn clear_ceremony(&mut self, daemon_request_id: &str) {
        self.ephemeral_fills.retain(|_, entry| {
            if entry.request_id == daemon_request_id {
                entry.zeroize();
                false
            } else {
                true
            }
        });
        if let Some(ext_hex) = self.daemon_to_ext_req.remove(daemon_request_id) {
            self.ext_to_daemon_req.remove(&ext_hex);
        }
        self.ext_to_daemon_req
            .retain(|_, d_id| d_id != daemon_request_id);
        self.req_origin.remove(daemon_request_id);
        self.tab_documents
            .retain(|(req, _), _| req != daemon_request_id);
    }

    fn clear_all_ceremonies(&mut self) {
        for (_, mut entry) in self.ephemeral_fills.drain() {
            entry.zeroize();
        }
        self.daemon_to_ext_req.clear();
        self.ext_to_daemon_req.clear();
        self.req_origin.clear();
        self.tab_documents.clear();
    }

    fn cancel_request(&mut self, daemon_request_id: &str) -> String {
        let ext_hex = self
            .daemon_to_ext_req
            .get(daemon_request_id)
            .cloned()
            .unwrap_or_else(|| format_login_request_id(daemon_request_id));
        self.clear_ceremony(daemon_request_id);
        ext_hex
    }
}

// --- Native Messaging Wire Types (Deadbolt v6 compliant) ---

#[derive(Deserialize)]
struct InboundHeader {
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(rename = "type", default)]
    msg_type: Option<String>,
}

#[derive(Deserialize)]
struct InboundHello {
    #[serde(default)]
    profile: Option<String>,
}

#[derive(Deserialize)]
struct InboundList {
    #[serde(default)]
    origin: String,
    #[serde(rename = "frameOrigin", default)]
    frame_origin: Option<String>,
}

#[derive(Deserialize)]
struct InboundFill {
    #[serde(default)]
    origin: String,
    #[serde(rename = "frameOrigin", default)]
    frame_origin: Option<String>,
    #[serde(rename = "formActionOrigin", default)]
    form_action_origin: Option<String>,
    #[serde(rename = "ref", default)]
    item_ref: String,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    want: Vec<String>,
    #[serde(default)]
    fields: Vec<String>,
    #[serde(rename = "tabId", default)]
    tab_id: Option<String>,
    #[serde(default)]
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct InboundPasskeyList {
    #[serde(default)]
    origin: String,
    #[serde(rename = "frameOrigin", default)]
    frame_origin: Option<String>,
    #[serde(rename = "rpId", default)]
    rp_id: Option<String>,
}

#[derive(Deserialize)]
struct InboundPasskeyGet {
    #[serde(default)]
    origin: String,
    #[serde(rename = "frameOrigin", default)]
    frame_origin: Option<String>,
    #[serde(rename = "rpId", default)]
    rp_id: Option<String>,
    #[serde(rename = "ref", default)]
    item_ref: String,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    challenge: String,
    #[serde(rename = "allowCredentials", default)]
    allow_credentials: Vec<String>,
    #[serde(rename = "userVerification", default)]
    user_verification: Option<String>,
}

#[derive(Deserialize)]
struct InboundV6Candidate {
    tab: i64,
    document: String,
    state: String,
    #[serde(default)]
    origin: Option<String>,
}

#[derive(Deserialize)]
struct InboundLegacyCandidate {
    #[serde(rename = "tabId", alias = "tab_id")]
    tab_id: String,
    status: String,
    origin: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum InboundCandidate {
    V6(InboundV6Candidate),
    Legacy(InboundLegacyCandidate),
}

#[derive(Deserialize)]
struct InboundLoginReportBody {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    conn: Option<u64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    candidates: Vec<InboundCandidate>,
}

#[derive(Deserialize)]
struct InboundLoginReport {
    #[serde(default)]
    request: String,
    report: InboundLoginReportBody,
}

fn parse_fill_state(raw: &str) -> Result<BrowserFillState, &'static str> {
    match raw {
        "pending" => Ok(BrowserFillState::Pending),
        "filled" => Ok(BrowserFillState::Filled),
        "submitted" => Ok(BrowserFillState::Submitted),
        "signed_in" | "signed-in" => Ok(BrowserFillState::SignedIn),
        "needs_2fa" | "needs-2fa" => Ok(BrowserFillState::Needs2fa),
        "captcha" => Ok(BrowserFillState::Captcha),
        "refused" | "failed" | "cancelled" => Ok(BrowserFillState::Refused),
        _ => Err("unknown login-report state"),
    }
}

#[derive(Serialize)]
struct OutboundError<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    #[serde(rename = "type")]
    msg_type: &'static str,
    code: &'a str,
    message: &'a str,
    #[serde(rename = "requestId", skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
}

#[derive(Serialize)]
struct OutboundHello<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    #[serde(rename = "type")]
    msg_type: &'static str,
    protocol: u32,
    version: &'static str,
    status: &'static str,
    capabilities: &'static [&'static str],
}

#[derive(Serialize)]
struct DeadboltAccountSummary {
    #[serde(rename = "ref")]
    item_ref: String,
    vault: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(rename = "hasPassword")]
    has_password: bool,
    #[serde(rename = "hasTotp")]
    has_totp: bool,
    urls: Vec<String>,
}

#[derive(Serialize)]
struct OutboundList<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    #[serde(rename = "type")]
    msg_type: &'static str,
    site: String,
    accounts: Vec<DeadboltAccountSummary>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct OutboundFill {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    id: Option<RequestId>,
    #[serde(rename = "type")]
    #[zeroize(skip)]
    msg_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    totp: Option<String>,
}

impl OutboundFill {
    fn from_resolved(id: Option<RequestId>, values: &ResolvedFillValues, want: &[String]) -> Self {
        let include = |field: &str| {
            want.is_empty()
                || want
                    .iter()
                    .any(|w| w == field || (field == "totp" && w == "otp"))
        };
        Self {
            id,
            msg_type: "fill",
            username: include("username")
                .then(|| values.username.clone())
                .flatten(),
            password: include("password")
                .then(|| values.password.clone())
                .flatten(),
            totp: include("totp").then(|| values.totp.clone()).flatten(),
        }
    }
}

#[derive(Serialize)]
struct DeadboltPasskeySummary {
    #[serde(rename = "ref")]
    item_ref: String,
    vault: String,
    #[serde(rename = "credentialId")]
    credential_id: String,
    username: String,
}

#[derive(Serialize)]
struct OutboundPasskeys<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    #[serde(rename = "type")]
    msg_type: &'static str,
    #[serde(rename = "rpId")]
    rp_id: &'a str,
    #[serde(rename = "canVerify")]
    can_verify: bool,
    passkeys: Vec<DeadboltPasskeySummary>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct OutboundPasskeyAssertion {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    id: Option<RequestId>,
    #[serde(rename = "type")]
    #[zeroize(skip)]
    msg_type: &'static str,
    #[serde(rename = "credentialId")]
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(rename = "userHandle")]
    user_handle: String,
    #[zeroize(skip)]
    verified: bool,
}

impl OutboundPasskeyAssertion {
    fn from_success(
        id: Option<RequestId>,
        sig: &SignPasskeySuccess,
        fallback_client_data_json_b64url: &str,
    ) -> Self {
        let verified = passkey_uv_verified(&sig.authenticator_data_b64url);
        let client_data_json = if sig.client_data_json_b64url.is_empty() {
            fallback_client_data_json_b64url.to_owned()
        } else {
            sig.client_data_json_b64url.clone()
        };
        // Deadbolt v6 `isB64url` requires non-empty base64url strings on all 5 fields.
        let user_handle = if sig.user_handle_b64url.is_empty() {
            b64::encode(b"\0")
        } else {
            sig.user_handle_b64url.clone()
        };
        Self {
            id,
            msg_type: "passkey-assertion",
            credential_id: sig.credential_id_b64url.clone(),
            client_data_json,
            authenticator_data: sig.authenticator_data_b64url.clone(),
            signature: sig.signature_der_b64url.clone(),
            user_handle,
            verified,
        }
    }
}

#[derive(Serialize)]
struct OutboundLoginReportAck<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    #[serde(rename = "type")]
    msg_type: &'static str,
}

#[derive(Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
enum PushedLoginPayload {
    Preflight {
        request: String,
        origin: String,
        conn: u64,
    },
    Go {
        request: String,
        origin: String,
        login: String,
        tab: i64,
        document: String,
    },
    Cancel {
        request: String,
    },
}

#[derive(Serialize)]
struct OutboundPushedLogin {
    #[serde(rename = "type")]
    msg_type: &'static str,
    login: PushedLoginPayload,
}

// --- Full-Duplex `browser.sock` Connection Bridge ---

/// Lightweight peek used by the background `browser.sock` reader thread to demultiplex
/// server-pushed messages (`op` present) from request responses (`id` present) without
/// copying secret fields into an untyped `serde_json::Value`.
#[derive(Deserialize)]
struct ServerFramePeek {
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    id: Option<String>,
}

type PendingMap = HashMap<String, mpsc::SyncSender<Zeroizing<String>>>;

enum ConnectError {
    Client(ClientError),
    HelloRejected(FillFailureResponse),
}

struct ActiveConnection {
    writer: Mutex<UnixStream>,
    pending: Arc<Mutex<PendingMap>>,
    alive: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl ActiveConnection {
    fn connect<W: Write + Send + 'static>(
        socket_path: &Path,
        stdout: Arc<Mutex<W>>,
        session: Arc<Mutex<BrowserHostSession>>,
    ) -> Result<Self, ConnectError> {
        let stream = verify_and_connect(socket_path, None, Some(DEFAULT_WRITE_TIMEOUT))
            .map_err(ConnectError::Client)?;
        let read_stream = stream
            .try_clone()
            .map_err(|err| ConnectError::Client(ClientError::Io(err)))?;
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let pending_bg = Arc::clone(&pending);
        let alive_bg = Arc::clone(&alive);
        let reader_thread = std::thread::spawn(move || {
            browser_sock_reader_loop(read_stream, pending_bg, alive_bg, stdout, session);
        });

        let conn = Self {
            writer: Mutex::new(stream),
            pending,
            alive,
            reader_thread: Mutex::new(Some(reader_thread)),
        };

        // Register this connection with `latchd` immediately so both initial connections and
        // post-restart reconnects receive pushed `browser fill` ceremonies.
        let req_id = next_request_id("hello");
        let req = BrowserRequest::HostHello(BrowserHostHelloRequest {
            v: PROTOCOL_VERSION,
            id: req_id.clone(),
            host_name: "latch-browser-host".to_owned(),
            capabilities: vec!["push_fill".to_owned()],
        });
        let line = conn
            .send_and_wait(&req_id, &req, DEFAULT_READ_TIMEOUT)
            .map_err(ConnectError::Client)?;
        let reply: BrowserHostHelloResponse =
            decode_ndjson_line_with_limit(&line, MAX_RPC_RESPONSE_BYTES)
                .map_err(|err| ConnectError::Client(ClientError::Protocol(err)))?;
        drop(line);

        match reply {
            BrowserHostHelloResponse::Ok(_) => Ok(conn),
            BrowserHostHelloResponse::Err(err) => Err(ConnectError::HelloRejected(err)),
        }
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn send_and_wait(
        &self,
        req_id: &str,
        request: &BrowserRequest,
        timeout: Duration,
    ) -> Result<Zeroizing<String>, ClientError> {
        if !self.is_alive() {
            return Err(ClientError::EmptyReply);
        }

        let (tx, rx) = mpsc::sync_channel::<Zeroizing<String>>(1);
        {
            let mut map = self
                .pending
                .lock()
                .map_err(|_| ClientError::Io(std::io::Error::other("pending mutex poisoned")))?;
            map.insert(req_id.to_owned(), tx);
        }

        let write_result = {
            let mut stream = self
                .writer
                .lock()
                .map_err(|_| ClientError::Io(std::io::Error::other("writer mutex poisoned")))?;
            write_ndjson_line(&mut *stream, request)
        };
        if let Err(err) = write_result {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(req_id);
            }
            self.alive.store(false, Ordering::Release);
            return Err(err);
        }

        match rx.recv_timeout(timeout) {
            Ok(line) => Ok(line),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(req_id);
                }
                Err(ClientError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "timed out waiting for browser.sock reply",
                )))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.alive.store(false, Ordering::Release);
                Err(ClientError::EmptyReply)
            }
        }
    }

    fn shutdown(&self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(stream) = self.writer.lock() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Ok(mut map) = self.pending.lock() {
            map.clear();
        }
        if let Ok(mut slot) = self.reader_thread.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn browser_sock_reader_loop<W: Write + Send + 'static>(
    read_stream: UnixStream,
    pending: Arc<Mutex<PendingMap>>,
    alive: Arc<AtomicBool>,
    stdout: Arc<Mutex<W>>,
    session: Arc<Mutex<BrowserHostSession>>,
) {
    let mut reader = ZeroizingLineReader::new(read_stream, MAX_RPC_RESPONSE_BYTES);
    while let Ok(Some(line)) = reader.read_line() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(peek) =
            decode_ndjson_line_with_limit::<ServerFramePeek>(&line, MAX_RPC_RESPONSE_BYTES)
        else {
            continue;
        };
        if peek.op.is_some() {
            if let Ok(server_msg) =
                decode_ndjson_line_with_limit::<BrowserServerMessage>(&line, MAX_RPC_RESPONSE_BYTES)
            {
                let pushed = match &server_msg {
                    BrowserServerMessage::Preflight {
                        request_id, origin, ..
                    } => {
                        let mapped = session
                            .lock()
                            .ok()
                            .map(|mut s| s.record_preflight(request_id, origin));
                        mapped.map(|(request, conn)| OutboundPushedLogin {
                            msg_type: "login",
                            login: PushedLoginPayload::Preflight {
                                request,
                                origin: origin.clone(),
                                conn,
                            },
                        })
                    }
                    BrowserServerMessage::Go {
                        request_id,
                        origin,
                        tab_id,
                        item_id,
                        values,
                        ..
                    } => {
                        let mapped = session.lock().ok().map(|mut s| {
                            let (tab, document) = s.resolve_tab_and_document(request_id, tab_id);
                            let (request, login_ref) =
                                s.mint_ephemeral_fill(request_id, origin, item_id, values.clone());
                            (request, login_ref, tab, document)
                        });
                        mapped.map(|(request, login, tab, document)| OutboundPushedLogin {
                            msg_type: "login",
                            login: PushedLoginPayload::Go {
                                request,
                                origin: origin.clone(),
                                login,
                                tab,
                                document,
                            },
                        })
                    }
                    BrowserServerMessage::Cancel { request_id, .. } => {
                        let ext_req = session
                            .lock()
                            .ok()
                            .map(|mut s| s.cancel_request(request_id));
                        ext_req.map(|request| OutboundPushedLogin {
                            msg_type: "login",
                            login: PushedLoginPayload::Cancel { request },
                        })
                    }
                    BrowserServerMessage::ReadDomainCookies(_) => None,
                };
                if let Some(frame) = pushed {
                    let _ = write_native_value(&stdout, &frame);
                }
            }
            continue;
        }

        if let Some(id) = peek.id {
            let sender = pending.lock().ok().and_then(|mut map| map.remove(&id));
            if let Some(tx) = sender {
                let _ = tx.send(line);
            }
        }
    }

    alive.store(false, Ordering::Release);
    if let Ok(mut map) = pending.lock() {
        map.clear();
    }
    if let Ok(mut sess) = session.lock() {
        sess.clear_all_ceremonies();
    }
}

struct BrowserBridge<W: Write + Send + 'static> {
    socket_path: PathBuf,
    session_id: String,
    stdout: Arc<Mutex<W>>,
    session: Arc<Mutex<BrowserHostSession>>,
    conn: Mutex<Option<Arc<ActiveConnection>>>,
}

impl<W: Write + Send + 'static> BrowserBridge<W> {
    fn new(socket_path: PathBuf, session_id: String, stdout: Arc<Mutex<W>>) -> Self {
        Self {
            socket_path,
            session_id,
            stdout,
            session: Arc::new(Mutex::new(BrowserHostSession::new())),
            conn: Mutex::new(None),
        }
    }

    fn ensure_connected(&self) -> Result<(Arc<ActiveConnection>, bool), ConnectError> {
        let mut guard = self.conn.lock().map_err(|_| {
            ConnectError::Client(ClientError::Io(std::io::Error::other(
                "connection mutex poisoned",
            )))
        })?;
        if let Some(existing) = guard.as_ref()
            && existing.is_alive()
        {
            return Ok((Arc::clone(existing), false));
        }
        if let Some(old) = guard.take() {
            old.shutdown();
        }
        let fresh = Arc::new(ActiveConnection::connect(
            &self.socket_path,
            Arc::clone(&self.stdout),
            Arc::clone(&self.session),
        )?);
        *guard = Some(Arc::clone(&fresh));
        Ok((fresh, true))
    }

    fn send_request<Resp: serde::de::DeserializeOwned>(
        &self,
        req_id: &str,
        request: &BrowserRequest,
        timeout: Duration,
    ) -> Result<Resp, ConnectError> {
        let (conn, freshly_connected) = self.ensure_connected()?;
        let line = match conn.send_and_wait(req_id, request, timeout) {
            Ok(line) => line,
            Err(err) => {
                // Only tear down the shared connection if the socket actually died;
                // a per-request timeout must not disrupt concurrent calls or push events.
                if !conn.is_alive() {
                    if let Ok(mut guard) = self.conn.lock()
                        && guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, &conn))
                    {
                        guard.take();
                    }
                    if !freshly_connected {
                        let (fresh, _) = self.ensure_connected()?;
                        match fresh.send_and_wait(req_id, request, timeout) {
                            Ok(retry_line) => retry_line,
                            Err(retry_err) => {
                                if !fresh.is_alive()
                                    && let Ok(mut guard) = self.conn.lock()
                                    && guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, &fresh))
                                {
                                    guard.take();
                                }
                                return Err(ConnectError::Client(retry_err));
                            }
                        }
                    } else {
                        return Err(ConnectError::Client(err));
                    }
                } else {
                    return Err(ConnectError::Client(err));
                }
            }
        };
        let decoded = decode_ndjson_line_with_limit(&line, MAX_RPC_RESPONSE_BYTES)
            .map_err(|err| ConnectError::Client(ClientError::Protocol(err)))?;
        drop(line);
        Ok(decoded)
    }

    fn shutdown(&self) {
        if let Ok(mut guard) = self.conn.lock()
            && let Some(conn) = guard.take()
        {
            conn.shutdown();
        }
    }

    fn send_error(
        &self,
        id: Option<&RequestId>,
        code: &str,
        message: &str,
        request_id: Option<&str>,
    ) -> Result<(), BrowserHostError> {
        let err = OutboundError {
            id,
            msg_type: "error",
            code,
            message,
            request_id,
        };
        write_native_value(&self.stdout, &err)
    }

    fn send_fill_failure(
        &self,
        id: Option<&RequestId>,
        failure: &FillFailureResponse,
    ) -> Result<(), BrowserHostError> {
        self.send_error(
            id,
            map_failure_code(failure.code),
            &failure.message,
            failure.request_id.as_deref(),
        )
    }

    fn handle_hello(&self, id: Option<&RequestId>, raw_json: &str) -> Result<(), BrowserHostError> {
        let parsed: InboundHello = match serde_json::from_str(raw_json) {
            Ok(h) => h,
            Err(err) => {
                return self.send_error(
                    id,
                    "bad_request",
                    &format!("invalid hello request: {err}"),
                    None,
                );
            }
        };
        if let Some(profile) = parsed.profile.as_deref()
            && profile.bytes().any(|b| b.is_ascii_control())
        {
            return self.send_error(
                id,
                "bad_request",
                "hello `profile` contains control characters",
                None,
            );
        }

        let status = match self.ensure_connected() {
            Ok(_) => "ready",
            Err(ConnectError::HelloRejected(err)) => {
                if err.code == FillFailureCode::Locked {
                    "locked"
                } else {
                    "unavailable"
                }
            }
            Err(ConnectError::Client(_)) => "unavailable",
        };

        let reply = OutboundHello {
            id,
            msg_type: "hello",
            protocol: NATIVE_PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION"),
            status,
            capabilities: &HELLO_CAPABILITIES,
        };
        write_native_value(&self.stdout, &reply)
    }

    fn execute_list(
        &self,
        id: Option<&RequestId>,
        origin: String,
        frame_origin: String,
        site: String,
    ) -> Result<(), BrowserHostError> {
        let req_id = next_request_id("list");
        let wire = BrowserRequest::ListForOrigin(ListForOriginRequest {
            v: PROTOCOL_VERSION,
            id: req_id.clone(),
            origin,
            frame_origin,
            session_id: self.session_id.clone(),
            fields: Vec::new(),
            rp_id: None,
        });

        match self.send_request::<ListForOriginReply>(&req_id, &wire, DEFAULT_READ_TIMEOUT) {
            Ok(ListForOriginReply::Ok(resp)) => {
                let accounts = self.map_accounts(resp.items);
                let out = OutboundList {
                    id,
                    msg_type: "list",
                    site,
                    accounts,
                };
                write_native_value(&self.stdout, &out)
            }
            Ok(ListForOriginReply::Err(err)) | Err(ConnectError::HelloRejected(err)) => {
                self.send_fill_failure(id, &err)
            }
            Err(ConnectError::Client(err)) => self.send_error(id, "failed", &err.to_string(), None),
        }
    }

    fn map_accounts(&self, items: Vec<OriginItemSummary>) -> Vec<DeadboltAccountSummary> {
        let mut session = self.session.lock().ok();
        items
            .into_iter()
            .map(|item| {
                let vault_id = item.vault_id.clone().filter(|s| !s.is_empty());
                let vault = vault_id
                    .as_deref()
                    .or_else(|| item.source.as_deref().filter(|s| !s.is_empty()))
                    .unwrap_or("default")
                    .to_owned();
                let item_ref = match session.as_deref_mut() {
                    Some(s) => s.register_item_ref(&vault, vault_id, &item.item_id, None, None),
                    None => format_deadbolt_ref(&vault, &item.item_id),
                };
                let has_password = item.fields.iter().any(|f| f == "password");
                let has_totp = item.fields.iter().any(|f| f == "totp" || f == "otp");
                let urls = if item.origin.is_empty() {
                    Vec::new()
                } else {
                    vec![item.origin]
                };
                DeadboltAccountSummary {
                    item_ref,
                    vault,
                    title: item.name,
                    username: None,
                    has_password,
                    has_totp,
                    urls,
                }
            })
            .collect()
    }

    fn execute_fill(&self, id: Option<RequestId>, job: FillJob) -> Result<(), BrowserHostError> {
        let req_id = next_request_id("fill");
        let wire = BrowserRequest::ResolveFill(ResolveFillRequest {
            v: PROTOCOL_VERSION,
            id: req_id.clone(),
            origin: job.origin,
            frame_origin: job.frame_origin,
            form_action_origin: job.form_action_origin,
            item_id: job.wire_item_id,
            fields: job.fields,
            purpose: job.purpose,
            session_id: self.session_id.clone(),
            tab_id: job.tab_id,
            nonce: make_nonce(),
            wait_timeout_secs: Some(DEFAULT_WAIT_TIMEOUT_SECS),
            vault_id: job.vault_id,
        });
        let timeout = Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS + APPROVAL_READ_HEADROOM_SECS);

        match self.send_request::<ResolveFillResponse>(&req_id, &wire, timeout) {
            Ok(ResolveFillResponse::Ok(success)) => {
                let out = OutboundFill::from_resolved(id, &success.values, &job.want);
                let result = write_native_value(&self.stdout, &out);
                drop(out);
                drop(success);
                result
            }
            Ok(ResolveFillResponse::Err(err)) | Err(ConnectError::HelloRejected(err)) => {
                self.send_fill_failure(id.as_ref(), &err)
            }
            Err(ConnectError::Client(err)) => {
                self.send_error(id.as_ref(), "failed", &err.to_string(), None)
            }
        }
    }

    fn execute_passkey_list(
        &self,
        id: Option<&RequestId>,
        origin: String,
        frame_origin: String,
        rp_id: String,
    ) -> Result<(), BrowserHostError> {
        let req_id = next_request_id("pklist");
        let wire = BrowserRequest::ListForOrigin(ListForOriginRequest {
            v: PROTOCOL_VERSION,
            id: req_id.clone(),
            origin,
            frame_origin,
            session_id: self.session_id.clone(),
            fields: vec!["passkey".to_owned()],
            rp_id: Some(rp_id.clone()),
        });

        match self.send_request::<ListForOriginReply>(&req_id, &wire, DEFAULT_READ_TIMEOUT) {
            Ok(ListForOriginReply::Ok(resp)) => {
                let passkeys = self.map_passkeys(resp.items, &rp_id);
                let out = OutboundPasskeys {
                    id,
                    msg_type: "passkeys",
                    rp_id: &rp_id,
                    can_verify: true,
                    passkeys,
                };
                write_native_value(&self.stdout, &out)
            }
            Ok(ListForOriginReply::Err(err)) | Err(ConnectError::HelloRejected(err)) => {
                self.send_fill_failure(id, &err)
            }
            Err(ConnectError::Client(err)) => self.send_error(id, "failed", &err.to_string(), None),
        }
    }

    fn map_passkeys(
        &self,
        items: Vec<OriginItemSummary>,
        effective_rp_id: &str,
    ) -> Vec<DeadboltPasskeySummary> {
        let mut session = self.session.lock().ok();
        let mut out = Vec::new();
        for item in items
            .into_iter()
            .filter(|item| item.has_passkey || !item.passkeys.is_empty())
        {
            let vault_id = item.vault_id.clone().filter(|s| !s.is_empty());
            let vault = vault_id
                .as_deref()
                .or_else(|| item.source.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or("default")
                .to_owned();
            let username = if item.name.is_empty() {
                item.item_id.clone()
            } else {
                item.name.clone()
            };

            if !item.passkeys.is_empty() {
                for pk in item.passkeys {
                    if pk.credential_id.is_empty()
                        || !pk.rp_id.eq_ignore_ascii_case(effective_rp_id)
                    {
                        continue;
                    }
                    let credential_id = pk.credential_id;
                    let item_ref = match session.as_deref_mut() {
                        Some(s) => s.register_item_ref(
                            &vault,
                            vault_id.clone(),
                            &item.item_id,
                            Some(credential_id.clone()),
                            None,
                        ),
                        None => format_deadbolt_ref(
                            &vault,
                            &format!("{}:{credential_id}", item.item_id),
                        ),
                    };
                    out.push(DeadboltPasskeySummary {
                        item_ref,
                        vault: vault.clone(),
                        credential_id,
                        username: username.clone(),
                    });
                }
                continue;
            }

            let real_ids: Vec<String> = item
                .passkey_credential_ids
                .into_iter()
                .filter(|cid| !cid.is_empty())
                .collect();
            if real_ids.is_empty() {
                let credential_id = derive_synthetic_credential_id(&vault, &item.item_id);
                let item_ref = match session.as_deref_mut() {
                    Some(s) => s.register_item_ref(
                        &vault,
                        vault_id.clone(),
                        &item.item_id,
                        None,
                        Some(credential_id.clone()),
                    ),
                    None => format_deadbolt_ref(&vault, &item.item_id),
                };
                out.push(DeadboltPasskeySummary {
                    item_ref,
                    vault,
                    credential_id,
                    username,
                });
            } else {
                for credential_id in real_ids {
                    let item_ref = match session.as_deref_mut() {
                        Some(s) => s.register_item_ref(
                            &vault,
                            vault_id.clone(),
                            &item.item_id,
                            Some(credential_id.clone()),
                            None,
                        ),
                        None => format_deadbolt_ref(
                            &vault,
                            &format!("{}:{credential_id}", item.item_id),
                        ),
                    };
                    out.push(DeadboltPasskeySummary {
                        item_ref,
                        vault: vault.clone(),
                        credential_id,
                        username: username.clone(),
                    });
                }
            }
        }
        out
    }

    fn execute_passkey_get(
        &self,
        id: Option<RequestId>,
        job: PasskeyGetJob,
    ) -> Result<(), BrowserHostError> {
        let req_id = next_request_id("pkget");
        let wire = BrowserRequest::SignPasskey(SignPasskeyRequest {
            v: PROTOCOL_VERSION,
            id: req_id.clone(),
            origin: job.origin,
            frame_origin: job.frame_origin,
            rp_id: job.rp_id,
            item_id: job.item_id,
            allow_credential_ids_b64url: job.allow_credential_ids_b64url,
            challenge_b64url: job.challenge_b64url,
            user_verification: job.user_verification,
            purpose: "browser extension passkey sign-in".to_owned(),
            session_id: self.session_id.clone(),
            nonce: make_nonce(),
            wait_timeout_secs: Some(DEFAULT_WAIT_TIMEOUT_SECS),
            vault_id: job.vault_id,
        });
        let timeout = Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS + APPROVAL_READ_HEADROOM_SECS);

        match self.send_request::<SignPasskeyResponse>(&req_id, &wire, timeout) {
            Ok(SignPasskeyResponse::Ok(sig)) => {
                let out = OutboundPasskeyAssertion::from_success(
                    id,
                    &sig,
                    &job.fallback_client_data_json_b64url,
                );
                let result = write_native_value(&self.stdout, &out);
                drop(out);
                drop(sig);
                result
            }
            Ok(SignPasskeyResponse::Err(err)) | Err(ConnectError::HelloRejected(err)) => {
                self.send_fill_failure(id.as_ref(), &err)
            }
            Err(ConnectError::Client(err)) => {
                self.send_error(id.as_ref(), "failed", &err.to_string(), None)
            }
        }
    }

    fn execute_login_report(
        &self,
        id: Option<&RequestId>,
        daemon_request_id: String,
        state: BrowserFillState,
        reason: Option<String>,
        candidates: Vec<BrowserTabCandidate>,
    ) -> Result<(), BrowserHostError> {
        let req_id = next_request_id("report");
        let clear_id = state.is_terminal().then(|| daemon_request_id.clone());
        let wire = BrowserRequest::LoginReport(BrowserLoginReportRequest {
            v: PROTOCOL_VERSION,
            id: req_id.clone(),
            request_id: daemon_request_id,
            state,
            reason,
            candidates,
        });

        let response =
            self.send_request::<BrowserAckResponse>(&req_id, &wire, DEFAULT_READ_TIMEOUT);
        if let Some(ref finished_id) = clear_id
            && let Ok(mut sess) = self.session.lock()
        {
            sess.clear_ceremony(finished_id);
        }

        match response {
            Ok(BrowserAckResponse::Ok(_)) => {
                let out = OutboundLoginReportAck {
                    id,
                    msg_type: "login-report",
                };
                write_native_value(&self.stdout, &out)
            }
            Ok(BrowserAckResponse::Err(err)) | Err(ConnectError::HelloRejected(err)) => {
                self.send_fill_failure(id, &err)
            }
            Err(ConnectError::Client(err)) => self.send_error(id, "failed", &err.to_string(), None),
        }
    }
}

struct FillJob {
    wire_item_id: String,
    vault_id: Option<String>,
    origin: String,
    frame_origin: String,
    form_action_origin: String,
    fields: Vec<String>,
    want: Vec<String>,
    tab_id: String,
    purpose: String,
}

struct PasskeyGetJob {
    origin: String,
    frame_origin: String,
    rp_id: String,
    item_id: String,
    vault_id: Option<String>,
    allow_credential_ids_b64url: Vec<String>,
    challenge_b64url: String,
    fallback_client_data_json_b64url: String,
    user_verification: String,
}

/// Validates and dispatches one inbound Native Messaging JSON frame.
/// Fast-path validation errors and ephemeral push-login fills reply immediately without blocking;
/// daemon-bound RPCs execute on bounded worker threads so slow approvals never stall push events
/// or subsequent messages.
fn dispatch_inbound_message<W: Write + Send + 'static>(
    bridge: &Arc<BrowserBridge<W>>,
    workers: &mut Vec<JoinHandle<()>>,
    raw_json: &str,
) -> Result<(), BrowserHostError> {
    workers.retain(|h| !h.is_finished());

    let header: InboundHeader = match serde_json::from_str(raw_json) {
        Ok(h) => h,
        Err(err) => {
            return bridge.send_error(
                Some(&RequestId::Null),
                "bad_request",
                &format!("malformed JSON frame: {err}"),
                None,
            );
        }
    };
    let id = match RequestId::parse_raw(header.id) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return bridge.send_error(Some(&RequestId::Null), "bad_request", msg, None);
        }
    };
    let Some(msg_type) = header.msg_type.as_deref() else {
        return bridge.send_error(id.as_ref(), "bad_request", "missing `type` field", None);
    };

    match msg_type {
        "hello" => {
            // `hello` establishes and registers the persistent push-mode connection synchronously
            // (or via worker if desired; `HostHello` never awaits human approval).
            bridge.handle_hello(id.as_ref(), raw_json)
        }
        "list" => {
            let req_in: InboundList = match serde_json::from_str(raw_json) {
                Ok(v) => v,
                Err(err) => {
                    return bridge.send_error(
                        id.as_ref(),
                        "bad_request",
                        &format!("invalid list request: {err}"),
                        None,
                    );
                }
            };
            let site = match validate_strict_origin(&req_in.origin) {
                Ok(host) => host,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let frame_origin = match validate_optional_same_origin(
                "frameOrigin",
                &req_in.origin,
                req_in.frame_origin.as_deref(),
            ) {
                Ok(fo) => fo,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            spawn_worker(bridge, workers, id, move |b, id| {
                let _ = b.execute_list(id.as_ref(), req_in.origin, frame_origin, site);
            })
        }
        "fill" => {
            let req_in: InboundFill = match serde_json::from_str(raw_json) {
                Ok(v) => v,
                Err(err) => {
                    return bridge.send_error(
                        id.as_ref(),
                        "bad_request",
                        &format!("invalid fill request: {err}"),
                        None,
                    );
                }
            };
            if let Err((code, msg)) = validate_strict_origin(&req_in.origin) {
                return bridge.send_error(id.as_ref(), code, &msg, None);
            }
            let frame_origin = match validate_optional_same_origin(
                "frameOrigin",
                &req_in.origin,
                req_in.frame_origin.as_deref(),
            ) {
                Ok(fo) => fo,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let form_action_origin = match validate_optional_same_origin(
                "formActionOrigin",
                &req_in.origin,
                req_in.form_action_origin.as_deref(),
            ) {
                Ok(fao) => fao,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let raw_ref = if !req_in.item_ref.trim().is_empty() {
                req_in.item_ref
            } else if let Some(legacy_id) = req_in.item_id.filter(|s| !s.trim().is_empty()) {
                legacy_id
            } else {
                return bridge.send_error(
                    id.as_ref(),
                    "bad_request",
                    "missing required `ref`",
                    None,
                );
            };

            let raw_want = if !req_in.want.is_empty() {
                req_in.want
            } else {
                req_in.fields
            };
            let want: Vec<String> = raw_want
                .into_iter()
                .map(|f| if f == "otp" { "totp".to_owned() } else { f })
                .collect();

            // Fast path: serve pre-approved one-time ephemeral `go` fills immediately without
            // hitting `browser.sock`, verifying exact origin match and zeroizing on consumption.
            let ephemeral_lookup = bridge
                .session
                .lock()
                .map_err(|_| BrowserHostError::Framing("session mutex poisoned".to_owned()))?
                .take_ephemeral_fill(&raw_ref, &req_in.origin);
            match ephemeral_lookup {
                Ok(Some(entry)) => {
                    let out = OutboundFill::from_resolved(id, &entry.values, &want);
                    let result = write_native_value(&bridge.stdout, &out);
                    drop(out);
                    drop(entry);
                    return result;
                }
                Ok(None) => {}
                Err((code, msg)) => {
                    return bridge.send_error(id.as_ref(), code, &msg, None);
                }
            }

            let fields: Vec<String> = if want.is_empty() {
                vec!["username".to_owned(), "password".to_owned()]
            } else {
                want.clone()
            };
            let resolved = bridge
                .session
                .lock()
                .map_err(|_| BrowserHostError::Framing("session mutex poisoned".to_owned()))?
                .resolve_item_ref(&raw_ref);
            let purpose = req_in
                .purpose
                .filter(|p| !p.trim().is_empty())
                .unwrap_or_else(|| "browser extension autofill".to_owned());
            let tab_id = req_in
                .tab_id
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "native-host".to_owned());

            let job = FillJob {
                wire_item_id: resolved.item_id,
                vault_id: resolved.vault_id,
                origin: req_in.origin,
                frame_origin,
                form_action_origin,
                fields,
                want,
                tab_id,
                purpose,
            };
            spawn_worker(bridge, workers, id, move |b, id| {
                let _ = b.execute_fill(id, job);
            })
        }
        "passkey-list" => {
            let req_in: InboundPasskeyList = match serde_json::from_str(raw_json) {
                Ok(v) => v,
                Err(err) => {
                    return bridge.send_error(
                        id.as_ref(),
                        "bad_request",
                        &format!("invalid passkey-list request: {err}"),
                        None,
                    );
                }
            };
            let origin_host = match validate_strict_origin(&req_in.origin) {
                Ok(h) => h,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let frame_origin = match validate_optional_same_origin(
                "frameOrigin",
                &req_in.origin,
                req_in.frame_origin.as_deref(),
            ) {
                Ok(fo) => fo,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let rp_id = req_in
                .rp_id
                .filter(|r| !r.trim().is_empty())
                .unwrap_or(origin_host);
            if webauthn_site(&rp_id, &req_in.origin).is_none() {
                return bridge.send_error(
                    id.as_ref(),
                    "domain_mismatch",
                    "rpId does not cover the requested origin",
                    None,
                );
            }
            spawn_worker(bridge, workers, id, move |b, id| {
                let _ = b.execute_passkey_list(id.as_ref(), req_in.origin, frame_origin, rp_id);
            })
        }
        "passkey-get" => {
            let req_in: InboundPasskeyGet = match serde_json::from_str(raw_json) {
                Ok(v) => v,
                Err(err) => {
                    return bridge.send_error(
                        id.as_ref(),
                        "bad_request",
                        &format!("invalid passkey-get request: {err}"),
                        None,
                    );
                }
            };
            let origin_host = match validate_strict_origin(&req_in.origin) {
                Ok(h) => h,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let frame_origin = match validate_optional_same_origin(
                "frameOrigin",
                &req_in.origin,
                req_in.frame_origin.as_deref(),
            ) {
                Ok(fo) => fo,
                Err((code, msg)) => return bridge.send_error(id.as_ref(), code, &msg, None),
            };
            let rp_id = req_in
                .rp_id
                .filter(|r| !r.trim().is_empty())
                .unwrap_or(origin_host);
            if webauthn_site(&rp_id, &req_in.origin).is_none() {
                return bridge.send_error(
                    id.as_ref(),
                    "domain_mismatch",
                    "rpId does not cover the requested origin",
                    None,
                );
            }
            let raw_ref = if !req_in.item_ref.trim().is_empty() {
                req_in.item_ref
            } else if let Some(legacy_id) = req_in.item_id.filter(|s| !s.trim().is_empty()) {
                legacy_id
            } else {
                return bridge.send_error(
                    id.as_ref(),
                    "bad_request",
                    "missing required `ref`",
                    None,
                );
            };
            if req_in.challenge.trim().is_empty()
                || b64::decode(&req_in.challenge).is_none_or(|v| v.is_empty())
            {
                return bridge.send_error(
                    id.as_ref(),
                    "bad_request",
                    "missing or invalid base64url `challenge`",
                    None,
                );
            }

            let user_verification = req_in
                .user_verification
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "preferred".to_owned());
            if !matches!(
                user_verification.as_str(),
                "required" | "preferred" | "discouraged"
            ) {
                return bridge.send_error(
                    id.as_ref(),
                    "bad_request",
                    "userVerification must be `required`, `preferred`, or `discouraged`",
                    None,
                );
            }

            let fallback_client_data_json_b64url =
                match build_client_data_json_b64url(&req_in.origin, &req_in.challenge) {
                    Ok(v) => v,
                    Err(msg) => return bridge.send_error(id.as_ref(), "bad_request", &msg, None),
                };

            let resolved = bridge
                .session
                .lock()
                .map_err(|_| BrowserHostError::Framing("session mutex poisoned".to_owned()))?
                .resolve_item_ref(&raw_ref);

            // Narrow `allowCredentials` strictly to the selected credential ref so multi-passkey
            // items never trigger ambiguity in `latchd`, and fail closed if the selected ref is
            // excluded by the RP's `allowCredentials`. For synthetic/unmapped refs, strip any
            // synthetic placeholder credentialId generated during `passkey-list`.
            let allow_credentials: Vec<String> = match resolved.real_credential_id {
                Some(cid) => {
                    if !req_in.allow_credentials.is_empty()
                        && !req_in.allow_credentials.iter().any(|c| c == &cid)
                    {
                        return bridge.send_error(
                            id.as_ref(),
                            "not_found",
                            "selected passkey is not in allowCredentials",
                            None,
                        );
                    }
                    vec![cid]
                }
                None => req_in
                    .allow_credentials
                    .into_iter()
                    .filter(|c| resolved.synthetic_credential_id.as_deref() != Some(c.as_str()))
                    .collect(),
            };

            let job = PasskeyGetJob {
                origin: req_in.origin,
                frame_origin,
                rp_id,
                item_id: resolved.item_id,
                vault_id: resolved.vault_id,
                allow_credential_ids_b64url: allow_credentials,
                challenge_b64url: req_in.challenge,
                fallback_client_data_json_b64url,
                user_verification,
            };
            spawn_worker(bridge, workers, id, move |b, id| {
                let _ = b.execute_passkey_get(id, job);
            })
        }
        "login-report" => {
            let req_in: InboundLoginReport = match serde_json::from_str(raw_json) {
                Ok(v) => v,
                Err(err) => {
                    return bridge.send_error(
                        id.as_ref(),
                        "bad_request",
                        &format!("invalid login-report request: {err}"),
                        None,
                    );
                }
            };
            if req_in.request.trim().is_empty() {
                return bridge.send_error(
                    id.as_ref(),
                    "bad_request",
                    "missing required `request`",
                    None,
                );
            }

            let (daemon_request_id, saved_origin, candidates, state, reason) = {
                let mut sess = bridge
                    .session
                    .lock()
                    .map_err(|_| BrowserHostError::Framing("session mutex poisoned".to_owned()))?;
                let daemon_req_id = sess.resolve_daemon_request(&req_in.request);
                let saved_origin = sess.req_origin.get(&daemon_req_id).cloned();

                let result = match req_in.report.kind.as_deref() {
                    Some("candidates") => {
                        if req_in.report.conn.is_some_and(|c| c == 0) {
                            return bridge.send_error(
                                id.as_ref(),
                                "bad_request",
                                "login-report `conn` must be a positive integer",
                                None,
                            );
                        }
                        let mut mapped = Vec::with_capacity(req_in.report.candidates.len());
                        for c in req_in.report.candidates {
                            match c {
                                InboundCandidate::V6(v6) => {
                                    sess.record_tab_candidate(&daemon_req_id, v6.tab, v6.document);
                                    let origin = v6
                                        .origin
                                        .or_else(|| saved_origin.clone())
                                        .unwrap_or_default();
                                    mapped.push(BrowserTabCandidate {
                                        tab_id: v6.tab.to_string(),
                                        status: v6.state,
                                        origin,
                                    });
                                }
                                InboundCandidate::Legacy(leg) => {
                                    mapped.push(BrowserTabCandidate {
                                        tab_id: leg.tab_id,
                                        status: leg.status,
                                        origin: leg.origin,
                                    });
                                }
                            }
                        }
                        (
                            daemon_req_id,
                            saved_origin,
                            mapped,
                            BrowserFillState::Pending,
                            req_in.report.reason,
                        )
                    }
                    Some("status") => {
                        let Some(raw_state) = req_in.report.state.as_deref() else {
                            return bridge.send_error(
                                id.as_ref(),
                                "bad_request",
                                "missing `report.state` for status login-report",
                                None,
                            );
                        };
                        let state = match parse_fill_state(raw_state) {
                            Ok(s) => s,
                            Err(msg) => {
                                return bridge.send_error(id.as_ref(), "bad_request", msg, None);
                            }
                        };
                        (
                            daemon_req_id,
                            saved_origin,
                            Vec::new(),
                            state,
                            req_in.report.reason,
                        )
                    }
                    Some(other) => {
                        return bridge.send_error(
                            id.as_ref(),
                            "bad_request",
                            &format!("unsupported login-report kind `{other}`"),
                            None,
                        );
                    }
                    None => {
                        let Some(raw_state) = req_in.report.state.as_deref() else {
                            return bridge.send_error(
                                id.as_ref(),
                                "bad_request",
                                "missing `report.kind` or `report.state`",
                                None,
                            );
                        };
                        let state = match parse_fill_state(raw_state) {
                            Ok(s) => s,
                            Err(msg) => {
                                return bridge.send_error(id.as_ref(), "bad_request", msg, None);
                            }
                        };
                        let mut mapped = Vec::with_capacity(req_in.report.candidates.len());
                        for c in req_in.report.candidates {
                            match c {
                                InboundCandidate::V6(v6) => {
                                    sess.record_tab_candidate(&daemon_req_id, v6.tab, v6.document);
                                    let origin = v6
                                        .origin
                                        .or_else(|| saved_origin.clone())
                                        .unwrap_or_default();
                                    mapped.push(BrowserTabCandidate {
                                        tab_id: v6.tab.to_string(),
                                        status: v6.state,
                                        origin,
                                    });
                                }
                                InboundCandidate::Legacy(leg) => {
                                    mapped.push(BrowserTabCandidate {
                                        tab_id: leg.tab_id,
                                        status: leg.status,
                                        origin: leg.origin,
                                    });
                                }
                            }
                        }
                        (
                            daemon_req_id,
                            saved_origin,
                            mapped,
                            state,
                            req_in.report.reason,
                        )
                    }
                };
                if result.3.is_terminal() {
                    sess.clear_ceremony(&result.0);
                }
                result
            };
            let _ = saved_origin;

            spawn_worker(bridge, workers, id, move |b, id| {
                let _ = b.execute_login_report(
                    id.as_ref(),
                    daemon_request_id,
                    state,
                    reason,
                    candidates,
                );
            })
        }
        other => bridge.send_error(
            id.as_ref(),
            "bad_request",
            &format!("unsupported message type `{other}`"),
            None,
        ),
    }
}

fn spawn_worker<W, F>(
    bridge: &Arc<BrowserBridge<W>>,
    workers: &mut Vec<JoinHandle<()>>,
    id: Option<RequestId>,
    task: F,
) -> Result<(), BrowserHostError>
where
    W: Write + Send + 'static,
    F: FnOnce(Arc<BrowserBridge<W>>, Option<RequestId>) + Send + 'static,
{
    if workers.len() >= MAX_CONCURRENT_WORKERS {
        return bridge.send_error(
            id.as_ref(),
            "rate_limited",
            "too many concurrent browser host requests in flight",
            None,
        );
    }
    let b = Arc::clone(bridge);
    workers.push(std::thread::spawn(move || task(b, id)));
    Ok(())
}

/// Runs the Native Messaging stdio loop against `socket_path` until stdin closes.
pub fn run_browser_host_loop<R: Read, W: Write + Send + 'static>(
    mut stdin: R,
    stdout: W,
    socket_path: PathBuf,
    session_id: String,
) -> Result<(), BrowserHostError> {
    let shared_stdout = Arc::new(Mutex::new(stdout));
    let bridge = Arc::new(BrowserBridge::new(
        socket_path,
        session_id,
        Arc::clone(&shared_stdout),
    ));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();

    let loop_result = loop {
        match read_native_frame(&mut stdin) {
            Ok(FrameRead::Eof) => break Ok(()),
            Ok(FrameRead::Empty) => {
                if let Err(err) = bridge.send_error(
                    Some(&RequestId::Null),
                    "bad_request",
                    "empty native messaging frame",
                    None,
                ) {
                    break Err(err);
                }
            }
            Ok(FrameRead::TooLarge { len, max }) => {
                if let Err(err) = bridge.send_error(
                    Some(&RequestId::Null),
                    "bad_request",
                    &format!("inbound frame size {len} exceeds {max} byte limit"),
                    None,
                ) {
                    break Err(err);
                }
            }
            Ok(FrameRead::Message(payload)) => {
                let res = dispatch_inbound_message(&bridge, &mut workers, &payload);
                drop(payload);
                if let Err(err) = res {
                    break Err(err);
                }
            }
            Err(err) => break Err(err),
        }
    };

    for handle in workers {
        let _ = handle.join();
    }
    bridge.shutdown();
    loop_result
}

/// Parsed CLI options for `latch-browser-host` host mode and `--print-manifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCliArgs {
    pub print_manifest: bool,
    /// Browser whose manifest format `--print-manifest` emits (default `chrome`).
    pub browser: Browser,
    pub extension_ids: Vec<String>,
    pub manifest_binary_path: Option<PathBuf>,
    pub socket_override: Option<PathBuf>,
    pub show_help: bool,
    pub caller_args: Vec<String>,
}

/// Parses `latch-browser-host` command-line arguments without pulling in heavy CLI parsers.
pub fn parse_cli_args(args: &[String]) -> Result<ParsedCliArgs, BrowserHostError> {
    let mut parsed = ParsedCliArgs {
        print_manifest: false,
        browser: Browser::Chrome,
        extension_ids: Vec::new(),
        manifest_binary_path: None,
        socket_override: None,
        show_help: false,
        caller_args: Vec::new(),
    };

    let mut idx = 1usize;
    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "--print-manifest" => {
                parsed.print_manifest = true;
                idx = idx.saturating_add(1);
            }
            "--extension-id" => {
                let val = args.get(idx.saturating_add(1)).ok_or_else(|| {
                    BrowserHostError::InvalidArgument("--extension-id requires a value".to_owned())
                })?;
                parsed.extension_ids.push(val.clone());
                idx = idx.saturating_add(2);
            }
            "--browser" => {
                let val = args.get(idx.saturating_add(1)).ok_or_else(|| {
                    BrowserHostError::InvalidArgument("--browser requires a value".to_owned())
                })?;
                parsed.browser = parse_single_browser(val)?;
                idx = idx.saturating_add(2);
            }
            "--path" => {
                let val = args.get(idx.saturating_add(1)).ok_or_else(|| {
                    BrowserHostError::InvalidArgument("--path requires a value".to_owned())
                })?;
                parsed.manifest_binary_path = Some(PathBuf::from(val));
                idx = idx.saturating_add(2);
            }
            "--socket" => {
                let val = args.get(idx.saturating_add(1)).ok_or_else(|| {
                    BrowserHostError::InvalidArgument("--socket requires a value".to_owned())
                })?;
                parsed.socket_override = Some(PathBuf::from(val));
                idx = idx.saturating_add(2);
            }
            "--help" | "-h" => {
                parsed.show_help = true;
                idx = idx.saturating_add(1);
            }
            other => {
                if let Some(val) = other.strip_prefix("--extension-id=") {
                    parsed.extension_ids.push(val.to_owned());
                } else if let Some(val) = other.strip_prefix("--browser=") {
                    parsed.browser = parse_single_browser(val)?;
                } else if let Some(val) = other.strip_prefix("--path=") {
                    parsed.manifest_binary_path = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--socket=") {
                    parsed.socket_override = Some(PathBuf::from(val));
                } else if other.starts_with("--parent-window") {
                    // Chromium on Windows/some builds passes `--parent-window=<hwnd>`; ignore.
                } else {
                    parsed.caller_args.push(other.to_owned());
                }
                idx = idx.saturating_add(1);
            }
        }
    }

    Ok(parsed)
}

/// `--print-manifest` emits a single manifest, so it accepts one browser, not `all`.
fn parse_single_browser(name: &str) -> Result<Browser, BrowserHostError> {
    match BrowserSelection::parse(name)? {
        BrowserSelection::One(browser) => Ok(browser),
        BrowserSelection::All => Err(BrowserHostError::InvalidArgument(
            "--print-manifest takes a single --browser; use `install-manifest --browser all`"
                .to_owned(),
        )),
    }
}

const USAGE: &str = "\
usage: latch-browser-host [--socket <path>] [browser-origin-arg...]
       latch-browser-host --print-manifest [--browser chrome|chromium|brave|edge|firefox]
                          --extension-id <id>... [--path <absolute-binary>]
       latch-browser-host install-manifest --browser chrome|chromium|brave|edge|firefox|all
                          --extension-id <id>... [--path <absolute-binary>] [--dry-run] [--uninstall]

Chromium-family browsers take 32-character a-p extension IDs (allowed_origins); Firefox takes
add-on IDs such as addon@example.org or {uuid} (allowed_extensions). With --browser all, each
ID is installed only for the browsers that accept it. --path defaults to this executable and
must be absolute.

When LATCH_ALLOWED_EXTENSION_ORIGINS is unset, latch-browser-host relies on the browser
enforcing the manifest's allowlist; set it (comma-separated origins or add-on IDs) to also
check the caller argument the browser passes.";

fn manifest_binary_path(explicit: Option<PathBuf>) -> Result<PathBuf, BrowserHostError> {
    match explicit {
        Some(path) => Ok(path),
        None => std::env::current_exe().map_err(|err| {
            BrowserHostError::InvalidArgument(format!(
                "unable to resolve current executable path: {err}"
            ))
        }),
    }
}

fn run_install_manifest_cli(args: &[String]) -> ExitCode {
    let parsed = match parse_install_manifest_args(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("latch-browser-host: {err}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        eprintln!(
            "latch-browser-host: HOME is not set; cannot locate browser manifest directories"
        );
        return ExitCode::from(1);
    };
    let result = manifest_binary_path(parsed.binary_path.clone()).and_then(|binary| {
        let stdout = std::io::stdout();
        run_install_manifest(
            &parsed,
            &binary,
            Path::new(&home),
            ManifestLayout::current(),
            &mut stdout.lock(),
        )
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err @ BrowserHostError::InvalidArgument(_)) => {
            eprintln!("latch-browser-host: {err}");
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("latch-browser-host: {err}");
            ExitCode::from(1)
        }
    }
}

/// Process entry point for the `latch-browser-host` binary.
pub fn run_cli_main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("install-manifest") {
        return run_install_manifest_cli(args.get(2..).unwrap_or_default());
    }
    let parsed = match parse_cli_args(&args) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("latch-browser-host: {err}");
            return ExitCode::from(2);
        }
    };

    if parsed.show_help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    if parsed.print_manifest {
        let manifest = manifest_binary_path(parsed.manifest_binary_path)
            .and_then(|path| format_manifest(parsed.browser, &path, &parsed.extension_ids));
        match manifest {
            Ok(json) => {
                println!("{json}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("latch-browser-host: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let allowed_env = std::env::var("LATCH_ALLOWED_EXTENSION_ORIGINS").ok();
    if let Err(err) = verify_extension_origin(&parsed.caller_args, allowed_env.as_deref()) {
        eprintln!("latch-browser-host: {err}");
        return ExitCode::from(1);
    }

    let socket_path = match resolve_browser_socket(parsed.socket_override.as_deref()) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("latch-browser-host: {err}");
            return ExitCode::from(1);
        }
    };
    let session_id = resolve_session_id();

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    match run_browser_host_loop(stdin, stdout, socket_path, session_id) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("latch-browser-host: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestTempDir;
    use latch_protocol::{
        BrowserAckSuccess, BrowserHostHelloSuccess, MAX_NDJSON_LINE_BYTES, OriginPasskeySummary,
        ResolveFillSuccess, SignPasskeySuccess,
    };
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::os::unix::net::{UnixListener, UnixStream};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn encode_frame(payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn read_json_frame<R: Read>(
        reader: &mut R,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        match read_native_frame(reader)? {
            FrameRead::Message(msg) => Ok(serde_json::from_str(&msg)?),
            other @ (FrameRead::Eof | FrameRead::TooLarge { .. } | FrameRead::Empty) => {
                Err(format!("expected message frame, got {other:?}").into())
            }
        }
    }

    fn is_valid_deadbolt_ref(s: &str) -> bool {
        let Some((lhs, rhs)) = s.split_once(':') else {
            return false;
        };
        lhs.len() == 64
            && rhs.len() == 32
            && lhs.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && rhs.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn is_valid_hex32(s: &str) -> bool {
        s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[test]
    fn native_framing_roundtrips_and_drains_oversized_frames_without_crashing() -> TestResult {
        // Round-trip normal frame
        let mut buf = Vec::new();
        write_native_frame(&mut buf, r#"{"id":1,"type":"hello"}"#)?;
        let mut cursor = Cursor::new(buf);
        let frame = read_native_frame(&mut cursor)?;
        assert_eq!(
            frame,
            FrameRead::Message(Zeroizing::new(r#"{"id":1,"type":"hello"}"#.to_owned()))
        );
        assert_eq!(read_native_frame(&mut cursor)?, FrameRead::Eof);

        // Oversized (> 64 KiB) followed immediately by a valid frame
        let oversized_len = MAX_INBOUND_FRAME_BYTES + 128;
        let mut stream = encode_frame(&vec![b'a'; oversized_len]);
        stream.extend_from_slice(&encode_frame(br#"{"id":2,"type":"hello"}"#));

        let mut cursor = Cursor::new(stream);
        assert_eq!(
            read_native_frame(&mut cursor)?,
            FrameRead::TooLarge {
                len: oversized_len,
                max: MAX_INBOUND_FRAME_BYTES,
            }
        );
        assert_eq!(
            read_native_frame(&mut cursor)?,
            FrameRead::Message(Zeroizing::new(r#"{"id":2,"type":"hello"}"#.to_owned()))
        );
        assert_eq!(read_native_frame(&mut cursor)?, FrameRead::Eof);

        // Outbound frame > 1 MiB rejected cleanly
        let huge = "x".repeat(MAX_OUTBOUND_FRAME_BYTES + 1);
        let mut out = Vec::new();
        assert!(matches!(
            write_native_frame(&mut out, &huge),
            Err(BrowserHostError::OutboundTooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn oversized_frame_in_host_loop_returns_bad_request_and_keeps_running() -> TestResult {
        let dir = TestTempDir::new("bh-oversize")?;
        let missing_sock = dir.path().join("missing.sock");

        let mut input = encode_frame(&vec![b'z'; MAX_INBOUND_FRAME_BYTES + 50]);
        input.extend_from_slice(&encode_frame(
            br#"{"id":1,"type":"hello","profile":"work"}"#,
        ));

        let (mut out_read, out_write) = UnixStream::pair()?;
        run_browser_host_loop(
            Cursor::new(input),
            out_write,
            missing_sock,
            "sess-1".to_owned(),
        )?;

        let first = read_json_frame(&mut out_read)?;
        assert_eq!(first["id"], serde_json::Value::Null);
        assert_eq!(first["type"], "error");
        assert_eq!(first["code"], "bad_request");

        let second = read_json_frame(&mut out_read)?;
        assert_eq!(second["id"], 1);
        assert_eq!(second["type"], "hello");
        assert_eq!(second["protocol"], 6);
        assert_eq!(second["status"], "unavailable");
        Ok(())
    }

    #[test]
    fn extension_origin_verification_enforces_allowlist() {
        assert!(verify_extension_origin(&[], None).is_ok());
        assert!(verify_extension_origin(&[], Some("   ")).is_ok());

        let allowed =
            Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/, deadbolt@example");
        assert!(
            verify_extension_origin(
                &["chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned()],
                allowed,
            )
            .is_ok()
        );
        assert!(
            verify_extension_origin(
                &["chrome-extension://abcdefghijklmnopabcdefghijklmnop".to_owned()],
                allowed,
            )
            .is_ok()
        );
        assert!(
            verify_extension_origin(
                &[
                    "/path/to/dev.latch.browser.json".to_owned(),
                    "deadbolt@example".to_owned(),
                ],
                allowed,
            )
            .is_ok()
        );
        assert!(matches!(
            verify_extension_origin(&[], allowed),
            Err(BrowserHostError::UnauthorizedOrigin(_))
        ));
        assert!(matches!(
            verify_extension_origin(
                &["chrome-extension://evilExtensionId00000000000000000/".to_owned()],
                allowed,
            ),
            Err(BrowserHostError::UnauthorizedOrigin(_))
        ));
    }

    #[test]
    fn print_manifest_uses_dev_latch_browser_namespace() -> TestResult {
        let json = format_manifest(
            Browser::Chrome,
            Path::new("/usr/local/bin/latch-browser-host"),
            &["abcdefghijklmnopabcdefghijklmnop".to_owned()],
        )?;
        let parsed: serde_json::Value = serde_json::from_str(&json)?;
        assert_eq!(parsed["name"], "dev.latch.browser");
        assert_ne!(parsed["name"], "anomaly.deadbolt.browser");
        assert_eq!(parsed["type"], "stdio");
        assert_eq!(parsed["path"], "/usr/local/bin/latch-browser-host");
        assert_eq!(
            parsed["allowed_origins"],
            serde_json::json!(["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"])
        );
        Ok(())
    }

    #[test]
    fn deadbolt_v6_full_protocol_translation_and_push_signin() -> TestResult {
        let dir = TestTempDir::new("bh-e2e")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        // Build authenticatorData with UV bit set (byte 32 = 0x05 -> UP | UV).
        let mut auth_data_uv = vec![0u8; 37];
        auth_data_uv[32] = 0x05;
        let auth_data_b64 = b64::encode(&auth_data_uv);
        let auth_data_b64_server = auth_data_b64.clone();

        let server = std::thread::spawn(move || -> Result<Vec<String>, String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let mut ops = Vec::new();

            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                ops.push(req.op().to_owned());

                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-42".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;

                        // Push preflight to extension.
                        let preflight = BrowserServerMessage::Preflight {
                            v: PROTOCOL_VERSION,
                            id: "srv-1".to_owned(),
                            request_id: "bf-99".to_owned(),
                            origin: "https://app.example.com".to_owned(),
                        };
                        write_ndjson_line(&mut stream, &preflight).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ListForOrigin(list) => {
                        let resp = ListForOriginResponse {
                            v: PROTOCOL_VERSION,
                            id: list.id,
                            ok: true,
                            items: vec![
                                OriginItemSummary {
                                    item_id: "item-login".to_owned(),
                                    name: "Example Login".to_owned(),
                                    origin: "https://app.example.com".to_owned(),
                                    fields: vec![
                                        "username".to_owned(),
                                        "password".to_owned(),
                                        "totp".to_owned(),
                                    ],
                                    has_passkey: false,
                                    requires_approval: false,
                                    match_kind: Some("exact".to_owned()),
                                    saved_host: Some("app.example.com".to_owned()),
                                    source: Some("dynamic".to_owned()),
                                    revision_date: None,
                                    passkey_credential_ids: Vec::new(),
                                    vault_id: None,
                                    passkeys: Vec::new(),
                                },
                                OriginItemSummary {
                                    item_id: "item-pk".to_owned(),
                                    name: "Example Passkey".to_owned(),
                                    origin: "https://app.example.com".to_owned(),
                                    fields: vec!["username".to_owned()],
                                    has_passkey: true,
                                    requires_approval: true,
                                    match_kind: Some("exact".to_owned()),
                                    saved_host: Some("app.example.com".to_owned()),
                                    source: Some("dynamic".to_owned()),
                                    revision_date: None,
                                    passkey_credential_ids: vec!["Y3JlZC0x".to_owned()],
                                    vault_id: None,
                                    passkeys: Vec::new(),
                                },
                            ],
                        };
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ResolveFill(fill) => {
                        if fill.item_id != "item-login" {
                            return Err(format!(
                                "expected unmapped item-login, got {}",
                                fill.item_id
                            ));
                        }
                        let resp = ResolveFillResponse::Ok(ResolveFillSuccess {
                            v: PROTOCOL_VERSION,
                            id: fill.id,
                            ok: true,
                            item_id: fill.item_id,
                            origin: fill.origin,
                            values: ResolvedFillValues {
                                username: Some("alice@example.com".to_owned()),
                                password: Some("s3cr3t-pass".to_owned()),
                                totp: Some("123456".to_owned()),
                                custom: BTreeMap::new(),
                            },
                            scrub_values: vec!["s3cr3t-pass".to_owned()],
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::SignPasskey(pk) => {
                        if pk.item_id != "item-pk" {
                            return Err(format!("expected unmapped item-pk, got {}", pk.item_id));
                        }
                        let resp = SignPasskeyResponse::Ok(SignPasskeySuccess {
                            v: PROTOCOL_VERSION,
                            id: pk.id,
                            ok: true,
                            credential_id_b64url: "Y3JlZC0x".to_owned(),
                            rp_id: pk.rp_id,
                            client_data_json_b64url: "Y2xpZW50LWRhdGE".to_owned(),
                            authenticator_data_b64url: auth_data_b64_server.clone(),
                            signature_der_b64url: "c2lnbmF0dXJl".to_owned(),
                            user_handle_b64url: String::new(),
                            sign_count: 7,
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::LoginReport(rep) => {
                        if rep.request_id != "bf-99" {
                            return Err(format!("expected bf-99, got {}", rep.request_id));
                        }
                        let resp = BrowserAckResponse::Ok(BrowserAckSuccess {
                            v: PROTOCOL_VERSION,
                            id: rep.id,
                            ok: true,
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;

                        if rep.state == BrowserFillState::Pending && rep.candidates.len() == 1 {
                            if rep.candidates[0].tab_id != "42"
                                || rep.candidates[0].origin != "https://app.example.com"
                                || rep.candidates[0].status != "ready"
                            {
                                return Err("unexpected candidate mapping".to_owned());
                            }
                            let go = BrowserServerMessage::Go {
                                v: PROTOCOL_VERSION,
                                id: "srv-2".to_owned(),
                                request_id: "bf-99".to_owned(),
                                origin: "https://app.example.com".to_owned(),
                                tab_id: "42".to_owned(),
                                item_id: "item-login".to_owned(),
                                values: ResolvedFillValues {
                                    username: Some("pushed@example.com".to_owned()),
                                    password: Some("pushed-secret".to_owned()),
                                    totp: None,
                                    custom: BTreeMap::new(),
                                },
                                scrub_values: vec!["pushed-secret".to_owned()],
                            };
                            write_ndjson_line(&mut stream, &go).map_err(|e| e.to_string())?;
                        } else if rep.state == BrowserFillState::Filled {
                            let cancel = BrowserServerMessage::Cancel {
                                v: PROTOCOL_VERSION,
                                id: "srv-3".to_owned(),
                                request_id: "bf-100".to_owned(),
                                reason: "expired".to_owned(),
                            };
                            write_ndjson_line(&mut stream, &cancel).map_err(|e| e.to_string())?;
                        }
                    }
                    BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_) => {
                        return Err("unexpected browser request op".to_owned());
                    }
                }
            }
            Ok(ops)
        });

        let (mut stdin_tx, stdin_rx) = UnixStream::pair()?;
        let (mut stdout_rx, stdout_tx) = UnixStream::pair()?;
        stdout_rx.set_read_timeout(Some(Duration::from_secs(5)))?;

        let host_sock = sock_path.clone();
        let host_thread = std::thread::spawn(move || {
            run_browser_host_loop(stdin_rx, stdout_tx, host_sock, "sess-bh-1".to_owned())
        });

        // 1. Numeric-ID hello -> ready + pushed preflight with 32-hex request and conn >= 1
        write_native_frame(&mut stdin_tx, r#"{"id":1,"type":"hello"}"#)?;
        let f1 = read_json_frame(&mut stdout_rx)?;
        let f2 = read_json_frame(&mut stdout_rx)?;
        let (hello_msg, preflight_msg) = if f1["type"] == "hello" {
            (f1, f2)
        } else {
            (f2, f1)
        };
        assert_eq!(hello_msg["id"], 1);
        assert_eq!(hello_msg["type"], "hello");
        assert_eq!(hello_msg["protocol"], 6);
        assert_eq!(hello_msg["status"], "ready");
        assert_eq!(
            hello_msg["capabilities"],
            serde_json::json!(["list", "fill", "passkeys", "agent-login"])
        );

        assert!(preflight_msg.get("id").is_none());
        assert_eq!(preflight_msg["type"], "login");
        assert_eq!(preflight_msg["login"]["step"], "preflight");
        let ext_req = preflight_msg["login"]["request"]
            .as_str()
            .ok_or("missing request")?
            .to_owned();
        assert!(is_valid_hex32(&ext_req));
        assert_eq!(preflight_msg["login"]["origin"], "https://app.example.com");
        assert_eq!(preflight_msg["login"]["conn"], 1);

        // 2. Extension sends v6 candidates login-report -> daemon pushes Go with ephemeral REF
        let report_candidates = format!(
            r#"{{"id":2,"type":"login-report","request":"{ext_req}","report":{{"kind":"candidates","conn":1,"candidates":[{{"tab":42,"document":"doc-abc","state":"ready"}}]}}}}"#
        );
        write_native_frame(&mut stdin_tx, &report_candidates)?;
        let r1 = read_json_frame(&mut stdout_rx)?;
        let r2 = read_json_frame(&mut stdout_rx)?;
        let (report_ack, go_msg) = if r1["type"] == "login-report" {
            (r1, r2)
        } else {
            (r2, r1)
        };
        assert_eq!(report_ack["id"], 2);
        assert_eq!(report_ack["type"], "login-report");

        assert!(go_msg.get("id").is_none());
        assert_eq!(go_msg["type"], "login");
        assert_eq!(go_msg["login"]["step"], "go");
        assert_eq!(go_msg["login"]["request"], ext_req);
        assert_eq!(go_msg["login"]["origin"], "https://app.example.com");
        assert_eq!(go_msg["login"]["tab"], 42);
        assert_eq!(go_msg["login"]["document"], "doc-abc");
        let go_ref = go_msg["login"]["login"]
            .as_str()
            .ok_or("missing go login ref")?
            .to_owned();
        assert!(is_valid_deadbolt_ref(&go_ref));
        assert!(go_msg["login"].get("values").is_none());

        // 3. Extension calls fill with ephemeral go REF -> wrong origin rejected, right origin succeeds once
        let bad_go_fill = format!(
            r#"{{"id":3,"type":"fill","origin":"https://evil.example","ref":"{go_ref}","want":["username","password"]}}"#
        );
        write_native_frame(&mut stdin_tx, &bad_go_fill)?;
        let bad_fill_reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(bad_fill_reply["id"], 3);
        assert_eq!(bad_fill_reply["type"], "error");
        assert_eq!(bad_fill_reply["code"], "domain_mismatch");

        let ok_go_fill = format!(
            r#"{{"id":4,"type":"fill","origin":"https://app.example.com","ref":"{go_ref}","want":["username","password"]}}"#
        );
        write_native_frame(&mut stdin_tx, &ok_go_fill)?;
        let ok_go_reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(ok_go_reply["id"], 4);
        assert_eq!(ok_go_reply["type"], "fill");
        assert_eq!(ok_go_reply["username"], "pushed@example.com");
        assert_eq!(ok_go_reply["password"], "pushed-secret");
        assert!(ok_go_reply.get("values").is_none());
        assert!(ok_go_reply.get("totp").is_none());

        // 4. Extension reports status: filled -> daemon pushes cancel for bf-100
        let report_status = format!(
            r#"{{"id":5,"type":"login-report","request":"{ext_req}","report":{{"kind":"status","state":"filled"}}}}"#
        );
        write_native_frame(&mut stdin_tx, &report_status)?;
        let s1 = read_json_frame(&mut stdout_rx)?;
        let s2 = read_json_frame(&mut stdout_rx)?;
        let (status_ack, cancel_msg) = if s1["type"] == "login-report" {
            (s1, s2)
        } else {
            (s2, s1)
        };
        assert_eq!(status_ack["id"], 5);
        assert_eq!(cancel_msg["type"], "login");
        assert_eq!(cancel_msg["login"]["step"], "cancel");
        assert!(is_valid_hex32(
            cancel_msg["login"]["request"]
                .as_str()
                .ok_or("missing cancel req")?
        ));

        // 5. list returns Deadbolt v6 ListReply (`site` + `accounts` with 64:32 refs)
        write_native_frame(
            &mut stdin_tx,
            r#"{"id":6,"type":"list","origin":"https://app.example.com"}"#,
        )?;
        let list_ok = read_json_frame(&mut stdout_rx)?;
        assert_eq!(list_ok["id"], 6);
        assert_eq!(list_ok["type"], "list");
        assert_eq!(list_ok["site"], "app.example.com");
        assert_eq!(list_ok["accounts"].as_array().map(Vec::len), Some(2));
        let login_ref = list_ok["accounts"][0]["ref"]
            .as_str()
            .ok_or("missing account ref")?
            .to_owned();
        assert!(is_valid_deadbolt_ref(&login_ref));
        assert_eq!(list_ok["accounts"][0]["vault"], "dynamic");
        assert_eq!(list_ok["accounts"][0]["title"], "Example Login");
        assert!(list_ok["accounts"][0].get("username").is_none());
        assert_eq!(list_ok["accounts"][0]["hasPassword"], true);
        assert_eq!(list_ok["accounts"][0]["hasTotp"], true);
        assert_eq!(
            list_ok["accounts"][0]["urls"],
            serde_json::json!(["https://app.example.com"])
        );

        // 6. Pull fill with mapped Deadbolt REF + `want` -> flat FillReply
        let pull_fill = format!(
            r#"{{"id":7,"type":"fill","origin":"https://app.example.com","ref":"{login_ref}","want":["username","password","totp"]}}"#
        );
        write_native_frame(&mut stdin_tx, &pull_fill)?;
        let fill_ok = read_json_frame(&mut stdout_rx)?;
        assert_eq!(fill_ok["id"], 7);
        assert_eq!(fill_ok["type"], "fill");
        assert_eq!(fill_ok["username"], "alice@example.com");
        assert_eq!(fill_ok["password"], "s3cr3t-pass");
        assert_eq!(fill_ok["totp"], "123456");
        assert!(fill_ok.get("values").is_none());

        // 7. passkey-list (with omitted optional rpId) -> type: "passkeys", canVerify: true
        write_native_frame(
            &mut stdin_tx,
            r#"{"id":8,"type":"passkey-list","origin":"https://app.example.com"}"#,
        )?;
        let pk_list = read_json_frame(&mut stdout_rx)?;
        assert_eq!(pk_list["id"], 8);
        assert_eq!(pk_list["type"], "passkeys");
        assert_eq!(pk_list["rpId"], "app.example.com");
        assert_eq!(pk_list["canVerify"], true);
        assert_eq!(pk_list["passkeys"].as_array().map(Vec::len), Some(1));
        let pk_ref = pk_list["passkeys"][0]["ref"]
            .as_str()
            .ok_or("missing pk ref")?
            .to_owned();
        assert!(is_valid_deadbolt_ref(&pk_ref));
        assert_eq!(pk_list["passkeys"][0]["vault"], "dynamic");
        assert_eq!(pk_list["passkeys"][0]["username"], "Example Passkey");
        let pk_cred_id = pk_list["passkeys"][0]["credentialId"]
            .as_str()
            .ok_or("missing credentialId")?;
        assert!(!pk_cred_id.is_empty());
        assert!(b64::decode(pk_cred_id).is_some());

        // 8. passkey-get with mapped REF -> PasskeyAssertionReply with non-empty userHandle
        let pk_get_req = format!(
            r#"{{"id":9,"type":"passkey-get","origin":"https://app.example.com","rpId":"example.com","ref":"{pk_ref}","challenge":"Y2hhbGxlbmdl","userVerification":"required"}}"#
        );
        write_native_frame(&mut stdin_tx, &pk_get_req)?;
        let pk_get = read_json_frame(&mut stdout_rx)?;
        assert_eq!(pk_get["id"], 9);
        assert_eq!(pk_get["type"], "passkey-assertion");
        assert_eq!(pk_get["credentialId"], "Y3JlZC0x");
        assert_eq!(pk_get["clientDataJSON"], "Y2xpZW50LWRhdGE");
        assert_eq!(pk_get["authenticatorData"], auth_data_b64);
        assert_eq!(pk_get["signature"], "c2lnbmF0dXJl");
        assert!(
            pk_get["userHandle"]
                .as_str()
                .is_some_and(|u| !u.is_empty() && b64::decode(u).is_some())
        );
        assert_eq!(pk_get["verified"], true);

        drop(stdin_tx);
        host_thread
            .join()
            .map_err(|_| "host thread panicked".to_owned())??;

        let server_ops = server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        assert_eq!(
            server_ops,
            vec![
                "host.hello",
                "login.report",
                "login.report",
                "origin.list",
                "fill.resolve",
                "origin.list",
                "passkey.sign",
            ]
        );
        Ok(())
    }

    #[test]
    fn blocked_pull_fill_does_not_block_pushed_preflight_or_login_report() -> TestResult {
        let dir = TestTempDir::new("bh-concurrent")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        // Mock daemon holds `ResolveFill` open until AFTER `Preflight` + `LoginReport` finish!
        let server = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let mut held_fill: Option<(String, String, String)> = None;

            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-conc".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ResolveFill(fill) => {
                        // Hold this fill request without replying yet, and immediately push a
                        // Preflight to prove the host's stdin loop is not blocked by the fill.
                        held_fill = Some((fill.id, fill.item_id, fill.origin));
                        let preflight = BrowserServerMessage::Preflight {
                            v: PROTOCOL_VERSION,
                            id: "srv-conc-1".to_owned(),
                            request_id: "conc-req-1".to_owned(),
                            origin: "https://other.example.com".to_owned(),
                        };
                        write_ndjson_line(&mut stream, &preflight).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::LoginReport(rep) => {
                        let ack = BrowserAckResponse::Ok(BrowserAckSuccess {
                            v: PROTOCOL_VERSION,
                            id: rep.id,
                            ok: true,
                        });
                        write_ndjson_line(&mut stream, &ack).map_err(|e| e.to_string())?;

                        // Now release the blocked ResolveFill!
                        if let Some((fill_id, item_id, origin)) = held_fill.take() {
                            let resp = ResolveFillResponse::Ok(ResolveFillSuccess {
                                v: PROTOCOL_VERSION,
                                id: fill_id,
                                ok: true,
                                item_id,
                                origin,
                                values: ResolvedFillValues {
                                    username: Some("delayed@example.com".to_owned()),
                                    password: Some("delayed-pass".to_owned()),
                                    totp: None,
                                    custom: BTreeMap::new(),
                                },
                                scrub_values: vec!["delayed-pass".to_owned()],
                            });
                            write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                        }
                    }
                    BrowserRequest::ListForOrigin(_)
                    | BrowserRequest::SignPasskey(_)
                    | BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_) => {
                        return Err("unexpected request in concurrency test".to_owned());
                    }
                }
            }
            Ok(())
        });

        let (mut stdin_tx, stdin_rx) = UnixStream::pair()?;
        let (mut stdout_rx, stdout_tx) = UnixStream::pair()?;
        stdout_rx.set_read_timeout(Some(Duration::from_secs(5)))?;

        let host_sock = sock_path.clone();
        let host_thread = std::thread::spawn(move || {
            run_browser_host_loop(stdin_rx, stdout_tx, host_sock, "sess-conc".to_owned())
        });

        // 1. Register host with hello
        write_native_frame(&mut stdin_tx, r#"{"id":1,"type":"hello"}"#)?;
        let hello = read_json_frame(&mut stdout_rx)?;
        assert_eq!(hello["status"], "ready");

        // 2. Send a pull fill that the mock daemon will hold open until login-report arrives
        write_native_frame(
            &mut stdin_tx,
            r#"{"id":10,"type":"fill","origin":"https://slow.example.com","ref":"slow-item","want":["username","password"]}"#,
        )?;

        // 3. Receive pushed Preflight while fill id=10 is still blocked!
        let preflight = read_json_frame(&mut stdout_rx)?;
        assert_eq!(preflight["type"], "login");
        assert_eq!(preflight["login"]["step"], "preflight");
        let ext_req = preflight["login"]["request"]
            .as_str()
            .ok_or("missing request")?;

        // 4. Send login-report while fill id=10 is STILL blocked -> must be read & acked immediately!
        let report = format!(
            r#"{{"id":11,"type":"login-report","request":"{ext_req}","report":{{"kind":"candidates","conn":1,"candidates":[{{"tab":9,"document":"doc-9","state":"ready"}}]}}}}"#
        );
        write_native_frame(&mut stdin_tx, &report)?;

        // 5. Receive both login-report ack (id=11) and released fill reply (id=10)!
        let r1 = read_json_frame(&mut stdout_rx)?;
        let r2 = read_json_frame(&mut stdout_rx)?;
        let (report_ack, fill_reply) = if r1["id"] == 11 { (r1, r2) } else { (r2, r1) };
        assert_eq!(report_ack["id"], 11);
        assert_eq!(report_ack["type"], "login-report");
        assert_eq!(fill_reply["id"], 10);
        assert_eq!(fill_reply["type"], "fill");
        assert_eq!(fill_reply["username"], "delayed@example.com");
        assert_eq!(fill_reply["password"], "delayed-pass");

        drop(stdin_tx);
        host_thread
            .join()
            .map_err(|_| "host thread panicked".to_owned())??;
        server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        Ok(())
    }

    #[test]
    fn hello_reports_locked_status_when_daemon_is_locked() -> TestResult {
        let dir = TestTempDir::new("bh-locked")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let line = reader
                .read_line()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "missing hello".to_owned())?;
            let req: BrowserRequest = decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                .map_err(|e| e.to_string())?;
            if let BrowserRequest::HostHello(hello) = req {
                let resp = BrowserHostHelloResponse::Err(FillFailureResponse {
                    v: PROTOCOL_VERSION,
                    id: hello.id,
                    ok: false,
                    code: FillFailureCode::Locked,
                    request_id: None,
                    message: "vault is locked".to_owned(),
                    candidates: Vec::new(),
                });
                write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
            }
            Ok(())
        });

        let input = encode_frame(br#"{"id":"h-lock","type":"hello"}"#);
        let (mut out_read, out_write) = UnixStream::pair()?;
        run_browser_host_loop(
            Cursor::new(input),
            out_write,
            sock_path,
            "sess-lock".to_owned(),
        )?;

        let resp = read_json_frame(&mut out_read)?;
        assert_eq!(resp["id"], "h-lock");
        assert_eq!(resp["type"], "hello");
        assert_eq!(resp["status"], "locked");

        server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        Ok(())
    }

    #[test]
    fn cli_arg_parsing_handles_manifest_socket_and_extension_origins() -> TestResult {
        let parsed = parse_cli_args(&[
            "latch-browser-host".to_owned(),
            "--print-manifest".to_owned(),
            "--extension-id".to_owned(),
            "abcdefghijklmnopabcdefghijklmnop".to_owned(),
            "--path".to_owned(),
            "/opt/latch/latch-browser-host".to_owned(),
        ])?;
        assert!(parsed.print_manifest);
        assert_eq!(parsed.browser, Browser::Chrome);
        assert_eq!(
            parsed.extension_ids,
            vec!["abcdefghijklmnopabcdefghijklmnop".to_owned()]
        );
        assert_eq!(
            parsed.manifest_binary_path,
            Some(PathBuf::from("/opt/latch/latch-browser-host"))
        );
        assert!(parsed.caller_args.is_empty());

        for (flag, expected) in [
            (vec!["--browser", "firefox"], Browser::Firefox),
            (vec!["--browser=edge"], Browser::Edge),
            (vec!["--browser", "brave"], Browser::Brave),
            (vec!["--browser=chromium"], Browser::Chromium),
        ] {
            let mut args = vec!["latch-browser-host", "--print-manifest"];
            args.extend(flag);
            let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
            assert_eq!(parse_cli_args(&args)?.browser, expected);
        }
        for bad in ["all", "safari"] {
            assert!(
                parse_cli_args(&[
                    "latch-browser-host".to_owned(),
                    "--print-manifest".to_owned(),
                    format!("--browser={bad}"),
                ])
                .is_err()
            );
        }

        let caller = parse_cli_args(&[
            "latch-browser-host".to_owned(),
            "--socket=/tmp/browser.sock".to_owned(),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
        ])?;
        assert_eq!(
            caller.socket_override,
            Some(PathBuf::from("/tmp/browser.sock"))
        );
        assert_eq!(
            caller.caller_args,
            vec!["chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn list_and_fill_reject_missing_or_malformed_origins_and_map_deadbolt_error_codes() -> TestResult
    {
        let dir = TestTempDir::new("bh-err")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-err".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ListForOrigin(list) => {
                        let resp = FillFailureResponse {
                            v: PROTOCOL_VERSION,
                            id: list.id,
                            ok: false,
                            code: FillFailureCode::Denied,
                            request_id: Some("req-deny-1".to_owned()),
                            message: "denied by policy".to_owned(),
                            candidates: Vec::new(),
                        };
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ResolveFill(_)
                    | BrowserRequest::SignPasskey(_)
                    | BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_)
                    | BrowserRequest::LoginReport(_) => {
                        return Err("unexpected request in error-mapping test".to_owned());
                    }
                }
            }
            Ok(())
        });

        let mut input = Vec::new();
        // Missing origin -> bad_request
        input.extend_from_slice(&encode_frame(br#"{"id":1,"type":"list"}"#));
        // Origin with path -> bad_request
        input.extend_from_slice(&encode_frame(
            br#"{"id":2,"type":"list","origin":"https://example.com/login"}"#,
        ));
        // Mismatched frameOrigin -> domain_mismatch
        input.extend_from_slice(&encode_frame(
            br#"{"id":3,"type":"list","origin":"https://example.com","frameOrigin":"https://evil.example"}"#,
        ));
        // Valid origin -> daemon returns ok: false Denied -> mapped to Deadbolt `forbidden`
        input.extend_from_slice(&encode_frame(
            br#"{"id":4,"type":"list","origin":"https://example.com"}"#,
        ));

        let (mut out_read, out_write) = UnixStream::pair()?;
        run_browser_host_loop(
            Cursor::new(input),
            out_write,
            sock_path,
            "sess-err".to_owned(),
        )?;

        let r1 = read_json_frame(&mut out_read)?;
        assert_eq!(r1["id"], 1);
        assert_eq!(r1["code"], "bad_request");

        let r2 = read_json_frame(&mut out_read)?;
        assert_eq!(r2["id"], 2);
        assert_eq!(r2["code"], "bad_request");

        let r3 = read_json_frame(&mut out_read)?;
        assert_eq!(r3["id"], 3);
        assert_eq!(r3["code"], "domain_mismatch");

        let r4 = read_json_frame(&mut out_read)?;
        assert_eq!(r4["id"], 4);
        assert_eq!(r4["type"], "error");
        assert_eq!(r4["code"], "forbidden");
        assert_eq!(r4["requestId"], "req-deny-1");

        server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        Ok(())
    }

    #[test]
    fn passkey_get_narrows_allow_credentials_and_forwards_vault_id() -> TestResult {
        let dir = TestTempDir::new("bh-p1")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let mut auth_data_uv = vec![0u8; 37];
        auth_data_uv[32] = 0x05;
        let auth_data_b64 = b64::encode(&auth_data_uv);

        let server = std::thread::spawn(move || -> Result<Vec<String>, String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let mut ops = Vec::new();
            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                ops.push(req.op().to_owned());
                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-p1".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ListForOrigin(list) => {
                        let resp = ListForOriginResponse {
                            v: PROTOCOL_VERSION,
                            id: list.id,
                            ok: true,
                            items: vec![OriginItemSummary {
                                item_id: "item-multi-pk".to_owned(),
                                name: "Multi Passkey Account".to_owned(),
                                origin: "https://example.com".to_owned(),
                                fields: vec!["username".to_owned(), "password".to_owned()],
                                has_passkey: true,
                                requires_approval: true,
                                match_kind: Some("exact".to_owned()),
                                saved_host: Some("example.com".to_owned()),
                                source: Some("dynamic".to_owned()),
                                revision_date: None,
                                passkey_credential_ids: vec![
                                    "Y3JlZC1B".to_owned(),
                                    "Y3JlZC1C".to_owned(),
                                ],
                                vault_id: Some("vault-work".to_owned()),
                                passkeys: vec![
                                    OriginPasskeySummary {
                                        credential_id: "Y3JlZC1B".to_owned(),
                                        rp_id: "example.com".to_owned(),
                                    },
                                    OriginPasskeySummary {
                                        credential_id: "Y3JlZC1C".to_owned(),
                                        rp_id: "example.com".to_owned(),
                                    },
                                ],
                            }],
                        };
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ResolveFill(fill) => {
                        if fill.item_id != "item-multi-pk"
                            || fill.vault_id.as_deref() != Some("vault-work")
                        {
                            return Err(format!(
                                "expected item-multi-pk + vault-work, got {} / {:?}",
                                fill.item_id, fill.vault_id
                            ));
                        }
                        let resp = ResolveFillResponse::Ok(ResolveFillSuccess {
                            v: PROTOCOL_VERSION,
                            id: fill.id,
                            ok: true,
                            item_id: fill.item_id,
                            origin: fill.origin,
                            values: ResolvedFillValues {
                                username: Some("bob@example.com".to_owned()),
                                password: Some("pw".to_owned()),
                                totp: None,
                                custom: BTreeMap::new(),
                            },
                            scrub_values: vec!["pw".to_owned()],
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::SignPasskey(pk) => {
                        if pk.item_id != "item-multi-pk" {
                            return Err(format!("unexpected item_id {}", pk.item_id));
                        }
                        if pk.vault_id.as_deref() != Some("vault-work") {
                            return Err(format!(
                                "expected vault_id=vault-work, got {:?}",
                                pk.vault_id
                            ));
                        }
                        if pk.allow_credential_ids_b64url != vec!["Y3JlZC1B".to_owned()] {
                            return Err(format!(
                                "expected narrowed allow_credential_ids_b64url [Y3JlZC1B], got {:?}",
                                pk.allow_credential_ids_b64url
                            ));
                        }
                        let resp = SignPasskeyResponse::Ok(SignPasskeySuccess {
                            v: PROTOCOL_VERSION,
                            id: pk.id,
                            ok: true,
                            credential_id_b64url: "Y3JlZC1B".to_owned(),
                            rp_id: pk.rp_id,
                            client_data_json_b64url: "Y2xpZW50LWRhdGE".to_owned(),
                            authenticator_data_b64url: auth_data_b64.clone(),
                            signature_der_b64url: "c2ln".to_owned(),
                            user_handle_b64url: "dXNlcg".to_owned(),
                            sign_count: 1,
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::LoginReport(_)
                    | BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_) => {
                        return Err("unexpected op in P1 test".to_owned());
                    }
                }
            }
            Ok(ops)
        });

        let (mut stdin_tx, stdin_rx) = UnixStream::pair()?;
        let (mut stdout_rx, stdout_tx) = UnixStream::pair()?;
        stdout_rx.set_read_timeout(Some(Duration::from_secs(5)))?;

        let host_sock = sock_path.clone();
        let host_thread = std::thread::spawn(move || {
            run_browser_host_loop(stdin_rx, stdout_tx, host_sock, "sess-p1".to_owned())
        });

        // 1. List accounts -> vault uses `vault_id`, and pull fill forwards `vault_id`.
        write_native_frame(
            &mut stdin_tx,
            r#"{"id":1,"type":"list","origin":"https://example.com"}"#,
        )?;
        let list_reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(list_reply["accounts"][0]["vault"], "vault-work");
        let acct_ref = list_reply["accounts"][0]["ref"]
            .as_str()
            .ok_or("missing acct ref")?
            .to_owned();

        let fill_req = format!(
            r#"{{"id":2,"type":"fill","origin":"https://example.com","ref":"{acct_ref}","want":["username","password"]}}"#
        );
        write_native_frame(&mut stdin_tx, &fill_req)?;
        let fill_reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(fill_reply["type"], "fill");
        assert_eq!(fill_reply["username"], "bob@example.com");

        // 2. List passkeys -> returns 2 distinct refs for the 2 credentials on one item.
        write_native_frame(
            &mut stdin_tx,
            r#"{"id":3,"type":"passkey-list","origin":"https://example.com","rpId":"example.com"}"#,
        )?;
        let pk_list = read_json_frame(&mut stdout_rx)?;
        assert_eq!(pk_list["passkeys"].as_array().map(Vec::len), Some(2));
        assert_eq!(pk_list["passkeys"][0]["vault"], "vault-work");
        assert_eq!(pk_list["passkeys"][0]["credentialId"], "Y3JlZC1B");
        assert_eq!(pk_list["passkeys"][1]["credentialId"], "Y3JlZC1C");
        let ref_a = pk_list["passkeys"][0]["ref"]
            .as_str()
            .ok_or("missing ref_a")?
            .to_owned();
        let ref_b = pk_list["passkeys"][1]["ref"]
            .as_str()
            .ok_or("missing ref_b")?
            .to_owned();
        assert_ne!(ref_a, ref_b);

        // 3. Selecting ref_a with BOTH credentials in allowCredentials forwards ONLY Y3JlZC1B.
        let pk_get_ok = format!(
            r#"{{"id":4,"type":"passkey-get","origin":"https://example.com","rpId":"example.com","ref":"{ref_a}","challenge":"Y2hhbGxlbmdl","allowCredentials":["Y3JlZC1B","Y3JlZC1C"]}}"#
        );
        write_native_frame(&mut stdin_tx, &pk_get_ok)?;
        let pk_reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(pk_reply["id"], 4);
        assert_eq!(pk_reply["type"], "passkey-assertion");
        assert_eq!(pk_reply["credentialId"], "Y3JlZC1B");

        // 4. Selecting ref_a when allowCredentials ONLY contains Y3JlZC1C fails closed with not_found.
        let pk_get_miss = format!(
            r#"{{"id":5,"type":"passkey-get","origin":"https://example.com","rpId":"example.com","ref":"{ref_a}","challenge":"Y2hhbGxlbmdl","allowCredentials":["Y3JlZC1C"]}}"#
        );
        write_native_frame(&mut stdin_tx, &pk_get_miss)?;
        let miss_reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(miss_reply["id"], 5);
        assert_eq!(miss_reply["type"], "error");
        assert_eq!(miss_reply["code"], "not_found");

        drop(stdin_tx);
        host_thread
            .join()
            .map_err(|_| "host thread panicked".to_owned())??;
        let ops = server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        // Notice passkey.sign was called only ONCE (request 5 failed closed before hitting latchd).
        assert_eq!(
            ops,
            vec![
                "host.hello",
                "origin.list",
                "fill.resolve",
                "origin.list",
                "passkey.sign",
            ]
        );
        Ok(())
    }

    #[test]
    fn passkey_list_sends_passkey_field_and_rp_id_and_filters_by_rp_id() -> TestResult {
        let dir = TestTempDir::new("bh-p21")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-p21".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ListForOrigin(list) => {
                        if list.fields != vec!["passkey".to_owned()] {
                            return Err(format!(
                                "expected fields=[\"passkey\"], got {:?}",
                                list.fields
                            ));
                        }
                        if list.rp_id.as_deref() != Some("example.com") {
                            return Err(format!(
                                "expected rp_id=Some(\"example.com\"), got {:?}",
                                list.rp_id
                            ));
                        }
                        let resp = ListForOriginResponse {
                            v: PROTOCOL_VERSION,
                            id: list.id,
                            ok: true,
                            items: vec![
                                OriginItemSummary {
                                    item_id: "item-mixed-rp".to_owned(),
                                    name: "Mixed RP Account".to_owned(),
                                    origin: "https://example.com".to_owned(),
                                    fields: vec!["username".to_owned()],
                                    has_passkey: true,
                                    requires_approval: true,
                                    match_kind: Some("parent".to_owned()),
                                    saved_host: Some("example.com".to_owned()),
                                    source: Some("dynamic".to_owned()),
                                    revision_date: None,
                                    passkey_credential_ids: vec![
                                        "Y3JlZC1tYXRjaA".to_owned(),
                                        "Y3JlZC1vdGhlcg".to_owned(),
                                    ],
                                    vault_id: Some("vault-primary".to_owned()),
                                    passkeys: vec![
                                        OriginPasskeySummary {
                                            credential_id: "Y3JlZC1tYXRjaA".to_owned(),
                                            rp_id: "EXAMPLE.COM".to_owned(),
                                        },
                                        OriginPasskeySummary {
                                            credential_id: "Y3JlZC1vdGhlcg".to_owned(),
                                            rp_id: "other.example.com".to_owned(),
                                        },
                                    ],
                                },
                                OriginItemSummary {
                                    item_id: "item-wrong-rp-only".to_owned(),
                                    name: "Wrong RP Only".to_owned(),
                                    origin: "https://sub.example.com".to_owned(),
                                    fields: vec!["username".to_owned()],
                                    has_passkey: true,
                                    requires_approval: true,
                                    match_kind: Some("exact".to_owned()),
                                    saved_host: Some("sub.example.com".to_owned()),
                                    source: Some("dynamic".to_owned()),
                                    revision_date: None,
                                    passkey_credential_ids: vec!["Y3JlZC13cm9uZw".to_owned()],
                                    vault_id: Some("vault-primary".to_owned()),
                                    passkeys: vec![OriginPasskeySummary {
                                        credential_id: "Y3JlZC13cm9uZw".to_owned(),
                                        rp_id: "sub.example.com".to_owned(),
                                    }],
                                },
                            ],
                        };
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ResolveFill(_)
                    | BrowserRequest::SignPasskey(_)
                    | BrowserRequest::LoginReport(_)
                    | BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_) => {
                        return Err("unexpected op in P21 test".to_owned());
                    }
                }
            }
            Ok(())
        });

        let (mut stdin_tx, stdin_rx) = UnixStream::pair()?;
        let (mut stdout_rx, stdout_tx) = UnixStream::pair()?;
        stdout_rx.set_read_timeout(Some(Duration::from_secs(5)))?;

        let host_sock = sock_path.clone();
        let host_thread = std::thread::spawn(move || {
            run_browser_host_loop(stdin_rx, stdout_tx, host_sock, "sess-p21".to_owned())
        });

        write_native_frame(
            &mut stdin_tx,
            r#"{"id":1,"type":"passkey-list","origin":"https://sub.example.com","rpId":"example.com"}"#,
        )?;
        let reply = read_json_frame(&mut stdout_rx)?;
        assert_eq!(reply["id"], 1);
        assert_eq!(reply["type"], "passkeys");
        assert_eq!(reply["rpId"], "example.com");
        assert_eq!(reply["passkeys"].as_array().map(Vec::len), Some(1));
        assert_eq!(reply["passkeys"][0]["credentialId"], "Y3JlZC1tYXRjaA");
        assert_eq!(reply["passkeys"][0]["vault"], "vault-primary");

        drop(stdin_tx);
        host_thread
            .join()
            .map_err(|_| "host thread panicked".to_owned())??;
        server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        Ok(())
    }

    #[test]
    fn reconnect_reregisters_host_hello_and_extension_hello_is_idempotent() -> TestResult {
        let dir = TestTempDir::new("bh-p24")?;
        let sock_path = dir.path().join("browser.sock");

        // Instance 1 of mock daemon.
        let listener1 = UnixListener::bind(&sock_path)?;
        let (drop_tx, drop_rx) = mpsc::channel::<()>();
        let server1 = std::thread::spawn(move || -> Result<Vec<String>, String> {
            let (mut stream, _) = listener1.accept().map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_millis(50)))
                .map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let mut ops = Vec::new();
            loop {
                if drop_rx.try_recv().is_ok() {
                    break;
                }
                match reader.read_line() {
                    Ok(Some(line)) => {
                        let req: BrowserRequest =
                            decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                                .map_err(|e| e.to_string())?;
                        ops.push(req.op().to_owned());
                        if let BrowserRequest::HostHello(hello) = req {
                            let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                                v: PROTOCOL_VERSION,
                                id: hello.id,
                                ok: true,
                                host_id: "host-gen-1".to_owned(),
                            });
                            write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                        }
                    }
                    Ok(None) => break,
                    Err(ClientError::Io(err))
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err.to_string()),
                }
            }
            drop(reader);
            drop(stream);
            drop(listener1);
            Ok(ops)
        });

        let (mut stdin_tx, stdin_rx) = UnixStream::pair()?;
        let (mut stdout_rx, stdout_tx) = UnixStream::pair()?;
        stdout_rx.set_read_timeout(Some(Duration::from_secs(5)))?;

        let host_sock = sock_path.clone();
        let host_thread = std::thread::spawn(move || {
            run_browser_host_loop(stdin_rx, stdout_tx, host_sock, "sess-p24".to_owned())
        });

        // 1. First extension hello connects and registers host.hello once.
        write_native_frame(&mut stdin_tx, r#"{"id":1,"type":"hello"}"#)?;
        let h1 = read_json_frame(&mut stdout_rx)?;
        assert_eq!(h1["id"], 1);
        assert_eq!(h1["status"], "ready");

        // 2. Repeated extension hello while alive is idempotent (must NOT send a second host.hello).
        write_native_frame(&mut stdin_tx, r#"{"id":2,"type":"hello"}"#)?;
        let h2 = read_json_frame(&mut stdout_rx)?;
        assert_eq!(h2["id"], 2);
        assert_eq!(h2["status"], "ready");

        // 3. Simulate daemon restart: shut down server 1, remove socket, bind server 2 on same path.
        drop_tx.send(())?;
        let ops1 = server1
            .join()
            .map_err(|_| "mock server 1 panicked".to_owned())??;
        assert_eq!(ops1, vec!["host.hello"]);
        let _ = std::fs::remove_file(&sock_path);

        let listener2 = UnixListener::bind(&sock_path)?;
        let server2 = std::thread::spawn(move || -> Result<Vec<String>, String> {
            let (mut stream, _) = listener2.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let mut ops = Vec::new();
            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                ops.push(req.op().to_owned());
                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-gen-2".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ListForOrigin(list) => {
                        let resp = ListForOriginResponse {
                            v: PROTOCOL_VERSION,
                            id: list.id,
                            ok: true,
                            items: Vec::new(),
                        };
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                        // Push a Preflight on the reconnected socket to prove push mode recovered!
                        let preflight = BrowserServerMessage::Preflight {
                            v: PROTOCOL_VERSION,
                            id: "srv-reconn-1".to_owned(),
                            request_id: "bf-after-restart".to_owned(),
                            origin: "https://reconnected.example.com".to_owned(),
                        };
                        write_ndjson_line(&mut stream, &preflight).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ResolveFill(_)
                    | BrowserRequest::SignPasskey(_)
                    | BrowserRequest::LoginReport(_)
                    | BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_) => {
                        return Err("unexpected op on server 2".to_owned());
                    }
                }
            }
            Ok(ops)
        });

        // 4. Send a pull request (`list`) to trigger reconnect -> must auto-send `host.hello` and
        // deliver both the `list` reply and the pushed `Preflight`!
        write_native_frame(
            &mut stdin_tx,
            r#"{"id":3,"type":"list","origin":"https://reconnected.example.com"}"#,
        )?;
        let f1 = read_json_frame(&mut stdout_rx)?;
        let f2 = read_json_frame(&mut stdout_rx)?;
        let (list_msg, preflight_msg) = if f1["type"] == "list" {
            (f1, f2)
        } else {
            (f2, f1)
        };
        assert_eq!(list_msg["id"], 3);
        assert_eq!(list_msg["type"], "list");
        assert_eq!(preflight_msg["type"], "login");
        assert_eq!(preflight_msg["login"]["step"], "preflight");
        assert_eq!(
            preflight_msg["login"]["origin"],
            "https://reconnected.example.com"
        );

        drop(stdin_tx);
        host_thread
            .join()
            .map_err(|_| "host thread panicked".to_owned())??;
        let ops2 = server2
            .join()
            .map_err(|_| "mock server 2 panicked".to_owned())??;
        assert_eq!(ops2, vec!["host.hello", "origin.list"]);
        Ok(())
    }

    #[test]
    fn terminal_login_report_clears_ephemeral_fill_and_ceremony_state() -> TestResult {
        let dir = TestTempDir::new("bh-p25")?;
        let sock_path = dir.path().join("browser.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            while let Some(line) = reader.read_line().map_err(|e| e.to_string())? {
                let req: BrowserRequest =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                match req {
                    BrowserRequest::HostHello(hello) => {
                        let resp = BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess {
                            v: PROTOCOL_VERSION,
                            id: hello.id,
                            ok: true,
                            host_id: "host-p25".to_owned(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;

                        let preflight = BrowserServerMessage::Preflight {
                            v: PROTOCOL_VERSION,
                            id: "srv-p25-1".to_owned(),
                            request_id: "bf-p25".to_owned(),
                            origin: "https://app.example.com".to_owned(),
                        };
                        write_ndjson_line(&mut stream, &preflight).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::LoginReport(rep) => {
                        if rep.request_id != "bf-p25" {
                            return Err(format!("expected bf-p25, got {}", rep.request_id));
                        }
                        let ack = BrowserAckResponse::Ok(BrowserAckSuccess {
                            v: PROTOCOL_VERSION,
                            id: rep.id,
                            ok: true,
                        });
                        write_ndjson_line(&mut stream, &ack).map_err(|e| e.to_string())?;

                        if rep.state == BrowserFillState::Pending {
                            let go = BrowserServerMessage::Go {
                                v: PROTOCOL_VERSION,
                                id: "srv-p25-2".to_owned(),
                                request_id: "bf-p25".to_owned(),
                                origin: "https://app.example.com".to_owned(),
                                tab_id: "7".to_owned(),
                                item_id: "item-1".to_owned(),
                                values: ResolvedFillValues {
                                    username: Some("ephem@example.com".to_owned()),
                                    password: Some("ephem-secret".to_owned()),
                                    totp: None,
                                    custom: BTreeMap::new(),
                                },
                                scrub_values: vec!["ephem-secret".to_owned()],
                            };
                            write_ndjson_line(&mut stream, &go).map_err(|e| e.to_string())?;
                        }
                    }
                    BrowserRequest::ResolveFill(fill) => {
                        // Ephemeral ref was cleared, so fill fell through to latchd -> NotFound.
                        let resp = ResolveFillResponse::Err(FillFailureResponse {
                            v: PROTOCOL_VERSION,
                            id: fill.id,
                            ok: false,
                            code: FillFailureCode::NotFound,
                            request_id: None,
                            message: "item not found".to_owned(),
                            candidates: Vec::new(),
                        });
                        write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
                    }
                    BrowserRequest::ListForOrigin(_)
                    | BrowserRequest::SignPasskey(_)
                    | BrowserRequest::ReadDomainCookies(_)
                    | BrowserRequest::CaptureCheck(_)
                    | BrowserRequest::CaptureSecret(_) => {
                        return Err("unexpected op in P25 test".to_owned());
                    }
                }
            }
            Ok(())
        });

        let (mut stdin_tx, stdin_rx) = UnixStream::pair()?;
        let (mut stdout_rx, stdout_tx) = UnixStream::pair()?;
        stdout_rx.set_read_timeout(Some(Duration::from_secs(5)))?;

        let host_sock = sock_path.clone();
        let host_thread = std::thread::spawn(move || {
            run_browser_host_loop(stdin_rx, stdout_tx, host_sock, "sess-p25".to_owned())
        });

        // 1. Hello + Preflight.
        write_native_frame(&mut stdin_tx, r#"{"id":1,"type":"hello"}"#)?;
        let f1 = read_json_frame(&mut stdout_rx)?;
        let f2 = read_json_frame(&mut stdout_rx)?;
        let preflight = if f1["type"] == "login" { f1 } else { f2 };
        let ext_req = preflight["login"]["request"]
            .as_str()
            .ok_or("missing request")?
            .to_owned();

        // 2. Candidates report -> Go (mints ephemeral REF).
        let candidates = format!(
            r#"{{"id":2,"type":"login-report","request":"{ext_req}","report":{{"kind":"candidates","conn":1,"candidates":[{{"tab":7,"document":"doc-7","state":"ready"}}]}}}}"#
        );
        write_native_frame(&mut stdin_tx, &candidates)?;
        let r1 = read_json_frame(&mut stdout_rx)?;
        let r2 = read_json_frame(&mut stdout_rx)?;
        let go_msg = if r1["type"] == "login" { r1 } else { r2 };
        let go_ref = go_msg["login"]["login"]
            .as_str()
            .ok_or("missing go ref")?
            .to_owned();

        // 3. Send terminal `login-report` (`refused`) without consuming go_ref.
        let refused = format!(
            r#"{{"id":3,"type":"login-report","request":"{ext_req}","report":{{"kind":"status","state":"refused","reason":"user dismissed"}}}}"#
        );
        write_native_frame(&mut stdin_tx, &refused)?;
        let ack = read_json_frame(&mut stdout_rx)?;
        assert_eq!(ack["id"], 3);
        assert_eq!(ack["type"], "login-report");

        // 4. Attempting `fill` with the ephemeral REF after terminal report must fail with not_found.
        let stale_fill = format!(
            r#"{{"id":4,"type":"fill","origin":"https://app.example.com","ref":"{go_ref}","want":["username","password"]}}"#
        );
        write_native_frame(&mut stdin_tx, &stale_fill)?;
        let fill_err = read_json_frame(&mut stdout_rx)?;
        assert_eq!(fill_err["id"], 4);
        assert_eq!(fill_err["type"], "error");
        assert_eq!(fill_err["code"], "not_found");

        drop(stdin_tx);
        host_thread
            .join()
            .map_err(|_| "host thread panicked".to_owned())??;
        server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        Ok(())
    }

    #[test]
    fn session_clear_ceremony_and_clear_all_wipe_all_ceremony_maps() {
        let mut sess = BrowserHostSession::new();
        let (ext1, _) = sess.record_preflight("req-1", "https://a.example");
        sess.record_tab_candidate("req-1", 10, "doc-10".to_owned());
        let (_, ref1) = sess.mint_ephemeral_fill(
            "req-1",
            "https://a.example",
            "item-1",
            ResolvedFillValues {
                username: Some("u1".to_owned()),
                password: Some("p1".to_owned()),
                totp: None,
                custom: BTreeMap::new(),
            },
        );

        let (ext2, _) = sess.record_preflight("req-2", "https://b.example");
        sess.record_tab_candidate("req-2", 20, "doc-20".to_owned());
        let (_, ref2) = sess.mint_ephemeral_fill(
            "req-2",
            "https://b.example",
            "item-2",
            ResolvedFillValues {
                username: Some("u2".to_owned()),
                password: Some("p2".to_owned()),
                totp: None,
                custom: BTreeMap::new(),
            },
        );

        sess.clear_ceremony("req-1");
        assert!(!sess.ephemeral_fills.contains_key(&ref1));
        assert!(!sess.daemon_to_ext_req.contains_key("req-1"));
        assert!(!sess.ext_to_daemon_req.contains_key(&ext1));
        assert!(!sess.req_origin.contains_key("req-1"));
        assert!(
            !sess
                .tab_documents
                .contains_key(&("req-1".to_owned(), "10".to_owned()))
        );

        // req-2 remains intact until clear_all_ceremonies().
        assert!(sess.ephemeral_fills.contains_key(&ref2));
        assert!(sess.daemon_to_ext_req.contains_key("req-2"));
        assert!(sess.ext_to_daemon_req.contains_key(&ext2));
        assert!(sess.req_origin.contains_key("req-2"));
        assert!(
            sess.tab_documents
                .contains_key(&("req-2".to_owned(), "20".to_owned()))
        );

        sess.clear_all_ceremonies();
        assert!(sess.ephemeral_fills.is_empty());
        assert!(sess.daemon_to_ext_req.is_empty());
        assert!(sess.ext_to_daemon_req.is_empty());
        assert!(sess.req_origin.is_empty());
        assert!(sess.tab_documents.is_empty());
    }
}
