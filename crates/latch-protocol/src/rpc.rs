use crate::MAX_NDJSON_LINE_BYTES;
use crate::approval::ApprovalResponse;
use crate::browser::{BrowserFillState, OriginItemSummary};
use crate::capability::{ApprovalTier, AuthScheme, CapId, CapVerb, CatalogEntry, LeaseSummary};
use crate::generate::{
    AliasProviderSummary, EmailSpec, LoginIdentifierSlot, PasswordSpec, SecretSpec, UsernameSpec,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("NDJSON message exceeds maximum size of {max} bytes (got {actual} bytes)")]
    LineTooLarge { max: usize, actual: usize },
    #[error("NDJSON message must be a single compact line without embedded newlines")]
    EmbeddedNewline,
    #[error("JSON serialization/deserialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn encode_ndjson_line<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    encode_ndjson_line_with_limit(value, MAX_NDJSON_LINE_BYTES)
}

pub fn encode_ndjson_line_with_limit<T: Serialize>(
    value: &T,
    max_bytes: usize,
) -> Result<String, ProtocolError> {
    let mut line = serde_json::to_string(value)?;
    if line.contains('\n') || line.contains('\r') {
        return Err(ProtocolError::EmbeddedNewline);
    }
    if line.len() > max_bytes {
        return Err(ProtocolError::LineTooLarge {
            max: max_bytes,
            actual: line.len(),
        });
    }
    line.push('\n');
    Ok(line)
}

pub fn decode_ndjson_line<T: DeserializeOwned>(line: &str) -> Result<T, ProtocolError> {
    decode_ndjson_line_with_limit(line, MAX_NDJSON_LINE_BYTES)
}

pub fn decode_ndjson_line_with_limit<T: DeserializeOwned>(
    line: &str,
    max_bytes: usize,
) -> Result<T, ProtocolError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(ProtocolError::EmbeddedNewline);
    }
    if trimmed.len() > max_bytes {
        return Err(ProtocolError::LineTooLarge {
            max: max_bytes,
            actual: trimmed.len(),
        });
    }
    Ok(serde_json::from_str(trimmed)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionCode {
    Ok,
    NoCapability,
    NeedsApproval,
    Denied,
    PathDenied,
    OriginMismatch,
    Expired,
    ReauthRequired,
    LeaseRevoked,
    BrokerDown,
    Forbidden,
    #[serde(other)]
    Unknown,
}

impl DecisionCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NoCapability => "no_capability",
            Self::NeedsApproval => "needs_approval",
            Self::Denied => "denied",
            Self::PathDenied => "path_denied",
            Self::OriginMismatch => "origin_mismatch",
            Self::Expired => "expired",
            Self::ReauthRequired => "reauth_required",
            Self::LeaseRevoked => "lease_revoked",
            Self::BrokerDown => "broker_down",
            Self::Forbidden => "forbidden",
            Self::Unknown => "unknown",
        }
    }

    pub const fn default_guidance(self) -> &'static str {
        match self {
            Self::Ok => "allowed",
            Self::NoCapability => "run `latch catalog` to inspect available capabilities",
            Self::NeedsApproval => "hardware approval required; run `latch wait <request_id>`",
            Self::Denied => "request was denied by policy or approver",
            Self::PathDenied => "target HTTP path or method is blocked by policy",
            Self::OriginMismatch => "page origin does not exactly match the credential origin",
            Self::Expired => "lease expired; request a fresh approval if still needed",
            Self::ReauthRequired => "upstream session expired; run `latch reauth`",
            Self::LeaseRevoked => "lease was revoked; request a new lease if work continues",
            Self::BrokerDown => "latchd is unreachable; verify the daemon is running and unlocked",
            Self::Forbidden => {
                "this caller may not use latchd; commands running under `latch run` cannot call back into the broker"
            }
            Self::Unknown => "latchd sent a decision code this client does not know; upgrade latch",
        }
    }
}

impl fmt::Display for DecisionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn format_latch_error(
    code: DecisionCode,
    detail: &str,
    request_id: Option<&str>,
    hint: Option<&str>,
) -> String {
    let guidance = hint.unwrap_or_else(|| code.default_guidance());
    match (detail.is_empty(), request_id) {
        (true, Some(req)) => format!("latch: {code} (request_id={req}): {guidance}"),
        (true, None) => format!("latch: {code}: {guidance}"),
        (false, Some(req)) => format!("latch: {code} ({detail}; request_id={req}): {guidance}"),
        (false, None) => format!("latch: {code} ({detail}): {guidance}"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEnvelope {
    pub v: u32,
    pub id: String,
    pub session_id: String,
    #[serde(flatten)]
    pub request: AgentRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentRequest {
    Catalog,
    Status,
    RequestApproval {
        cap_id: CapId,
        verb: CapVerb,
        purpose: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_uses: Option<u32>,
    },
    WaitApproval {
        request_id: String,
        timeout_secs: u64,
    },
    LeaseStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_id: Option<String>,
    },
    Reauth {
        cap_id: CapId,
    },
    ListOriginLogins {
        origin: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fields: Vec<String>,
        #[serde(default)]
        refresh: bool,
    },
    CaptureList,
    CaptureDrop {
        capture_id: String,
    },
    CaptureSave {
        capture_id: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field_name: Option<String>,
        #[serde(default)]
        drop_after: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
    },
    CaptureSaveWithMeta {
        capture_id: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field_name: Option<String>,
        meta: Vec<CaptureMetadataField>,
        #[serde(default)]
        drop_after: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
    },
    GenerateLogin {
        origin: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<UsernameSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<EmailSpec>,
        #[serde(default)]
        login_with: LoginIdentifierSlot,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<PasswordSpec>,
        #[serde(default)]
        capture: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
    },
    GenerateSecret {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec: Option<SecretSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
    },
    GenerateAlias {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
    },
    ListGenerateProviders,
    ListVaultItems {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query: Option<String>,
        #[serde(default)]
        refresh: bool,
    },
    SessionRevoke,
    RunOpen {
        cap_ids: Vec<CapId>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        adhoc_routes: Vec<AdhocRouteSpec>,
        #[serde(default)]
        mode: HttpRunMode,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        env_refs: Vec<EnvRefSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env_var: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stdin: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
    },
    RunBegin {
        run_id: String,
    },
    RunClose {
        run_id: String,
    },
    BrowserFill {
        origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        match_query: Option<String>,
        purpose: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
    },
    InjectPrepare {
        refs: Vec<String>,
        output_path: InjectTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
    },
    CredentialHelper {
        protocol: String,
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
    },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InjectTargetError {
    #[error("inject output path must not be empty")]
    Empty,
    #[error("inject output path must be `-` or an absolute path")]
    Relative,
    #[error("inject output path must not contain control characters")]
    ControlCharacter,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum InjectTarget {
    Stdout,
    File(String),
}

impl InjectTarget {
    pub const STDOUT_WIRE: &'static str = "-";

    pub fn new(raw: impl Into<String>) -> Result<Self, InjectTargetError> {
        let value = raw.into();
        if value == Self::STDOUT_WIRE || value == "/dev/stdout" {
            return Ok(Self::Stdout);
        }
        if value.is_empty() {
            return Err(InjectTargetError::Empty);
        }
        if value.chars().any(char::is_control) {
            return Err(InjectTargetError::ControlCharacter);
        }
        if !value.starts_with('/') {
            return Err(InjectTargetError::Relative);
        }
        Ok(Self::File(value))
    }

    pub const fn is_stdout(&self) -> bool {
        matches!(self, Self::Stdout)
    }

    pub fn as_file_path(&self) -> Option<&str> {
        match self {
            Self::Stdout => None,
            Self::File(path) => Some(path),
        }
    }

    pub fn as_wire_str(&self) -> &str {
        match self {
            Self::Stdout => Self::STDOUT_WIRE,
            Self::File(path) => path,
        }
    }

    pub fn display_target(&self) -> &str {
        match self {
            Self::Stdout => "stdout",
            Self::File(path) => path,
        }
    }
}

impl TryFrom<String> for InjectTarget {
    type Error = InjectTargetError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<InjectTarget> for String {
    fn from(value: InjectTarget) -> Self {
        match value {
            InjectTarget::Stdout => InjectTarget::STDOUT_WIRE.to_owned(),
            InjectTarget::File(path) => path,
        }
    }
}

impl fmt::Display for InjectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_target())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpRunMode {
    #[default]
    Auto,
    BaseUrl,
    ForwardProxy,
}

impl HttpRunMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::BaseUrl => "base_url",
            Self::ForwardProxy => "forward_proxy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdhocRouteSpec {
    pub alias: String,
    pub upstream_url: String,
    pub auth_scheme: AuthScheme,
    pub secret_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url_env: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRefSpec {
    pub env_var: String,
    pub secret_ref: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CaptureMetadataField {
    pub name: String,
    pub value: String,
}

impl fmt::Debug for CaptureMetadataField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureMetadataField")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOpenedPayload {
    pub run_id: String,
    pub mode: HttpRunMode,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_env: Option<RedactedExecEnv>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lease_ids: Vec<String>,
}

impl Zeroize for RunOpenedPayload {
    fn zeroize(&mut self) {
        self.proxy_url.zeroize();
        if let Some(exec_env) = self.exec_env.as_mut() {
            exec_env.zeroize();
        }
        self.exec_env = None;
    }
}

impl Drop for RunOpenedPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RunOpenedPayload {}

impl fmt::Debug for RunOpenedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&String> = self.env.keys().collect();
        f.debug_struct("RunOpenedPayload")
            .field("run_id", &self.run_id)
            .field("mode", &self.mode)
            .field("env_keys", &env_keys)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "[REDACTED]"))
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .field("exec_env", &self.exec_env)
            .field("lease_ids", &self.lease_ids)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedInjectValues {
    pub values: BTreeMap<String, String>,
    #[serde(default)]
    pub scrub_values: Vec<String>,
}

impl Zeroize for RedactedInjectValues {
    fn zeroize(&mut self) {
        for value in self.values.values_mut() {
            value.zeroize();
        }
        self.values.clear();
        for value in &mut self.scrub_values {
            value.zeroize();
        }
        self.scrub_values.clear();
    }
}

impl Drop for RedactedInjectValues {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RedactedInjectValues {}

impl fmt::Debug for RedactedInjectValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let refs: Vec<&String> = self.values.keys().collect();
        f.debug_struct("RedactedInjectValues")
            .field("refs", &refs)
            .field("scrub_values_count", &self.scrub_values.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RedactedCredential {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub secret: String,
}

impl fmt::Debug for RedactedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedCredential")
            .field("has_username", &self.username.is_some())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedExecEnv {
    pub env: BTreeMap<String, String>,
    pub scrub_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_secret: Option<String>,
}

impl Zeroize for RedactedExecEnv {
    fn zeroize(&mut self) {
        for v in self.env.values_mut() {
            v.zeroize();
        }
        self.env.clear();
        for s in &mut self.scrub_values {
            s.zeroize();
        }
        self.scrub_values.clear();
        self.stdin_secret.zeroize();
    }
}

impl Drop for RedactedExecEnv {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RedactedExecEnv {}

impl fmt::Debug for RedactedExecEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&String> = self.env.keys().collect();
        f.debug_struct("RedactedExecEnv")
            .field("env_keys", &keys)
            .field("scrub_values_count", &self.scrub_values.len())
            .field("has_stdin_secret", &self.stdin_secret.is_some())
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub capture_id: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub byte_len: usize,
    pub expires_at: i64,
    pub remaining_ttl_secs: u64,
    pub remaining_uses: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentResponse {
    pub v: u32,
    pub id: String,
    pub code: DecisionCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<AgentResponsePayload>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentResponsePayload {
    Catalog {
        entries: Vec<CatalogEntry>,
    },
    Status {
        locked: bool,
        active_leases: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reverse_proxy_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forward_proxy_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssh_agent_socket: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert_pem: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_sync_unix: Option<i64>,
    },
    ApprovalPending {
        request_id: String,
        expires_at: i64,
    },
    LeaseGranted {
        lease: LeaseSummary,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
    },
    Leases {
        leases: Vec<LeaseSummary>,
    },
    ReauthStarted {
        cap_id: CapId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
    },
    OriginLogins {
        origin: String,
        items: Vec<OriginItemSummary>,
    },
    Captures {
        captures: Vec<CaptureSummary>,
    },
    CaptureDropped {
        capture_id: String,
        dropped: bool,
    },
    CaptureSaved {
        item: VaultItemSummary,
        field_name: String,
        backend: String,
        dropped: bool,
    },
    LoginGenerated {
        item: VaultItemSummary,
        origin: String,
        username: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        fill_fields: Vec<String>,
        backend: String,
        browser_fill_enabled: bool,
        password_mode: String,
        password_bits: u32,
        generation_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture: Option<CaptureSummary>,
        #[serde(default)]
        resumed: bool,
    },
    SecretGenerated {
        capture: CaptureSummary,
        mode: String,
        entropy_bits: u32,
    },
    AliasGenerated {
        address: String,
        provider: String,
        external: bool,
    },
    GenerateProviders {
        providers: Vec<AliasProviderSummary>,
        min_password_bits: u32,
        min_password_length: u16,
        min_passphrase_words: u8,
        min_secret_bytes: u16,
        presets: Vec<String>,
    },
    VaultItems {
        items: Vec<VaultItemListEntry>,
    },
    SessionRevoked {
        revoked: usize,
    },
    RunOpened(RunOpenedPayload),
    RunActive {
        run_id: String,
        tainted_pid: u32,
    },
    RunClosed {
        run_id: String,
    },
    BrowserFillStatus {
        request_id: String,
        state: BrowserFillState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    InjectResolved(RedactedInjectValues),
    CredentialResolved(RedactedCredential),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEnvelope {
    pub v: u32,
    pub id: String,
    #[serde(flatten)]
    pub request: AdminRequest,
}

impl fmt::Debug for AdminEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminEnvelope")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("request", &self.request)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UnlockMaterial {
    pub passphrase: String,
}

impl fmt::Debug for UnlockMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockMaterial")
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BackupMaterial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_key_b64url: Option<String>,
}

impl fmt::Debug for BackupMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupMaterial")
            .field("has_passphrase", &self.passphrase.is_some())
            .field("has_raw_key", &self.raw_key_b64url.is_some())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BitwardenSyncCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_client_secret: Option<String>,
}

impl fmt::Debug for BitwardenSyncCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitwardenSyncCredentials")
            .field("has_master_password", &self.master_password.is_some())
            .field("has_api_client_id", &self.api_client_id.is_some())
            .field("has_api_client_secret", &self.api_client_secret.is_some())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultItemKind {
    #[default]
    Login,
    SecureNote,
    Secret,
}

impl VaultItemKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SecureNote => "secure_note",
            Self::Secret => "secret",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemSummary {
    pub id: String,
    pub name: String,
    pub kind: VaultItemKind,
    #[serde(default)]
    pub uris: Vec<String>,
    #[serde(default)]
    pub field_names: Vec<String>,
    pub browser_fillable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemListEntry {
    pub item_id: String,
    pub name: String,
    pub kind: VaultItemKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    pub approval_tier: ApprovalTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultDeleteOutcome {
    Trashed,
    PermanentlyDeleted,
    AlreadyTrashed,
    AlreadyDeletedRemotely,
    Reconciled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDeletePlan {
    pub item_id: String,
    pub vault_id: String,
    pub name: String,
    #[serde(rename = "item_kind")]
    pub kind: VaultItemKind,
    pub cipher_type: u8,
    pub folder_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<String>,
    pub revision_date: String,
    pub already_trashed: bool,
    pub attachment_count: usize,
    pub has_oauth_overlay: bool,
    pub permanent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_bindings: Vec<String>,
    pub projected_item_count: usize,
    pub backup_min_items: usize,
    pub approval_cap_id: String,
    pub approval_target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDeleteResult {
    pub item_id: String,
    pub vault_id: String,
    pub name: String,
    #[serde(rename = "item_kind")]
    pub kind: VaultItemKind,
    pub folder_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<String>,
    pub permanent: bool,
    pub outcome: VaultDeleteOutcome,
    pub mutated: bool,
    pub local_mirror_evicted: bool,
    pub oauth_overlay_evicted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_bindings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approving_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestructiveAction {
    DestroyProfile,
    PurgeBackups,
    PruneBackups,
    HandoverExport,
    TrashVaultItem,
    PurgeVaultItem,
    PropagateSlice,
}

impl DestructiveAction {
    pub const fn cap_id_str(self) -> &'static str {
        match self {
            Self::DestroyProfile => "latch.admin.destroy_profile",
            Self::PurgeBackups => "latch.admin.purge_backups",
            Self::PruneBackups => "latch.admin.prune_backups",
            Self::HandoverExport => "latch.admin.handover_export",
            Self::TrashVaultItem => "latch.admin.vault_trash",
            Self::PurgeVaultItem => "latch.admin.vault_purge",
            Self::PropagateSlice => "latch.admin.fleet_propagate",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DestroyProfile => "destroy_profile",
            Self::PurgeBackups => "purge_backups",
            Self::PruneBackups => "prune_backups",
            Self::HandoverExport => "handover_export",
            Self::TrashVaultItem => "trash_vault_item",
            Self::PurgeVaultItem => "purge_vault_item",
            Self::PropagateSlice => "propagate_slice",
        }
    }

    pub const fn requires_daemon_target(self) -> bool {
        matches!(
            self,
            Self::TrashVaultItem | Self::PurgeVaultItem | Self::PropagateSlice
        )
    }

    pub fn approval_methods(self) -> Vec<String> {
        match self {
            Self::TrashVaultItem => vec!["trash".to_owned()],
            Self::PurgeVaultItem => vec!["permanent_delete".to_owned()],
            Self::PropagateSlice => vec!["PROPAGATE".to_owned()],
            Self::DestroyProfile
            | Self::PurgeBackups
            | Self::PruneBackups
            | Self::HandoverExport => Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceBindingInfo {
    pub cap_id: CapId,
    pub verb: CapVerb,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_item_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropagateSliceItemSummary {
    pub vault_id: String,
    pub item_id: String,
    pub name: String,
    pub capabilities: Vec<CapId>,
    pub projected_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_with_out_of_slice: Vec<CapId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverBackupTargetSummary {
    pub name: String,
    pub target_type: String,
    pub destination: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverManifest {
    pub profile: String,
    pub backend: String,
    pub capabilities: Vec<CatalogEntry>,
    pub items: Vec<VaultItemSummary>,
    pub audit_entries: u64,
    pub audit_head_hash: String,
    pub backup_targets: Vec<HandoverBackupTargetSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigratedCipherSummary {
    pub old_id: String,
    pub new_id: String,
    pub name: String,
    pub created: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasProviderOnboardRequest {
    pub provider_kind: String,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
}

impl Zeroize for AliasProviderOnboardRequest {
    fn zeroize(&mut self) {
        self.otp.zeroize();
        for value in self.inputs.values_mut() {
            value.zeroize();
        }
        self.inputs.clear();
    }
}

impl Drop for AliasProviderOnboardRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AliasProviderOnboardRequest {}

impl fmt::Debug for AliasProviderOnboardRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let input_keys: Vec<&String> = self.inputs.keys().collect();
        f.debug_struct("AliasProviderOnboardRequest")
            .field("provider_kind", &self.provider_kind)
            .field("input_keys", &input_keys)
            .field("username", &self.username)
            .field("has_otp", &self.otp.is_some())
            .field("item_name", &self.item_name)
            .field("field_name", &self.field_name)
            .finish()
    }
}

const fn default_admin_wait_timeout() -> u64 {
    120
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminRequest {
    Unlock {
        material: UnlockMaterial,
    },
    Lock,
    Sync {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credentials: Option<BitwardenSyncCredentials>,
        #[serde(default)]
        save_credentials: bool,
    },
    ForgetSyncCredentials,
    Backup {
        output_path: String,
        material: BackupMaterial,
    },
    ImportBackup {
        input_path: String,
        material: BackupMaterial,
    },
    ListLeases,
    RevokeLease {
        lease_id: String,
    },
    SessionRevoke {
        session_id: String,
    },
    PolicyReload,
    MarkOnboarded {
        cap_id: CapId,
    },
    AuditVerify,
    Doctor,
    DeliverApproval {
        request_id: String,
        payload_b64url: String,
        response: ApprovalResponse,
    },
    #[serde(rename = "get_pending_approval")]
    GetPendingApproval {
        request_id: String,
    },
    AliasProviderOnboard(AliasProviderOnboardRequest),
    ProviderAction {
        provider: String,
        action: String,
        #[serde(default)]
        params: serde_json::Value,
    },
    SecretSet {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<VaultItemKind>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        uris: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_value: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        fields: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        browser_fillable: Option<bool>,
        #[serde(default)]
        replace: bool,
    },
    SecretList,
    SecretDelete {
        id_or_name: String,
    },
    VaultDelete {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
        item_id: String,
        #[serde(default)]
        permanent: bool,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        retire_denied: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_timeout_secs: Option<u64>,
    },
    MigrateCollectionsToFolder {
        folder_name: String,
    },
    HandoverManifest,
    RequestAdminApproval {
        action: DestructiveAction,
        target: String,
    },
    WaitAdminApproval {
        request_id: String,
        #[serde(default = "default_admin_wait_timeout")]
        timeout_secs: u64,
    },
    ConsumeAdminApproval {
        approval_token: String,
        expected_action: DestructiveAction,
        expected_target: String,
    },
    HandoverExport {
        approval_token: String,
        recipient_age_pubkey: String,
        output_path: String,
        #[serde(default)]
        allow_classical_recipient: bool,
    },
    SliceRequirements,
    BeginSliceReceive {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
    },
    PropagateSlice {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receive_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient_pubkey_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cap_ids: Vec<CapId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prune: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_shared_items: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_path: Option<String>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_token: Option<String>,
    },
    ImportSlice {
        receive_id: String,
        input_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prune: Option<bool>,
        #[serde(default)]
        allow_ephemeral_unseal: bool,
    },
    Shutdown,
}

impl fmt::Debug for AdminRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlock { material } => f
                .debug_struct("Unlock")
                .field("material", material)
                .finish(),
            Self::Lock => f.write_str("Lock"),
            Self::Sync {
                credentials,
                save_credentials,
            } => f
                .debug_struct("Sync")
                .field("credentials", credentials)
                .field("save_credentials", save_credentials)
                .finish(),
            Self::ForgetSyncCredentials => f.write_str("ForgetSyncCredentials"),
            Self::Backup {
                output_path,
                material,
            } => f
                .debug_struct("Backup")
                .field("output_path", output_path)
                .field("material", material)
                .finish(),
            Self::ImportBackup {
                input_path,
                material,
            } => f
                .debug_struct("ImportBackup")
                .field("input_path", input_path)
                .field("material", material)
                .finish(),
            Self::ListLeases => f.write_str("ListLeases"),
            Self::RevokeLease { lease_id } => f
                .debug_struct("RevokeLease")
                .field("lease_id", lease_id)
                .finish(),
            Self::SessionRevoke { session_id } => f
                .debug_struct("SessionRevoke")
                .field("session_id", session_id)
                .finish(),
            Self::PolicyReload => f.write_str("PolicyReload"),
            Self::MarkOnboarded { cap_id } => f
                .debug_struct("MarkOnboarded")
                .field("cap_id", cap_id)
                .finish(),
            Self::AuditVerify => f.write_str("AuditVerify"),
            Self::Doctor => f.write_str("Doctor"),
            Self::DeliverApproval {
                request_id,
                response,
                ..
            } => f
                .debug_struct("DeliverApproval")
                .field("request_id", request_id)
                .field("key_id", &response.key_id)
                .finish(),
            Self::GetPendingApproval { request_id } => f
                .debug_struct("GetPendingApproval")
                .field("request_id", request_id)
                .finish(),
            Self::AliasProviderOnboard(request) => f
                .debug_tuple("AliasProviderOnboard")
                .field(request)
                .finish(),
            Self::ProviderAction {
                provider,
                action,
                params,
            } => {
                let param_keys: Vec<&String> = params
                    .as_object()
                    .map(|map| map.keys().collect())
                    .unwrap_or_default();
                f.debug_struct("ProviderAction")
                    .field("provider", provider)
                    .field("action", action)
                    .field("param_keys", &param_keys)
                    .finish()
            }
            Self::SecretSet {
                name,
                kind,
                uris,
                username,
                password,
                totp,
                secret_value,
                fields,
                browser_fillable,
                replace,
            } => f
                .debug_struct("SecretSet")
                .field("name", name)
                .field("kind", kind)
                .field("uri_count", &uris.len())
                .field("has_username", &username.is_some())
                .field("has_password", &password.is_some())
                .field("has_totp", &totp.is_some())
                .field("has_secret_value", &secret_value.is_some())
                .field("field_count", &fields.len())
                .field("browser_fillable", browser_fillable)
                .field("replace", replace)
                .finish(),
            Self::SecretList => f.write_str("SecretList"),
            Self::SecretDelete { id_or_name } => f
                .debug_struct("SecretDelete")
                .field("id_or_name", id_or_name)
                .finish(),
            Self::VaultDelete {
                vault_id,
                item_id,
                permanent,
                dry_run,
                retire_denied,
                approval_token,
                wait_timeout_secs,
            } => f
                .debug_struct("VaultDelete")
                .field("vault_id", vault_id)
                .field("item_id", item_id)
                .field("permanent", permanent)
                .field("dry_run", dry_run)
                .field("retire_denied", retire_denied)
                .field("has_approval_token", &approval_token.is_some())
                .field("wait_timeout_secs", wait_timeout_secs)
                .finish(),
            Self::MigrateCollectionsToFolder { folder_name } => f
                .debug_struct("MigrateCollectionsToFolder")
                .field("folder_name", folder_name)
                .finish(),
            Self::HandoverManifest => f.write_str("HandoverManifest"),
            Self::RequestAdminApproval { action, target } => f
                .debug_struct("RequestAdminApproval")
                .field("action", action)
                .field("target", target)
                .finish(),
            Self::WaitAdminApproval {
                request_id,
                timeout_secs,
            } => f
                .debug_struct("WaitAdminApproval")
                .field("request_id", request_id)
                .field("timeout_secs", timeout_secs)
                .finish(),
            Self::ConsumeAdminApproval {
                expected_action,
                expected_target,
                ..
            } => f
                .debug_struct("ConsumeAdminApproval")
                .field("approval_token", &"[REDACTED]")
                .field("expected_action", expected_action)
                .field("expected_target", expected_target)
                .finish(),
            Self::HandoverExport {
                recipient_age_pubkey,
                output_path,
                allow_classical_recipient,
                ..
            } => f
                .debug_struct("HandoverExport")
                .field("approval_token", &"[REDACTED]")
                .field("recipient_age_pubkey", recipient_age_pubkey)
                .field("output_path", output_path)
                .field("allow_classical_recipient", allow_classical_recipient)
                .finish(),
            Self::SliceRequirements => f.write_str("SliceRequirements"),
            Self::BeginSliceReceive { ttl_secs } => f
                .debug_struct("BeginSliceReceive")
                .field("ttl_secs", ttl_secs)
                .finish(),
            Self::PropagateSlice {
                target_host,
                target_name,
                remote_profile,
                receive_id,
                recipient_pubkey_b64,
                cap_ids,
                prune,
                allow_shared_items,
                output_path,
                dry_run,
                wait_secs,
                request_id,
                approval_token,
            } => f
                .debug_struct("PropagateSlice")
                .field("target_host", target_host)
                .field("target_name", target_name)
                .field("remote_profile", remote_profile)
                .field("receive_id", receive_id)
                .field(
                    "recipient_pubkey_len",
                    &recipient_pubkey_b64.as_ref().map(String::len),
                )
                .field("cap_ids", cap_ids)
                .field("prune", prune)
                .field("allow_shared_items", allow_shared_items)
                .field("output_path", output_path)
                .field("dry_run", dry_run)
                .field("wait_secs", wait_secs)
                .field("request_id", request_id)
                .field("has_approval_token", &approval_token.is_some())
                .finish(),
            Self::ImportSlice {
                receive_id,
                input_path,
                prune,
                allow_ephemeral_unseal,
            } => f
                .debug_struct("ImportSlice")
                .field("receive_id", receive_id)
                .field("input_path", input_path)
                .field("prune", prune)
                .field("allow_ephemeral_unseal", allow_ephemeral_unseal)
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdminResponsePayload {
    SecretSaved {
        item: VaultItemSummary,
    },
    SecretList {
        items: Vec<VaultItemSummary>,
    },
    SecretDeleted {
        item_id: String,
    },
    VaultDeletePlan(VaultDeletePlan),
    VaultDeleted(VaultDeleteResult),
    MigratedToFolder {
        folder_id: String,
        folder_name: String,
        items: Vec<MigratedCipherSummary>,
    },
    HandoverManifest(HandoverManifest),
    AdminApprovalPending {
        request_id: String,
        expires_at: i64,
    },
    PendingApprovalPayload {
        request_id: String,
        payload_b64url: String,
        expires_at: i64,
    },
    AdminApprovalGranted {
        approval_token: String,
        approving_key_id: String,
    },
    AdminApprovalConsumed {
        action: DestructiveAction,
        target: String,
        approving_key_id: String,
    },
    HandoverExported {
        output_path: String,
        items_exported: usize,
        bytes_written: usize,
    },
    SliceRequirements {
        host: String,
        vault_backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unseal_mode: Option<String>,
        locked: bool,
        capabilities: Vec<CapId>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<SliceBindingInfo>,
    },
    SliceReceivePrepared {
        host: String,
        receive_id: String,
        recipient_pubkey_b64: String,
        recipient_fingerprint: String,
        expires_at: i64,
        vault_backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unseal_mode: Option<String>,
        locked: bool,
        capabilities: Vec<CapId>,
    },
    PropagateSliceDryRun {
        target_host: String,
        capabilities: Vec<CapId>,
        items: Vec<PropagateSliceItemSummary>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        shared_warnings: Vec<String>,
        plan_digest: String,
        approval_target: String,
    },
    PropagateSliceApprovalPending {
        request_id: String,
        receive_id: String,
        target: String,
        plan_digest: String,
        expires_at: i64,
    },
    PropagateSliceComplete {
        target_host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_profile: Option<String>,
        receive_id: String,
        prune: bool,
        capabilities: Vec<CapId>,
        item_count: usize,
        output_path: String,
        plan_digest: String,
    },
    SliceImported {
        imported: usize,
        pruned: usize,
        unsealed: bool,
        active_capabilities: Vec<CapId>,
    },
}

impl fmt::Debug for AdminResponsePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretSaved { item } => {
                f.debug_struct("SecretSaved").field("item", item).finish()
            }
            Self::SecretList { items } => f
                .debug_struct("SecretList")
                .field("item_count", &items.len())
                .finish(),
            Self::SecretDeleted { item_id } => f
                .debug_struct("SecretDeleted")
                .field("item_id", item_id)
                .finish(),
            Self::VaultDeletePlan(plan) => f.debug_tuple("VaultDeletePlan").field(plan).finish(),
            Self::VaultDeleted(result) => f.debug_tuple("VaultDeleted").field(result).finish(),
            Self::MigratedToFolder {
                folder_id,
                folder_name,
                items,
            } => f
                .debug_struct("MigratedToFolder")
                .field("folder_id", folder_id)
                .field("folder_name", folder_name)
                .field("items", items)
                .finish(),
            Self::HandoverManifest(m) => f.debug_tuple("HandoverManifest").field(m).finish(),
            Self::AdminApprovalPending {
                request_id,
                expires_at,
            } => f
                .debug_struct("AdminApprovalPending")
                .field("request_id", request_id)
                .field("expires_at", expires_at)
                .finish(),
            Self::PendingApprovalPayload {
                request_id,
                payload_b64url,
                expires_at,
            } => f
                .debug_struct("PendingApprovalPayload")
                .field("request_id", request_id)
                .field("payload_len", &payload_b64url.len())
                .field("expires_at", expires_at)
                .finish(),
            Self::AdminApprovalGranted {
                approving_key_id, ..
            } => f
                .debug_struct("AdminApprovalGranted")
                .field("approval_token", &"[REDACTED]")
                .field("approving_key_id", approving_key_id)
                .finish(),
            Self::AdminApprovalConsumed {
                action,
                target,
                approving_key_id,
            } => f
                .debug_struct("AdminApprovalConsumed")
                .field("action", action)
                .field("target", target)
                .field("approving_key_id", approving_key_id)
                .finish(),
            Self::HandoverExported {
                output_path,
                items_exported,
                bytes_written,
            } => f
                .debug_struct("HandoverExported")
                .field("output_path", output_path)
                .field("items_exported", items_exported)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::SliceRequirements {
                host,
                vault_backend,
                unseal_mode,
                locked,
                capabilities,
                bindings,
            } => f
                .debug_struct("SliceRequirements")
                .field("host", host)
                .field("vault_backend", vault_backend)
                .field("unseal_mode", unseal_mode)
                .field("locked", locked)
                .field("capabilities", capabilities)
                .field("bindings", bindings)
                .finish(),
            Self::SliceReceivePrepared {
                host,
                receive_id,
                recipient_fingerprint,
                expires_at,
                vault_backend,
                unseal_mode,
                locked,
                capabilities,
                ..
            } => f
                .debug_struct("SliceReceivePrepared")
                .field("host", host)
                .field("receive_id", receive_id)
                .field("recipient_fingerprint", recipient_fingerprint)
                .field("expires_at", expires_at)
                .field("vault_backend", vault_backend)
                .field("unseal_mode", unseal_mode)
                .field("locked", locked)
                .field("capabilities", capabilities)
                .finish(),
            Self::PropagateSliceDryRun {
                target_host,
                capabilities,
                items,
                shared_warnings,
                plan_digest,
                approval_target,
            } => f
                .debug_struct("PropagateSliceDryRun")
                .field("target_host", target_host)
                .field("capabilities", capabilities)
                .field("items", items)
                .field("shared_warnings", shared_warnings)
                .field("plan_digest", plan_digest)
                .field("approval_target", approval_target)
                .finish(),
            Self::PropagateSliceApprovalPending {
                request_id,
                receive_id,
                target,
                plan_digest,
                expires_at,
            } => f
                .debug_struct("PropagateSliceApprovalPending")
                .field("request_id", request_id)
                .field("receive_id", receive_id)
                .field("target", target)
                .field("plan_digest", plan_digest)
                .field("expires_at", expires_at)
                .finish(),
            Self::PropagateSliceComplete {
                target_host,
                remote_profile,
                receive_id,
                prune,
                capabilities,
                item_count,
                output_path,
                plan_digest,
            } => f
                .debug_struct("PropagateSliceComplete")
                .field("target_host", target_host)
                .field("remote_profile", remote_profile)
                .field("receive_id", receive_id)
                .field("prune", prune)
                .field("capabilities", capabilities)
                .field("item_count", item_count)
                .field("output_path", output_path)
                .field("plan_digest", plan_digest)
                .finish(),
            Self::SliceImported {
                imported,
                pruned,
                unsealed,
                active_capabilities,
            } => f
                .debug_struct("SliceImported")
                .field("imported", imported)
                .field("pruned", pruned)
                .field("unsealed", unsealed)
                .field("active_capabilities", active_capabilities)
                .finish(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResponse {
    pub v: u32,
    pub id: String,
    #[serde(default)]
    pub ok: bool,
    pub code: DecisionCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<AdminResponsePayload>,
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn wire(value: &impl Serialize) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(&encode_ndjson_line(value)?)?)
    }

    fn json(raw: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(raw)?)
    }

    fn envelope(request: AgentRequest) -> AgentEnvelope {
        AgentEnvelope {
            v: 1,
            id: "a-1".to_owned(),
            session_id: "sess-1".to_owned(),
            request,
        }
    }

    #[test]
    fn decision_codes_forbidden_and_unknown_fallback() -> TestResult {
        assert_eq!(
            serde_json::to_string(&DecisionCode::Forbidden)?,
            "\"forbidden\""
        );
        assert_eq!(
            serde_json::from_str::<DecisionCode>("\"forbidden\"")?,
            DecisionCode::Forbidden
        );
        assert_eq!(DecisionCode::Forbidden.as_str(), "forbidden");
        assert!(!DecisionCode::Forbidden.default_guidance().is_empty());

        let future = r#"{"v":1,"id":"a-1","code":"quota_exceeded","message":"later"}"#;
        let response: AgentResponse = decode_ndjson_line(future)?;
        assert_eq!(response.code, DecisionCode::Unknown);
        assert_eq!(DecisionCode::Unknown.as_str(), "unknown");
        assert_eq!(
            serde_json::to_string(&DecisionCode::Unknown)?,
            "\"unknown\""
        );
        assert!(
            format_latch_error(DecisionCode::Forbidden, "", None, None)
                .starts_with("latch: forbidden: ")
        );
        Ok(())
    }

    #[test]
    fn session_revoke_roundtrips_and_legacy_names_are_rejected() -> TestResult {
        let canonical_line = r#"{"v":1,"id":"r-1","session_id":"thread-9","op":"session_revoke"}"#;
        let parsed: AgentEnvelope = decode_ndjson_line(canonical_line)?;
        let canonical = AgentEnvelope {
            id: "r-1".to_owned(),
            session_id: "thread-9".to_owned(),
            ..envelope(AgentRequest::SessionRevoke)
        };
        assert_eq!(parsed, canonical);
        assert_eq!(wire(&canonical)?, json(canonical_line)?);

        for legacy in [
            r#"{"v":1,"id":"r-1","op":"revoke_thread","thread_id":"thread-9"}"#,
            r#"{"v":1,"id":"r-1","session_id":"thread-9","op":"revoke_thread"}"#,
            r#"{"v":1,"id":"r-1","thread_id":"thread-9","op":"session_revoke"}"#,
            r#"{"v":1,"id":"c","thread_id":"t-2","op":"catalog"}"#,
        ] {
            assert!(
                decode_ndjson_line::<AgentEnvelope>(legacy).is_err(),
                "legacy line must be rejected: {legacy}"
            );
        }

        let revoked = AgentResponse {
            v: 1,
            id: "r-1".to_owned(),
            code: DecisionCode::Ok,
            request_id: None,
            message: None,
            payload: Some(AgentResponsePayload::SessionRevoked { revoked: 3 }),
        };
        assert_eq!(
            wire(&revoked)?,
            json(
                r#"{"v":1,"id":"r-1","code":"ok","payload":{"kind":"session_revoked","revoked":3}}"#
            )?
        );
        Ok(())
    }

    #[test]
    fn run_open_defaults_and_full_roundtrip() -> TestResult {
        let minimal = r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_open","cap_ids":["anthropic.api"]}"#;
        let parsed: AgentEnvelope = decode_ndjson_line(minimal)?;
        assert_eq!(
            parsed.request,
            AgentRequest::RunOpen {
                cap_ids: vec![CapId::new("anthropic.api")?],
                adhoc_routes: Vec::new(),
                mode: HttpRunMode::Auto,
                env_refs: Vec::new(),
                lease_token: None,
                wait_timeout_secs: None,
                capture_id: None,
                item_id: None,
                field: None,
                env_var: None,
                stdin: false,
                command: Vec::new(),
                vault_id: None,
            }
        );
        assert_eq!(
            wire(&parsed)?,
            json(
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_open","cap_ids":["anthropic.api"],"mode":"auto"}"#
            )?
        );

        let full = envelope(AgentRequest::RunOpen {
            cap_ids: Vec::new(),
            adhoc_routes: vec![AdhocRouteSpec {
                alias: "openai".to_owned(),
                upstream_url: "https://api.openai.com/v1".to_owned(),
                auth_scheme: AuthScheme::Bearer,
                secret_ref: "latch://personal/OpenAI/key".to_owned(),
                header_name: None,
                env_var: Some("OPENAI_API_KEY".to_owned()),
                base_url_env: Some("OPENAI_BASE_URL".to_owned()),
                methods: vec!["POST".to_owned()],
                path_prefixes: vec!["/chat".to_owned()],
                path_globs: Vec::new(),
                aws_region: None,
                aws_service: None,
                secondary_secret_ref: None,
                session_token_ref: None,
                max_body_bytes: Some(1 << 20),
            }],
            mode: HttpRunMode::BaseUrl,
            env_refs: vec![EnvRefSpec {
                env_var: "DB_PASSWORD".to_owned(),
                secret_ref: "deadbolt://db/password".to_owned(),
            }],
            lease_token: Some("tok".to_owned()),
            wait_timeout_secs: Some(60),
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: Vec::new(),
            vault_id: None,
        });
        let value = wire(&full)?;
        for absent in [
            "capture_id",
            "item_id",
            "field",
            "env_var",
            "stdin",
            "command",
            "vault_id",
        ] {
            assert!(
                value.get(absent).is_none(),
                "{absent} must stay off the wire"
            );
        }
        assert_eq!(value["mode"], "base_url");
        assert_eq!(value["adhoc_routes"][0]["auth_scheme"], "bearer");
        assert!(value["adhoc_routes"][0].get("aws_region").is_none());
        assert!(value["adhoc_routes"][0].get("path_globs").is_none());
        let line = encode_ndjson_line(&full)?;
        assert_eq!(decode_ndjson_line::<AgentEnvelope>(&line)?, full);

        assert_eq!(HttpRunMode::ForwardProxy.as_str(), "forward_proxy");
        assert_eq!(
            serde_json::to_string(&HttpRunMode::ForwardProxy)?,
            "\"forward_proxy\""
        );
        Ok(())
    }

    #[test]
    fn run_open_released_delivery_fields_roundtrip() -> TestResult {
        let capture = envelope(AgentRequest::RunOpen {
            cap_ids: Vec::new(),
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: Some(30),
            capture_id: Some("cap-1".to_owned()),
            item_id: None,
            field: None,
            env_var: Some("TOKEN".to_owned()),
            stdin: false,
            command: vec!["gh".to_owned(), "auth".to_owned()],
            vault_id: None,
        });
        assert_eq!(
            wire(&capture)?,
            json(
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_open","cap_ids":[],"mode":"auto","wait_timeout_secs":30,"capture_id":"cap-1","env_var":"TOKEN","command":["gh","auth"]}"#
            )?
        );
        let item = r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_open","cap_ids":[],"item_id":"it-1","field":"totp","stdin":true,"command":["sh"]}"#;
        let parsed: AgentEnvelope = decode_ndjson_line(item)?;
        let AgentRequest::RunOpen {
            item_id,
            field,
            stdin,
            capture_id,
            ..
        } = &parsed.request
        else {
            return Err("expected run_open".into());
        };
        assert_eq!(item_id.as_deref(), Some("it-1"));
        assert_eq!(field.as_deref(), Some("totp"));
        assert!(*stdin);
        assert!(capture_id.is_none());
        assert_eq!(wire(&parsed)?["stdin"], true);
        assert!(wire(&parsed)?.get("vault_id").is_none());

        let qualified = r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_open","cap_ids":[],"item_id":"it-1","field":"password","command":["sh"],"vault_id":"work"}"#;
        let parsed: AgentEnvelope = decode_ndjson_line(qualified)?;
        let AgentRequest::RunOpen { vault_id, .. } = &parsed.request else {
            return Err("expected run_open".into());
        };
        assert_eq!(vault_id.as_deref(), Some("work"));
        assert_eq!(
            wire(&parsed)?,
            json(
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_open","cap_ids":[],"mode":"auto","item_id":"it-1","field":"password","command":["sh"],"vault_id":"work"}"#
            )?
        );
        Ok(())
    }

    #[test]
    fn run_lifecycle_and_helper_ops_roundtrip() -> TestResult {
        let cases = [
            (
                AgentRequest::RunBegin {
                    run_id: "run-1".to_owned(),
                },
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_begin","run_id":"run-1"}"#,
            ),
            (
                AgentRequest::RunClose {
                    run_id: "run-1".to_owned(),
                },
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"run_close","run_id":"run-1"}"#,
            ),
            (
                AgentRequest::BrowserFill {
                    origin: "https://app.example.com".to_owned(),
                    item: None,
                    match_query: None,
                    purpose: "download statement".to_owned(),
                    wait_timeout_secs: None,
                    vault_id: None,
                },
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"browser_fill","origin":"https://app.example.com","purpose":"download statement"}"#,
            ),
            (
                AgentRequest::BrowserFill {
                    origin: "https://app.example.com".to_owned(),
                    item: Some("item-1".to_owned()),
                    match_query: None,
                    purpose: "download statement".to_owned(),
                    wait_timeout_secs: None,
                    vault_id: Some("work".to_owned()),
                },
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"browser_fill","origin":"https://app.example.com","item":"item-1","purpose":"download statement","vault_id":"work"}"#,
            ),
            (
                AgentRequest::InjectPrepare {
                    refs: vec!["latch://db/password".to_owned()],
                    output_path: InjectTarget::new("/tmp/config.json")?,
                    lease_token: None,
                    wait_timeout_secs: Some(30),
                },
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"inject_prepare","refs":["latch://db/password"],"output_path":"/tmp/config.json","wait_timeout_secs":30}"#,
            ),
            (
                AgentRequest::CredentialHelper {
                    protocol: "https".to_owned(),
                    host: "github.com".to_owned(),
                    path: None,
                    username: Some("octocat".to_owned()),
                    wait_timeout_secs: None,
                    lease_token: None,
                },
                r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"credential_helper","protocol":"https","host":"github.com","username":"octocat"}"#,
            ),
        ];
        for (request, expected) in cases {
            let env = envelope(request);
            assert_eq!(wire(&env)?, json(expected)?);
            assert_eq!(decode_ndjson_line::<AgentEnvelope>(expected)?, env);
        }
        Ok(())
    }

    #[test]
    fn run_payloads_roundtrip_and_redact() -> TestResult {
        let opened = AgentResponsePayload::RunOpened(RunOpenedPayload {
            run_id: "run-1".to_owned(),
            mode: HttpRunMode::ForwardProxy,
            env: BTreeMap::from([(
                "ANTHROPIC_API_KEY".to_owned(),
                "sk-ant-latch-0000".to_owned(),
            )]),
            proxy_url: Some("http://run-1:proxy-secret-pw@127.0.0.1:7777".to_owned()),
            ca_cert_pem: Some("-----BEGIN CERTIFICATE-----".to_owned()),
            exec_env: Some(RedactedExecEnv {
                env: BTreeMap::from([("DB_PASSWORD".to_owned(), "db-secret-value".to_owned())]),
                scrub_values: vec!["db-secret-value".to_owned()],
                stdin_secret: None,
            }),
            lease_ids: vec!["lease_000001".to_owned()],
        });
        let debug = format!("{opened:?}");
        for leaked in ["proxy-secret-pw", "db-secret-value", "sk-ant-latch-0000"] {
            assert!(!debug.contains(leaked), "{leaked} leaked: {debug}");
        }
        assert!(debug.contains("ANTHROPIC_API_KEY"));
        let value = wire(&opened)?;
        assert_eq!(value["kind"], "run_opened");
        assert_eq!(value["mode"], "forward_proxy");
        assert_eq!(value["exec_env"]["env"]["DB_PASSWORD"], "db-secret-value");
        let line = encode_ndjson_line(&opened)?;
        assert_eq!(decode_ndjson_line::<AgentResponsePayload>(&line)?, opened);

        let minimal: AgentResponsePayload =
            decode_ndjson_line(r#"{"kind":"run_opened","run_id":"run-2","mode":"base_url"}"#)?;
        let AgentResponsePayload::RunOpened(minimal) = &minimal else {
            return Err("expected run_opened".into());
        };
        assert!(minimal.env.is_empty() && minimal.lease_ids.is_empty());
        assert_eq!(minimal.proxy_url, None);

        for (payload, expected) in [
            (
                AgentResponsePayload::RunActive {
                    run_id: "run-1".to_owned(),
                    tainted_pid: 4242,
                },
                r#"{"kind":"run_active","run_id":"run-1","tainted_pid":4242}"#,
            ),
            (
                AgentResponsePayload::RunClosed {
                    run_id: "run-1".to_owned(),
                },
                r#"{"kind":"run_closed","run_id":"run-1"}"#,
            ),
            (
                AgentResponsePayload::BrowserFillStatus {
                    request_id: "bf-1".to_owned(),
                    state: BrowserFillState::Refused,
                    reason: Some("no_tab".to_owned()),
                },
                r#"{"kind":"browser_fill_status","request_id":"bf-1","state":"refused","reason":"no_tab"}"#,
            ),
        ] {
            assert_eq!(wire(&payload)?, json(expected)?);
            assert_eq!(
                decode_ndjson_line::<AgentResponsePayload>(expected)?,
                payload
            );
        }
        Ok(())
    }

    #[test]
    fn inject_and_credential_payloads_are_redacted() -> TestResult {
        let inject = AgentResponsePayload::InjectResolved(RedactedInjectValues {
            values: BTreeMap::from([(
                "latch://db/password".to_owned(),
                "inject-secret-value".to_owned(),
            )]),
            scrub_values: vec!["inject-secret-value".to_owned()],
        });
        let debug = format!("{inject:?}");
        assert!(!debug.contains("inject-secret-value"), "{debug}");
        assert!(debug.contains("latch://db/password"));
        let line = encode_ndjson_line(&inject)?;
        assert!(line.starts_with(r#"{"kind":"inject_resolved","#));
        assert_eq!(decode_ndjson_line::<AgentResponsePayload>(&line)?, inject);

        let credential = AgentResponsePayload::CredentialResolved(RedactedCredential {
            username: Some("octocat".to_owned()),
            secret: "ghp_credential_secret".to_owned(),
        });
        let debug = format!("{credential:?}");
        assert!(!debug.contains("ghp_credential_secret"), "{debug}");
        assert!(!debug.contains("octocat"), "{debug}");
        assert_eq!(
            wire(&credential)?,
            json(
                r#"{"kind":"credential_resolved","username":"octocat","secret":"ghp_credential_secret"}"#
            )?
        );

        let mut values = RedactedInjectValues {
            values: BTreeMap::from([("k".to_owned(), "v".to_owned())]),
            scrub_values: vec!["v".to_owned()],
        };
        values.zeroize();
        assert!(values.values.is_empty() && values.scrub_values.is_empty());
        Ok(())
    }

    #[test]
    fn admin_session_revoke_roundtrips_and_legacy_names_are_rejected() -> TestResult {
        let canonical_line = r#"{"v":1,"id":"adm","op":"session_revoke","session_id":"thread-3"}"#;
        let parsed: AdminEnvelope = decode_ndjson_line(canonical_line)?;
        assert_eq!(
            parsed.request,
            AdminRequest::SessionRevoke {
                session_id: "thread-3".to_owned()
            }
        );
        assert_eq!(wire(&parsed)?, json(canonical_line)?);

        for legacy in [
            r#"{"v":1,"id":"adm","op":"revoke_thread","thread_id":"thread-3"}"#,
            r#"{"v":1,"id":"adm","op":"revoke_thread","session_id":"thread-3"}"#,
            r#"{"v":1,"id":"adm","op":"session_revoke","thread_id":"thread-3"}"#,
        ] {
            assert!(
                decode_ndjson_line::<AdminEnvelope>(legacy).is_err(),
                "legacy line must be rejected: {legacy}"
            );
        }
        Ok(())
    }

    #[test]
    fn admin_alias_provider_onboard_requires_canonical_op_and_provider_kind() -> TestResult {
        let canonical_line = r#"{"v":1,"id":"ddg","op":"alias_provider_onboard","provider_kind":"duckduckgo","inputs":{},"username":"test_user"}"#;
        let parsed: AdminEnvelope = decode_ndjson_line(canonical_line)?;
        let AdminRequest::AliasProviderOnboard(onboard) = &parsed.request else {
            return Err("expected alias_provider_onboard".into());
        };
        assert_eq!(onboard.provider_kind, "duckduckgo");
        assert_eq!(onboard.username.as_deref(), Some("test_user"));
        assert_eq!(wire(&parsed)?, json(canonical_line)?);

        for legacy in [
            r#"{"v":1,"id":"ddg","op":"onboard_duckduckgo","provider_kind":"duckduckgo","username":"test_user"}"#,
            r#"{"v":1,"id":"ddg","op":"onboard_duckduckgo","username":"test_user","otp":"code"}"#,
            r#"{"v":1,"id":"ddg","op":"alias_provider_onboard","username":"test_user"}"#,
        ] {
            assert!(
                decode_ndjson_line::<AdminEnvelope>(legacy).is_err(),
                "legacy line must be rejected: {legacy}"
            );
        }
        Ok(())
    }

    #[test]
    fn retired_exec_env_ops_and_payload_are_rejected() -> TestResult {
        for legacy in [
            r#"{"v":1,"id":"a-1","session_id":"s","op":"exec_env","cap_ids":["github.token"],"command":["gh"]}"#,
            r#"{"v":1,"id":"a-1","session_id":"s","op":"vault_exec_env","item_id":"item-gh","command":["gh"]}"#,
            r#"{"v":1,"id":"a-1","session_id":"s","op":"capture_exec_env","capture_id":"cap-1","command":["gh"]}"#,
        ] {
            assert!(
                decode_ndjson_line::<AgentEnvelope>(legacy).is_err(),
                "retired op must be rejected: {legacy}"
            );
        }
        let legacy_payload = r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"exec_env","env":{"T":"v"},"scrub_values":["v"]}}"#;
        assert!(decode_ndjson_line::<AgentResponse>(legacy_payload).is_err());

        let open = r#"{"v":1,"id":"a-1","session_id":"s","op":"run_open","cap_ids":[],"mode":"auto","capture_id":"cap-1","stdin":true,"command":["gh"]}"#;
        let parsed: AgentEnvelope = decode_ndjson_line(open)?;
        assert!(matches!(parsed.request, AgentRequest::RunOpen { .. }));
        assert_eq!(wire(&parsed)?, json(open)?);
        let opened = r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"run_opened","run_id":"run-1","mode":"base_url","env":{},"exec_env":{"env":{},"scrub_values":["v"],"stdin_secret":"v"},"lease_ids":[]}}"#;
        let parsed: AgentResponse = decode_ndjson_line(opened)?;
        assert!(matches!(
            parsed.payload,
            Some(AgentResponsePayload::RunOpened(_))
        ));
        let reparsed: AgentResponse = decode_ndjson_line(&encode_ndjson_line(&parsed)?)?;
        assert_eq!(reparsed, parsed);
        Ok(())
    }

    #[test]
    fn admin_provider_action_roundtrips_and_redacts_params() -> TestResult {
        let action = AdminEnvelope {
            v: 1,
            id: "adm".to_owned(),
            request: AdminRequest::ProviderAction {
                provider: "bitwarden".to_owned(),
                action: "migrate_to_folder".to_owned(),
                params: serde_json::json!({"folder_name": "Latch", "token": "provider-secret"}),
            },
        };
        let line = encode_ndjson_line(&action)?;
        assert_eq!(decode_ndjson_line::<AdminEnvelope>(&line)?, action);
        let debug = format!("{action:?}");
        assert!(!debug.contains("provider-secret"), "{debug}");
        assert!(debug.contains("folder_name"));

        let no_params: AdminEnvelope = decode_ndjson_line(
            r#"{"v":1,"id":"adm","op":"provider_action","provider":"local","action":"compact"}"#,
        )?;
        assert!(matches!(
            &no_params.request,
            AdminRequest::ProviderAction { params, .. } if params.is_null()
        ));
        Ok(())
    }

    #[test]
    fn get_pending_approval_and_payload_roundtrip() -> TestResult {
        let request = AdminEnvelope {
            v: 1,
            id: "adm".to_owned(),
            request: AdminRequest::GetPendingApproval {
                request_id: "req-7".to_owned(),
            },
        };
        assert_eq!(
            wire(&request)?,
            json(r#"{"v":1,"id":"adm","op":"get_pending_approval","request_id":"req-7"}"#)?
        );
        let line = encode_ndjson_line(&request)?;
        assert_eq!(decode_ndjson_line::<AdminEnvelope>(&line)?, request);

        let response = AdminResponse {
            v: 1,
            id: "adm".to_owned(),
            ok: true,
            code: DecisionCode::Ok,
            message: None,
            details: BTreeMap::new(),
            payload: Some(AdminResponsePayload::PendingApprovalPayload {
                request_id: "req-7".to_owned(),
                payload_b64url: "eyJjYXAiOiJnaXRodWIifQ".to_owned(),
                expires_at: 1_765_670_400,
            }),
        };
        let wire_response = wire(&response)?;
        assert_eq!(
            wire_response.get("payload"),
            Some(&json(
                r#"{"kind":"pending_approval_payload","request_id":"req-7",
                    "payload_b64url":"eyJjYXAiOiJnaXRodWIifQ","expires_at":1765670400}"#
            )?)
        );
        let line = encode_ndjson_line(&response)?;
        assert_eq!(decode_ndjson_line::<AdminResponse>(&line)?, response);

        let debug = format!("{response:?}");
        assert!(debug.contains("req-7"), "{debug}");
        assert!(!debug.contains("eyJjYXAiOiJnaXRodWIifQ"), "{debug}");
        Ok(())
    }

    #[test]
    fn alias_provider_onboard_zeroizes_secrets() {
        let mut onboard = AliasProviderOnboardRequest {
            provider_kind: "duckduckgo".to_owned(),
            inputs: BTreeMap::from([("token".to_owned(), "tok".to_owned())]),
            username: Some("user".to_owned()),
            otp: Some("123456".to_owned()),
            item_name: None,
            field_name: None,
        };
        onboard.zeroize();
        assert_eq!(onboard.otp, None);
        assert!(onboard.inputs.is_empty());
        assert_eq!(onboard.username.as_deref(), Some("user"));
    }

    #[test]
    fn vault_item_kind_is_provider_neutral() -> TestResult {
        for (kind, name) in [
            (VaultItemKind::Login, "login"),
            (VaultItemKind::SecureNote, "secure_note"),
            (VaultItemKind::Secret, "secret"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(serde_json::to_string(&kind)?, format!("\"{name}\""));
        }
        Ok(())
    }

    fn inject_line(output_path: &str) -> String {
        let path = serde_json::to_string(output_path).unwrap_or_default();
        format!(
            r#"{{"v":1,"id":"a-1","session_id":"sess-1","op":"inject_prepare","refs":["latch://db/password"],"output_path":{path}}}"#
        )
    }

    fn decode_inject_target(output_path: &str) -> Result<InjectTarget, Box<dyn std::error::Error>> {
        let env: AgentEnvelope = decode_ndjson_line(&inject_line(output_path))?;
        if let AgentRequest::InjectPrepare { output_path, .. } = env.request {
            Ok(output_path)
        } else {
            Err("expected inject_prepare".into())
        }
    }

    #[test]
    fn inject_target_decodes_stdout_and_absolute_files() -> TestResult {
        for (wire, expected, reencoded) in [
            ("-", InjectTarget::Stdout, "-"),
            ("/dev/stdout", InjectTarget::Stdout, "-"),
            (
                "/tmp/config.json",
                InjectTarget::File("/tmp/config.json".to_owned()),
                "/tmp/config.json",
            ),
        ] {
            let target = decode_inject_target(wire)?;
            assert_eq!(target, expected, "{wire}");
            assert_eq!(serde_json::to_string(&target)?, format!("\"{reencoded}\""));
            assert_eq!(wire_inject(target.clone())?, json(&inject_line(reencoded))?);
            assert_eq!(target.as_wire_str(), reencoded);
        }
        let stdout = InjectTarget::new("-")?;
        assert!(stdout.is_stdout());
        assert_eq!(stdout.as_file_path(), None);
        assert_eq!(stdout.display_target(), "stdout");
        assert_eq!(stdout.to_string(), "stdout");
        let file = InjectTarget::new("/tmp/config.json")?;
        assert!(!file.is_stdout());
        assert_eq!(file.as_file_path(), Some("/tmp/config.json"));
        assert_eq!(file.display_target(), "/tmp/config.json");
        assert_eq!(
            InjectTarget::new("/dev/stdout/")?,
            InjectTarget::File("/dev/stdout/".to_owned())
        );
        Ok(())
    }

    fn wire_inject(
        output_path: InjectTarget,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        wire(&envelope(AgentRequest::InjectPrepare {
            refs: vec!["latch://db/password".to_owned()],
            output_path,
            lease_token: None,
            wait_timeout_secs: None,
        }))
    }

    #[test]
    fn inject_target_rejects_empty_relative_and_control_paths() {
        for (raw, expected) in [
            ("", InjectTargetError::Empty),
            ("relative/path", InjectTargetError::Relative),
            ("./config.json", InjectTargetError::Relative),
            ("/tmp/a\0b", InjectTargetError::ControlCharacter),
            ("/tmp/a\nb", InjectTargetError::ControlCharacter),
            ("/tmp/\u{1b}[31m", InjectTargetError::ControlCharacter),
            ("/tmp/\u{7f}", InjectTargetError::ControlCharacter),
            ("/tmp/\u{85}", InjectTargetError::ControlCharacter),
        ] {
            assert_eq!(InjectTarget::new(raw), Err(expected.clone()), "{raw:?}");
            assert!(decode_inject_target(raw).is_err(), "{raw:?}");
        }
        let missing = r#"{"v":1,"id":"a-1","session_id":"sess-1","op":"inject_prepare","refs":[]}"#;
        assert!(decode_ndjson_line::<AgentEnvelope>(missing).is_err());
    }

    #[test]
    fn fleet_admin_requests_and_payloads_roundtrip_and_redact() -> TestResult {
        assert_eq!(
            DestructiveAction::PropagateSlice.cap_id_str(),
            "latch.admin.fleet_propagate"
        );
        assert_eq!(
            DestructiveAction::PropagateSlice.as_str(),
            "propagate_slice"
        );
        assert!(DestructiveAction::PropagateSlice.requires_daemon_target());
        assert_eq!(
            DestructiveAction::PropagateSlice.approval_methods(),
            vec!["PROPAGATE".to_owned()]
        );

        let cap = CapId::new("github.read")?;
        let requests = [
            AdminRequest::SliceRequirements,
            AdminRequest::BeginSliceReceive { ttl_secs: Some(90) },
            AdminRequest::PropagateSlice {
                target_host: Some("worker-01.lan".to_owned()),
                target_name: Some("worker-01".to_owned()),
                remote_profile: Some("personal".to_owned()),
                receive_id: Some("rcv-1".to_owned()),
                recipient_pubkey_b64: Some("AQID".to_owned()),
                cap_ids: vec![cap.clone()],
                prune: Some(true),
                allow_shared_items: Some(false),
                output_path: Some("/tmp/slice.latchfs1".to_owned()),
                dry_run: false,
                wait_secs: Some(60),
                request_id: Some("r_1".to_owned()),
                approval_token: Some("secret-approval-token".to_owned()),
            },
            AdminRequest::ImportSlice {
                receive_id: "rcv-1".to_owned(),
                input_path: "/tmp/slice.latchfs1".to_owned(),
                prune: Some(true),
                allow_ephemeral_unseal: true,
            },
        ];
        for req in requests {
            let env = AdminEnvelope {
                v: 1,
                id: "adm-fleet".to_owned(),
                request: req,
            };
            let debug = format!("{env:?}");
            assert!(!debug.contains("secret-approval-token"), "{debug}");
            let line = encode_ndjson_line(&env)?;
            assert_eq!(decode_ndjson_line::<AdminEnvelope>(&line)?, env);
        }

        let payloads = [
            AdminResponsePayload::SliceRequirements {
                host: "worker-01.lan".to_owned(),
                vault_backend: "local".to_owned(),
                unseal_mode: Some("ephemeral".to_owned()),
                locked: true,
                capabilities: vec![cap.clone()],
                bindings: vec![SliceBindingInfo {
                    cap_id: cap.clone(),
                    verb: CapVerb::Http,
                    vault_id: None,
                    vault_item_id: Some("item-1".to_owned()),
                }],
            },
            AdminResponsePayload::SliceReceivePrepared {
                host: "worker-01.lan".to_owned(),
                receive_id: "rcv-1".to_owned(),
                recipient_pubkey_b64: "AQID".to_owned(),
                recipient_fingerprint: "deadbeef".to_owned(),
                expires_at: 1_765_670_400,
                vault_backend: "local".to_owned(),
                unseal_mode: Some("ephemeral".to_owned()),
                locked: true,
                capabilities: vec![cap.clone()],
            },
            AdminResponsePayload::PropagateSliceDryRun {
                target_host: "worker-01.lan".to_owned(),
                capabilities: vec![cap.clone()],
                items: vec![PropagateSliceItemSummary {
                    vault_id: "default".to_owned(),
                    item_id: "item-1".to_owned(),
                    name: "GitHub".to_owned(),
                    capabilities: vec![cap.clone()],
                    projected_fields: vec!["password".to_owned()],
                    shared_with_out_of_slice: Vec::new(),
                }],
                shared_warnings: Vec::new(),
                plan_digest: "0123456789abcdef".to_owned(),
                approval_target: "fleet worker-01.lan: 1c/1i deadbeef [01234567]".to_owned(),
            },
            AdminResponsePayload::PropagateSliceApprovalPending {
                request_id: "r_1".to_owned(),
                receive_id: "rcv-1".to_owned(),
                target: "fleet worker-01.lan: 1c/1i deadbeef [01234567]".to_owned(),
                plan_digest: "0123456789abcdef".to_owned(),
                expires_at: 1_765_670_400,
            },
            AdminResponsePayload::PropagateSliceComplete {
                target_host: "worker-01.lan".to_owned(),
                remote_profile: Some("worker".to_owned()),
                receive_id: "rcv-1".to_owned(),
                prune: true,
                capabilities: vec![cap.clone()],
                item_count: 1,
                output_path: "/tmp/slice.latchfs1".to_owned(),
                plan_digest: "0123456789abcdef".to_owned(),
            },
            AdminResponsePayload::PropagateSliceComplete {
                target_host: "worker-01.lan".to_owned(),
                remote_profile: None,
                receive_id: "rcv-2".to_owned(),
                prune: false,
                capabilities: vec![cap.clone()],
                item_count: 1,
                output_path: "/tmp/slice-2.latchfs1".to_owned(),
                plan_digest: "fedcba9876543210".to_owned(),
            },
            AdminResponsePayload::SliceImported {
                imported: 1,
                pruned: 0,
                unsealed: true,
                active_capabilities: vec![cap],
            },
        ];
        for payload in payloads {
            let resp = AdminResponse {
                v: 1,
                id: "adm-fleet".to_owned(),
                ok: true,
                code: DecisionCode::Ok,
                message: None,
                details: BTreeMap::new(),
                payload: Some(payload),
            };
            let line = encode_ndjson_line(&resp)?;
            assert_eq!(decode_ndjson_line::<AdminResponse>(&line)?, resp);
        }
        Ok(())
    }
}
