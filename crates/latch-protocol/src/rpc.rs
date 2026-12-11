//! `agent.sock` and `admin.sock` NDJSON envelopes, decision codes, and actionable error formatting.

use crate::MAX_NDJSON_LINE_BYTES;
use crate::approval::ApprovalResponse;
use crate::capability::{CapId, CapVerb, CatalogEntry, LeaseSummary};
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

/// Encode a single compact NDJSON line, enforcing the 65536-byte wire limit.
pub fn encode_ndjson_line<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let mut line = serde_json::to_string(value)?;
    if line.contains('\n') || line.contains('\r') {
        return Err(ProtocolError::EmbeddedNewline);
    }
    if line.len() > MAX_NDJSON_LINE_BYTES {
        return Err(ProtocolError::LineTooLarge {
            max: MAX_NDJSON_LINE_BYTES,
            actual: line.len(),
        });
    }
    line.push('\n');
    Ok(line)
}

/// Decode a single NDJSON line, rejecting oversized payloads and embedded newlines.
pub fn decode_ndjson_line<T: DeserializeOwned>(line: &str) -> Result<T, ProtocolError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(ProtocolError::EmbeddedNewline);
    }
    if trimmed.len() > MAX_NDJSON_LINE_BYTES {
        return Err(ProtocolError::LineTooLarge {
            max: MAX_NDJSON_LINE_BYTES,
            actual: trimmed.len(),
        });
    }
    Ok(serde_json::from_str(trimmed)?)
}

/// Typed broker decision codes shared across `agent.sock`, `admin.sock`, and the audit log.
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
        }
    }
}

impl fmt::Display for DecisionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Formats an actionable single-line error with the `latch:` prefix.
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
    ExecEnv {
        cap_ids: Vec<CapId>,
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_token: Option<String>,
    },
    Reauth {
        cap_id: CapId,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedExecEnv {
    pub env: BTreeMap<String, String>,
    pub scrub_values: Vec<String>,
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
            .finish()
    }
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
    ExecEnv(RedactedExecEnv),
    ReauthStarted {
        cap_id: CapId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
    },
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminRequest {
    Unlock {
        material: UnlockMaterial,
    },
    Lock,
    Sync {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credentials: Option<BitwardenSyncCredentials>,
    },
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
    RevokeThread {
        thread_id: String,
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
}
