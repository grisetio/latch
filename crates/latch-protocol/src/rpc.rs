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
    encode_ndjson_line_with_limit(value, MAX_NDJSON_LINE_BYTES)
}

/// Encode a single compact NDJSON line with an explicit byte ceiling.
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

/// Decode a single NDJSON line, rejecting oversized payloads and embedded newlines.
pub fn decode_ndjson_line<T: DeserializeOwned>(line: &str) -> Result<T, ProtocolError> {
    decode_ndjson_line_with_limit(line, MAX_NDJSON_LINE_BYTES)
}

/// Decode a single NDJSON line with an explicit byte ceiling.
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

    pub const fn to_cipher_type(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::SecureNote | Self::Secret => 2,
        }
    }

    pub const fn from_cipher_type(cipher_type: u8, has_login: bool) -> Self {
        match cipher_type {
            1 => Self::Login,
            _ => {
                if has_login {
                    Self::Login
                } else {
                    Self::SecureNote
                }
            }
        }
    }
}

/// Value-free summary of a stored vault item (NEVER contains any secret value).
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

/// Destructive or high-impact administrative actions gated by Tier 3 hardware-signed approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestructiveAction {
    DestroyProfile,
    PurgeBackups,
    PruneBackups,
    HandoverExport,
}

impl DestructiveAction {
    pub const fn cap_id_str(self) -> &'static str {
        match self {
            Self::DestroyProfile => "latch.admin.destroy_profile",
            Self::PurgeBackups => "latch.admin.purge_backups",
            Self::PruneBackups => "latch.admin.prune_backups",
            Self::HandoverExport => "latch.admin.handover_export",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DestroyProfile => "destroy_profile",
            Self::PurgeBackups => "purge_backups",
            Self::PruneBackups => "prune_backups",
            Self::HandoverExport => "handover_export",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverBackupTargetSummary {
    pub name: String,
    pub target_type: String,
    pub destination: String,
}

/// Value-free handover inventory for a profile (zero secrets).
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

/// Value-free mapping from a collection item to its personal-folder copy (zero secret values).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigratedCipherSummary {
    pub old_id: String,
    pub new_id: String,
    pub name: String,
    pub created: bool,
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
            Self::RevokeThread { thread_id } => f
                .debug_struct("RevokeThread")
                .field("thread_id", thread_id)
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
