//! Declarative `latch.toml` configuration model and live-reload loader.

mod starter;
pub use starter::{StarterApprover, StarterSpec, StarterUnseal, StarterVault};

use crate::DaemonError;
use latch_bitwarden::SyncOptions;
use latch_crypto::kdf::KdfPolicy;
use latch_platform::paths::PERSONAL_PROFILE_NAME;
pub use latch_platform::paths::default_runtime_dir;
use latch_policy::{CatalogRule, HttpPolicyRule, InjectionSlot};
use latch_protocol::{ApprovalTier, AuthScheme, CapId, CapVerb, PendingState};
use latch_proxy::MAX_CONFIGURABLE_REQUEST_BODY_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub(crate) const GENERATE_PREFIX: &str = "latch.generate.";
pub(crate) const CAPTURE_PREFIX: &str = "latch.capture.";
pub(crate) const DYNAMIC_VAULT_EXEC_PREFIX: &str = "latch.vault_exec.";
pub(crate) const DYNAMIC_BROWSER_PREFIX: &str = "latch.browser_fill.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultBackend {
    Bitwarden,
    Local,
}

impl VaultBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bitwarden => "bitwarden",
            Self::Local => "local",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub backend: VaultBackend,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKeyMode {
    #[default]
    Personal,
    CryptoShred,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BackupTargetConfig {
    Ssh {
        name: String,
        host: String,
        remote_dir: String,
    },
    Rclone {
        name: String,
        remote: String,
    },
    Local {
        name: String,
        path: PathBuf,
    },
}

impl BackupTargetConfig {
    pub fn name(&self) -> &str {
        match self {
            Self::Ssh { name, .. } | Self::Rclone { name, .. } | Self::Local { name, .. } => name,
        }
    }

    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Ssh { .. } => "ssh",
            Self::Rclone { .. } => "rclone",
            Self::Local { .. } => "local",
        }
    }

    pub fn destination_display(&self) -> String {
        match self {
            Self::Ssh {
                host, remote_dir, ..
            } => format!("{host}:{remote_dir}"),
            Self::Rclone { remote, .. } => remote.clone(),
            Self::Local { path, .. } => path.display().to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    pub recipient: String,
    #[serde(default)]
    pub min_items: Option<usize>,
    #[serde(default)]
    pub key_mode: BackupKeyMode,
    #[serde(default)]
    pub local_key_path: Option<PathBuf>,
    #[serde(default)]
    pub targets: Vec<BackupTargetConfig>,
}

pub fn validate_profile_name(name: &str) -> Result<(), DaemonError> {
    latch_platform::paths::validate_profile_name(name).map_err(DaemonError::Config)
}

/// Validates that an age recipient is strictly post-quantum (`age1pq1...` or `age1tagpq1...`).
pub fn validate_pq_age_recipient(recipient: &str) -> Result<(), DaemonError> {
    let trimmed = recipient.trim();
    if trimmed != recipient || trimmed.is_empty() {
        return Err(DaemonError::Config(
            "backup.recipient must not be empty or contain surrounding whitespace".to_owned(),
        ));
    }
    if !(recipient.starts_with("age1pq1") || recipient.starts_with("age1tagpq1")) {
        return Err(DaemonError::Config(format!(
            "backup.recipient `{recipient}` must be a post-quantum age recipient (`age1pq1...` or `age1tagpq1...`); classical recipients are rejected"
        )));
    }
    if recipient.len() < 20
        || !recipient
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(DaemonError::Config(format!(
            "backup.recipient `{recipient}` contains invalid bech32 characters"
        )));
    }
    Ok(())
}

/// Validates any well-formed age public recipient (`age1...`) without control chars or leading dashes.
pub fn validate_age_recipient(recipient: &str) -> Result<(), DaemonError> {
    if recipient.is_empty()
        || !recipient.starts_with("age1")
        || recipient.len() < 20
        || !recipient
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(DaemonError::Config(format!(
            "invalid age recipient `{recipient}`"
        )));
    }
    Ok(())
}

/// Verifies an `age` file header contains ONLY post-quantum recipient stanzas
/// (rejecting `X25519`, `piv-p256`, `scrypt`, `ssh-rsa`, `ssh-ed25519`, or empty stanzas).
pub fn verify_age_pq_only_header(age_bytes: &[u8]) -> Result<(), String> {
    let mut header_end = None;
    let mut offset = 0usize;
    let mut lines: Vec<&str> = Vec::new();
    while offset < age_bytes.len() {
        let slice = age_bytes.get(offset..).unwrap_or(&[]);
        let nl_pos = slice.iter().position(|b| *b == b'\n');
        let line_bytes = match nl_pos {
            Some(pos) => slice.get(..pos).unwrap_or(&[]),
            None => slice,
        };
        let line = std::str::from_utf8(line_bytes)
            .map_err(|_| "age header contains non-UTF-8 bytes".to_owned())?;
        lines.push(line);
        if line.starts_with("--- ") {
            header_end = Some(offset + line_bytes.len());
            break;
        }
        match nl_pos {
            Some(pos) => offset += pos + 1,
            None => break,
        }
    }

    if header_end.is_none() {
        return Err("age header missing `--- ` MAC delimiter".to_owned());
    }
    if lines.first().copied() != Some("age-encryption.org/v1") {
        return Err("age file missing `age-encryption.org/v1` magic header".to_owned());
    }

    let mut stanza_count = 0usize;
    for line in &lines {
        if let Some(rest) = line.strip_prefix("-> ") {
            stanza_count += 1;
            let stanza_type = rest.split_whitespace().next().unwrap_or("");
            let lower = stanza_type.to_ascii_lowercase();
            let forbidden = matches!(
                lower.as_str(),
                "x25519" | "piv-p256" | "scrypt" | "ssh-rsa" | "ssh-ed25519"
            ) || lower.starts_with("ssh-");
            let is_pq = lower.starts_with("mlkem") || lower.contains("pq");
            if forbidden || !is_pq {
                return Err(format!(
                    "age header contains non-post-quantum stanza `{stanza_type}`"
                ));
            }
        }
    }

    if stanza_count == 0 {
        return Err("age header contains no recipient stanzas".to_owned());
    }
    Ok(())
}

/// Canonicalizes a handover export output path (resolving relative paths and symlinked existing
/// ancestor directories even when the output file does not exist yet).
pub fn canonicalize_handover_output_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err("handover output path must not be empty".to_owned());
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("handover output path must not contain control characters".to_owned());
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed resolving current directory: {e}"))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::Prefix(p) => normalized.push(p.as_os_str()),
            std::path::Component::RootDir => normalized.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Err(format!("invalid handover output path `{}`", path.display()));
                }
            }
            std::path::Component::Normal(seg) => normalized.push(seg),
        }
    }
    if normalized.file_name().is_none() {
        return Err(format!(
            "handover output path `{}` must include a filename",
            path.display()
        ));
    }
    if normalized.is_dir() {
        return Err(format!(
            "handover output path `{}` is a directory",
            normalized.display()
        ));
    }

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = normalized.as_path();
    let canonical_base = loop {
        if cursor.exists() {
            break std::fs::canonicalize(cursor)
                .map_err(|e| format!("failed canonicalizing `{}`: {e}", cursor.display()))?;
        }
        let Some(name) = cursor.file_name() else {
            return Err(format!(
                "handover output path `{}` has no existing ancestor directory",
                path.display()
            ));
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Err(format!(
                "handover output path `{}` has no existing ancestor directory",
                path.display()
            ));
        };
        cursor = parent;
    };
    let mut out = canonical_base;
    for seg in tail.into_iter().rev() {
        out.push(seg);
    }
    Ok(out)
}

/// Formats the canonical approval target binding both recipient public key and canonical output path.
pub fn format_handover_export_target(recipient: &str, canonical_output_path: &Path) -> String {
    format!(
        "recipient={recipient} output={}",
        canonical_output_path.display()
    )
}

fn validate_no_control_chars(label: &str, value: &str) -> Result<(), DaemonError> {
    if value.is_empty() {
        return Err(DaemonError::Config(format!("{label} must not be empty")));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DaemonError::Config(format!(
            "{label} must not contain control characters or newlines"
        )));
    }
    Ok(())
}

fn validate_target_name(name: &str) -> Result<(), DaemonError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(DaemonError::Config(format!(
            "backup target name `{name}` must be non-empty and match [a-z0-9_-]+"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_config_version")]
    pub config_version: u32,
    #[serde(default)]
    pub approvers: Vec<ApproverConfig>,
    #[serde(default)]
    pub vaults: Vec<VaultProviderConfig>,
    pub daemon: DaemonSection,
    #[serde(default)]
    pub vault: Option<VaultConfig>,
    #[serde(default)]
    pub bitwarden: Option<BitwardenConfig>,
    #[serde(default)]
    pub backup: Option<BackupConfig>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityConfig>,
    #[serde(default)]
    pub alias_providers: Vec<AliasProviderConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsealMode {
    Passphrase,
    AgeSe,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonSection {
    pub agent_socket: PathBuf,
    pub browser_socket: Option<PathBuf>,
    pub admin_socket: PathBuf,
    pub ssh_agent_socket: Option<PathBuf>,
    pub reverse_proxy_addr: Option<SocketAddr>,
    pub forward_proxy_addr: Option<SocketAddr>,
    pub vault_db_path: PathBuf,
    pub audit_log_path: PathBuf,
    pub audit_head_path: PathBuf,
    #[serde(default)]
    pub keys_dirs: Vec<PathBuf>,
    #[serde(default = "default_blocked_env_prefixes")]
    pub blocked_env_prefixes: Vec<String>,
    #[serde(default = "signed_approval")]
    pub default_adhoc_route_tier: ApprovalTier,
    #[serde(default = "signed_approval")]
    pub default_inject_file_tier: ApprovalTier,
    #[serde(default = "signed_approval")]
    pub default_credential_helper_tier: ApprovalTier,
    #[serde(default)]
    pub backup_dir: Option<PathBuf>,
    #[serde(default = "default_user")]
    pub user: String,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_machine_id")]
    pub machine_id: String,
    /// Browser host socket answering `session.read_cookies` for `browser_session` capabilities.
    #[serde(default)]
    pub browser_cookie_socket: Option<PathBuf>,
    #[serde(default)]
    pub allow_synced_passkeys: bool,
    #[serde(default)]
    pub allow_loopback_http: bool,
    /// Explicit test-mode bypass for root ownership check on `keys_dirs`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_non_root_keys_dir: bool,
    #[serde(default)]
    pub allow_debugger_attach: bool,
    #[serde(default)]
    pub allow_loopback_proxy_targets: bool,
    #[serde(default = "default_true")]
    pub strict_forward_proxy: bool,
    #[serde(default)]
    pub global_oauth_capture_guard: bool,
    #[serde(default)]
    pub allowlisted_tunnel_hosts: Vec<String>,
    /// Allowed peer UIDs on `agent.sock`. When empty, allows daemon's own UID.
    #[serde(default)]
    pub agent_allowed_uids: Vec<u32>,
    /// Allowed peer UIDs on `ssh.sock`. When empty, allows daemon's own UID only.
    #[serde(default)]
    pub ssh_allowed_uids: Vec<u32>,
    /// Allowed peer UIDs on `browser.sock`. When empty, allows daemon's own UID only.
    #[serde(default)]
    pub browser_allowed_uids: Vec<u32>,
    /// Allowed peer UIDs on `admin.sock`. When empty, allows daemon's own UID only.
    #[serde(default)]
    pub admin_allowed_uids: Vec<u32>,
    /// Optional POSIX group name or numeric GID to chown `agent.sock` and `ssh.sock`.
    #[serde(default)]
    pub agent_socket_group: Option<String>,
    /// Optional octal mode for `agent.sock` (defaults to `0o660` when group is set, else `0o600`).
    #[serde(default)]
    pub agent_socket_mode: Option<u32>,
    /// Optional octal mode for `ssh.sock` (defaults to `0o660` when group is set, else `0o600`).
    #[serde(default)]
    pub ssh_socket_mode: Option<u32>,
    /// An explicit passphrase choice opts out of automatic Secure Enclave setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unseal_mode: Option<UnsealMode>,
    /// Optional `age-plugin-se` identity path (macOS Secure Enclave).
    #[serde(default)]
    pub age_se_identity_path: Option<PathBuf>,
    /// Optional `age`-sealed vault master key path.
    #[serde(default)]
    pub sealed_master_key_path: Option<PathBuf>,
    /// Optional explicit path to the `age` binary (defaults to `"age"` on `PATH`).
    #[serde(default)]
    pub age_bin: Option<PathBuf>,
    /// Named profile label (defaults to `"personal"`).
    #[serde(default)]
    pub profile: Option<String>,
    /// Enables dynamic browser-fill for any vault item marked `browser_fillable` without
    /// requiring a static `[[capabilities]]` entry (defaults to `false`).
    #[serde(default)]
    pub allow_vault_browser_fill: bool,
    #[serde(default = "default_browser_fill_tier")]
    pub default_browser_fill_tier: ApprovalTier,
    /// Minimum approval tier for executing an unbound vault item.
    #[serde(default = "default_vault_exec_tier")]
    pub default_vault_exec_tier: ApprovalTier,
    #[serde(default = "default_capture_exec_approval_tier")]
    pub capture_exec_approval_tier: ApprovalTier,
    #[serde(default = "default_capture_save_approval_tier")]
    pub capture_save_approval_tier: ApprovalTier,
    #[serde(default = "default_generate_login_approval_tier")]
    pub generate_login_approval_tier: ApprovalTier,
    #[serde(default = "default_generate_alias_approval_tier")]
    pub generate_alias_approval_tier: ApprovalTier,
    /// Optional background Bitwarden auto-sync interval in seconds (must be `>= 30`).
    #[serde(default)]
    pub auto_sync_interval_secs: Option<u64>,
}

const fn default_browser_fill_tier() -> ApprovalTier {
    ApprovalTier::SignedApproval
}

const fn default_vault_exec_tier() -> ApprovalTier {
    ApprovalTier::SignedApproval
}

const fn default_capture_exec_approval_tier() -> ApprovalTier {
    ApprovalTier::Auto
}

const fn default_capture_save_approval_tier() -> ApprovalTier {
    ApprovalTier::Auto
}

const fn default_generate_login_approval_tier() -> ApprovalTier {
    ApprovalTier::Auto
}

const fn default_generate_alias_approval_tier() -> ApprovalTier {
    ApprovalTier::Auto
}

fn default_user() -> String {
    latch_platform::paths::current_username()
}

fn default_hostname() -> String {
    "localhost".to_owned()
}

fn default_machine_id() -> String {
    latch_protocol::b64::encode(&[0x01u8; 32])
}

const fn default_true() -> bool {
    true
}

/// Declarative Bitwarden server coordinates (S16: NEVER stores plaintext passwords or API secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitwardenConfig {
    pub base_url: String,
    pub device_identifier: String,
    /// Organization collections to sync. Their keys are RSA-wrapped, so leaving this empty
    /// keeps sync on the symmetric user key alone.
    #[serde(default)]
    pub allowed_collection_ids: Vec<String>,
    /// Personal folders to sync: every item type in them, decrypted with the user key.
    #[serde(default)]
    pub allowed_folder_ids: Vec<String>,
    /// Personal folder for create-only saves. Defaults to the sole allowed folder.
    #[serde(default)]
    pub capture_folder_id: Option<String>,
    /// Personal folder for generated Logins. Falls back to the capture folder.
    #[serde(default)]
    pub login_folder_id: Option<String>,
    /// Also sync personal (no organization) Login items, decrypted with the user key.
    /// Personal notes, cards, identities, and SSH keys stay out of scope unless they sit
    /// in an allowed collection.
    #[serde(default)]
    pub include_personal_logins: bool,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub api_client_id: Option<String>,
    /// Enable fast test KDF floors ONLY in integration tests.
    #[serde(default)]
    pub test_kdf_policy: bool,
}

impl BitwardenConfig {
    pub(crate) fn login_in_scope(&self, id: &str) -> bool {
        !id.trim().is_empty()
            && id.trim() == id
            && !id.chars().any(char::is_control)
            && (self.include_personal_logins || self.allowed_folder_ids.iter().any(|f| f == id))
    }

    pub fn kdf_policy(&self) -> KdfPolicy {
        if self.test_kdf_policy {
            KdfPolicy::custom_for_tests(1_000, 1024, 1)
        } else {
            KdfPolicy::live()
        }
    }

    pub fn sync_options(&self) -> SyncOptions {
        SyncOptions {
            allowed_collection_ids: self.allowed_collection_ids.iter().cloned().collect(),
            allowed_folder_ids: self.allowed_folder_ids.iter().cloned().collect(),
            include_personal_logins: self.include_personal_logins,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasProviderKind {
    Duckduckgo,
    Simplelogin,
    Addy,
    FirefoxRelay,
    Fastmail,
    PlusAddress,
    Catchall,
    Http,
}

/// Authentication material is resolved from the unlocked vault, never from TOML.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasProviderConfig {
    pub id: String,
    pub kind: AliasProviderKind,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub approval_tier: Option<ApprovalTier>,
    #[serde(default)]
    pub base_email: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub include_site_hint: bool,
    #[serde(default)]
    pub vault_item_id: Option<String>,
    /// Logical provider ID. Omission binds only the primary store vault.
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub vault_field: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default)]
    pub extra_headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub body_template: Option<String>,
    #[serde(default)]
    pub expected_status: Option<Vec<u16>>,
    #[serde(default)]
    pub response_json_pointer: Option<String>,
    #[serde(default)]
    pub address_suffix: Option<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allow_private_ip: bool,
}

const fn default_config_version() -> u32 {
    2
}
const fn signed_approval() -> ApprovalTier {
    ApprovalTier::SignedApproval
}
const fn no_auth() -> AuthScheme {
    AuthScheme::None
}

pub fn default_blocked_env_prefixes() -> Vec<String> {
    [
        "LD_",
        "DYLD_",
        "LATCH_",
        "PATH",
        "IFS",
        "BASH_ENV",
        "NODE_OPTIONS",
        "PYTHONPATH",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

impl DaemonSection {
    pub fn effective_keys_dirs(&self) -> Vec<PathBuf> {
        if self.keys_dirs.is_empty() {
            vec![Path::new("/etc/latch/keys").join(&self.user)]
        } else {
            self.keys_dirs.clone()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApproverConfig {
    RelaySocket {
        name: String,
        socket: PathBuf,
    },
    Exec {
        name: String,
        command: PathBuf,
        #[serde(default)]
        args: Vec<String>,
    },
    LocalSecureEnclave {
        name: String,
        binary: PathBuf,
        key_file: PathBuf,
    },
    LocalFido2 {
        name: String,
        #[serde(default)]
        device: Option<PathBuf>,
    },
}

pub(crate) const OAUTH_OVERLAY_VAULT: &str = "_latch_oauth_overlay";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VaultProviderConfig {
    Local {
        #[serde(default = "default_local_id")]
        id: String,
        #[serde(default)]
        default: bool,
    },
    Bitwarden {
        #[serde(default = "default_bitwarden_id")]
        id: String,
        #[serde(default)]
        default: bool,
    },
    Deadbolt {
        id: String,
        #[serde(default)]
        socket_path: Option<PathBuf>,
        #[serde(default)]
        default: bool,
    },
    Exec {
        id: String,
        command: PathBuf,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        default: bool,
    },
}

fn default_local_id() -> String {
    "local".into()
}
fn default_bitwarden_id() -> String {
    "bitwarden".into()
}

impl VaultProviderConfig {
    pub(crate) fn matches_backend(&self, backend: VaultBackend) -> bool {
        matches!(
            (self, backend),
            (Self::Local { .. }, VaultBackend::Local)
                | (Self::Bitwarden { .. }, VaultBackend::Bitwarden)
        )
    }

    pub(crate) fn entry(&self) -> (&str, bool) {
        match self {
            Self::Local { id, default }
            | Self::Bitwarden { id, default }
            | Self::Deadbolt { id, default, .. }
            | Self::Exec { id, default, .. } => (id, *default),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityConfig {
    pub id: String,
    pub verb: CapVerb,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    pub approval_tier: ApprovalTier,
    #[serde(default = "default_active_state")]
    pub state: PendingState,
    #[serde(default = "default_ttl")]
    pub default_ttl_secs: u64,
    #[serde(default)]
    pub default_max_uses: Option<u32>,
    /// Bitwarden vault item ID backing this capability.
    #[serde(default)]
    pub vault_item_id: Option<String>,
    /// Logical provider ID. Omission binds only the primary store vault.
    #[serde(default)]
    pub vault_id: Option<String>,
    /// Optional custom field name inside the vault item (otherwise defaults to `login.password`).
    #[serde(default)]
    pub vault_field: Option<String>,
    /// Reverse proxy `/<service_prefix>/...` route name.
    #[serde(default)]
    pub service_prefix: Option<String>,
    /// When true, also register this route on the forward MITM proxy for `host:port`.
    #[serde(default)]
    pub forward_mitm: bool,
    #[serde(default = "default_https")]
    pub scheme: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_glob")]
    pub path_glob: String,
    #[serde(default = "default_auth_header")]
    pub slot_header: String,
    #[serde(default)]
    pub slot_body_field: Option<String>,
    #[serde(default)]
    pub allow_credential_minting: bool,
    #[serde(default)]
    pub oauth_capture: bool,
    #[serde(default)]
    pub oauth_token_url: Option<String>,
    #[serde(default)]
    pub oauth_scope: Option<String>,
    #[serde(default)]
    pub oauth_audience: Option<String>,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub block_redirects: bool,
    /// Lets this capability's proxy routes dial RFC1918/CGNAT/ULA upstreams (tailnet or LAN
    /// services) without relaxing the global SSRF policy for any other route or tunnel.
    #[serde(default)]
    pub allow_private_ip: bool,
    /// Raises or lowers this capability's proxy request body bound (default 16 MiB) for routes
    /// that upload large assets; must be in `1..=512 MiB`.
    #[serde(default)]
    pub max_request_body_bytes: Option<usize>,
    #[serde(default = "no_auth")]
    pub auth_scheme: AuthScheme,
    #[serde(default)]
    pub base_url_env: Option<String>,
    #[serde(default)]
    pub placeholder_prefix: Option<String>,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub header_prefix: Option<String>,
    #[serde(default)]
    pub oci_key_id: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub aws_service: Option<String>,
    #[serde(default)]
    pub aws_allowed_regions: Vec<String>,
    #[serde(default)]
    pub aws_endpoint_override: Option<String>,
    #[serde(default)]
    pub github_app_id: Option<String>,
    #[serde(default)]
    pub github_installation_id: Option<String>,
    #[serde(default)]
    pub github_api_base: Option<String>,
    #[serde(default)]
    pub tailscale_api_base: Option<String>,
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default)]
    pub ssh_allow_sshsig: bool,
    #[serde(default = "default_true")]
    pub ssh_allow_login: bool,
    #[serde(default = "default_true")]
    pub ssh_require_session_bind: bool,
    #[serde(default)]
    pub ssh_allowed_host_keys_b64: Vec<String>,
    #[serde(default)]
    pub ssh_allow_forwarding: bool,
    #[serde(default)]
    pub browser_fillable: bool,
    #[serde(default)]
    pub cookie_domain: Option<String>,
    #[serde(default)]
    pub allowed_cookie_names: Vec<String>,
    #[serde(default)]
    pub upstream_base_path: String,
}

const fn default_active_state() -> PendingState {
    PendingState::Active
}

const fn default_ttl() -> u64 {
    900
}

fn default_https() -> String {
    "https".to_owned()
}

fn default_glob() -> String {
    "/**".to_owned()
}

fn default_auth_header() -> String {
    "Authorization".to_owned()
}

impl CapabilityConfig {
    pub fn validate(&self) -> Result<(), DaemonError> {
        if let Some(prefix) = [
            DYNAMIC_BROWSER_PREFIX,
            "latch.route.",
            "latch.inject.",
            "latch.cred.",
            DYNAMIC_VAULT_EXEC_PREFIX,
            CAPTURE_PREFIX,
            GENERATE_PREFIX,
        ]
        .into_iter()
        .find(|prefix| self.id.starts_with(prefix))
        {
            return Err(DaemonError::Config(format!(
                "capability `{}`: prefix `{prefix}` is reserved for dynamic capabilities",
                self.id
            )));
        }
        if let Some(n) = self.max_request_body_bytes
            && (n == 0 || n > MAX_CONFIGURABLE_REQUEST_BODY_BYTES)
        {
            return Err(DaemonError::Config(format!(
                "capability `{}`: max_request_body_bytes must be in 1..={MAX_CONFIGURABLE_REQUEST_BODY_BYTES}, got {n}",
                self.id
            )));
        }
        Ok(())
    }

    pub fn to_catalog_rule(&self) -> Result<CatalogRule, DaemonError> {
        let cap_id = CapId::new(self.id.clone())
            .map_err(|e| DaemonError::Config(format!("invalid cap_id `{}`: {e}", self.id)))?;
        let target = self.target.clone().or_else(|| {
            if self.verb == CapVerb::BrowserFill {
                return None;
            }
            self.to_http_policy_rule().map(|r| {
                let default_port = if r.scheme.eq_ignore_ascii_case("https") {
                    443
                } else {
                    80
                };
                if r.port == default_port {
                    format!("{}://{}{}", r.scheme, r.host, r.path_glob)
                } else {
                    format!("{}://{}:{}{}", r.scheme, r.host, r.port, r.path_glob)
                }
            })
        });
        Ok(CatalogRule {
            id: cap_id,
            verb: self.verb,
            auth_scheme: (self.verb == CapVerb::Http).then(|| self.auth_scheme.clone()),
            description: self.description.clone(),
            target,
            methods: self.methods.clone(),
            approval_tier: self.approval_tier,
            state: self.state,
            default_ttl_secs: self.default_ttl_secs,
            default_max_uses: self.default_max_uses,
        })
    }

    pub fn to_http_policy_rule(&self) -> Option<HttpPolicyRule> {
        let host = self.host.clone()?;
        let default_port = if self.scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        let port = self.port.unwrap_or(default_port);
        let slot = match &self.slot_body_field {
            Some(bf) => InjectionSlot::BodyField(bf.clone()),
            None => InjectionSlot::Header(self.slot_header.clone()),
        };
        let methods = if self.methods.is_empty() {
            vec!["GET".to_owned(), "POST".to_owned()]
        } else {
            self.methods.clone()
        };
        Some(HttpPolicyRule {
            scheme: self.scheme.clone(),
            host,
            port,
            methods,
            path_glob: self.path_glob.clone(),
            slot,
            allow_credential_minting: self.allow_credential_minting,
        })
    }
}

impl DaemonConfig {
    pub fn load_from_path(path: &Path) -> Result<Self, DaemonError> {
        let raw = std::fs::read_to_string(path)?;
        Self::load_from_str(&raw)
    }

    pub fn load_from_str(raw: &str) -> Result<Self, DaemonError> {
        // `message()` omits the offending source line, which can hold a rejected plaintext
        // credential.
        let cfg: Self = toml::from_str(raw)
            .map_err(|e| DaemonError::Config(format!("TOML parse error: {}", e.message())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn effective_profile(&self) -> &str {
        self.daemon
            .profile
            .as_deref()
            .unwrap_or(PERSONAL_PROFILE_NAME)
    }

    pub fn effective_vault_backend(&self) -> VaultBackend {
        if let Some(vault) = &self.vault {
            return vault.backend;
        }
        if self.bitwarden.is_some() {
            VaultBackend::Bitwarden
        } else {
            VaultBackend::Local
        }
    }

    pub(crate) fn default_provider(&self) -> Option<&VaultProviderConfig> {
        self.vaults.iter().find(|vault| vault.entry().1)
    }

    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.config_version != 2 {
            return Err(DaemonError::Config(format!(
                "unsupported config_version {}; expected 2",
                self.config_version
            )));
        }
        if self.daemon.keys_dirs.is_empty()
            && (self.daemon.user.contains('/')
                || matches!(self.daemon.user.as_str(), "" | "." | ".."))
        {
            return Err(DaemonError::Config("invalid daemon.user".into()));
        }
        if self.daemon.unseal_mode == Some(UnsealMode::Passphrase)
            && (self.daemon.age_se_identity_path.is_some()
                || self.daemon.sealed_master_key_path.is_some())
        {
            return Err(DaemonError::Config(
                "daemon.unseal_mode = \"passphrase\" cannot be combined with age_se_identity_path or sealed_master_key_path".into(),
            ));
        }
        if self.daemon.unseal_mode == Some(UnsealMode::AgeSe)
            && (self.daemon.age_se_identity_path.is_none()
                || self.daemon.sealed_master_key_path.is_none())
        {
            return Err(DaemonError::Config(
                "daemon.unseal_mode = \"age_se\" requires both age_se_identity_path and sealed_master_key_path".into(),
            ));
        }
        let mut vault_ids = HashSet::new();
        let mut has_default = false;
        let mut has_bitwarden = false;
        let backend = self.effective_vault_backend();
        for vault in &self.vaults {
            let (id, default) = vault.entry();
            if matches!(vault, VaultProviderConfig::Bitwarden { .. }) {
                if self.bitwarden.is_none() {
                    return Err(DaemonError::Config(
                        "a bitwarden vault requires [bitwarden]".into(),
                    ));
                }
                if has_bitwarden {
                    return Err(DaemonError::Config(
                        "only one bitwarden vault can use [bitwarden]".into(),
                    ));
                }
                has_bitwarden = true;
            }
            if id.trim().is_empty()
                || id == OAUTH_OVERLAY_VAULT
                || (id == backend.as_str() && !vault.matches_backend(backend))
                || (id == latch_bitwarden::LEGACY_STORE_VAULT
                    && !(default && vault.matches_backend(backend)))
                || !vault_ids.insert(id)
                || (default && has_default)
            {
                return Err(DaemonError::Config(
                    "invalid, reserved or duplicate vault id or default".into(),
                ));
            }
            has_default |= default;
        }
        // A named default of the backend's kind aliases the primary store.
        // Another provider cannot also claim the backend's implicit alias.
        if let Some(primary) = self.default_provider()
            && primary.matches_backend(backend)
            && primary.entry().0 != backend.as_str()
            && vault_ids.contains(backend.as_str())
        {
            return Err(DaemonError::Config(format!(
                "vault `{}` conflicts with primary vault alias `{}`",
                backend.as_str(),
                primary.entry().0
            )));
        }
        if self
            .capabilities
            .iter()
            .filter_map(|cap| cap.vault_id.as_deref())
            .chain(
                self.alias_providers
                    .iter()
                    .filter_map(|p| p.vault_id.as_deref()),
            )
            .any(|id| id.trim().is_empty() || id == OAUTH_OVERLAY_VAULT)
        {
            return Err(DaemonError::Config("invalid or reserved vault id".into()));
        }
        let mut cap_ids = HashSet::new();
        if self.capabilities.iter().any(|c| {
            !cap_ids.insert(&c.id) || (c.verb != CapVerb::Http && c.auth_scheme != AuthScheme::None)
        }) {
            return Err(DaemonError::Config(
                "duplicate capability or auth_scheme on non-http verb".into(),
            ));
        }
        if let Some(bw) = &self.bitwarden
            && let Some(id) = &bw.login_folder_id
            && !bw.login_in_scope(id)
        {
            return Err(DaemonError::Config(
                "bitwarden.login_folder_id must be in sync scope".to_owned(),
            ));
        }
        let mut ids = HashSet::new();
        let mut has_default = false;
        for provider in &self.alias_providers {
            validate_profile_name(&provider.id)
                .map_err(|_| DaemonError::Config("invalid alias provider id".to_owned()))?;
            if !ids.insert(&provider.id) || (provider.default && has_default) {
                return Err(DaemonError::Config(
                    "duplicate alias provider id or default".to_owned(),
                ));
            }
            has_default |= provider.default;
            provider
                .resolve(self.daemon.allow_loopback_http)
                .map_err(|reason| {
                    DaemonError::Config(format!("alias provider {}: {reason}", provider.id))
                })?;
        }
        if let Some(profile) = &self.daemon.profile {
            validate_profile_name(profile)?;
        }
        if let Some(interval) = self.daemon.auto_sync_interval_secs
            && interval < 30
        {
            return Err(DaemonError::Config(format!(
                "daemon.auto_sync_interval_secs must be >= 30, got {interval}"
            )));
        }
        if let Some(backup) = &self.backup {
            validate_pq_age_recipient(&backup.recipient)?;
            if let Some(p) = &backup.local_key_path {
                validate_no_control_chars("backup.local_key_path", &p.to_string_lossy())?;
            }
            let mut seen_names = HashSet::new();
            for target in &backup.targets {
                validate_target_name(target.name())?;
                if !seen_names.insert(target.name().to_owned()) {
                    return Err(DaemonError::Config(format!(
                        "duplicate backup target name `{}`",
                        target.name()
                    )));
                }
                match target {
                    BackupTargetConfig::Ssh {
                        name,
                        host,
                        remote_dir,
                    } => {
                        validate_no_control_chars(&format!("backup.targets.{name}.host"), host)?;
                        if host.starts_with('-') {
                            return Err(DaemonError::Config(format!(
                                "backup target `{name}` host must not start with `-`"
                            )));
                        }
                        validate_no_control_chars(
                            &format!("backup.targets.{name}.remote_dir"),
                            remote_dir,
                        )?;
                    }
                    BackupTargetConfig::Rclone { name, remote } => {
                        validate_no_control_chars(
                            &format!("backup.targets.{name}.remote"),
                            remote,
                        )?;
                        if remote.starts_with('-') {
                            return Err(DaemonError::Config(format!(
                                "backup target `{name}` remote must not start with `-`"
                            )));
                        }
                    }
                    BackupTargetConfig::Local { name, path } => {
                        validate_no_control_chars(
                            &format!("backup.targets.{name}.path"),
                            &path.to_string_lossy(),
                        )?;
                    }
                }
            }
        }
        self.capabilities
            .iter()
            .try_for_each(CapabilityConfig::validate)
    }

    pub fn effective_approvers(&self) -> Vec<ApproverConfig> {
        self.approvers.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const CAP_TOML: &str = r#"
id = "sparks.b3d"
verb = "http"
approval_tier = "auto"
host = "sparks.example"
"#;

    const DAEMON_TOML: &str = r#"
[daemon]
agent_socket = "/tmp/latch-test/agent.sock"
browser_socket = "/tmp/latch-test/browser.sock"
admin_socket = "/tmp/latch-test/admin.sock"
ssh_agent_socket = "/tmp/latch-test/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "/tmp/latch-test/vault.db"
audit_log_path = "/tmp/latch-test/audit.jsonl"
audit_head_path = "/tmp/latch-test/audit.head"
keys_dirs = ["/tmp/latch-test/keys"]

[[capabilities]]
id = "sparks.b3d"
verb = "http"
approval_tier = "auto"
host = "sparks.example"
"#;

    fn cap_with_max(max: Option<usize>) -> Result<CapabilityConfig, toml::de::Error> {
        let mut cap: CapabilityConfig = toml::from_str(CAP_TOML)?;
        cap.max_request_body_bytes = max;
        Ok(cap)
    }

    #[test]
    fn static_capabilities_cannot_use_dynamic_prefixes() -> TestResult {
        for id in [
            "latch.browser_fill.x",
            "latch.route.x",
            "latch.inject.x",
            "latch.cred.x",
            "latch.vault_exec.item-a",
            "latch.capture.exec.test",
            "latch.capture.save.test",
            "latch.generate.login",
        ] {
            let cfg: DaemonConfig = toml::from_str(&DAEMON_TOML.replace("sparks.b3d", id))?;
            let err = cfg.validate().err().ok_or("reserved prefix accepted")?;
            assert!(err.to_string().contains("reserved"));
        }
        Ok(())
    }

    #[test]
    fn generation_policy_and_secret_free_alias_config() -> TestResult {
        let cfg: DaemonConfig = toml::from_str(DAEMON_TOML)?;
        assert_eq!(cfg.daemon.generate_login_approval_tier, ApprovalTier::Auto);
        assert_eq!(cfg.daemon.generate_alias_approval_tier, ApprovalTier::Auto);
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("latch.toml");
        let raw = format!(
            r#"{DAEMON_TOML}
[[alias_providers]]
id = "duck"
kind = "duckduckgo"
vault_item_id = "service"
"#
        );
        std::fs::write(&path, &raw)?;
        assert_eq!(
            DaemonConfig::load_from_path(&path)?.alias_providers.len(),
            1
        );
        std::fs::write(&path, format!("{raw}api_key = 'rejected-plaintext'"))?;
        let err = DaemonConfig::load_from_path(&path)
            .err()
            .ok_or("accepted API key")?;
        assert!(!err.to_string().contains("rejected-plaintext"));
        Ok(())
    }

    #[test]
    fn config_version_defaults_to_two_and_rejects_others() -> TestResult {
        let cfg = DaemonConfig::load_from_str(DAEMON_TOML)?;
        assert_eq!(cfg.config_version, 2);
        assert_eq!(
            DaemonConfig::load_from_str(&format!("config_version = 2\n{DAEMON_TOML}"))?
                .config_version,
            2
        );
        for version in [0, 1, 3] {
            let err =
                DaemonConfig::load_from_str(&format!("config_version = {version}\n{DAEMON_TOML}"))
                    .err()
                    .ok_or("unsupported config_version accepted")?;
            assert!(
                err.to_string().contains("unsupported config_version"),
                "{version}: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn bitwarden_vaults_require_one_configured_account() -> TestResult {
        let provider = "[[vaults]]\nkind = 'bitwarden'\nid = 'office'\n";
        let missing = DaemonConfig::load_from_str(&format!("{DAEMON_TOML}{provider}"))
            .err()
            .ok_or("accepted a vault with no account")?;
        assert!(missing.to_string().contains("requires [bitwarden]"));

        let configured = format!(
            "{DAEMON_TOML}[bitwarden]\nbase_url = 'https://vault.example'\ndevice_identifier = 'test'\n{provider}"
        );
        DaemonConfig::load_from_str(&configured)?;
        let duplicate = DaemonConfig::load_from_str(&format!(
            "{configured}{}",
            provider.replace("office", "other")
        ))
        .err()
        .ok_or("accepted two vaults for the same account")?;
        assert!(duplicate.to_string().contains("only one bitwarden"));
        Ok(())
    }

    #[test]
    fn named_local_vaults_cannot_redeclare_the_primary_alias() -> TestResult {
        let primary = "[[vaults]]\nkind = 'local'\nid = 'work'\ndefault = true\n";
        let other = "[[vaults]]\nkind = 'local'\nid = 'other'\n";
        for pair in [format!("{primary}{other}"), format!("{other}{primary}")] {
            DaemonConfig::load_from_str(&format!("{DAEMON_TOML}{pair}"))?;
            let collision = pair.replace("'other'", "'local'");
            let err = DaemonConfig::load_from_str(&format!("{DAEMON_TOML}{collision}"))
                .err()
                .ok_or("accepted two primary aliases")?;
            assert!(err.to_string().contains("primary vault alias"));
        }
        Ok(())
    }

    #[test]
    fn unknown_config_keys_are_rejected() -> TestResult {
        let keys = "keys_dirs = [\"/tmp/latch-test/keys\"]";
        let daemon_key = |line: &str| DAEMON_TOML.replace(keys, &format!("{keys}\n{line}"));
        let cases = [
            daemon_key("unknown_socket = '/tmp/latch-test/unknown.sock'"),
            daemon_key("unknown_allowed_uids = [501]"),
            DAEMON_TOML.replace(keys, "keys_dir = \"/tmp/latch-test/keys\""),
            format!("{DAEMON_TOML}signer = \"oci\"\n"),
            format!("{DAEMON_TOML}signer = \"git_hub_app\"\n"),
            format!(
                "{DAEMON_TOML}\n[backup]\nrecipient = \"age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqq\"\nunknown_profile_dir = \"/tmp/p\"\n"
            ),
        ];
        for raw in cases {
            assert!(
                DaemonConfig::load_from_str(&raw).is_err(),
                "unknown key accepted:\n{raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn legacy_capability_verbs_are_rejected() {
        for verb in [
            "http_proxy",
            "sign_oci",
            "sign_aws",
            "github_app",
            "tailscale_oauth",
            "exec_inject",
            "ssh_sign",
            "cookie_read",
            "meta",
        ] {
            let raw = DAEMON_TOML.replace("verb = \"http\"", &format!("verb = \"{verb}\""));
            assert!(
                DaemonConfig::load_from_str(&raw).is_err(),
                "legacy verb `{verb}` accepted"
            );
        }
    }

    #[test]
    fn browser_and_capture_policy_defaults_and_overrides() -> TestResult {
        let cfg: DaemonConfig = toml::from_str(DAEMON_TOML)?;
        assert_eq!(
            cfg.daemon.default_browser_fill_tier,
            ApprovalTier::SignedApproval
        );
        assert_eq!(
            cfg.daemon.default_vault_exec_tier,
            ApprovalTier::SignedApproval
        );
        assert_eq!(cfg.daemon.capture_exec_approval_tier, ApprovalTier::Auto);
        assert_eq!(cfg.daemon.capture_save_approval_tier, ApprovalTier::Auto);
        let cfg: DaemonConfig = toml::from_str(&DAEMON_TOML.replace(
            "[daemon]",
            r#"[daemon]
default_browser_fill_tier = "auto"
default_vault_exec_tier = "deny"
capture_exec_approval_tier = "signed_approval"
capture_save_approval_tier = "deny""#,
        ))?;
        assert_eq!(cfg.daemon.default_browser_fill_tier, ApprovalTier::Auto);
        assert_eq!(cfg.daemon.default_vault_exec_tier, ApprovalTier::Deny);
        assert_eq!(
            cfg.daemon.capture_exec_approval_tier,
            ApprovalTier::SignedApproval
        );
        assert_eq!(cfg.daemon.capture_save_approval_tier, ApprovalTier::Deny);
        let bw = "base_url = 'https://vault.example'\ndevice_identifier = 'test'\n";
        assert!(
            toml::from_str::<BitwardenConfig>(bw)?
                .capture_folder_id
                .is_none()
        );
        let explicit: BitwardenConfig =
            toml::from_str(&format!("{bw}capture_folder_id = 'personal'"))?;
        assert_eq!(explicit.capture_folder_id.as_deref(), Some("personal"));
        Ok(())
    }

    #[test]
    fn max_request_body_bytes_defaults_to_none_and_parses() -> TestResult {
        assert_eq!(cap_with_max(None)?.max_request_body_bytes, None);
        let raised: CapabilityConfig =
            toml::from_str(&format!("{CAP_TOML}max_request_body_bytes = 268435456\n"))?;
        assert_eq!(raised.max_request_body_bytes, Some(256 * 1024 * 1024));
        Ok(())
    }

    #[test]
    fn max_request_body_bytes_must_be_positive_and_within_ceiling() -> TestResult {
        for ok in [
            None,
            Some(1),
            Some(256 * 1024 * 1024),
            Some(MAX_CONFIGURABLE_REQUEST_BODY_BYTES),
        ] {
            assert!(cap_with_max(ok)?.validate().is_ok(), "{ok:?}");
        }
        for bad in [0, MAX_CONFIGURABLE_REQUEST_BODY_BYTES + 1, usize::MAX] {
            let err = cap_with_max(Some(bad))?
                .validate()
                .err()
                .ok_or("expected rejection")?;
            assert!(
                err.to_string().contains("max_request_body_bytes"),
                "{bad}: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn load_from_path_rejects_out_of_range_body_limit() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("latch.toml");
        std::fs::write(
            &path,
            format!("{DAEMON_TOML}max_request_body_bytes = 33554432\n"),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        assert_eq!(
            cfg.capabilities
                .first()
                .and_then(|c| c.max_request_body_bytes),
            Some(32 * 1024 * 1024)
        );
        for bad in [0, MAX_CONFIGURABLE_REQUEST_BODY_BYTES + 1] {
            std::fs::write(
                &path,
                format!("{DAEMON_TOML}max_request_body_bytes = {bad}\n"),
            )?;
            let err = DaemonConfig::load_from_path(&path)
                .err()
                .ok_or("expected rejection")?;
            assert!(
                err.to_string().contains("max_request_body_bytes"),
                "{bad}: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn validates_profile_names_auto_sync_and_pq_backup_config() -> TestResult {
        assert!(validate_profile_name("personal").is_ok());
        assert!(validate_profile_name("client-acme_01").is_ok());
        for bad in [
            "",
            "Personal",
            "-leading",
            "_leading",
            "has.dot",
            "a/b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(
                validate_profile_name(bad).is_err(),
                "expected invalid profile `{bad}`"
            );
        }

        // Classical age1... MUST be rejected; PQ age1pq1... and age1tagpq1... accepted
        assert!(validate_pq_age_recipient("age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqq").is_ok());
        assert!(validate_pq_age_recipient("age1tagpq1qqqqqqqqqqqqqqqqqqqqqq").is_ok());
        assert!(
            validate_pq_age_recipient(
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
            )
            .is_err()
        );

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v2.toml");

        // Reject auto_sync_interval_secs < 30
        let bad_sync = DAEMON_TOML.replace(
            "keys_dirs = [\"/tmp/latch-test/keys\"]",
            "keys_dirs = [\"/tmp/latch-test/keys\"]\nauto_sync_interval_secs = 15",
        );
        std::fs::write(&path, bad_sync)?;
        assert!(DaemonConfig::load_from_path(&path).is_err());

        // Valid v2 config with profile, vault=local, auto_sync=60, PQ backup + 3 target types
        let good_v2 = format!(
            "{}\n[vault]\nbackend = \"local\"\n\n[backup]\nrecipient = \"age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqq\"\nkey_mode = \"crypto_shred\"\n\n[[backup.targets]]\ntype = \"local\"\nname = \"disk1\"\npath = \"/tmp/b1\"\n\n[[backup.targets]]\ntype = \"ssh\"\nname = \"nas\"\nhost = \"backup@nas.lan\"\nremote_dir = \"/srv/backups\"\n\n[[backup.targets]]\ntype = \"rclone\"\nname = \"gdrive\"\nremote = \"gdrive:latch-backups\"\n",
            DAEMON_TOML.replace(
                "keys_dirs = [\"/tmp/latch-test/keys\"]",
                "keys_dirs = [\"/tmp/latch-test/keys\"]\nprofile = \"acme\"\nallow_vault_browser_fill = true\nauto_sync_interval_secs = 60",
            )
        );
        std::fs::write(&path, good_v2)?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        assert_eq!(cfg.effective_profile(), "acme");
        assert_eq!(cfg.effective_vault_backend(), VaultBackend::Local);
        assert!(cfg.daemon.allow_vault_browser_fill);
        assert_eq!(cfg.daemon.auto_sync_interval_secs, Some(60));
        assert_eq!(cfg.backup.as_ref().map(|b| b.targets.len()), Some(3));

        // Classical age1 recipient in [backup] MUST be rejected
        let bad_recipient = format!(
            "{DAEMON_TOML}\n[backup]\nrecipient = \"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\"\n"
        );
        std::fs::write(&path, bad_recipient)?;
        assert!(DaemonConfig::load_from_path(&path).is_err());
        Ok(())
    }

    #[test]
    fn bitwarden_include_personal_logins_defaults_off_and_allows_empty_collections() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("latch.toml");
        let base = format!(
            "{DAEMON_TOML}\n[bitwarden]\nbase_url = \"https://vault.example\"\ndevice_identifier = \"dev\"\n"
        );

        std::fs::write(
            &path,
            format!("{base}allowed_collection_ids = [\"col-agents\"]\n"),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        let opts = cfg.bitwarden.as_ref().ok_or("no bitwarden")?.sync_options();
        assert!(!opts.include_personal_logins);
        assert_eq!(
            opts.allowed_collection_ids,
            HashSet::from(["col-agents".to_owned()])
        );

        std::fs::write(
            &path,
            format!("{base}allowed_collection_ids = []\ninclude_personal_logins = true\n"),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        let opts = cfg.bitwarden.as_ref().ok_or("no bitwarden")?.sync_options();
        assert!(opts.include_personal_logins);
        assert!(opts.allowed_collection_ids.is_empty());
        Ok(())
    }

    #[test]
    fn bitwarden_allowed_folder_ids_default_empty_and_replace_collections() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("latch.toml");
        let base = format!(
            "{DAEMON_TOML}\n[bitwarden]\nbase_url = \"https://vault.example\"\ndevice_identifier = \"dev\"\n"
        );

        std::fs::write(
            &path,
            format!("{base}allowed_collection_ids = [\"col-agents\"]\n"),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        let bw = cfg.bitwarden.as_ref().ok_or("no bitwarden")?;
        assert!(bw.allowed_folder_ids.is_empty());
        assert!(bw.sync_options().allowed_folder_ids.is_empty());

        std::fs::write(
            &path,
            format!("{base}allowed_folder_ids = [\"folder-latch\", \"folder-extra\"]\n"),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        let bw = cfg.bitwarden.as_ref().ok_or("no bitwarden")?;
        assert!(bw.allowed_collection_ids.is_empty());
        let opts = bw.sync_options();
        assert!(opts.allowed_collection_ids.is_empty());
        assert!(!opts.include_personal_logins);
        assert_eq!(
            opts.allowed_folder_ids,
            HashSet::from(["folder-latch".to_owned(), "folder-extra".to_owned()])
        );

        std::fs::write(
            &path,
            format!(
                "{base}allowed_collection_ids = []\nallowed_folder_ids = [\"folder-latch\"]\ninclude_personal_logins = true\n"
            ),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        let opts = cfg.bitwarden.as_ref().ok_or("no bitwarden")?.sync_options();
        assert!(opts.allowed_collection_ids.is_empty());
        assert!(opts.include_personal_logins);
        assert_eq!(
            opts.allowed_folder_ids,
            HashSet::from(["folder-latch".to_owned()])
        );

        std::fs::write(
            &path,
            format!("{base}allowed_folder_ids = \"folder-latch\"\n"),
        )?;
        assert!(DaemonConfig::load_from_path(&path).is_err());
        Ok(())
    }
}
