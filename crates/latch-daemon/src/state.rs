pub(crate) mod access;
mod bitwarden;
pub(crate) mod fleet;
mod oauth;
mod passkey;
mod storage;
pub(crate) mod vault_delete;
use crate::DaemonError;
use crate::alias_providers::{
    DDG_BASE, duckduckgo_exchange_otp, duckduckgo_request_otp, validate_ddg_otp,
    validate_ddg_username,
};
use crate::config::{
    AliasProviderConfig, BitwardenConfig, CAPTURE_PREFIX, CapabilityConfig, DYNAMIC_BROWSER_PREFIX,
    DYNAMIC_VAULT_EXEC_PREFIX, DaemonConfig, GENERATE_PREFIX, OAUTH_OVERLAY_VAULT, VaultBackend,
    canonicalize_handover_output_path, format_handover_export_target, validate_age_recipient,
    validate_pq_age_recipient, verify_age_pq_only_header,
};
use crate::elevation::{
    build_capability_approval_payload, fan_out, load_verified_enrolled_keys,
    verify_capability_approval_locally,
};
use crate::scope::ListenerScope;
use access::{LiveInventory, Selected};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use latch_bitwarden::{
    BitwardenClient, BitwardenError, ClientConfig, DecryptedField, DecryptedLogin, DecryptedUri,
    LEGACY_STORE_VAULT, SyncOptions, SyncResponse, UserKey, VaultItem,
};
use latch_crypto::generate::{self as gen_crypto, GenerateError, GeneratedSecret};
use latch_crypto::random_bytes;
use latch_crypto::secret::SecretString;
use latch_crypto::ssh_keys::SshPrivateKey;
use latch_crypto::store::{BackupKey, VaultMasterKey, VaultStore};
use latch_crypto::totp::TotpConfig;
use latch_platform::{KeyUnsealer, PeerIdentity, current_uid};
use latch_policy::{
    ApprovalPromptCheck, AuditEvent, AuditLedger, AuditVerifySummary, AuthorizedLease,
    BrowserFillBinding, CapTable, CaptureBinding, CatalogRule, GenerateBinding, HttpRouteBinding,
    LeaseRequest, LeaseToken, OriginMatch, OriginMatchKind, OriginMatcher, OriginPolicy,
    PasskeySignBinding, PolicyError, RevealBinding, SystemMonotonicClock, VaultExecBinding,
    are_methods_attenuation, is_scope_attenuation, listener_scope_of, thread_in_listener_scope,
};
use latch_protocol::{
    AgentResponsePayload, AliasProviderSummary, ApprovalResponse, ApprovalTier, AuthScheme,
    BackupMaterial, BitwardenSyncCredentials, ByteEncoding, CapId, CapVerb, CapabilityApprovalSpec,
    CaptureCheckRequest, CaptureCheckResponse, CaptureCheckSuccess, CaptureMetadataField,
    CaptureSecretRequest, CaptureSecretResponse, CaptureSecretSuccess, CaptureSummary,
    CatalogEntry, CookieReadRequest, CookieReadResponse, DecisionCode, DestructiveAction,
    EmailSpec, FillFailureCode, FillFailureResponse, HandoverBackupTargetSummary, HandoverManifest,
    ItemCandidate, LeaseSummary, ListForOriginRequest, ListForOriginResponse, LoginIdentifierSlot,
    MAX_NDJSON_LINE_BYTES, MigratedCipherSummary, OriginItemSummary, OriginPasskeySummary,
    PassphraseCapitalize, PassphraseSpec, PasswordPreset, PasswordSpec, PendingState,
    RandomPasswordSpec, RedactedExecEnv, ResolveFillRequest, ResolveFillResponse,
    ResolveFillSuccess, ResolvedFillValues, SecretPreset, SecretSpec, SignPasskeyRequest,
    SignPasskeyResponse, SignPasskeySuccess, UsernameSpec, VaultItemKind, VaultItemListEntry,
    VaultItemSummary, VerifyError, b64, decode_ndjson_line, encode_ndjson_line,
    encode_ndjson_line_with_limit, key_id, webauthn_site,
};
use latch_proxy::{
    AuthContext, AuthDecision, AwsSignerConfig, CapturedOAuthEntry, CapturedOAuthTokens,
    CredentialInjection, ForwardRoute, GitHubAppMinter, OAuth2AuthorizationCodeExchanger,
    OAuth2ClientCredentialsExchanger, OAuthTokenMap, OciSignerConfig, ProxyAuthorizer,
    ProxyRoutingTable, ReverseRoute, SecretRegistry, SessionCa, TailscaleOAuthExchanger,
    build_upstream_tls_config_with_client_auth,
};
use latch_ssh::{ManagedSshKey, SshAgentBackend, SshKeyPolicy, SshSignDecision};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
pub use storage::default_vault_id;
use storage::{
    approval_target, binding_vault, bound_item_id, canonical_store_vault, choose_vault,
    default_store_vault, load_default_item, load_row, logical_vault_id, neutral_summary,
    policy_item, static_item, visible_store_vault,
};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Notify, watch};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

const SEALED_BW_CREDS_META_KEY: &str = "bitwarden_sync_creds_v1";
const SEALED_BW_AUTO_SYNC_KEY: &str = "bitwarden_auto_sync_v2";
const SEALED_OAUTH_META_PREFIX: &str = "oauth_tokens_v1:";
pub(super) const SEALED_ACTIVE_SLICE_CAPS_KEY: &str = "fleet_active_slice_caps_v1";
pub(crate) const DEFAULT_TIMED_APPROVAL_MAX_USES: u32 = 100;
const DYNAMIC_BROWSER_FILL_MAX_USES: u32 = DEFAULT_TIMED_APPROVAL_MAX_USES;
const CAPTURE_MIN_BYTES: usize = 8;
const CAPTURE_MAX_BYTES: usize = 16_384;
const CAPTURE_TTL_SECS: u64 = 600;
const CAPTURE_MAX_PER_SESSION: usize = 8;
const CAPTURE_MAX_TOTAL: usize = 64;
const CAPTURE_MAX_USES: u32 = 32;
const CAPTURE_MAX_SAVES_PER_SESSION: usize = 16;
const CAPTURE_MAX_META_FIELDS: usize = 16;
const CAPTURE_MAX_META_VALUE_CHARS: usize = 512;

#[derive(ZeroizeOnDrop)]
struct Capture {
    capture_id: String,
    caller_uid: u32,
    session_id: String,
    origin: String,
    label: Option<String>,
    value: Zeroizing<String>,
    byte_len: usize,
    #[zeroize(skip)]
    expires_at_mono: Instant,
    expires_at_unix: i64,
    remaining_uses: u32,
}

impl Capture {
    fn owned_by(&self, uid: u32, session: &str) -> bool {
        self.caller_uid == uid && self.session_id == session
    }

    fn summary(&self) -> CaptureSummary {
        CaptureSummary {
            capture_id: self.capture_id.clone(),
            origin: self.origin.clone(),
            label: self.label.clone(),
            byte_len: self.byte_len,
            expires_at: self.expires_at_unix,
            remaining_ttl_secs: self
                .expires_at_mono
                .saturating_duration_since(Instant::now())
                .as_secs(),
            remaining_uses: self.remaining_uses,
        }
    }

    fn note(
        &self,
        name: &str,
        field_name: &str,
        meta: &BTreeMap<String, String>,
        folder_id: Option<String>,
    ) -> VaultItem {
        let metadata = |name: &str, value: &str| DecryptedField {
            name: name.to_owned(),
            value: value.to_owned(),
            field_type: 0,
        };
        let mut item = secure_note(
            name,
            field_name,
            self.value.to_string(),
            folder_id,
            format!("captured_origin={}", self.origin),
        );
        for (meta_name, meta_value) in meta {
            item.fields.push(metadata(meta_name, meta_value));
        }
        item.fields.extend([
            metadata("latch.capture_id", &self.capture_id),
            metadata("latch.captured_origin", &self.origin),
        ]);
        if let Some(label) = &self.label {
            item.fields.push(metadata("latch.captured_label", label));
        }
        item
    }
}

fn secure_note(
    name: &str,
    field_name: &str,
    value: String,
    folder_id: Option<String>,
    notes: String,
) -> VaultItem {
    VaultItem {
        id: String::new(),
        cipher_type: 2,
        revision_date: Utc::now().to_rfc3339(),
        organization_id: None,
        folder_id,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: name.to_owned(),
        notes: Some(notes),
        login: None,
        fields: vec![DecryptedField {
            name: field_name.to_owned(),
            value,
            field_type: 1,
        }],
    }
}

type CaptureResult<T> = Result<T, (DecisionCode, String)>;

fn capture_denied(reason: &str) -> (DecisionCode, String) {
    (DecisionCode::Denied, reason.to_owned())
}

fn capture_error(reason: &str) -> (DecisionCode, String) {
    (DecisionCode::BrokerDown, reason.to_owned())
}

#[derive(Default)]
struct CaptureStore {
    entries: BTreeMap<String, Capture>,
    in_flight: HashMap<String, GenerationReservation>,
    saves: HashMap<(u32, String), HashSet<String>>,
}

impl CaptureStore {
    fn insert(
        &mut self,
        uid: u32,
        session: &str,
        origin: &str,
        label: Option<&str>,
        value: Zeroizing<String>,
    ) -> CaptureResult<CaptureSummary> {
        let label = label
            .map(|s| {
                s.chars()
                    .filter(|&c| !is_forbidden_display_char(c))
                    .take(128)
                    .collect::<String>()
                    .trim()
                    .to_owned()
            })
            .filter(|s| !s.is_empty());
        let capture = Capture {
            capture_id: generation_id("cap_")?,
            caller_uid: uid,
            session_id: session.to_owned(),
            origin: origin.to_owned(),
            label,
            byte_len: value.len(),
            value,
            expires_at_mono: Instant::now() + Duration::from_secs(CAPTURE_TTL_SECS),
            expires_at_unix: Utc::now().timestamp() + CAPTURE_TTL_SECS as i64,
            remaining_uses: CAPTURE_MAX_USES,
        };
        let summary = capture.summary();
        self.entries.insert(capture.capture_id.clone(), capture);
        Ok(summary)
    }

    fn available_slots(&self, uid: u32, session: &str) -> usize {
        let count = self
            .entries
            .values()
            .filter(|c| c.owned_by(uid, session))
            .count();
        let reserved = self.in_flight.values().filter(|r| r.capture);
        let owned = reserved
            .clone()
            .filter(|r| r.uid == uid && r.session.as_deref() == Some(session))
            .count();
        CAPTURE_MAX_PER_SESSION
            .saturating_sub(count + owned)
            .min(CAPTURE_MAX_TOTAL.saturating_sub(self.entries.len() + reserved.count()))
    }

    fn owned(&mut self, uid: u32, session: &str, id: &str) -> CaptureResult<&mut Capture> {
        self.entries
            .get_mut(id)
            .filter(|c| c.owned_by(uid, session) && c.expires_at_mono > Instant::now())
            .ok_or_else(|| capture_denied("capture unavailable for this session"))
    }
}

#[derive(Clone)]
pub(crate) enum CaptureAction<'a> {
    Exec {
        env_var: Option<&'a str>,
        stdin: bool,
        command: &'a [String],
    },
    Save {
        name: &'a str,
        field_name: &'a str,
        raw_meta: &'a [CaptureMetadataField],
        meta: BTreeMap<String, String>,
        drop_after: bool,
    },
}

pub(crate) enum ExecRelease {
    Ready(RedactedExecEnv, Option<CapId>),
    Pending { request_id: String, expires_at: i64 },
}

fn is_allowed_capture_meta_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return false;
    }
    let normalized = name.to_ascii_lowercase().replace('-', "_");
    if matches!(
        normalized.as_str(),
        "username"
            | "email"
            | "account"
            | "service_account"
            | "tailnet"
            | "issuer"
            | "subject"
            | "scope"
            | "audience"
            | "region"
            | "env"
            | "environment"
            | "label"
            | "description"
    ) {
        return true;
    }
    normalized.ends_with("_id")
        && normalized.len() > 3
        && !matches!(
            normalized.as_str(),
            "session_id" | "token_id" | "secret_id" | "password_id" | "cookie_id" | "auth_id"
        )
}

fn looks_like_secret_token(raw: &str) -> bool {
    let token = raw.trim_matches('.');
    if [
        "tskey-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "glpat-",
    ]
    .iter()
    .any(|prefix| token.starts_with(prefix))
    {
        return true;
    }
    if (token.starts_with("sk-") || token.starts_with("npm_")) && token.len() >= 24 {
        return true;
    }
    if token.starts_with("eyJ") && token.len() >= 32 {
        let mut parts = token.split('.');
        let is_jwt = matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
        ) && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if is_jwt {
            return true;
        }
    }
    false
}

fn looks_like_basic_credential(token: &str) -> bool {
    token.len() >= 8
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        && (token.contains('=')
            || token.contains('+')
            || token.contains('/')
            || token.bytes().any(|b| b.is_ascii_digit())
            || (token.len() >= 12
                && token.bytes().any(|b| b.is_ascii_uppercase())
                && token.bytes().any(|b| b.is_ascii_lowercase())))
}

fn has_embedded_auth_scheme(value: &str) -> bool {
    let bytes = value.as_bytes();
    let lower = value.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    for (needle, require_basic_shape) in [("bearer", false), ("basic", true)] {
        let mut offset = 0;
        while let Some(pos) = lower.get(offset..).and_then(|s| s.find(needle)) {
            let start = offset + pos;
            let end = start + needle.len();
            let before_ok = start == 0
                || lower_bytes
                    .get(start - 1)
                    .is_some_and(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
            if before_ok
                && bytes
                    .get(end)
                    .is_some_and(|b| matches!(b, b' ' | b'\t' | b':' | b'='))
                && let Some(rest) = value.get(end + 1..)
            {
                let tok = rest
                    .trim_start()
                    .split(|c: char| {
                        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']' | '}')
                    })
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(['.', '!', '?', ':']);
                if !tok.is_empty() && (!require_basic_shape || looks_like_basic_credential(tok)) {
                    return true;
                }
            }
            offset = end;
        }
    }
    false
}

fn has_url_userinfo_secret(value: &str) -> bool {
    value.split("://").skip(1).any(|rest| {
        let authority = rest
            .split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .next()
            .unwrap_or("");
        authority
            .rsplit_once('@')
            .filter(|(_, host)| !host.is_empty())
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .is_some_and(|(_, pass)| !pass.is_empty())
    })
}

fn looks_like_secret_meta_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.contains("otpauth://")
        || lower.contains("-----begin ")
        || lower.contains("authorization:")
        || lower.contains("proxy-authorization:")
        || lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || has_embedded_auth_scheme(value)
        || has_url_userinfo_secret(value)
    {
        return true;
    }
    value
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .any(looks_like_secret_token)
}

fn validate_capture_meta(
    field_name: &str,
    raw: &[CaptureMetadataField],
) -> CaptureResult<BTreeMap<String, String>> {
    if raw.len() > CAPTURE_MAX_META_FIELDS {
        return Err(capture_denied("too many companion metadata fields"));
    }
    let field_lower = field_name.to_ascii_lowercase();
    let mut seen_lower = HashSet::with_capacity(raw.len());
    let mut validated = BTreeMap::new();
    for entry in raw {
        if entry.name.chars().any(is_forbidden_display_char)
            || entry.value.chars().any(is_forbidden_display_char)
        {
            return Err(capture_denied(
                "companion metadata must not contain control characters",
            ));
        }
        let name = entry.name.trim();
        let value = entry.value.trim();
        if name.is_empty() || name.chars().count() > 128 {
            return Err(capture_denied("invalid companion metadata field name"));
        }
        if is_internal_latch_field(name) {
            return Err(capture_denied(
                "latch.* fields are reserved for broker metadata",
            ));
        }
        let lower = name.to_ascii_lowercase();
        if lower == field_lower {
            return Err(capture_denied(
                "companion metadata field name collides with secret field name",
            ));
        }
        if !seen_lower.insert(lower) {
            return Err(capture_denied("duplicate companion metadata field name"));
        }
        if !is_allowed_capture_meta_name(name) {
            return Err(capture_denied(
                "companion metadata field name is not an allowed public metadata field",
            ));
        }
        if value.is_empty() || value.chars().count() > CAPTURE_MAX_META_VALUE_CHARS {
            return Err(capture_denied("invalid companion metadata value"));
        }
        if looks_like_secret_meta_value(value) {
            return Err(capture_denied(
                "companion metadata value rejected as potential secret",
            ));
        }
        validated.insert(name.to_owned(), value.to_owned());
    }
    Ok(validated)
}

fn bound_display(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    if max_chars <= 3 {
        return raw.chars().take(max_chars).collect();
    }
    let prefix: String = raw.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

fn bound_quoted_display(raw: &str, max_chars: usize) -> String {
    let full = format!("{raw:?}");
    if full.chars().count() <= max_chars {
        return full;
    }
    let inner_budget = max_chars.saturating_sub(2);
    let inner = full
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(&full);
    format!("\"{}\"", bound_display(inner, inner_budget))
}

fn format_capture_meta_names(meta: &BTreeMap<String, String>, max_chars: usize) -> String {
    let keys: Vec<&str> = meta.keys().map(String::as_str).collect();
    let full = keys.join(", ");
    if full.chars().count() <= max_chars {
        return full;
    }
    for take in (1..keys.len()).rev() {
        let candidate = format!("{}, +{}", keys[..take].join(", "), keys.len() - take);
        if candidate.chars().count() <= max_chars {
            return candidate;
        }
    }
    if keys.len() > 1 {
        let suffix = format!(", +{}", keys.len() - 1);
        let first_budget = max_chars.saturating_sub(suffix.chars().count());
        if first_budget >= 4 {
            return format!("{}{suffix}", bound_display(keys[0], first_budget));
        }
    }
    bound_display(&full, max_chars)
}

fn format_capture_meta_approval_target(
    origin: &str,
    name: &str,
    field_name: &str,
    meta: &BTreeMap<String, String>,
) -> String {
    let count_str = meta.len().to_string();
    let fixed_len = " save ".len() + " (+".len() + count_str.len() + " meta: ".len() + ")".len();
    let budget = 93usize.saturating_sub(fixed_len);
    let origin_full = origin.chars().count();
    let name_full = format!("{name:?}").chars().count();
    let meta_full = meta
        .keys()
        .map(|k| k.chars().count())
        .sum::<usize>()
        .saturating_add(meta.len().saturating_sub(1) * 2);

    let mut origin_cap = origin_full.min(30);
    let mut name_cap = name_full.min(20);
    let mut meta_cap = meta_full.min(budget.saturating_sub(50));
    let mut surplus = budget.saturating_sub(origin_cap + name_cap + meta_cap);
    for (cap, full) in [
        (&mut meta_cap, meta_full),
        (&mut origin_cap, origin_full),
        (&mut name_cap, name_full),
    ] {
        let add = surplus.min(full.saturating_sub(*cap));
        *cap += add;
        surplus -= add;
    }
    let short_origin = bound_display(origin, origin_cap);
    let short_name = bound_quoted_display(name, name_cap);
    let names = format_capture_meta_names(meta, meta_cap);
    format!("{short_origin} save {short_name} (+{count_str} meta: {names}) field {field_name:?}")
}

fn note_field_name(field_name: &str) -> CaptureResult<&str> {
    if field_name.trim().is_empty()
        || field_name.trim().chars().count() > 128
        || field_name.chars().any(is_forbidden_display_char)
        || is_internal_latch_field(field_name)
        || ["notes", "username", "password", "totp"]
            .iter()
            .any(|reserved| field_name.trim().eq_ignore_ascii_case(reserved))
    {
        return Err(capture_denied("invalid or reserved capture field name"));
    }
    Ok(field_name.trim())
}

fn validate_exec_delivery(
    blocked: &[String],
    env_var: Option<&str>,
    stdin: bool,
    command: &[String],
) -> CaptureResult<()> {
    if env_var.is_some() == stdin || command.first().is_none_or(String::is_empty) {
        return Err(capture_denied(
            "provide a command and exactly one of env_var or stdin",
        ));
    }
    if env_var.is_some_and(|v| !allowed_capture_env(v, blocked)) {
        return Err(capture_denied("invalid or reserved environment variable"));
    }
    Ok(())
}

fn single_exec_value(env_var: Option<&str>, value: String, scrub: bool) -> RedactedExecEnv {
    let scrub_values = if scrub {
        vec![value.clone()]
    } else {
        Vec::new()
    };
    let (env, stdin_secret) = match env_var {
        Some(var) => (BTreeMap::from([(var.to_owned(), value)]), None),
        None => (BTreeMap::new(), Some(value)),
    };
    RedactedExecEnv {
        env,
        stdin_secret,
        scrub_values,
    }
}

impl CaptureAction<'_> {
    fn validated(self, blocked: &[String]) -> CaptureResult<Self> {
        match self {
            Self::Exec {
                env_var,
                stdin,
                command,
            } => validate_exec_delivery(blocked, env_var, stdin, command)?,
            Self::Save {
                name,
                field_name,
                raw_meta,
                drop_after,
                ..
            } => {
                if name.trim().is_empty()
                    || name.trim().chars().count() > 256
                    || name.chars().any(is_forbidden_display_char)
                {
                    return Err(capture_denied("invalid capture item name"));
                }
                let field_name = note_field_name(field_name)?;
                let meta = validate_capture_meta(field_name, raw_meta)?;
                return Ok(Self::Save {
                    name: name.trim(),
                    field_name,
                    raw_meta,
                    meta,
                    drop_after,
                });
            }
        }
        Ok(self)
    }

    fn tier(&self, cfg: &DaemonConfig) -> ApprovalTier {
        match self {
            Self::Exec { .. } => cfg.daemon.capture_exec_approval_tier,
            Self::Save { .. } => cfg.daemon.capture_save_approval_tier,
        }
    }

    fn approval(&self, capture: &Capture) -> CaptureResult<(CatalogRule, CaptureBinding, String)> {
        let origin = &capture.origin;
        let (op, verb, action, target) = match self {
            Self::Exec {
                env_var, command, ..
            } => {
                let mode = env_var.map_or_else(|| "stdin".to_owned(), |v| format!("env:{v}"));
                let program = sanitize_display_item_name(&command[0]);
                (
                    "exec",
                    CapVerb::Exec,
                    format!("exec:{mode}"),
                    format!("{origin} deliver via {mode} to {program}"),
                )
            }
            Self::Save {
                name,
                field_name,
                meta,
                ..
            } => {
                let (action, target) = if meta.is_empty() {
                    let bound_field = field_name.replace('%', "%25").replace(':', "%3A");
                    (
                        format!("save:{name}:{bound_field}"),
                        format!("{origin} save Secure Note {name:?}, field {field_name:?}"),
                    )
                } else {
                    let encoded = serde_json::to_vec(&(name, field_name, meta))
                        .map_err(|_| capture_error("cannot encode capture binding"))?;
                    let digest = hex::encode(Sha256::digest(&encoded));
                    (
                        format!("save_meta:{digest}"),
                        format_capture_meta_approval_target(origin, name, field_name, meta),
                    )
                };
                ("save", CapVerb::BrowserCapture, action, target)
            }
        };
        let capture_id = capture.capture_id.clone();
        let rule = CatalogRule {
            auth_scheme: None,
            id: CapId::new(format!("{CAPTURE_PREFIX}{op}.{capture_id}"))
                .map_err(|_| capture_error("invalid capture ID"))?,
            verb,
            description: format!("Blind capture {op}"),
            target: None,
            methods: Vec::new(),
            approval_tier: ApprovalTier::SignedApproval,
            state: PendingState::Active,
            default_ttl_secs: 300,
            default_max_uses: match self {
                Self::Exec { .. } => None,
                Self::Save { .. } => Some(1),
            },
        };
        Ok((rule, CaptureBinding { capture_id, action }, target))
    }
}

struct CaptureUse<'a> {
    uid: u32,
    session: &'a str,
    id: &'a str,
    action: CaptureAction<'a>,
}

enum CaptureStep {
    Prompt { request_id: String, expires_at: i64 },
    Exec(RedactedExecEnv),
    Save(Option<LeaseSummary>),
}

fn revoke_capture(table: &mut CapTable<SystemMonotonicClock>, id: &str) -> usize {
    let count = table.revoke_leases_for_capture(id);
    let exec = format!("{CAPTURE_PREFIX}exec.{id}");
    let save = format!("{CAPTURE_PREFIX}save.{id}");
    table.retain_dynamic_rules(|cap, _| cap.as_str() != exec && cap.as_str() != save);
    count
}

fn matches_saved_capture(
    item: &VaultItem,
    id: &str,
    field_name: &str,
    expected_secret: &str,
    meta: &BTreeMap<String, String>,
) -> bool {
    if item.cipher_type != 2 || item.login.is_some() || item.browser_fillable {
        return false;
    }
    let mut capture_marker_count = 0usize;
    let mut hidden_secret_matches = 0usize;
    let mut seen_meta = HashSet::with_capacity(meta.len());
    for field in &item.fields {
        if is_internal_latch_field(&field.name) {
            if field.name == "latch.capture_id" {
                if field.field_type != 0 || field.value != id {
                    return false;
                }
                capture_marker_count += 1;
            }
            continue;
        }
        match field.field_type {
            1 => {
                if field.name != field_name
                    || field.value.is_empty()
                    || !bool::from(field.value.as_bytes().ct_eq(expected_secret.as_bytes()))
                {
                    return false;
                }
                hidden_secret_matches += 1;
            }
            0 => {
                if meta.get(&field.name).map(String::as_str) != Some(field.value.as_str())
                    || !seen_meta.insert(field.name.as_str())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    capture_marker_count == 1 && hidden_secret_matches == 1 && seen_meta.len() == meta.len()
}

fn find_saved_capture(
    store: &VaultStore,
    id: &str,
    name: &str,
    field_name: &str,
    expected_secret: &str,
    meta: &BTreeMap<String, String>,
) -> CaptureResult<Option<VaultItem>> {
    let Some(item) = find_named_item(store, name)? else {
        return Ok(None);
    };
    if matches_saved_capture(&item, id, field_name, expected_secret, meta) {
        return Ok(Some(item));
    }
    Err(capture_denied(
        "an item with this name already exists, capture saves are create-only",
    ))
}

fn find_named_item(store: &VaultStore, name: &str) -> CaptureResult<Option<VaultItem>> {
    let mut matched = None;
    let normalized = name.to_lowercase();
    for meta in store
        .list_neutral_metadata(Some(LEGACY_STORE_VAULT))
        .map_err(|_| capture_error("cannot list vault items"))?
    {
        let item = load_default_item(store, &meta.item_id)
            .ok()
            .flatten()
            .ok_or_else(|| capture_error("cannot verify existing vault item"))?;
        if item.name.trim().to_lowercase() != normalized {
            continue;
        }
        if matched.is_some() {
            return Err(capture_denied(
                "multiple vault items with this name already exist",
            ));
        }
        matched = Some(item);
    }
    Ok(matched)
}

fn require_new_item(store: &VaultStore, name: &str) -> CaptureResult<()> {
    if find_named_item(store, name)?.is_some() {
        return Err(capture_denied("vault item name already exists"));
    }
    Ok(())
}

fn capture_folder(bw: &BitwardenConfig) -> CaptureResult<&str> {
    bw.capture_folder_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        .or_else(|| match bw.allowed_folder_ids.as_slice() {
            [folder] if !folder.trim().is_empty() => Some(folder.trim()),
            _ => None,
        })
        .ok_or_else(|| capture_denied("set [bitwarden].capture_folder_id or configure exactly one allowed_folder_ids entry"))
}

struct CaptureFolder {
    folder_id: String,
    client: BitwardenClient,
    user_key: UserKey,
    sync: SyncResponse,
    store: VaultStore,
}

impl CaptureFolder {
    fn apply_snapshot(&self) -> CaptureResult<()> {
        let options = SyncOptions {
            allowed_folder_ids: HashSet::from([self.folder_id.clone()]),
            ..Default::default()
        };
        BitwardenClient::apply_sync_response_with_user_key(
            &self.sync,
            &self.user_key,
            &self.store,
            &options,
        )
        .map_err(|_| capture_error("cannot verify Bitwarden folder"))?;
        Ok(())
    }

    fn check_create(&self) -> CaptureResult<()> {
        if matches!(self.user_key, UserKey::V2 { .. }) {
            return Err(capture_denied(
                "Bitwarden personal create requires a v1 user key",
            ));
        }
        if !self.sync.folders.iter().any(|f| f.id == self.folder_id) {
            return Err(capture_denied("Bitwarden destination folder unavailable"));
        }
        Ok(())
    }

    async fn create(&mut self, item: &mut VaultItem) -> CaptureResult<()> {
        let created = self
            .client
            .create_personal_cipher_v1(&self.user_key, &self.folder_id, item)
            .await
            .map_err(|_| capture_error("Bitwarden create failed, retry the same request"))?;
        if created.id.is_empty() || self.sync.ciphers.iter().any(|c| c.id == created.id) {
            return Err(capture_error("Bitwarden did not return a new item ID"));
        }
        item.id.clone_from(&created.id);
        item.revision_date.clone_from(&created.revision_date);
        self.sync.ciphers = vec![created];
        self.apply_snapshot()?;
        let verified = load_default_item(&self.store, &item.id).ok().flatten();
        if !verified.is_some_and(|v| verify_created_item(item, v)) {
            return Err(capture_error("Bitwarden returned a different item"));
        }
        Ok(())
    }
}

fn verify_created_item(item: &VaultItem, mut returned: VaultItem) -> bool {
    if let (Some(expected), Some(actual)) = (&item.login, &mut returned.login) {
        for (want, got) in expected.uris.iter().zip(&mut actual.uris) {
            if want.match_type.unwrap_or_default() == got.match_type.unwrap_or_default() {
                got.match_type = want.match_type;
            }
        }
    }
    item == &returned
}

fn allowed_capture_env(name: &str, blocked: &[String]) -> bool {
    if name.len() > 128
        || !name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        || !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
    {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    !blocked
        .iter()
        .any(|prefix| upper.starts_with(&prefix.to_ascii_uppercase()))
        && !matches!(
            upper.as_str(),
            "PATH"
                | "IFS"
                | "ENV"
                | "BASH_ENV"
                | "ZDOTDIR"
                | "FPATH"
                | "CDPATH"
                | "GLOBIGNORE"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "PS4"
                | "PROMPT_COMMAND"
                | "PERL5OPT"
                | "PERL5LIB"
                | "PYTHONSTARTUP"
                | "PYTHONPATH"
                | "NODE_OPTIONS"
                | "RUBYOPT"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "GIT_SSH_COMMAND"
                | "GIT_EXEC_PATH"
                | "EDITOR"
                | "VISUAL"
                | "PAGER"
                | "SHELL"
                | "HOME"
                | "TMPDIR"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "NODE_EXTRA_CA_CERTS"
                | "REQUESTS_CA_BUNDLE"
                | "CURL_CA_BUNDLE"
                | "SSH_AUTH_SOCK"
        )
}

#[derive(Clone, serde::Serialize, serde::Deserialize, zeroize::Zeroize, ZeroizeOnDrop)]
struct CachedBitwardenAutoSyncCreds {
    #[serde(default)]
    server_url: String,
    #[serde(default)]
    allowed_collection_ids: Vec<String>,
    #[serde(default)]
    allowed_folder_ids: Vec<String>,
    client_id: String,
    client_secret: String,
    user_key_b64: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ApprovalPlane {
    Agent,
    Admin,
}

#[derive(Clone, Debug)]
pub enum PendingApprovalKind {
    CapabilityLease,
    AdminAction {
        action: DestructiveAction,
        target: String,
    },
}

#[derive(Clone, Debug)]
pub enum PendingResolution {
    Pending,
    Approved {
        lease: LeaseSummary,
        lease_token: Option<String>,
    },
    AdminApproved {
        approval_token: Option<String>,
        approving_key_id: String,
    },
    Denied(String),
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Binding {
    Fill(BrowserFillBinding),
    Capture(CaptureBinding),
    Generate(GenerateBinding),
    Exec(VaultExecBinding),
    Route(HttpRouteBinding),
    Passkey(PasskeySignBinding),
    Reveal(RevealBinding),
}

fn bound(mut req: LeaseRequest, binding: Option<Binding>) -> LeaseRequest {
    match binding {
        None => {}
        Some(Binding::Fill(b)) => req.fill_binding = Some(b),
        Some(Binding::Capture(b)) => req.capture_binding = Some(b),
        Some(Binding::Generate(b)) => req.generate_binding = Some(b),
        Some(Binding::Exec(b)) => req.vault_exec_binding = Some(b),
        Some(Binding::Route(b)) => req.http_route_binding = Some(b),
        Some(Binding::Passkey(b)) => req.passkey_binding = Some(b),
        Some(Binding::Reveal(b)) => req.reveal_binding = Some(b),
    }
    req
}

#[derive(Clone, PartialEq, Eq)]
enum ApprovalSnapshot {
    VaultDelete(vault_delete::Snapshot),
    FleetPropagate(fleet::PropagateSnapshot),
}

pub struct PendingApproval {
    pub request_id: String,
    pub kind: PendingApprovalKind,
    approval_snapshot: Option<ApprovalSnapshot>,
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub session_id: String,
    pub caller_uid: u32,
    pub canonical_payload: Vec<u8>,
    pub expires_at: i64,
    pub lease_ttl_secs: u64,
    pub max_uses: Option<u32>,
    pub target_scope: Option<String>,
    pub methods: Vec<String>,
    pub listener_scope: Option<String>,
    binding: Option<Binding>,
    pub resolution: PendingResolution,
    pub guidance: Option<String>,
    pub(crate) done: watch::Sender<bool>,
}

impl PendingApproval {
    fn resolve(&mut self, resolution: PendingResolution) {
        self.resolution = resolution;
        self.done.send_replace(true);
    }
}

#[derive(serde::Serialize, ZeroizeOnDrop)]
struct HandoverRecord {
    #[zeroize(skip)]
    meta: latch_crypto::store::NeutralItemMetadata,
    plaintext_b64: String,
}

#[derive(serde::Serialize)]
struct HandoverBundle {
    format_version: u32,
    profile: String,
    exported_at: String,
    items: Vec<HandoverRecord>,
}

struct AdminApprovalTokenRow {
    caller_uid: u32,
    approval_snapshot: Option<ApprovalSnapshot>,
    token_hash: [u8; 32],
    action: DestructiveAction,
    target: String,
    approving_key_id: String,
    expires_at_unix: i64,
    consumed: bool,
}

type BrokeredCookieMap = HashMap<String, Vec<(String, SecretString)>>;

struct IssuedLease {
    uid: u32,
    token_hash: [u8; 32],
    static_token: Option<LeaseToken>,
}

pub struct DaemonState {
    access_generation: std::sync::atomic::AtomicU64,
    in_flight_access: Mutex<HashMap<String, Weak<std::sync::atomic::AtomicBool>>>,
    issued: Mutex<HashMap<String, IssuedLease>>,
    route_scopes: Mutex<HashMap<String, access::RouteScope>>,
    pub config: RwLock<DaemonConfig>,
    pub config_path: Option<PathBuf>,
    pub vault_store: Mutex<Option<latch_vault::SharedVaultStore>>,
    pub cap_table: Mutex<CapTable<SystemMonotonicClock>>,
    applied_policy: Mutex<AppliedDynamicPolicy>,
    captures: Mutex<CaptureStore>,
    gen_state: Mutex<GenerationState>,
    capture_added: Notify,
    pub(crate) vault_writes: tokio::sync::Mutex<()>,
    pub audit: Mutex<AuditLedger>,
    pub pending_approvals: Mutex<HashMap<String, PendingApproval>>,
    pending_totp: Mutex<Vec<Weak<PendingTotp>>>,
    pending_fills: Mutex<HashMap<String, watch::Sender<()>>>,
    admin_approval_tokens: Mutex<Vec<AdminApprovalTokenRow>>,
    fleet_receive_sessions: Mutex<HashMap<String, fleet::ReceiveSession>>,
    active_slice_caps: Mutex<Option<std::collections::BTreeSet<CapId>>>,
    pub taint_table: Arc<latch_platform::TaintTable>,
    pub run_registry: Arc<latch_proxy::RunProxyRegistry>,
    pub(crate) browser_hosts: crate::browser::Hosts,
    pub proxy_routing: Arc<RwLock<ProxyRoutingTable>>,
    pub secret_registry: Arc<RwLock<SecretRegistry>>,
    oauth2_auth_code_exchangers: oauth::Exchanges,
    pub oauth_tokens: Arc<RwLock<OAuthTokenMap>>,
    pub brokered_cookies: Arc<RwLock<BrokeredCookieMap>>,
    pub ssh_keys: Arc<RwLock<Vec<Arc<ManagedSshKey>>>>,
    pub session_ca: Arc<SessionCa>,
    pub extra_upstream_roots_pem: Vec<Vec<u8>>,
    pub broker_key_id: String,
    pub unsealer: Option<Arc<dyn KeyUnsealer>>,
    pub bound_reverse_addr: RwLock<Option<SocketAddr>>,
    pub bound_forward_addr: RwLock<Option<SocketAddr>>,
    last_sync_unix: Mutex<Option<i64>>,
    last_auto_sync: tokio::sync::Mutex<Option<tokio::time::Instant>>,
    pub shutdown_notify: Arc<Notify>,
    pub listener_scopes: BTreeMap<String, Arc<ListenerScope>>,
    tainted_sessions: Mutex<HashMap<String, String>>,
}

impl DaemonState {
    pub fn new(
        config: DaemonConfig,
        config_path: Option<PathBuf>,
        unsealer: Option<Arc<dyn KeyUnsealer>>,
        extra_upstream_roots_pem: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, DaemonError> {
        config.validate()?;
        if let Some(parent) = config.daemon.audit_log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = config.daemon.audit_head_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let ephemeral = config.daemon.unseal_mode == Some(crate::config::UnsealMode::Ephemeral);
        if !ephemeral && let Some(parent) = config.daemon.vault_db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let audit = AuditLedger::open(
            &config.daemon.audit_log_path,
            &config.daemon.audit_head_path,
        )?;
        let session_ca = Arc::new(SessionCa::generate()?);

        let broker_sk = SigningKey::random(&mut OsRng);
        let broker_spki = broker_sk
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| DaemonError::Config(format!("failed encoding broker SPKI: {e}")))?;
        let broker_key_id = key_id(broker_spki.as_bytes());

        let mut cap_table = CapTable::new();
        for cap in &config.capabilities {
            cap_table.register_rule(cap.to_catalog_rule()?);
        }

        let listener_scopes = config
            .scoped_listeners
            .iter()
            .map(|scope| {
                (
                    scope.name.clone(),
                    Arc::new(ListenerScope::from_config(scope)),
                )
            })
            .collect();
        let state = Arc::new(Self {
            listener_scopes,
            tainted_sessions: Mutex::default(),
            issued: Mutex::default(),
            route_scopes: Mutex::default(),
            access_generation: Default::default(),
            in_flight_access: Mutex::default(),
            applied_policy: Mutex::new(AppliedDynamicPolicy::new(&config)?),
            captures: Mutex::new(CaptureStore::default()),
            gen_state: Mutex::new(GenerationState::default()),
            capture_added: Notify::new(),
            vault_writes: tokio::sync::Mutex::new(()),
            config: RwLock::new(config),
            config_path,
            vault_store: Mutex::new(None),
            cap_table: Mutex::new(cap_table),
            audit: Mutex::new(audit),
            pending_approvals: Mutex::new(HashMap::new()),
            pending_totp: Mutex::new(Vec::new()),
            pending_fills: Mutex::default(),
            admin_approval_tokens: Mutex::new(Vec::new()),
            fleet_receive_sessions: Mutex::new(HashMap::new()),
            active_slice_caps: Mutex::new(None),
            taint_table: Arc::default(),
            run_registry: Arc::default(),
            browser_hosts: Default::default(),
            proxy_routing: Arc::new(RwLock::new(ProxyRoutingTable::default())),
            secret_registry: Arc::new(RwLock::new(SecretRegistry::new())),
            oauth2_auth_code_exchangers: Default::default(),
            oauth_tokens: Arc::new(RwLock::new(HashMap::new())),
            brokered_cookies: Arc::new(RwLock::new(HashMap::new())),
            ssh_keys: Arc::new(RwLock::new(Vec::new())),
            session_ca,
            extra_upstream_roots_pem,
            broker_key_id,
            unsealer,
            bound_reverse_addr: RwLock::new(None),
            bound_forward_addr: RwLock::new(None),
            last_sync_unix: Mutex::new(None),
            last_auto_sync: tokio::sync::Mutex::new(None),
            shutdown_notify: Arc::new(Notify::new()),
        });

        if !ephemeral && let Some(u) = &state.unsealer {
            let mk = u.unseal()?;
            state.unlock_with_master_key(mk)?;
        }

        Ok(state)
    }

    pub(crate) fn watch_fill(
        &self,
        vault: Option<&str>,
        id: &str,
    ) -> CaptureResult<watch::Receiver<()>> {
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        let key = bound_item_id(binding_vault(&cfg, vault), id);
        let mut fills = self
            .pending_fills
            .lock()
            .map_err(|_| capture_error("browser fill lock poisoned"))?;
        fills.retain(|_, tx| tx.receiver_count() > 0);
        Ok(fills
            .entry(key)
            .or_insert_with(|| watch::channel(()).0)
            .subscribe())
    }

    fn invalidate_access(&self, deleted: Option<(&str, &str)>) {
        self.access_generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Ok(mut fills) = self.pending_fills.lock() {
            if let Some((vault, id)) = deleted {
                fills.remove(&bound_item_id(vault, id));
            } else {
                fills.clear();
            }
        }
        if let Ok(mut cache) = self.oauth2_auth_code_exchangers.lock() {
            cache.retain(|key, _| {
                deleted.is_some_and(|(vault, id)| key.vault != vault || key.item_id != id)
            });
        }
        if deleted.is_none()
            && let Ok(mut scopes) = self.route_scopes.lock()
        {
            scopes.clear();
        }
    }

    fn index_lease(&self, table: &CapTable, grant: &latch_policy::LeaseGrant, uid: u32) {
        if matches!(grant.summary.verb, CapVerb::Http | CapVerb::Exec)
            && let Ok(mut issued) = self.issued.lock()
        {
            if issued.len() >= 256 && issued.len().is_multiple_of(128) {
                let active: HashSet<_> = table
                    .active_leases()
                    .into_iter()
                    .map(|l| l.lease_id)
                    .collect();
                issued.retain(|id, _| active.contains(id));
            }
            issued.insert(
                grant.lease_id.clone(),
                IssuedLease {
                    uid,
                    token_hash: Sha256::digest(grant.token.as_bytes()).into(),
                    static_token: (!table.is_dynamic_rule(&grant.summary.cap_id))
                        .then(|| grant.token.clone()),
                },
            );
        }
    }

    pub fn is_caller_tainted(&self, peer: &PeerIdentity) -> bool {
        !matches!(
            self.taint_table.check_peer(peer),
            latch_platform::TaintDecision::Allowed
        )
    }

    pub(crate) fn taint_session(&self, run_id: &str, session: &str) {
        self.tainted_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(run_id.to_owned(), session.to_owned());
    }

    pub(crate) fn untaint_run(&self, run_id: &str) {
        self.tainted_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(run_id);
    }

    pub fn is_session_tainted(&self, session: &str) -> bool {
        self.tainted_sessions
            .lock()
            .map_or(true, |runs| runs.values().any(|s| s == session))
    }

    pub fn listener_scope(&self, name: &str) -> Option<&Arc<ListenerScope>> {
        self.listener_scopes.get(name)
    }

    pub fn is_locked(&self) -> bool {
        self.vault_store.lock().map(|g| g.is_none()).unwrap_or(true)
    }

    fn load_persisted_active_slice_caps(
        store: &VaultStore,
    ) -> Result<Option<std::collections::BTreeSet<CapId>>, DaemonError> {
        let Some(bytes) = store.get_sealed_meta(SEALED_ACTIVE_SLICE_CAPS_KEY)? else {
            return Ok(None);
        };
        let caps: std::collections::BTreeSet<CapId> = serde_json::from_slice(bytes.as_slice())
            .map_err(|e| {
                DaemonError::Config(format!(
                    "corrupt persisted fleet active slice metadata: {e}"
                ))
            })?;
        Ok(Some(caps))
    }

    fn finish_unlock(&self, cfg: &DaemonConfig, store: VaultStore) -> Result<(), DaemonError> {
        let persisted_slice_caps = Self::load_persisted_active_slice_caps(&store)?;
        self.reconcile_rotations(&store, None)?;
        {
            let mut guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            *guard = Some(Arc::new(Mutex::new(store)));
        }
        let slice_changed = {
            let mut active = self
                .active_slice_caps
                .lock()
                .map_err(|_| DaemonError::Config("active slice lock poisoned".to_owned()))?;
            let changed = *active != persisted_slice_caps;
            *active = persisted_slice_caps;
            changed
        };
        self.inspect_legacy_bw_sync_creds_on_unlock()?;
        if slice_changed {
            let rules = self.effective_catalog_rules(cfg)?;
            self.rebuild_bindings(cfg, Some(rules))?;
        } else {
            self.rebuild_bindings(cfg, None)?;
        }
        Ok(())
    }

    pub fn unlock_with_master_key(&self, master_key: VaultMasterKey) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();
        if cfg.daemon.unseal_mode == Some(crate::config::UnsealMode::Ephemeral) {
            return Err(DaemonError::Config(
                "vault uses ephemeral unseal mode; unseal via `latch fleet propagate` instead of opening a disk vault".to_owned(),
            ));
        }
        let store = VaultStore::open_file(&cfg.daemon.vault_db_path, master_key)?;
        self.finish_unlock(&cfg, store)
    }

    pub fn unlock_with_passphrase(&self, passphrase: &str) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();
        if cfg.daemon.unseal_mode == Some(crate::config::UnsealMode::Ephemeral) {
            return Err(DaemonError::Config(
                "vault uses ephemeral unseal mode; unseal via `latch fleet propagate` instead of unlocking a disk vault".to_owned(),
            ));
        }
        if let Some(unsealer) = &self.unsealer {
            return self.unlock_with_master_key(unsealer.unseal()?);
        }
        if passphrase.is_empty() {
            return Err(DaemonError::Config(
                "vault unlock passphrase must not be empty".to_owned(),
            ));
        }
        if let Some(sealed_path) = &cfg.daemon.sealed_master_key_path
            && sealed_path.exists()
        {
            let unsealer = latch_platform::PassphraseUnsealer::new(
                sealed_path,
                SecretString::from(passphrase),
            );
            return self.unlock_with_master_key(unsealer.unseal()?);
        }
        let store = VaultStore::open_with_passphrase(
            &cfg.daemon.vault_db_path,
            &SecretString::from(passphrase),
        )?;
        self.finish_unlock(&cfg, store)
    }

    fn inspect_legacy_bw_sync_creds_on_unlock(&self) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let Some(store) = guard.as_deref() else {
            return Ok(());
        };
        let v1_sealed = match store.get_sealed_meta(SEALED_BW_CREDS_META_KEY) {
            Ok(Some(v1)) => v1,
            Ok(None) => return Ok(()),
            Err(e) => {
                let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
                tracing::warn!(
                    "deleted unreadable legacy `{SEALED_BW_CREDS_META_KEY}` on unlock ({e}); run `latch vault sync` with API credentials to enable auto-sync"
                );
                return Ok(());
            }
        };
        if matches!(store.get_sealed_meta(SEALED_BW_AUTO_SYNC_KEY), Ok(Some(_))) {
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
            tracing::warn!(
                "removed superseded legacy `{SEALED_BW_CREDS_META_KEY}` because `{SEALED_BW_AUTO_SYNC_KEY}` is already present"
            );
            return Ok(());
        }
        let parsed = serde_json::from_slice::<BitwardenSyncCredentials>(v1_sealed.as_slice()).ok();
        let can_migrate = parsed.as_ref().is_some_and(|v1| {
            cfg.effective_vault_backend() == VaultBackend::Bitwarden
                && cfg.bitwarden.as_ref().is_some_and(|bw| {
                    let has_email = bw.email.as_deref().is_some_and(|s| !s.is_empty());
                    let has_pw = v1.master_password.as_deref().is_some_and(|s| !s.is_empty());
                    let has_cid = v1
                        .api_client_id
                        .as_deref()
                        .or(bw.api_client_id.as_deref())
                        .is_some_and(|s| !s.is_empty());
                    let has_csec = v1
                        .api_client_secret
                        .as_deref()
                        .is_some_and(|s| !s.is_empty());
                    has_email && has_pw && has_cid && has_csec
                })
        });
        if !can_migrate {
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
            tracing::warn!(
                "deleted non-migratable legacy `{SEALED_BW_CREDS_META_KEY}` on unlock so no master password stays sealed; run `latch vault sync` with API credentials to enable auto-sync"
            );
        } else {
            tracing::warn!(
                "legacy `{SEALED_BW_CREDS_META_KEY}` present; will migrate to passwordless UserKey `{SEALED_BW_AUTO_SYNC_KEY}` and delete master password on next sync"
            );
        }
        Ok(())
    }

    pub fn lock_vault(&self) -> usize {
        let mut captures = self.captures.lock().unwrap_or_else(|e| e.into_inner());
        *captures = CaptureStore::default();
        *self.gen_state.lock().unwrap_or_else(|e| e.into_inner()) = GenerationState::default();
        if let Ok(mut g) = self.vault_store.lock() {
            *g = None;
        }
        if let Ok(mut sessions) = self.fleet_receive_sessions.lock() {
            sessions.clear();
        }
        if let Ok(mut active) = self.active_slice_caps.lock() {
            *active = None;
        }
        self.invalidate_access(None);
        let wiped = self
            .cap_table
            .lock()
            .map(|mut t| {
                let wiped = t.wipe_on_lock();
                if let Ok(mut issued) = self.issued.lock() {
                    issued.clear();
                }
                if let Ok(mut applied) = self.applied_policy.lock() {
                    applied.references.clear();
                    applied.runs.clear();
                }
                self.run_registry.clear();
                self.cancel_totp(|_| true);
                self.cancel_pending(|p| {
                    matches!(p.kind, PendingApprovalKind::CapabilityLease)
                        || p.approval_snapshot.is_some()
                });
                wiped
            })
            .unwrap_or(0);
        if let Ok(mut reg) = self.secret_registry.write() {
            reg.clear();
        }
        if let Ok(mut oauth) = self.oauth_tokens.write() {
            oauth.clear();
        }
        if let Ok(mut cookies) = self.brokered_cookies.write() {
            cookies.clear();
        }
        if let Ok(mut ssh) = self.ssh_keys.write() {
            ssh.clear();
        }
        if let Ok(mut rt) = self.proxy_routing.write() {
            rt.reverse_routes.clear();
            rt.forward_routes.clear();
        }
        wiped
    }

    pub(crate) fn cancel_pending(&self, matches: impl Fn(&PendingApproval) -> bool) {
        if let Ok(mut pending) = self.pending_approvals.lock() {
            for p in pending.values_mut().filter(|p| matches(p)) {
                p.resolve(PendingResolution::Expired);
            }
        }
    }

    fn cancel_totp(&self, matches: impl Fn(&PendingTotp) -> bool) {
        self.pending_totp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|entry| entry.upgrade().is_some_and(|p| !matches(&p)));
    }

    pub(crate) fn revoke_lease(&self, lease_id: &str) -> usize {
        let mut table = self.cap_table.lock().unwrap_or_else(|e| e.into_inner());
        self.cancel_totp(|p| p.lease_id.as_deref() == Some(lease_id));
        table.revoke_lease(lease_id)
    }

    pub fn revoke_thread(&self, thread_id: &str) -> usize {
        let mut captures = self.captures.lock().unwrap_or_else(|e| e.into_inner());
        let mut table = self.cap_table.lock().unwrap_or_else(|e| e.into_inner());
        let mut revoked =
            table.revoke_thread(thread_id) + self.run_registry.revoke_session(thread_id);
        if let Some(revoked) = self
            .in_flight_access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(thread_id)
            .and_then(|weak| weak.upgrade())
        {
            revoked.store(true, std::sync::atomic::Ordering::Release);
        }
        self.cancel_totp(|p| p.session == thread_id);
        captures
            .in_flight
            .retain(|_, entry| entry.session.as_deref() != Some(thread_id));
        self.gen_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revoke_thread(thread_id);
        captures.entries.retain(|id, capture| {
            if capture.session_id != thread_id {
                return true;
            }
            revoked += revoke_capture(&mut table, id);
            false
        });
        captures
            .saves
            .retain(|(_, session), _| session != thread_id);
        if let Ok(mut pending) = self.pending_approvals.lock() {
            pending.retain(|_, p| {
                if matches!(p.kind, PendingApprovalKind::CapabilityLease)
                    && p.session_id == thread_id
                {
                    p.resolve(PendingResolution::Expired);
                    return false;
                }
                true
            });
        }
        revoked
    }

    fn remove_capture(&self, store: &mut CaptureStore, id: &str) -> bool {
        if store.entries.remove(id).is_none() {
            return false;
        }
        let mut table = self.cap_table.lock().unwrap_or_else(|e| e.into_inner());
        revoke_capture(&mut table, id);
        self.cancel_pending(
            |p| matches!(&p.binding, Some(Binding::Capture(b)) if b.capture_id == id),
        );
        true
    }

    fn live_captures(&self) -> CaptureResult<std::sync::MutexGuard<'_, CaptureStore>> {
        let mut store = self
            .captures
            .lock()
            .map_err(|_| capture_error("capture lock poisoned"))?;
        let now = Instant::now();
        let expired: Vec<_> = store
            .entries
            .values()
            .filter(|c| c.expires_at_mono <= now)
            .map(|c| c.capture_id.clone())
            .collect();
        for id in expired {
            self.remove_capture(&mut store, &id);
        }
        if self.is_locked() {
            return Err(capture_error("vault is locked"));
        }
        Ok(store)
    }

    pub(crate) async fn expire_captures(&self) {
        loop {
            let deadline = self
                .live_captures()
                .ok()
                .and_then(|store| store.entries.values().map(|c| c.expires_at_mono).min());
            let next_login = self
                .gen_state
                .lock()
                .ok()
                .and_then(|mut state| state.expire());
            let deadline = deadline.into_iter().chain(next_login).min();
            match deadline {
                Some(at) => tokio::select! {
                    _ = tokio::time::sleep_until(at.into()) => {},
                    _ = self.capture_added.notified() => {},
                },
                None => self.capture_added.notified().await,
            }
        }
    }

    fn capture_origin(
        &self,
        id: &str,
        version: u32,
        session: &str,
        origin: &str,
        frame: &str,
    ) -> Result<String, FillFailureResponse> {
        if version != 1 || session.trim().is_empty() {
            return Err(fill_err(
                id,
                FillFailureCode::Forbidden,
                None,
                "invalid version or session",
            ));
        }
        let cfg = self
            .config
            .read()
            .map_err(|_| broker_error(id, "config lock poisoned"))?;
        let matcher = origin_matcher(&cfg);
        matcher
            .verify_exact_origin(origin, frame)
            .and_then(|()| matcher.parse_origin(origin))
            .map(|parsed| parsed.canonical())
            .map_err(|_| {
                fill_err(
                    id,
                    FillFailureCode::OriginMismatch,
                    None,
                    "expected matching page and frame origins",
                )
            })
    }

    pub fn browser_capture_check(
        &self,
        caller_uid: u32,
        req: &CaptureCheckRequest,
    ) -> CaptureCheckResponse {
        let Ok(store) = self.live_captures() else {
            return CaptureCheckResponse::Err(vault_locked(&req.id));
        };
        if let Err(e) = self.capture_origin(
            &req.id,
            req.v,
            &req.session_id,
            &req.origin,
            &req.frame_origin,
        ) {
            return CaptureCheckResponse::Err(e);
        }
        CaptureCheckResponse::Ok(CaptureCheckSuccess {
            v: 1,
            id: req.id.clone(),
            ok: true,
            max_bytes: CAPTURE_MAX_BYTES,
            min_bytes: CAPTURE_MIN_BYTES,
            ttl_secs: CAPTURE_TTL_SECS,
            available_slots: store.available_slots(caller_uid, &req.session_id),
        })
    }

    pub fn browser_capture_secret(
        &self,
        caller_uid: u32,
        req: &mut CaptureSecretRequest,
    ) -> CaptureSecretResponse {
        let value = Zeroizing::new(std::mem::take(&mut req.value));
        let Ok(mut store) = self.live_captures() else {
            return CaptureSecretResponse::Err(vault_locked(&req.id));
        };
        let origin = match self.capture_origin(
            &req.id,
            req.v,
            &req.session_id,
            &req.origin,
            &req.frame_origin,
        ) {
            Ok(origin) => origin,
            Err(e) => return CaptureSecretResponse::Err(e),
        };
        let byte_len = value.len();
        if !(CAPTURE_MIN_BYTES..=CAPTURE_MAX_BYTES).contains(&byte_len) || value.contains('\0') {
            return CaptureSecretResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                "invalid capture length or NUL byte",
            ));
        }
        if store.available_slots(caller_uid, &req.session_id) == 0 {
            return CaptureSecretResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                "capture quota reached",
            ));
        }
        let Ok(summary) = store.insert(
            caller_uid,
            &req.session_id,
            &origin,
            req.label.as_deref(),
            value,
        ) else {
            return CaptureSecretResponse::Err(broker_error(
                &req.id,
                "failed to generate capture ID",
            ));
        };
        let capture_id = summary.capture_id;
        let expires_at = summary.expires_at;
        self.capture_added.notify_one();
        self.audit_capture(
            caller_uid,
            &req.session_id,
            "browser.capture",
            &origin,
            None,
        );
        CaptureSecretResponse::Ok(CaptureSecretSuccess {
            v: 1,
            id: req.id.clone(),
            ok: true,
            capture_id,
            origin,
            byte_len,
            expires_at,
        })
    }

    fn audit_capture(
        &self,
        uid: u32,
        session: &str,
        op: &str,
        origin: &str,
        lease: Option<LeaseSummary>,
    ) {
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session.to_owned(),
            caller_uid: uid,
            session_id: session.to_owned(),
            cap_id: op.to_owned(),
            dest_host: Some(origin.to_owned()),
            method: None,
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: lease.as_ref().map(|l| l.lease_id.clone()),
            approving_key_id: lease.and_then(|l| l.approved_by_key_id),
        });
    }

    pub(crate) fn capture_list(
        &self,
        uid: u32,
        session: &str,
    ) -> CaptureResult<AgentResponsePayload> {
        let store = self.live_captures()?;
        if session.trim().is_empty() {
            return Err(capture_denied("session required"));
        }
        let captures = store
            .entries
            .values()
            .filter(|c| c.owned_by(uid, session))
            .map(Capture::summary)
            .collect();
        Ok(AgentResponsePayload::Captures { captures })
    }

    pub(crate) fn capture_drop(
        &self,
        uid: u32,
        session: &str,
        capture_id: String,
    ) -> CaptureResult<AgentResponsePayload> {
        let mut store = self.live_captures()?;
        if session.trim().is_empty() {
            return Err(capture_denied("session required"));
        }
        let dropped = if let Some(c) = store
            .entries
            .get(&capture_id)
            .filter(|c| c.owned_by(uid, session))
        {
            self.audit_capture(uid, session, "latch.capture.drop", &c.origin, None);
            self.remove_capture(&mut store, &capture_id)
        } else {
            false
        };
        Ok(AgentResponsePayload::CaptureDropped {
            capture_id,
            dropped,
        })
    }

    fn try_capture(
        self: &Arc<Self>,
        request: &CaptureUse<'_>,
        token: Option<&str>,
        can_prompt: bool,
    ) -> CaptureResult<CaptureStep> {
        let CaptureUse {
            uid,
            session,
            id,
            ref action,
        } = *request;
        let mut store = self.live_captures()?;
        let capture = store.owned(uid, session, id)?;
        if matches!(action, CaptureAction::Exec { .. }) && capture.remaining_uses == 0 {
            return Err(capture_denied("capture use limit reached"));
        }
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        let lease = match action.tier(&cfg) {
            ApprovalTier::Deny => return Err(capture_denied("capture operation denied by policy")),
            ApprovalTier::Auto => None,
            ApprovalTier::SignedApproval => {
                let (rule, binding, target) = action.approval(capture)?;
                let cap_id = rule.id.clone();
                let verb = rule.verb;
                let auth = {
                    let mut table = self
                        .cap_table
                        .lock()
                        .map_err(|_| capture_error("capability table lock poisoned"))?;
                    table
                        .register_dynamic_rule(rule)
                        .map_err(|_| capture_denied("capture capability unavailable"))?;
                    table.authorize_capture(session, &cap_id, &binding, token)
                };
                match auth {
                    Ok(lease) if lease.caller_uid == uid => Some(lease.summary),
                    Ok(_) => return Err(capture_denied("capture lease owner mismatch")),
                    Err(
                        PolicyError::NeedsApproval(_)
                        | PolicyError::LeaseExpired(_)
                        | PolicyError::LeaseRevoked(_)
                        | PolicyError::UsesExhausted(_),
                    ) if token.is_none() && can_prompt => {
                        drop(cfg);
                        let outcome = self
                            .request_capability_with_target_display(
                                uid,
                                session,
                                cap_id,
                                verb,
                                None,
                                None,
                                None,
                                None,
                                Some(Binding::Capture(binding)),
                                Some(target),
                            )
                            .map_err(|e| (e.decision_code(), e.to_string()))?;
                        return match outcome {
                            RequestOutcome::Pending {
                                request_id,
                                expires_at,
                            } => Ok(CaptureStep::Prompt {
                                request_id,
                                expires_at,
                            }),
                            RequestOutcome::Cooldown { .. } => {
                                Err(capture_denied("recent denial cooldown active"))
                            }
                            RequestOutcome::Granted { .. } => {
                                Err(capture_denied("capture approval policy changed"))
                            }
                        };
                    }
                    Err(e) => {
                        return Err((
                            e.decision_code(),
                            "capture lease does not authorize this action".to_owned(),
                        ));
                    }
                }
            }
        };
        match action {
            CaptureAction::Save { .. } => Ok(CaptureStep::Save(lease)),
            CaptureAction::Exec { env_var, .. } => {
                capture.remaining_uses -= 1;
                self.audit_capture(uid, session, "latch.capture.exec", &capture.origin, lease);
                Ok(CaptureStep::Exec(single_exec_value(
                    *env_var,
                    capture.value.to_string(),
                    true,
                )))
            }
        }
    }

    async fn authorize_capture<'a>(
        self: &Arc<Self>,
        caller: GenerationCaller<'a>,
        id: &'a str,
        action: CaptureAction<'a>,
    ) -> CaptureResult<(CaptureUse<'a>, CaptureStep)> {
        let GenerationCaller {
            uid,
            session,
            lease_token,
            wait_timeout_secs,
        } = caller;
        if session.trim().is_empty() {
            return Err(capture_denied("session required"));
        }
        let action = action.validated(
            &self
                .config
                .read()
                .map_err(|_| capture_error("config poisoned"))?
                .daemon
                .blocked_env_prefixes,
        )?;
        let request = CaptureUse {
            uid,
            session,
            id,
            action,
        };
        let mut step = self.try_capture(&request, lease_token.as_deref(), true)?;
        loop {
            let CaptureStep::Prompt {
                request_id,
                expires_at,
            } = step
            else {
                return Ok((request, step));
            };
            let resolution = match wait_timeout_secs {
                Some(timeout) => {
                    self.wait_for_approval(
                        ApprovalPlane::Agent,
                        uid,
                        listener_scope_of(session),
                        &request_id,
                        timeout,
                    )
                    .await
                }
                None => PendingResolution::Pending,
            };
            match resolution {
                PendingResolution::Approved { lease_token, .. } => {
                    step = self.try_capture(&request, lease_token.as_deref(), false)?;
                }
                PendingResolution::Pending => {
                    let step = CaptureStep::Prompt {
                        request_id,
                        expires_at,
                    };
                    return Ok((request, step));
                }
                PendingResolution::Denied(_)
                | PendingResolution::Expired
                | PendingResolution::AdminApproved { .. } => {
                    return Err(capture_denied("capture approval denied or expired"));
                }
            }
        }
    }

    pub(crate) async fn exec_capture(
        self: &Arc<Self>,
        caller: GenerationCaller<'_>,
        id: &str,
        env_var: Option<&str>,
        stdin: bool,
        command: &[String],
    ) -> CaptureResult<ExecRelease> {
        let action = CaptureAction::Exec {
            env_var,
            stdin,
            command,
        };
        match self.authorize_capture(caller, id, action).await?.1 {
            CaptureStep::Exec(exec) => Ok(ExecRelease::Ready(exec, None)),
            CaptureStep::Prompt {
                request_id,
                expires_at,
            } => Ok(ExecRelease::Pending {
                request_id,
                expires_at,
            }),
            CaptureStep::Save(_) => Err(capture_error("capture step mismatch")),
        }
    }

    pub(crate) async fn save_capture(
        self: &Arc<Self>,
        caller: GenerationCaller<'_>,
        id: &str,
        name: &str,
        field_name: &str,
        raw_meta: &[CaptureMetadataField],
        drop_after: bool,
    ) -> CaptureResult<AgentResponsePayload> {
        let action = CaptureAction::Save {
            name,
            field_name,
            raw_meta,
            meta: BTreeMap::new(),
            drop_after,
        };
        match self.authorize_capture(caller, id, action).await? {
            (request, CaptureStep::Save(lease)) => self.persist_capture(&request, lease).await,
            (
                _,
                CaptureStep::Prompt {
                    request_id,
                    expires_at,
                },
            ) => Ok(AgentResponsePayload::ApprovalPending {
                request_id,
                expires_at,
            }),
            (_, CaptureStep::Exec(_)) => Err(capture_error("capture step mismatch")),
        }
    }

    async fn fetch_folder(
        &self,
        bw: &BitwardenConfig,
        folder_id: &str,
    ) -> CaptureResult<CaptureFolder> {
        let folder_id = folder_id.to_owned();
        let bitwarden::WriteSession {
            client,
            user_key,
            sync,
        } = self.bitwarden_write_session(bw).await?;
        let store = VaultStore::open_in_memory(
            VaultMasterKey::generate()
                .map_err(|_| capture_error("cannot generate snapshot key"))?,
        )
        .map_err(|_| capture_error("cannot open snapshot"))?;
        let folder = CaptureFolder {
            folder_id,
            client,
            user_key,
            sync,
            store,
        };
        folder.apply_snapshot()?;
        Ok(folder)
    }

    fn capture_destination(&self, signed: bool) -> CaptureResult<Option<BitwardenConfig>> {
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        match cfg.daemon.capture_save_approval_tier {
            ApprovalTier::Deny => return Err(capture_denied("capture save denied by policy")),
            ApprovalTier::SignedApproval if !signed => {
                return Err(capture_denied("capture save now requires approval"));
            }
            ApprovalTier::Auto | ApprovalTier::SignedApproval => {}
        }
        match cfg.effective_vault_backend() {
            VaultBackend::Local => Ok(None),
            VaultBackend::Bitwarden => cfg
                .bitwarden
                .clone()
                .map(Some)
                .ok_or_else(|| capture_denied("Bitwarden is not configured")),
        }
    }

    async fn persist_capture(
        &self,
        request: &CaptureUse<'_>,
        lease: Option<LeaseSummary>,
    ) -> CaptureResult<AgentResponsePayload> {
        let CaptureUse {
            uid,
            session,
            id,
            ref action,
        } = *request;
        let CaptureAction::Save {
            name,
            field_name,
            meta,
            drop_after,
            ..
        } = action
        else {
            return Err(capture_denied("invalid save request"));
        };
        let (name, field_name, drop_after) = (*name, *field_name, *drop_after);
        let _write = self.vault_writes.lock().await;
        let expected_secret = self.live_captures()?.owned(uid, session, id)?.value.clone();
        let destination = self.capture_destination(lease.is_some())?;
        let mut folder = match &destination {
            Some(bw) => Some(self.fetch_folder(bw, capture_folder(bw)?).await?),
            None => None,
        };
        let existing = if let Some(remote) = &folder {
            find_saved_capture(&remote.store, id, name, field_name, &expected_secret, meta)?
        } else {
            let vault = self
                .vault_store
                .lock()
                .map_err(|_| capture_error("vault lock poisoned"))?;
            let vault = vault.as_ref().and_then(|store| store.lock().ok());
            let store = vault
                .as_deref()
                .ok_or_else(|| capture_error("vault is locked"))?;
            find_saved_capture(store, id, name, field_name, &expected_secret, meta)?
        };
        let created = existing.is_none();
        let owner = (uid, session.to_owned());
        let (mut item, origin) = {
            let mut captures = self.live_captures()?;
            if self.capture_destination(lease.is_some())? != destination {
                return Err(capture_denied(
                    "capture destination changed, retry the save",
                ));
            }
            if created
                && captures.saves.get(&owner).map_or(0, HashSet::len)
                    >= CAPTURE_MAX_SAVES_PER_SESSION
            {
                return Err(capture_denied("capture save limit reached"));
            }
            let capture = captures.owned(uid, session, id)?;
            let item = existing.unwrap_or_else(|| {
                capture.note(
                    name,
                    field_name,
                    meta,
                    folder.as_ref().map(|f| f.folder_id.clone()),
                )
            });
            (item, capture.origin.clone())
        };
        if created {
            if let Some(remote) = &mut folder {
                remote.create(&mut item).await?;
            } else {
                let random =
                    random_bytes::<16>().map_err(|_| capture_error("cannot generate item ID"))?;
                item.id = format!("local-{}", hex::encode(random));
            }
        }
        let mut captures = self.live_captures()?;
        captures.owned(uid, session, id)?;
        if self.capture_destination(lease.is_some())? != destination {
            return Err(capture_denied(
                "capture destination changed, retry the save",
            ));
        }
        if created || folder.is_some() {
            self.store_created_item(
                &item,
                if folder.is_some() {
                    VaultBackend::Bitwarden
                } else {
                    VaultBackend::Local
                },
            )
            .map_err(|_| capture_error("cannot store capture item"))?;
        }
        captures
            .saves
            .entry(owner)
            .or_default()
            .insert(item.id.clone());
        let dropped = drop_after && self.remove_capture(&mut captures, id);
        self.audit_capture(uid, session, "latch.capture.save", &origin, lease);
        Ok(AgentResponsePayload::CaptureSaved {
            item: vault_item_summary(&item),
            field_name: field_name.to_owned(),
            backend: if folder.is_some() {
                "bitwarden"
            } else {
                "local"
            }
            .to_owned(),
            dropped,
        })
    }

    fn check_new_vault_item(&self, name: &str) -> CaptureResult<()> {
        let vault = self
            .vault_store
            .lock()
            .map_err(|_| capture_error("vault lock poisoned"))?;
        let vault = vault.as_ref().and_then(|store| store.lock().ok());
        require_new_item(
            vault
                .as_deref()
                .ok_or_else(|| capture_error("vault is locked"))?,
            name,
        )
    }

    fn audit_ddg(&self, caller_uid: u32, method: &str) {
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.onboard_ddg".to_owned(),
            dest_host: Some("quack.duckduckgo.com".to_owned()),
            method: Some(method.to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });
    }

    pub async fn onboard_duckduckgo(
        &self,
        caller_uid: u32,
        username: &str,
        otp: Option<Zeroizing<String>>,
        item_name: Option<&str>,
        field_name: Option<&str>,
    ) -> CaptureResult<BTreeMap<String, serde_json::Value>> {
        self.onboard_duckduckgo_with_base(
            DDG_BASE, caller_uid, username, otp, item_name, field_name,
        )
        .await
    }

    pub async fn onboard_duckduckgo_with_base(
        &self,
        base_url: &str,
        caller_uid: u32,
        username: &str,
        otp: Option<Zeroizing<String>>,
        item_name: Option<&str>,
        field_name: Option<&str>,
    ) -> CaptureResult<BTreeMap<String, serde_json::Value>> {
        let username = validate_ddg_username(username).map_err(capture_denied)?;
        let name = generation_name(item_name.unwrap_or("DuckDuckGo Email Protection"))?;
        let field_name = note_field_name(field_name.unwrap_or("token"))?;
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?
            .clone();
        let loopback = cfg.daemon.allow_loopback_http;
        let Some(otp) = otp else {
            duckduckgo_request_otp(base_url, &username, loopback)
                .await
                .map_err(capture_error)?;
            self.audit_ddg(caller_uid, "admin_onboard_ddg_otp");
            return Ok(BTreeMap::from([
                ("status".to_owned(), "otp_sent".into()),
                ("username".to_owned(), username.into()),
            ]));
        };
        let otp = validate_ddg_otp(&otp).map_err(capture_denied)?;

        let guard = self.reserve_admin_generation(caller_uid)?;
        self.check_new_vault_item(name)?;
        let destination = match cfg.effective_vault_backend() {
            VaultBackend::Local => None,
            VaultBackend::Bitwarden => {
                let bw = cfg
                    .bitwarden
                    .as_ref()
                    .ok_or_else(|| capture_denied("Bitwarden is not configured"))?;
                let folder_id = capture_folder(bw)?;
                if !bw.allowed_folder_ids.iter().any(|id| id == folder_id) {
                    return Err(capture_denied(
                        "add the capture folder to bitwarden.allowed_folder_ids to sync Secure Notes",
                    ));
                }
                self.write_credentials(bw)?;
                Some((bw, folder_id))
            }
        };
        let mut token = duckduckgo_exchange_otp(base_url, &username, &otp, loopback)
            .await
            .map_err(capture_error)?;
        drop(otp);

        let _write = self.vault_writes.lock().await;
        drop(guard.check()?);
        self.check_generation_config(&cfg)?;
        self.check_new_vault_item(name)?;
        let mut folder = if let Some((bw, folder_id)) = destination {
            let remote = self.fetch_folder(bw, folder_id).await?;
            remote.check_create()?;
            require_new_item(&remote.store, name)?;
            Some(remote)
        } else {
            None
        };
        let mut item = secure_note(
            name,
            field_name,
            std::mem::take(&mut *token),
            folder.as_ref().map(|f| f.folder_id.clone()),
            format!("DuckDuckGo Email Protection API token for {username}@duck.com"),
        );
        let backend = if let Some(remote) = &mut folder {
            drop(guard.check()?);
            self.check_generation_config(&cfg)?;
            remote.create(&mut item).await?;
            "bitwarden"
        } else {
            item.id = generation_id("local-")?;
            "local"
        };
        let _active = guard.check()?;
        self.check_generation_config(&cfg)?;
        self.store_created_item(&item, cfg.effective_vault_backend())
            .map_err(|_| capture_error("cannot store DuckDuckGo Secure Note"))?;
        self.secret_registry
            .write()
            .map_err(|_| capture_error("secret registry lock poisoned"))?
            .register_runtime(
                format!("ddg:{}", item.id),
                &SecretString::from(item.fields[0].value.as_str()),
            );
        self.audit_ddg(caller_uid, "admin_onboard_ddg_saved");
        Ok(BTreeMap::from([
            ("status".to_owned(), "saved".into()),
            ("item_id".to_owned(), item.id.clone().into()),
            ("name".to_owned(), name.into()),
            ("field_name".to_owned(), field_name.into()),
            ("backend".to_owned(), backend.into()),
            ("username".to_owned(), username.into()),
        ]))
    }

    pub async fn sync_bitwarden(
        &self,
        supplied_creds: Option<BitwardenSyncCredentials>,
        save_credentials: bool,
    ) -> Result<latch_bitwarden::SyncReport, DaemonError> {
        let bw_cfg = {
            let cfg = self
                .config
                .read()
                .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
            if cfg.effective_vault_backend() == VaultBackend::Local {
                return Err(DaemonError::Config(
                    "bitwarden sync disabled on local vault backend".to_owned(),
                ));
            }
            cfg.bitwarden
                .clone()
                .ok_or_else(|| DaemonError::Config("bitwarden section not configured".to_owned()))?
        };

        let (creds, effective_save_creds) = match supplied_creds {
            Some(c) => (c, save_credentials),
            None => {
                if let Some(cached) = self.load_cached_auto_sync_creds()? {
                    self.delete_legacy_v1_sync_creds();
                    return self.run_user_key_sync(&cached).await;
                }
                if let Some(v1_creds) = self.load_legacy_v1_sync_creds()? {
                    let has_cid = v1_creds
                        .api_client_id
                        .as_deref()
                        .or(bw_cfg.api_client_id.as_deref())
                        .is_some_and(|s| !s.is_empty());
                    let has_csec = v1_creds
                        .api_client_secret
                        .as_deref()
                        .is_some_and(|s| !s.is_empty());
                    let has_pw = v1_creds
                        .master_password
                        .as_deref()
                        .is_some_and(|s| !s.is_empty());
                    if has_cid && has_csec && has_pw {
                        (v1_creds, true)
                    } else {
                        self.delete_legacy_v1_sync_creds();
                        return Err(DaemonError::Config(
                            "legacy bitwarden_sync_creds_v1 lacked API credentials and was removed; pass credentials to `latch vault sync`"
                                .to_owned(),
                        ));
                    }
                } else {
                    return Err(DaemonError::Config(
                        "no stored bitwarden sync credentials; pass credentials to `latch vault sync`"
                            .to_owned(),
                    ));
                }
            }
        };

        let mut client_cfg = ClientConfig::new(&bw_cfg.base_url, &bw_cfg.device_identifier);
        client_cfg.kdf_policy = bw_cfg.kdf_policy();
        let mut client = BitwardenClient::new(client_cfg)?;

        let email = bw_cfg
            .email
            .as_deref()
            .ok_or_else(|| DaemonError::Config("bitwarden.email required for sync".to_owned()))?;
        let master_password = creds
            .master_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DaemonError::Config(
                    "bitwarden master_password required via admin sync credentials".to_owned(),
                )
            })?;

        let api_client_id = creds
            .api_client_id
            .as_deref()
            .or(bw_cfg.api_client_id.as_deref())
            .filter(|s| !s.is_empty());
        let api_client_secret = creds.api_client_secret.as_deref().filter(|s| !s.is_empty());

        let (master_key, used_api_key) = match (api_client_id, api_client_secret) {
            (Some(cid), Some(csec)) => {
                let _ = client.login_api_key(cid, &SecretString::from(csec)).await?;
                let mk = client
                    .derive_master_key_for_email(email, &SecretString::from(master_password))
                    .await?;
                (mk, Some((cid.to_owned(), csec.to_owned())))
            }
            _ => {
                let (_token, mk) = client
                    .login_password(email, &SecretString::from(master_password))
                    .await?;
                (mk, None)
            }
        };

        let sync_opts = bw_cfg.sync_options();

        let _write = self.vault_writes.lock().await;
        let sync = client.sync_strict().await?;
        let sync_result = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let guard = guard.as_ref().and_then(|store| store.lock().ok());
            let store = guard
                .as_deref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            let res = self.apply_mirror_sync(store, || {
                BitwardenClient::apply_sync_response_returning_user_key(
                    &sync,
                    &master_key,
                    store,
                    &sync_opts,
                )
            })?;
            if effective_save_creds && let Some((cid, csec)) = used_api_key {
                let mut uk_bytes = res.user_key.to_secret_bytes();
                let cached = CachedBitwardenAutoSyncCreds {
                    server_url: bw_cfg.base_url.clone(),
                    allowed_collection_ids: bw_cfg.allowed_collection_ids.clone(),
                    allowed_folder_ids: bw_cfg.allowed_folder_ids.clone(),
                    client_id: cid,
                    client_secret: csec,
                    user_key_b64: STANDARD.encode(uk_bytes.as_slice()),
                };
                uk_bytes.zeroize();
                if let Ok(mut json) = serde_json::to_vec(&cached) {
                    let _ = store.set_sealed_meta(SEALED_BW_AUTO_SYNC_KEY, &json);
                    json.zeroize();
                }
            }
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
            res
        };

        self.finish_bitwarden_sync(sync_result.report, &sync, &bw_cfg.base_url)
    }

    fn finish_bitwarden_sync(
        &self,
        report: latch_bitwarden::SyncReport,
        sync: &SyncResponse,
        base_url: &str,
    ) -> Result<latch_bitwarden::SyncReport, DaemonError> {
        self.rebuild_runtime_bindings()?;
        self.reconcile_deletions(sync, base_url)
            .map_err(|(_, message)| DaemonError::Config(message))?;
        *self
            .last_sync_unix
            .lock()
            .map_err(|_| DaemonError::Config("sync timestamp lock poisoned".to_owned()))? =
            Some(Utc::now().timestamp());
        Ok(report)
    }

    pub fn last_sync_unix(&self) -> Option<i64> {
        self.last_sync_unix.lock().ok().and_then(|last| *last)
    }

    pub fn forget_sync_credentials(&self) -> Result<bool, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let store = guard
            .as_deref()
            .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
        let removed_v2 = store.delete_sealed_meta(SEALED_BW_AUTO_SYNC_KEY)?;
        let removed_v1 = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY)?;
        Ok(removed_v2 || removed_v1)
    }

    fn delete_legacy_v1_sync_creds(&self) {
        if let Ok(guard) = self.vault_store.lock()
            && let Some(store) = guard.as_ref()
            && let Ok(store) = store.lock()
        {
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
        }
    }

    fn load_legacy_v1_sync_creds(&self) -> Result<Option<BitwardenSyncCredentials>, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let Some(store) = guard.as_deref() else {
            return Ok(None);
        };
        let Some(sealed) = store.get_sealed_meta(SEALED_BW_CREDS_META_KEY)? else {
            return Ok(None);
        };
        match serde_json::from_slice::<BitwardenSyncCredentials>(sealed.as_slice()) {
            Ok(parsed) => Ok(Some(parsed)),
            Err(_) => {
                let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
                Ok(None)
            }
        }
    }

    fn load_cached_auto_sync_creds(
        &self,
    ) -> Result<Option<CachedBitwardenAutoSyncCreds>, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let Some(store) = guard.as_deref() else {
            return Ok(None);
        };
        let Some(sealed) = store.get_sealed_meta(SEALED_BW_AUTO_SYNC_KEY)? else {
            return Ok(None);
        };
        let parsed = serde_json::from_slice::<CachedBitwardenAutoSyncCreds>(sealed.as_slice())
            .map_err(|e| {
                DaemonError::Config(format!(
                    "invalid sealed bitwarden auto-sync credentials: {e}"
                ))
            })?;
        Ok(Some(parsed))
    }

    fn is_bitwarden_auto_sync_enabled_in_config(&self) -> bool {
        self.config
            .read()
            .map(|cfg| {
                cfg.effective_vault_backend() != VaultBackend::Local && cfg.bitwarden.is_some()
            })
            .unwrap_or(false)
    }

    pub fn has_stored_auto_sync_creds(&self) -> bool {
        if !self.is_bitwarden_auto_sync_enabled_in_config() {
            return false;
        }
        self.load_cached_auto_sync_creds().ok().flatten().is_some()
            || self.load_legacy_v1_sync_creds().ok().flatten().is_some()
    }

    async fn run_user_key_sync(
        &self,
        cached: &CachedBitwardenAutoSyncCreds,
    ) -> Result<latch_bitwarden::SyncReport, DaemonError> {
        let _write = self.vault_writes.lock().await;
        let bw = {
            let cfg = self
                .config
                .read()
                .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
            if cfg.effective_vault_backend() == VaultBackend::Local {
                return Err(DaemonError::Config(
                    "bitwarden auto-sync disabled on local vault backend".to_owned(),
                ));
            }
            let bw = cfg.bitwarden.as_ref().ok_or_else(|| {
                DaemonError::Config("bitwarden section not configured".to_owned())
            })?;
            let cached_url = normalize_bitwarden_base_url(&cached.server_url);
            let live_url = normalize_bitwarden_base_url(&bw.base_url);
            if !cached_url.is_empty() && cached_url != live_url {
                return Err(DaemonError::Config(format!(
                    "stored bitwarden auto-sync credentials belong to `{cached_url}` but bitwarden.base_url is now `{live_url}`; refusing auto-sync, run a fresh credentialed `latch vault sync`"
                )));
            }
            bw.clone()
        };
        let bitwarden::WriteSession { sync, user_key, .. } =
            bitwarden::WriteSession::open(&bw, cached)
                .await
                .map_err(|(_, message)| DaemonError::Config(message))?;
        let sync_opts = bw.sync_options();
        let report = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let guard = guard.as_ref().and_then(|store| store.lock().ok());
            let store = guard
                .as_deref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            self.apply_mirror_sync(store, || {
                BitwardenClient::apply_sync_response_with_user_key(
                    &sync, &user_key, store, &sync_opts,
                )
            })?
        };
        self.finish_bitwarden_sync(report, &sync, &bw.base_url)
    }

    pub async fn try_auto_sync_if_configured(
        &self,
        min_interval: Duration,
    ) -> Result<bool, DaemonError> {
        let mut last_attempt = self.last_auto_sync.lock().await;
        if self.is_locked()
            || !self.is_bitwarden_auto_sync_enabled_in_config()
            || last_attempt.is_some_and(|last| last.elapsed() < min_interval)
        {
            return Ok(false);
        }
        let cached = self.load_cached_auto_sync_creds()?;
        if cached.is_none() && self.load_legacy_v1_sync_creds()?.is_none() {
            return Ok(false);
        }
        *last_attempt = Some(tokio::time::Instant::now());
        if let Some(cached) = cached {
            self.delete_legacy_v1_sync_creds();
            self.run_user_key_sync(&cached).await?;
        } else {
            self.sync_bitwarden(None, false).await?;
        }
        Ok(true)
    }

    pub async fn migrate_collections_to_folder(
        &self,
        actor_uid: u32,
        folder_name: &str,
    ) -> Result<(String, Vec<MigratedCipherSummary>), (DecisionCode, String)> {
        let folder_name = folder_name.trim();
        if folder_name.is_empty() {
            return Err((
                DecisionCode::Denied,
                "folder name must not be empty".to_owned(),
            ));
        }
        let bw_cfg = {
            let cfg = self
                .config
                .read()
                .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?;
            if cfg.effective_vault_backend() != VaultBackend::Bitwarden {
                return Err((
                    DecisionCode::Denied,
                    "migrate-to-folder requires the bitwarden vault backend".to_owned(),
                ));
            }
            cfg.bitwarden.clone().ok_or_else(|| {
                (
                    DecisionCode::Denied,
                    "bitwarden section not configured".to_owned(),
                )
            })?
        };
        if bw_cfg.allowed_collection_ids.is_empty() {
            return Err((
                DecisionCode::Denied,
                "[bitwarden].allowed_collection_ids is empty; there are no collection items to migrate".to_owned(),
            ));
        }
        if self.is_locked() {
            return Err((
                DecisionCode::BrokerDown,
                "vault is locked; unlock latchd first".to_owned(),
            ));
        }
        let bw_err = |e: BitwardenError| {
            let refused = matches!(
                e,
                BitwardenError::UnsupportedCipherType { .. }
                    | BitwardenError::DuplicateItemName { .. }
                    | BitwardenError::EmptyFolderName
            );
            let code = if refused {
                DecisionCode::Denied
            } else {
                DecisionCode::BrokerDown
            };
            (code, e.to_string())
        };
        let _write = self.vault_writes.lock().await;
        let bitwarden::WriteSession {
            client,
            user_key,
            sync,
        } = self.bitwarden_write_session(&bw_cfg).await?;
        let allowed: HashSet<String> = bw_cfg.allowed_collection_ids.iter().cloned().collect();
        let report = client
            .migrate_collections_to_folder(&sync, &user_key, &allowed, folder_name)
            .await
            .map_err(bw_err)?;

        let created_count = report.items.iter().filter(|i| i.created).count();
        let reused_count = report.items.len() - created_count;
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid: actor_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.vault.migrate_to_folder".to_owned(),
            dest_host: None,
            method: Some("vault.migrate_to_folder".to_owned()),
            path_template: Some(format!(
                "folder_id={} folder_created={} created_count={created_count} reused_count={reused_count}",
                report.folder_id, report.folder_created
            )),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });

        let items = report
            .items
            .into_iter()
            .map(|i| MigratedCipherSummary {
                old_id: i.old_id,
                new_id: i.new_id,
                name: i.name,
                created: i.created,
            })
            .collect();
        Ok((report.folder_id, items))
    }

    pub fn export_backup(
        &self,
        output_path: &Path,
        material: &BackupMaterial,
    ) -> Result<usize, DaemonError> {
        let key = parse_backup_key(material)?;
        let blob = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let guard = guard.as_ref().and_then(|store| store.lock().ok());
            let store = guard
                .as_deref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            store.export_neutral_backup(&key)?
        };

        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let rand_suffix = hex::encode(random_bytes::<8>()?);
        let mut tmp_os = output_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{rand_suffix}"));
        let tmp_path = PathBuf::from(tmp_os);
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(&blob)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp_path, output_path)?;
        Ok(blob.len())
    }

    pub fn import_backup(
        &self,
        input_path: &Path,
        material: &BackupMaterial,
    ) -> Result<usize, DaemonError> {
        let key = parse_backup_key(material)?;
        let blob = std::fs::read(input_path)?;
        let imported = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let guard = guard.as_ref().and_then(|store| store.lock().ok());
            let store = guard
                .as_deref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            let imported = store.import_encrypted_backup(&blob, &key)?;
            self.reconcile_rotations(store, None)?;
            imported
        };
        self.rebuild_runtime_bindings()?;
        Ok(imported)
    }

    pub fn on_oauth_tokens_captured(&self, cap_id: &CapId, captured: &CapturedOAuthTokens) {
        if captured.is_empty() {
            return;
        }
        let host_opt = self
            .config
            .read()
            .ok()
            .and_then(|cfg| {
                cfg.capabilities
                    .iter()
                    .find(|c| c.id == cap_id.as_str())
                    .and_then(|c| c.host.clone())
            })
            .map(|h| h.to_ascii_lowercase());

        if let Ok(mut reg) = self.secret_registry.write() {
            for entry in [
                &captured.access_token,
                &captured.refresh_token,
                &captured.id_token,
            ]
            .into_iter()
            .flatten()
            {
                reg.register_runtime(entry.0.clone(), &entry.1);
            }
        }

        if let Some(host_lower) = host_opt
            && let Ok(mut map) = self.oauth_tokens.write()
        {
            let cid_str = cap_id.as_str().to_owned();
            for entry in [
                &captured.access_token,
                &captured.refresh_token,
                &captured.id_token,
            ]
            .into_iter()
            .flatten()
            {
                map.insert(
                    entry.0.clone(),
                    CapturedOAuthEntry {
                        cap_id: cid_str.clone(),
                        host_lower: host_lower.clone(),
                        secret: entry.1.clone(),
                    },
                );
            }
        }

        let mut sealed_map: BTreeMap<String, String> = BTreeMap::new();
        if let Some((ph, tok)) = &captured.access_token {
            sealed_map.insert(ph.clone(), tok.as_str().to_owned());
        }
        if let Some((ph, tok)) = &captured.refresh_token {
            sealed_map.insert(ph.clone(), tok.as_str().to_owned());
        }
        if let Some((ph, tok)) = &captured.id_token {
            sealed_map.insert(ph.clone(), tok.as_str().to_owned());
        }
        if let Ok(mut json) = serde_json::to_vec(&sealed_map) {
            if let Ok(guard) = self.vault_store.lock()
                && let Some(store) = guard.as_ref()
                && let Ok(store) = store.lock()
            {
                let meta_key = format!("{SEALED_OAUTH_META_PREFIX}{}", cap_id.as_str());
                let _ = store.set_sealed_meta(&meta_key, &json);
            }
            json.zeroize();
        }
        for val in sealed_map.values_mut() {
            val.zeroize();
        }
    }

    pub async fn reauth_capability(
        &self,
        caller_uid: u32,
        session_id: &str,
        cap_id: &CapId,
    ) -> Result<Option<i64>, (DecisionCode, String)> {
        let generation = self
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire);
        if self.is_locked() {
            return Err((DecisionCode::BrokerDown, "vault locked".into()));
        }
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        let Some(cap_cfg) = cfg
            .capabilities
            .iter()
            .find(|c| c.id == cap_id.as_str())
            .cloned()
        else {
            return Err((
                DecisionCode::NoCapability,
                format!("unknown capability `{cap_id}`"),
            ));
        };

        if !matches!(cap_cfg.verb, CapVerb::BrowserSession | CapVerb::Http)
            || cap_cfg.state != PendingState::Active
            || cap_cfg.approval_tier == ApprovalTier::Deny
            || cap_cfg.allowed_cookie_names.is_empty()
        {
            return Err((
                DecisionCode::Forbidden,
                "cookie access not configured".into(),
            ));
        }

        if cfg.daemon.browser_cookie_socket.is_none() && !self.browser_hosts.has_session(self) {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: cap_cfg.cookie_domain.or(cap_cfg.host),
                method: Some("reauth".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                approving_key_id: None,
            });
            return Err((
                DecisionCode::BrokerDown,
                "no browser session host configured".to_owned(),
            ));
        };

        let domain = cap_cfg
            .cookie_domain
            .clone()
            .or(cap_cfg.host.clone())
            .ok_or_else(|| {
                (
                    DecisionCode::NoCapability,
                    format!("capability `{cap_id}` has no cookie_domain or host configured"),
                )
            })?;

        let req_id = random_bytes::<8>()
            .map(|b| format!("ck_{}", hex::encode(b)))
            .unwrap_or_else(|_| "ck_0".to_owned());
        let req = CookieReadRequest {
            v: 1,
            id: req_id,
            domain: domain.clone(),
            allowed_cookie_names: cap_cfg.allowed_cookie_names.clone(),
        };
        let resp_res = match self.browser_hosts.cookies(self, &req).await {
            Some(resp) => resp,
            None => match cfg.daemon.browser_cookie_socket.as_deref() {
                Some(sock) => query_browser_cookie_socket(sock, &req).await,
                None => Err("no browser session host available".into()),
            },
        };
        match resp_res {
            Ok(CookieReadResponse::Ok(ok)) => {
                let now = Utc::now().timestamp();
                let expired = ok.earliest_expires_at.is_some_and(|exp| exp <= now)
                    || ok
                        .cookies
                        .iter()
                        .any(|c| c.expires_at.is_some_and(|exp| exp <= now));
                if ok.v != 1
                    || ok.id != req.id
                    || ok.domain != domain
                    || ok.cookies.iter().any(|c| {
                        let scope = c.domain.trim_start_matches('.');
                        !req.allowed_cookie_names.contains(&c.name)
                            || scope.is_empty()
                            || !(domain == scope
                                || domain
                                    .strip_suffix(scope)
                                    .is_some_and(|prefix| prefix.ends_with('.')))
                    })
                {
                    return Err((
                        DecisionCode::Forbidden,
                        "browser returned out-of-scope cookies".into(),
                    ));
                }
                if ok.cookies.is_empty() || expired {
                    self.append_audit(AuditEvent {
                        seq: 0,
                        timestamp_unix: now,
                        thread_id: session_id.to_owned(),
                        caller_uid,
                        session_id: session_id.to_owned(),
                        cap_id: cap_id.as_str().to_owned(),
                        dest_host: Some(domain),
                        method: Some("reauth".to_owned()),
                        path_template: None,
                        header_slot: None,
                        decision: DecisionCode::ReauthRequired,
                        lease_id: None,
                        approving_key_id: None,
                    });
                    return Err((
                        DecisionCode::ReauthRequired,
                        "session cookies missing or expired; sign in through your browser and retry"
                            .to_owned(),
                    ));
                }

                {
                    let unavailable =
                        |_| (DecisionCode::BrokerDown, "vault unavailable".to_owned());
                    let slot = self.vault_store.lock().map_err(unavailable)?;
                    if slot.is_none()
                        || self
                            .access_generation
                            .load(std::sync::atomic::Ordering::Acquire)
                            != generation
                    {
                        return Err((DecisionCode::Forbidden, "vault or policy changed".into()));
                    }
                    let mut reg = self.secret_registry.write().map_err(|_| {
                        (DecisionCode::BrokerDown, "registry unavailable".to_owned())
                    })?;
                    let mut map = self.brokered_cookies.write().map_err(|_| {
                        (
                            DecisionCode::BrokerDown,
                            "cookie storage unavailable".to_owned(),
                        )
                    })?;
                    let mut stored = Vec::with_capacity(ok.cookies.len());
                    for c in &ok.cookies {
                        let sec = SecretString::from(c.value.as_str());
                        reg.register_runtime(
                            format!("cookie:{}:{}", cap_id.as_str(), c.name),
                            &sec,
                        );
                        stored.push((c.name.clone(), sec));
                    }
                    map.insert(cap_id.as_str().to_owned(), stored);
                }

                self.append_audit(AuditEvent {
                    seq: 0,
                    timestamp_unix: now,
                    thread_id: session_id.to_owned(),
                    caller_uid,
                    session_id: session_id.to_owned(),
                    cap_id: cap_id.as_str().to_owned(),
                    dest_host: Some(domain),
                    method: Some("reauth".to_owned()),
                    path_template: None,
                    header_slot: None,
                    decision: DecisionCode::Ok,
                    lease_id: None,
                    approving_key_id: None,
                });
                Ok(ok.earliest_expires_at)
            }
            Ok(CookieReadResponse::Err(err)) => {
                let code = match err.code {
                    FillFailureCode::BrokerError | FillFailureCode::Locked => {
                        DecisionCode::BrokerDown
                    }
                    FillFailureCode::Forbidden | FillFailureCode::Denied => DecisionCode::Denied,
                    FillFailureCode::OriginMismatch => DecisionCode::OriginMismatch,
                    FillFailureCode::NotFound
                    | FillFailureCode::NeedsApproval
                    | FillFailureCode::NoTotp => DecisionCode::ReauthRequired,
                };
                self.append_audit(AuditEvent {
                    seq: 0,
                    timestamp_unix: Utc::now().timestamp(),
                    thread_id: session_id.to_owned(),
                    caller_uid,
                    session_id: session_id.to_owned(),
                    cap_id: cap_id.as_str().to_owned(),
                    dest_host: Some(domain),
                    method: Some("reauth".to_owned()),
                    path_template: None,
                    header_slot: None,
                    decision: code,
                    lease_id: None,
                    approving_key_id: None,
                });
                Err((code, err.message))
            }
            Err(msg) => {
                self.append_audit(AuditEvent {
                    seq: 0,
                    timestamp_unix: Utc::now().timestamp(),
                    thread_id: session_id.to_owned(),
                    caller_uid,
                    session_id: session_id.to_owned(),
                    cap_id: cap_id.as_str().to_owned(),
                    dest_host: Some(domain),
                    method: Some("reauth".to_owned()),
                    path_template: None,
                    header_slot: None,
                    decision: DecisionCode::BrokerDown,
                    lease_id: None,
                    approving_key_id: None,
                });
                Err((DecisionCode::BrokerDown, msg))
            }
        }
    }

    pub fn reload_policy(&self) -> Result<usize, DaemonError> {
        let fresh = self
            .config_path
            .as_deref()
            .map(DaemonConfig::load_from_path)
            .transpose()?;
        let count = {
            let mut cfg = self
                .config
                .write()
                .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
            let next = fresh.as_ref().unwrap_or(&cfg);
            next.validate()?;
            if cfg.scoped_listeners.len() != next.scoped_listeners.len()
                || !cfg.scoped_listeners.iter().all(|current| {
                    next.scoped_listener(&current.name)
                        .is_some_and(|candidate| current.same_bindings(candidate))
                })
            {
                return Err(DaemonError::Config(
                    "scoped listener names and socket/proxy bindings cannot change on reload; restart latchd".to_owned(),
                ));
            }
            if cfg.daemon.unseal_mode != next.daemon.unseal_mode {
                return Err(DaemonError::Config(
                    "daemon.unseal_mode cannot be changed across policy reload".to_owned(),
                ));
            }
            let tightened_tier_caps: std::collections::BTreeSet<CapId> = cfg
                .capabilities
                .iter()
                .filter_map(|old| {
                    let tightened = match next.capabilities.iter().find(|c| c.id == old.id) {
                        None => true,
                        Some(cur) => tier_rank(cur.approval_tier) > tier_rank(old.approval_tier),
                    };
                    tightened
                        .then(|| CapId::new(old.id.as_str()).ok())
                        .flatten()
                })
                .collect();
            let mitm_disabled_caps: std::collections::BTreeSet<CapId> = cfg
                .capabilities
                .iter()
                .filter_map(|old| {
                    let disabled = next
                        .capabilities
                        .iter()
                        .find(|c| c.id == old.id)
                        .is_some_and(|cur| old.forward_mitm && !cur.forward_mitm);
                    disabled.then(|| CapId::new(old.id.as_str()).ok()).flatten()
                })
                .collect();
            let rules = self.effective_catalog_rules(next)?;
            let count = rules.len();
            self.rebuild_bindings(next, Some(rules))?;
            let mut notify_scopes = Vec::new();
            let agent_uids_changed =
                cfg.daemon.agent_allowed_uids != next.daemon.agent_allowed_uids;
            for scoped in &next.scoped_listeners {
                if let Some(scope) = self.listener_scopes.get(&scoped.name) {
                    let (mut to_revoke, uids_changed) = scope.apply(scoped);
                    for id in &tightened_tier_caps {
                        if scope.allows_cap(id) {
                            to_revoke.insert(id.clone());
                        }
                    }
                    let mitm_disabled_in_scope =
                        mitm_disabled_caps.iter().any(|id| scope.allows_cap(id));
                    let revoked_any = !to_revoke.is_empty();
                    self.revoke_scope_caps(&scope.name, &to_revoke);
                    let uid_revoked = self.revoke_scope_disallowed_uids(scope, next);
                    if revoked_any
                        || mitm_disabled_in_scope
                        || uids_changed
                        || uid_revoked > 0
                        || agent_uids_changed
                    {
                        notify_scopes.push(Arc::clone(scope));
                    }
                }
            }
            if let Some(fresh) = fresh {
                *cfg = fresh;
            }
            drop(cfg);
            for scope in notify_scopes {
                scope.notify_revocation();
            }
            count
        };
        Ok(count)
    }

    fn revoke_scope_caps(&self, name: &str, removed: &std::collections::BTreeSet<CapId>) -> usize {
        if removed.is_empty() {
            return 0;
        }
        let revoked = self
            .cap_table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revoke_scope_leases_for_caps(name, |id| removed.contains(id));
        self.cancel_pending(|p| {
            p.listener_scope.as_deref() == Some(name) && removed.contains(&p.cap_id)
        });
        revoked
    }

    fn revoke_scope_disallowed_uids(&self, scope: &ListenerScope, cfg: &DaemonConfig) -> usize {
        let revoked = self
            .cap_table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revoke_scope_leases_for_uids(&scope.name, |uid| !scope.uid_allowed(uid, cfg));
        self.cancel_pending(|p| {
            p.listener_scope.as_deref() == Some(scope.name.as_str())
                && !scope.uid_allowed(p.caller_uid, cfg)
        });
        revoked
    }

    pub fn mark_capability_onboarded(&self, cap_id: &CapId) -> Result<(), DaemonError> {
        if let Ok(mut cfg) = self.config.write()
            && let Some(c) = cfg
                .capabilities
                .iter_mut()
                .find(|c| c.id == cap_id.as_str())
        {
            c.state = PendingState::Active;
        }
        if let Ok(mut table) = self.cap_table.lock() {
            table.mark_onboarded(cap_id)?;
        }
        self.rebuild_runtime_bindings()?;
        Ok(())
    }

    pub(super) fn effective_catalog_rules(
        &self,
        cfg: &DaemonConfig,
    ) -> Result<Vec<CatalogRule>, DaemonError> {
        let allowed = self
            .active_slice_caps
            .lock()
            .map_err(|_| DaemonError::Config("active slice lock poisoned".to_owned()))?
            .clone();
        let Some(allowed) = allowed else {
            return cfg
                .capabilities
                .iter()
                .map(CapabilityConfig::to_catalog_rule)
                .collect();
        };
        let present_keys: HashSet<(String, String)> = {
            let slot = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = slot.as_ref().and_then(|store| store.lock().ok());
            if let Some(db) = store.as_deref() {
                db.list_neutral_metadata(None)?
                    .into_iter()
                    .map(|m| (m.vault_id, m.item_id))
                    .collect()
            } else {
                HashSet::new()
            }
        };
        let mut rules = Vec::new();
        for cap in &cfg.capabilities {
            let rule = cap.to_catalog_rule()?;
            if !allowed.contains(&rule.id) {
                continue;
            }
            let Some(item_id) = cap.vault_item_id.as_deref() else {
                continue;
            };
            let store_vault = binding_vault(cfg, cap.vault_id.as_deref());
            if fleet::is_fleet_eligible_capability(cfg, cap)
                && present_keys.contains(&(store_vault.to_owned(), item_id.to_owned()))
            {
                rules.push(rule);
            }
        }
        Ok(rules)
    }

    pub fn rebuild_runtime_bindings(&self) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
        self.rebuild_bindings(&cfg, None)
    }

    fn rebuild_bindings(
        &self,
        cfg: &DaemonConfig,
        rules: Option<Vec<CatalogRule>>,
    ) -> Result<(), DaemonError> {
        let mut items = Vec::new();
        let slot = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let store = slot.as_ref().and_then(|store| store.lock().ok());
        if let Some(db) = store.as_deref() {
            for meta in db.list_neutral_metadata(None)? {
                if visible_store_vault(cfg, &meta.vault_id)
                    && let Some(item) = load_row(db, &meta.vault_id, &meta.item_id)?
                {
                    items.push((meta.vault_id, policy_item(item)?));
                }
            }
        }
        self.refresh_dynamic_rules(cfg, &items, rules)?;
        let lookup =
            |vault: &str, id: &str| items.iter().find(|(v, item)| v == vault && item.id == id);
        if let Ok(mut exchanges) = self.oauth2_auth_code_exchangers.lock() {
            exchanges.retain(|key, _| lookup(&key.vault, &key.item_id).is_some());
        }

        let mut registry = SecretRegistry::new();
        for provider in &cfg.alias_providers {
            if let Some(item) = provider.vault_item_id.as_ref().and_then(|id| {
                lookup(binding_vault(cfg, provider.vault_id.as_deref()), id).map(|(_, item)| item)
            }) && let Some(token) =
                extract_secret_value(item, provider.vault_field.as_deref()).map(Zeroizing::new)
            {
                registry.register_str(format!("alias:{}", provider.id), &token);
            }
        }
        for (_, item) in &items {
            if item.fields.iter().any(|f| f.name == GENERATION_FIELD)
                && let Some(password) = item.login.as_ref().and_then(|l| l.password.as_deref())
            {
                registry.register_str(format!("{}:password", item.id), password);
            }
        }

        let mut routing = ProxyRoutingTable {
            reverse_routes: HashMap::new(),
            forward_routes: Vec::new(),
            allowlisted_tunnel_hosts: cfg
                .daemon
                .allowlisted_tunnel_hosts
                .iter()
                .cloned()
                .collect(),
            strict_mode: cfg.daemon.strict_forward_proxy,
            global_oauth_capture_guard: cfg.daemon.global_oauth_capture_guard,
        };
        let mut ssh_keys: Vec<Arc<ManagedSshKey>> = Vec::new();

        let allowed_slice_caps = self
            .active_slice_caps
            .lock()
            .map_err(|_| DaemonError::Config("active slice lock poisoned".to_owned()))?
            .clone();

        for cap in &cfg.capabilities {
            let Ok(cap_id) = CapId::new(cap.id.clone()) else {
                continue;
            };
            if let Some(allowed) = &allowed_slice_caps
                && !allowed.contains(&cap_id)
            {
                continue;
            }
            let selected = cap
                .vault_item_id
                .as_deref()
                .and_then(|id| lookup(binding_vault(cfg, cap.vault_id.as_deref()), id));
            let item_opt = selected.map(|(_, item)| item);

            if cap.verb == CapVerb::BrowserFill {
                if let Some(item) = item_opt {
                    if let Some(login) = &item.login {
                        if let Some(pw) = &login.password {
                            registry.register_str(format!("{}:password", item.id), pw);
                        }
                        if let Some(totp) = &login.totp {
                            registry.register_str(format!("{}:totp", item.id), totp);
                        }
                    }
                    for field in &item.fields {
                        if field.field_type != 0 && !field.value.is_empty() {
                            registry.register_str(
                                format!("{}:field:{}", item.id, field.name),
                                &field.value,
                            );
                        }
                    }
                }
                continue;
            }

            if cap.verb == CapVerb::Exec {
                if let Some(item) = item_opt
                    && let Some(secret_val) = extract_secret_value(item, cap.vault_field.as_deref())
                {
                    registry.register_str(format!("{}:exec", cap.id), &secret_val);
                }
                continue;
            }

            if cap.verb == CapVerb::Ssh {
                if let Some(item) = item_opt
                    && let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref())
                    && let Ok(ssh_key) = SshPrivateKey::from_openssh_pem(&pem)
                {
                    registry.register_str(format!("{}:ssh_pem", cap.id), &pem);
                    let allowed_host_key_blobs: Vec<Vec<u8>> = cap
                        .ssh_allowed_host_keys_b64
                        .iter()
                        .filter_map(|b| crate::config::decode_ssh_host_key(b))
                        .collect();
                    let managed = ManagedSshKey::new(
                        Arc::new(ssh_key),
                        SshKeyPolicy {
                            cap_id,
                            allow_sshsig: cap.ssh_allow_sshsig,
                            allow_login: cap.ssh_allow_login,
                            require_session_bind: cap.ssh_require_session_bind,
                            allowed_host_key_blobs,
                            allow_forwarding: cap.ssh_allow_forwarding,
                        },
                    );
                    ssh_keys.push(Arc::new(managed));
                }
                continue;
            }

            let Some(http_policy) = cap.to_http_policy_rule() else {
                continue;
            };
            let injection = build_injection_for_cap(
                self,
                slot.as_ref(),
                cap,
                selected.map(|(vault, item)| (vault.as_str(), item)),
                &mut registry,
            );

            if cap.oauth_capture
                && let Some(store) = store.as_deref()
                && let Ok(Some(sealed)) =
                    store.get_sealed_meta(&format!("{SEALED_OAUTH_META_PREFIX}{}", cap.id))
                && let Ok(map) =
                    serde_json::from_slice::<BTreeMap<String, String>>(sealed.as_slice())
            {
                let host_lower = http_policy.host.to_ascii_lowercase();
                if let Ok(mut oauth_map) = self.oauth_tokens.write() {
                    for (ph, val) in map {
                        let sec = SecretString::from(val);
                        registry.register_runtime(ph.clone(), &sec);
                        oauth_map.insert(
                            ph,
                            CapturedOAuthEntry {
                                cap_id: cap.id.clone(),
                                host_lower: host_lower.clone(),
                                secret: sec,
                            },
                        );
                    }
                }
            }

            if let Some(prefix) = &cap.service_prefix {
                routing.reverse_routes.insert(
                    prefix.clone(),
                    ReverseRoute {
                        service_prefix: prefix.clone(),
                        cap_id: cap_id.clone(),
                        verb: cap.verb,
                        policy: http_policy.clone(),
                        injection: injection.clone(),
                        oauth_capture: cap.oauth_capture,
                        block_redirects: cap.block_redirects,
                        upstream_base_path: cap.upstream_base_path.clone(),
                        allow_private_ip: cap.allow_private_ip,
                        max_request_body_bytes: cap.max_request_body_bytes,
                    },
                );
            }

            if cap.forward_mitm {
                routing.forward_routes.push(ForwardRoute {
                    cap_id,
                    verb: cap.verb,
                    policy: http_policy,
                    injection,
                    oauth_capture: cap.oauth_capture,
                    block_redirects: cap.block_redirects,
                    allow_private_ip: cap.allow_private_ip,
                    max_request_body_bytes: cap.max_request_body_bytes,
                });
            }
        }

        if let Ok(mut r) = self.proxy_routing.write() {
            *r = routing;
        }
        if let Ok(mut reg) = self.secret_registry.write() {
            reg.replace_static_from(registry);
        }
        if let Ok(mut ssh) = self.ssh_keys.write() {
            *ssh = ssh_keys;
        }
        Ok(())
    }

    fn refresh_dynamic_rules(
        &self,
        cfg: &DaemonConfig,
        items: &[(String, VaultItem)],
        rules: Option<Vec<CatalogRule>>,
    ) -> Result<(), DaemonError> {
        let mut table = self
            .cap_table
            .lock()
            .map_err(|_| DaemonError::Config("capability table lock poisoned".to_owned()))?;
        let mut previous = self
            .applied_policy
            .lock()
            .map_err(|_| DaemonError::Config("dynamic policy lock poisoned".to_owned()))?;
        let default = cfg.daemon.default_browser_fill_tier;
        let tightened = tier_rank(default) > tier_rank(previous.browser);
        let mut generation_changed = false;
        if rules.is_some() {
            let mut next = AppliedDynamicPolicy::new(cfg)?;
            generation_changed = previous.generation != next.generation;
            if previous.providers == next.providers {
                next.references = std::mem::take(&mut previous.references);
            }
            *previous = next;
        }
        previous.browser = default;
        let dynamic: HashSet<_> = table.dynamic_rule_ids().into_iter().collect();
        let mut retained = HashMap::new();
        if cfg.daemon.allow_vault_browser_fill
            && dynamic
                .iter()
                .any(|id| id.as_str().starts_with(DYNAMIC_BROWSER_PREFIX))
        {
            for (vault, item) in items.iter().filter(|(_, item)| item.browser_fillable) {
                let id =
                    dynamic_vault_cap_id(DYNAMIC_BROWSER_PREFIX, &bound_item_id(vault, &item.id))?;
                if dynamic.contains(&id)
                    && matches!(
                        item_fill_binding(cfg, vault, &item.id),
                        ItemFillBinding::Dynamic
                    )
                {
                    retained.insert(id, dynamic_rule_tier(item, default));
                }
            }
        }
        if rules.is_none()
            && dynamic.iter().any(|id| {
                id.as_str().starts_with(DYNAMIC_VAULT_EXEC_PREFIX)
                    && !previous.references.contains_key(id)
            })
        {
            for (vault, item) in items {
                let id = dynamic_vault_cap_id(
                    DYNAMIC_VAULT_EXEC_PREFIX,
                    &bound_item_id(vault, &item.id),
                )?;
                if dynamic.contains(&id)
                    && let Ok((_, tier)) = vault_exec_policy(cfg, vault, item)
                {
                    retained.insert(id, tier);
                }
            }
        }
        if let Some(rules) = rules {
            self.run_registry.clear();
            self.invalidate_access(None);
            if let Ok(mut issued) = self.issued.lock() {
                issued.retain(|_, entry| entry.static_token.is_none());
            }
            table.replace_rules(rules);
        }
        let mut rows = HashMap::new();
        if !previous.references.is_empty() {
            rows.extend(
                items
                    .iter()
                    .map(|(vault, item)| ((vault.as_str(), item.id.as_str()), item)),
            );
        }
        let mut removed = HashSet::new();
        let mut revoke = HashSet::new();
        for id in dynamic {
            if let Some(policy) = previous.references.get(&id) {
                let tier = policy.current_tier(cfg, &rows);
                if tier == ApprovalTier::Deny
                    || table
                        .update_dynamic_rule_tier(&id, tier)
                        .is_none_or(|old| tier_rank(tier) > tier_rank(old))
                {
                    removed.insert(id);
                }
                continue;
            }
            if id.as_str().starts_with(GENERATE_PREFIX) {
                if generation_changed {
                    removed.insert(id);
                }
                continue;
            }
            if id.as_str().starts_with(CAPTURE_PREFIX) {
                let tier = if id.as_str().starts_with("latch.capture.exec.") {
                    cfg.daemon.capture_exec_approval_tier
                } else {
                    cfg.daemon.capture_save_approval_tier
                };
                if tier != ApprovalTier::SignedApproval {
                    removed.insert(id);
                }
                continue;
            }
            let tier = retained.get(&id).copied().unwrap_or(ApprovalTier::Deny);
            if id.as_str().starts_with(DYNAMIC_VAULT_EXEC_PREFIX) {
                if table
                    .get_rule(&id)
                    .is_none_or(|rule| rule.approval_tier != tier)
                {
                    removed.insert(id);
                }
            } else if tier == ApprovalTier::Deny {
                removed.insert(id);
            } else if let Some(old) = table.update_dynamic_rule_tier(&id, tier)
                && (tightened || tier_rank(tier) > tier_rank(old))
            {
                revoke.insert(id);
            }
        }
        if !removed.is_empty() || !revoke.is_empty() {
            self.revoke_affected_runs(&mut previous, &removed, &revoke);
            previous.references.retain(|id, _| !removed.contains(id));
            table.retain_dynamic_rules(|id, _| !removed.contains(id));
            table.revoke_leases_for_caps(|id| removed.contains(id) || revoke.contains(id));
            self.cancel_pending(|p| removed.contains(&p.cap_id));
            self.cancel_totp(|p| removed.contains(&p.cap_id));
        }
        Ok(())
    }

    pub fn catalog(&self) -> Vec<CatalogEntry> {
        self.cap_table
            .lock()
            .map(|t| t.catalog())
            .unwrap_or_default()
    }

    pub fn active_leases(&self) -> Vec<LeaseSummary> {
        self.cap_table
            .lock()
            .map(|t| t.active_leases())
            .unwrap_or_default()
    }

    pub fn audit_verify(&self) -> Result<AuditVerifySummary, DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
        Ok(AuditLedger::verify_chain(
            &cfg.daemon.audit_log_path,
            &cfg.daemon.audit_head_path,
        )?)
    }

    pub fn append_audit(&self, event: AuditEvent) {
        let _ = self.try_append_audit(event);
    }

    pub fn try_append_audit(&self, event: AuditEvent) -> Result<(), (DecisionCode, String)> {
        self.audit
            .lock()
            .map_err(|_| capture_error("audit lock poisoned"))?
            .append(event)
            .map_err(|_| capture_error("failed to persist audit event"))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capability request carries explicit caller, session, scope, and fill-binding parameters"
    )]
    pub fn request_capability(
        self: &Arc<Self>,
        caller_uid: u32,
        session_id: &str,
        cap_id: CapId,
        verb: CapVerb,
        host_override: Option<String>,
        methods_override: Option<Vec<String>>,
        ttl_override: Option<u64>,
        max_uses_override: Option<u32>,
        fill_binding: Option<BrowserFillBinding>,
    ) -> Result<RequestOutcome, PolicyError> {
        self.request_capability_with_target_display(
            caller_uid,
            session_id,
            cap_id,
            verb,
            host_override,
            methods_override,
            ttl_override,
            max_uses_override,
            fill_binding.map(Binding::Fill),
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capability request carries explicit caller, session, scope, fill-binding, and display-target parameters"
    )]
    fn request_capability_with_target_display(
        self: &Arc<Self>,
        caller_uid: u32,
        session_id: &str,
        cap_id: CapId,
        verb: CapVerb,
        host_override: Option<String>,
        methods_override: Option<Vec<String>>,
        ttl_override: Option<u64>,
        max_uses_override: Option<u32>,
        binding: Option<Binding>,
        approval_target_display: Option<String>,
    ) -> Result<RequestOutcome, PolicyError> {
        let id = cap_id.as_str();
        if id.starts_with(CAPTURE_PREFIX) != matches!(binding, Some(Binding::Capture(_)))
            || id.starts_with(GENERATE_PREFIX) != matches!(binding, Some(Binding::Generate(_)))
            || id.starts_with(DYNAMIC_VAULT_EXEC_PREFIX)
                != matches!(binding, Some(Binding::Exec(_)))
            || id.starts_with("latch.route.") != matches!(binding, Some(Binding::Route(_)))
            || (id.starts_with("latch.cred.") || id.starts_with("latch.inject."))
                != matches!(binding, Some(Binding::Reveal(_)))
            || (verb == CapVerb::BrowserPasskey) != matches!(binding, Some(Binding::Passkey(_)))
        {
            return Err(PolicyError::Denied(cap_id));
        }
        let listener_scope = listener_scope_of(session_id).map(str::to_owned);
        let (rule, cooldown) = {
            let table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
            let rule = table.check_rule(&cap_id, verb)?.clone();
            let cd = table.check_approval_prompt(caller_uid, listener_scope.as_deref(), &cap_id);
            (rule, cd)
        };

        if let ApprovalPromptCheck::SilentCooldown { remaining_secs } = cooldown {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: host_override,
                method: None,
                path_template: rule.target,
                header_slot: None,
                decision: DecisionCode::Denied,
                lease_id: None,
                approving_key_id: None,
            });
            return Ok(RequestOutcome::Cooldown { remaining_secs });
        }

        let effective_target = match (&rule.target, &host_override) {
            (Some(rule_target), Some(req_target)) => {
                if !is_scope_attenuation(rule_target, req_target) {
                    return Err(PolicyError::InvalidAttenuation(format!(
                        "requested target `{req_target}` widens rule target `{rule_target}`"
                    )));
                }
                Some(req_target.clone())
            }
            (Some(rule_target), None) => Some(rule_target.clone()),
            (None, Some(req_target)) => Some(req_target.clone()),
            (None, None) => None,
        };

        let effective_methods = match &methods_override {
            Some(req_methods) => {
                if !rule.methods.is_empty() && !are_methods_attenuation(&rule.methods, req_methods)
                {
                    return Err(PolicyError::InvalidAttenuation(
                        "requested HTTP methods widen declarative rule methods".to_owned(),
                    ));
                }
                if req_methods.is_empty() || req_methods.iter().any(String::is_empty) {
                    return Err(PolicyError::InvalidAttenuation(
                        "requested HTTP methods must be non-empty".to_owned(),
                    ));
                }
                req_methods.clone()
            }
            None => rule.methods.clone(),
        };

        let ttl_secs = ttl_override
            .map(|t| t.min(rule.default_ttl_secs).max(1))
            .unwrap_or(rule.default_ttl_secs.max(1));
        let max_uses = match (rule.default_max_uses, max_uses_override) {
            (Some(def), Some(req)) => Some(req.min(def).max(1)),
            (Some(def), None) => Some(def.max(1)),
            (None, Some(req)) => Some(req.max(1)),
            (None, None) => None,
        };

        if rule.approval_tier == ApprovalTier::Auto {
            let grant = {
                let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
                let grant = table.mint_lease(bound(
                    LeaseRequest {
                        cap_id: cap_id.clone(),
                        verb,
                        caller_uid,
                        thread_id: session_id.to_owned(),
                        session_id: session_id.to_owned(),
                        target_scope: effective_target,
                        methods: effective_methods,
                        fill_binding: None,
                        capture_binding: None,
                        generate_binding: None,
                        vault_exec_binding: None,
                        http_route_binding: None,
                        passkey_binding: None,
                        reveal_binding: None,
                        ttl_secs,
                        max_uses,
                        approved_by_key_id: None,
                    },
                    binding,
                ))?;
                self.index_lease(&table, &grant, caller_uid);
                grant
            };
            let lease_token = grant.token.to_b64url();
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: host_override,
                method: None,
                path_template: rule.target,
                header_slot: None,
                decision: DecisionCode::Ok,
                lease_id: Some(grant.lease_id),
                approving_key_id: None,
            });
            return Ok(RequestOutcome::Granted {
                lease: grant.summary,
                lease_token,
            });
        }

        let cfg = self.config.read().map_err(|_| PolicyError::Rng)?.clone();
        let enrolled_keys = load_verified_enrolled_keys(&cfg)
            .map_err(|_| PolicyError::NeedsApproval(cap_id.clone()))?;
        let enrolled_ids: Vec<String> = enrolled_keys.into_iter().map(|k| k.key_id).collect();

        let target_str = approval_target_display
            .or_else(|| effective_target.clone())
            .unwrap_or_else(|| cap_id.as_str().to_owned());
        let positive_max_uses = max_uses.unwrap_or(DEFAULT_TIMED_APPROVAL_MAX_USES).max(1);

        let spec = CapabilityApprovalSpec {
            id: cap_id.clone(),
            verb: verb.as_str().to_owned(),
            target: target_str,
            methods: effective_methods.clone(),
            lease_ttl_secs: ttl_secs,
            max_uses: positive_max_uses,
        };
        let (payload, canonical_bytes) = build_capability_approval_payload(
            &cfg,
            &self.broker_key_id,
            caller_uid,
            session_id,
            spec,
            enrolled_ids,
            300,
        )
        .map_err(|_| PolicyError::NeedsApproval(cap_id.clone()))?;

        let rand_id = random_bytes::<16>().map_err(|_| PolicyError::Rng)?;
        let request_id = format!("r_{}", hex::encode(rand_id));
        let expires_at = payload.expires_at;

        {
            let table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
            if table.check_rule(&cap_id, verb)?.approval_tier != ApprovalTier::SignedApproval {
                return Err(PolicyError::Denied(cap_id));
            }
            let mut pending = self
                .pending_approvals
                .lock()
                .map_err(|_| PolicyError::Rng)?;
            prune_expired_pending(&mut pending);
            if let ApprovalPromptCheck::SilentCooldown { remaining_secs } =
                table.check_approval_prompt(caller_uid, listener_scope.as_deref(), &cap_id)
            {
                return Ok(RequestOutcome::Cooldown { remaining_secs });
            }
            if binding.is_some()
                && let Some(existing) = pending.values().find(|p| {
                    p.caller_uid == caller_uid
                        && p.session_id == session_id
                        && p.cap_id == cap_id
                        && p.binding == binding
                        && matches!(p.resolution, PendingResolution::Pending)
                })
            {
                return Ok(RequestOutcome::Pending {
                    request_id: existing.request_id.clone(),
                    expires_at: existing.expires_at,
                });
            }
            pending.insert(
                request_id.clone(),
                PendingApproval {
                    request_id: request_id.clone(),
                    kind: PendingApprovalKind::CapabilityLease,
                    approval_snapshot: None,
                    cap_id: cap_id.clone(),
                    verb,
                    session_id: session_id.to_owned(),
                    caller_uid,
                    canonical_payload: canonical_bytes.clone(),
                    expires_at,
                    lease_ttl_secs: ttl_secs,
                    max_uses: Some(positive_max_uses),
                    target_scope: effective_target,
                    methods: effective_methods,
                    listener_scope,
                    binding,
                    resolution: PendingResolution::Pending,
                    guidance: None,
                    done: watch::channel(false).0,
                },
            );
        }

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.to_owned(),
            caller_uid,
            session_id: session_id.to_owned(),
            cap_id: cap_id.as_str().to_owned(),
            dest_host: host_override,
            method: None,
            path_template: rule.target,
            header_slot: None,
            decision: DecisionCode::NeedsApproval,
            lease_id: None,
            approving_key_id: None,
        });

        fan_out(self, &cfg, &request_id, &canonical_bytes, expires_at);

        Ok(RequestOutcome::Pending {
            request_id,
            expires_at,
        })
    }

    pub fn deliver_signed_approval(
        &self,
        request_id: &str,
        payload_b64url: &str,
        response: &ApprovalResponse,
    ) -> Result<LeaseSummary, DaemonError> {
        self.deliver_signed_approval_with_outcome(request_id, payload_b64url, response)
            .map_err(|(_, msg)| DaemonError::Approval(msg))
    }

    pub fn deliver_signed_approval_with_outcome(
        &self,
        request_id: &str,
        payload_b64url: &str,
        response: &ApprovalResponse,
    ) -> Result<LeaseSummary, (&'static str, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| ("denied", "config lock poisoned".to_owned()))?
            .clone();

        let supplied_bytes = b64::decode(payload_b64url)
            .ok_or_else(|| ("invalid_encoding", "invalid base64url payload".to_owned()))?;

        let expires_at = {
            let guard = self
                .pending_approvals
                .lock()
                .map_err(|_| ("denied", "pending lock poisoned".to_owned()))?;
            let entry = guard
                .get(request_id)
                .ok_or_else(|| ("expired", "unknown approval request".to_owned()))?;
            if !matches!(entry.resolution, PendingResolution::Pending) {
                return Err(("expired", "request already resolved".into()));
            }
            if supplied_bytes != entry.canonical_payload {
                return Err(("bad_signature", "approval payload mismatch".into()));
            }
            entry.expires_at
        };
        let approving_key_id =
            verify_capability_approval_locally(&cfg, &supplied_bytes, expires_at, response)
                .map_err(|err| {
                    (
                        if err == VerifyError::Expired {
                            "expired"
                        } else {
                            "bad_signature"
                        },
                        format!("signature verification failed: {}", err.as_str()),
                    )
                })?;

        let mut table = self
            .cap_table
            .lock()
            .map_err(|_| ("denied", "capability table poisoned".into()))?;
        let mut guard = self
            .pending_approvals
            .lock()
            .map_err(|_| ("denied", "pending lock poisoned".to_owned()))?;
        let entry = guard
            .get_mut(request_id)
            .filter(|p| {
                matches!(p.resolution, PendingResolution::Pending)
                    && p.expires_at > Utc::now().timestamp()
                    && p.canonical_payload == supplied_bytes
            })
            .ok_or_else(|| ("expired", "approval expired or revoked".to_owned()))?;
        let (cap_id, verb, caller_uid, session_id) = (
            entry.cap_id.clone(),
            entry.verb,
            entry.caller_uid,
            entry.session_id.clone(),
        );
        let approval_kind = entry.kind.clone();
        if let PendingApprovalKind::AdminAction { action, target } = approval_kind {
            let raw_tok = random_bytes::<32>()
                .map_err(|_| ("denied", "failed generating approval token".to_owned()))?;
            let approval_token = b64::encode(&raw_tok);
            let token_hash: [u8; 32] = Sha256::digest(approval_token.as_bytes()).into();
            let now = Utc::now().timestamp();
            {
                let mut tokens = self
                    .admin_approval_tokens
                    .lock()
                    .map_err(|_| ("denied", "admin approval token lock poisoned".to_owned()))?;
                tokens.retain(|t| !t.consumed && t.expires_at_unix > now);
                tokens.push(AdminApprovalTokenRow {
                    caller_uid,
                    approval_snapshot: entry.approval_snapshot.clone(),
                    token_hash,
                    action,
                    target: target.clone(),
                    approving_key_id: approving_key_id.clone(),
                    expires_at_unix: now.saturating_add(120),
                    consumed: false,
                });
            }
            entry.resolve(PendingResolution::AdminApproved {
                approval_token: Some(approval_token),
                approving_key_id: approving_key_id.clone(),
            });
            drop(guard);
            drop(table);

            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: now,
                thread_id: session_id.clone(),
                caller_uid,
                session_id: session_id.clone(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: Some(target),
                method: Some(format!("admin_approve:{}", action.as_str())),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::Ok,
                lease_id: None,
                approving_key_id: Some(approving_key_id.clone()),
            });

            return Ok(LeaseSummary {
                lease_id: format!("admin_{request_id}"),
                cap_id,
                verb,
                thread_id: session_id,
                remaining_ttl_secs: 120,
                remaining_uses: Some(1),
                approved_by_key_id: Some(approving_key_id),
            });
        }

        let grant = {
            match table.mint_lease(bound(
                LeaseRequest {
                    cap_id: cap_id.clone(),
                    verb,
                    caller_uid,
                    thread_id: session_id.clone(),
                    session_id: session_id.clone(),
                    target_scope: entry.target_scope.clone(),
                    methods: entry.methods.clone(),
                    fill_binding: None,
                    capture_binding: None,
                    generate_binding: None,
                    vault_exec_binding: None,
                    http_route_binding: None,
                    passkey_binding: None,
                    reveal_binding: None,
                    ttl_secs: entry.lease_ttl_secs,
                    max_uses: entry.max_uses,
                    approved_by_key_id: Some(approving_key_id.clone()),
                },
                entry.binding.clone(),
            )) {
                Ok(grant) => {
                    self.index_lease(&table, &grant, caller_uid);
                    entry.resolve(PendingResolution::Approved {
                        lease: grant.summary.clone(),
                        lease_token: Some(grant.token.to_b64url()),
                    });
                    grant
                }
                Err(e) => {
                    entry.resolve(PendingResolution::Denied(e.to_string()));
                    return Err(("denied", e.to_string()));
                }
            }
        };
        drop(guard);
        drop(table);

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.clone(),
            caller_uid,
            session_id,
            cap_id: cap_id.as_str().to_owned(),
            dest_host: None,
            method: Some("approve".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: Some(grant.lease_id),
            approving_key_id: Some(approving_key_id),
        });

        Ok(grant.summary)
    }

    pub fn pending_payload_bytes(&self, request_id: &str) -> Option<Vec<u8>> {
        self.pending_approval(request_id)
            .ok()
            .map(|(bytes, _)| bytes)
    }

    pub(crate) fn pending_approval(&self, request_id: &str) -> CaptureResult<(Vec<u8>, i64)> {
        let pending = self
            .pending_approvals
            .lock()
            .map_err(|_| capture_error("pending lock poisoned"))?;
        let p = pending.get(request_id).ok_or_else(|| {
            (
                DecisionCode::NoCapability,
                "not_found: unknown approval request".into(),
            )
        })?;
        if !matches!(p.resolution, PendingResolution::Pending)
            || p.expires_at <= Utc::now().timestamp()
        {
            return Err((
                DecisionCode::Expired,
                "approval expired or already resolved".into(),
            ));
        }
        Ok((p.canonical_payload.clone(), p.expires_at))
    }

    pub fn deny_pending_approval(&self, request_id: &str, reason: &str) -> bool {
        let (session_id, cap_id, caller_uid) = {
            let Ok(mut table) = self.cap_table.lock() else {
                return false;
            };
            let Ok(mut pending) = self.pending_approvals.lock() else {
                return false;
            };
            let Some(p) = pending.get_mut(request_id).filter(|p| {
                matches!(p.resolution, PendingResolution::Pending)
                    && p.expires_at > Utc::now().timestamp()
            }) else {
                return false;
            };
            table.record_denial(p.caller_uid, p.listener_scope.as_deref(), &p.cap_id);
            p.resolve(PendingResolution::Denied(reason.to_owned()));
            (p.session_id.clone(), p.cap_id.clone(), p.caller_uid)
        };
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.clone(),
            caller_uid,
            session_id,
            cap_id: cap_id.as_str().to_owned(),
            dest_host: None,
            method: Some("deny".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Denied,
            lease_id: None,
            approving_key_id: None,
        });
        true
    }

    pub(crate) fn record_approval_guidance(&self, request_id: &str, reason: &str) {
        let reason: String = reason
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(512)
            .collect();
        if !reason.is_empty()
            && let Ok(mut pending) = self.pending_approvals.lock()
            && let Some(entry) = pending.get_mut(request_id)
            && matches!(entry.resolution, PendingResolution::Pending)
        {
            tracing::info!(request_id, %reason, "approver cancelled, awaiting external approval");
            entry.guidance = Some(reason.replace("<request_id>", request_id));
        }
    }

    pub(crate) fn approval_message(&self, request_id: &str, message: &str) -> String {
        if let Ok(pending) = self.pending_approvals.lock()
            && let Some(reason) = pending
                .get(request_id)
                .and_then(|entry| entry.guidance.as_ref())
        {
            return format!("{message}. {reason}");
        }
        message.to_owned()
    }

    pub fn expire_pending_approval(&self, request_id: &str, _reason: &str) {
        if let Ok(mut guard) = self.pending_approvals.lock()
            && let Some(p) = guard.get_mut(request_id)
            && matches!(p.resolution, PendingResolution::Pending)
        {
            p.resolve(PendingResolution::Expired);
        }
    }

    pub async fn wait_for_approval(
        &self,
        plane: ApprovalPlane,
        caller_uid: u32,
        listener_scope: Option<&str>,
        request_id: &str,
        timeout_secs: u64,
    ) -> PendingResolution {
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(timeout_secs.clamp(1, 300));

        loop {
            let (mut done, expires) = {
                let Ok(mut guard) = self.pending_approvals.lock() else {
                    return PendingResolution::Denied("internal state error".to_owned());
                };
                let Some(p) = guard.get_mut(request_id) else {
                    return PendingResolution::Denied(format!(
                        "unknown approval request `{request_id}`"
                    ));
                };
                let owner = match p.kind {
                    PendingApprovalKind::CapabilityLease => ApprovalPlane::Agent,
                    PendingApprovalKind::AdminAction { .. } => ApprovalPlane::Admin,
                };
                if owner != plane
                    || p.caller_uid != caller_uid
                    || p.listener_scope.as_deref() != listener_scope
                {
                    return PendingResolution::Denied(
                        "approval belongs to another caller or socket".into(),
                    );
                }
                match &mut p.resolution {
                    PendingResolution::Pending => {
                        let remaining_ms = p
                            .expires_at
                            .saturating_mul(1000)
                            .saturating_sub(Utc::now().timestamp_millis());
                        if remaining_ms <= 0 {
                            p.resolve(PendingResolution::Expired);
                            return PendingResolution::Expired;
                        }
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            return PendingResolution::Pending;
                        }
                        (
                            p.done.subscribe(),
                            now + Duration::from_millis(remaining_ms as u64),
                        )
                    }
                    PendingResolution::Approved { lease, lease_token } => {
                        let token_once = lease_token.take();
                        return PendingResolution::Approved {
                            lease: lease.clone(),
                            lease_token: token_once,
                        };
                    }
                    PendingResolution::AdminApproved {
                        approval_token,
                        approving_key_id,
                    } => {
                        let token_once = approval_token.take();
                        return PendingResolution::AdminApproved {
                            approval_token: token_once,
                            approving_key_id: approving_key_id.clone(),
                        };
                    }
                    PendingResolution::Denied(r) => return PendingResolution::Denied(r.clone()),
                    PendingResolution::Expired => return PendingResolution::Expired,
                }
            };

            let _ =
                tokio::time::timeout_at(deadline.min(expires), done.wait_for(|&value| value)).await;
        }
    }

    pub fn resolve_exec_env(
        &self,
        caller_uid: u32,
        session_id: &str,
        cap_ids: &[CapId],
        lease_token: Option<&str>,
        stdin: bool,
    ) -> Result<RedactedExecEnv, PolicyError> {
        if stdin && cap_ids.len() != 1 {
            return Err(PolicyError::InvalidAttenuation(
                "stdin delivery requires exactly one capability".to_owned(),
            ));
        }
        if session_id.is_empty() {
            let first = cap_ids
                .first()
                .cloned()
                .unwrap_or_else(|| CapId::new("exec").unwrap_or_else(|_| unreachable!()));
            return Err(PolicyError::NeedsApproval(first));
        }
        let cfg = self.config.read().map_err(|_| PolicyError::Rng)?.clone();

        let mut exec = RedactedExecEnv {
            env: BTreeMap::new(),
            stdin_secret: None,
            scrub_values: Vec::new(),
        };

        for cap_id in cap_ids {
            let lease_summary = {
                let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
                let rule = table.check_rule(cap_id, CapVerb::Exec)?.clone();
                match rule.approval_tier {
                    ApprovalTier::Auto => None,
                    ApprovalTier::SignedApproval => {
                        let raw_tok = lease_token
                            .filter(|t| !t.is_empty())
                            .ok_or_else(|| PolicyError::NeedsApproval(cap_id.clone()))?;
                        let tok =
                            LeaseToken::from_b64url(raw_tok).ok_or(PolicyError::InvalidToken)?;
                        let auth = table.authorize_use(
                            &tok,
                            cap_id,
                            CapVerb::Exec,
                            None,
                            None,
                            listener_scope_of(session_id),
                        )?;
                        if auth.caller_uid != caller_uid || auth.session_id != session_id {
                            return Err(PolicyError::Denied(cap_id.clone()));
                        }
                        Some(auth)
                    }
                    ApprovalTier::Deny => return Err(PolicyError::Denied(cap_id.clone())),
                }
            };
            let cap_cfg = cfg
                .capabilities
                .iter()
                .find(|c| c.id == cap_id.as_str())
                .ok_or_else(|| PolicyError::UnknownCapability(cap_id.clone()))?;
            let env_name = if stdin {
                None
            } else {
                Some(
                    cap_cfg
                        .env_var
                        .as_ref()
                        .filter(|name| allowed_capture_env(name, &cfg.daemon.blocked_env_prefixes))
                        .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?,
                )
            };
            let item_id = cap_cfg
                .vault_item_id
                .as_deref()
                .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?;

            let secret_val = {
                let guard = self.vault_store.lock().map_err(|_| PolicyError::Rng)?;
                let guard = guard.as_ref().and_then(|store| store.lock().ok());
                let store = guard.as_deref().ok_or(PolicyError::Rng)?;
                let (vault, item) = static_item(
                    store,
                    binding_vault(&cfg, cap_cfg.vault_id.as_deref()),
                    item_id,
                )
                .map_err(|_| PolicyError::Denied(cap_id.clone()))?
                .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?;
                let value =
                    access::static_exec_value(&vault, &item, cap_cfg.vault_field.as_deref())
                        .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?;
                self.secret_registry
                    .write()
                    .map_err(|_| PolicyError::Rng)?
                    .register_runtime(format!("{cap_id}:exec"), &value);
                value.as_str().to_owned()
            };

            exec.scrub_values.push(secret_val.clone());
            match env_name {
                Some(var) => {
                    exec.env.insert(var.clone(), secret_val);
                }
                None => exec.stdin_secret = Some(secret_val),
            }

            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: None,
                method: Some("exec_inject".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::Ok,
                lease_id: lease_summary.map(|l| l.summary.lease_id),
                approving_key_id: None,
            });
        }

        Ok(exec)
    }

    pub(crate) async fn handle_list_vault_items(
        &self,
        caller_uid: u32,
        session_id: &str,
        query: Option<&str>,
        refresh: bool,
    ) -> CaptureResult<AgentResponsePayload> {
        if refresh && self.is_bitwarden_auto_sync_enabled_in_config() {
            self.refresh_browser_cache(Duration::from_secs(6)).await;
        }
        let result = self
            .list_vault_items(query.unwrap_or_default().trim())
            .await;
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.to_owned(),
            caller_uid,
            session_id: session_id.to_owned(),
            cap_id: "agent.list_vault_items".to_owned(),
            dest_host: None,
            method: Some("list_vault_items".to_owned()),
            path_template: None,
            header_slot: None,
            decision: result
                .as_ref()
                .map_or_else(|(code, _)| *code, |_| DecisionCode::Ok),
            lease_id: None,
            approving_key_id: None,
        });
        result
    }

    pub(crate) async fn release_vault_item(
        self: &Arc<Self>,
        caller_uid: u32,
        session_id: &str,
        req: VaultExecRequest<'_>,
    ) -> CaptureResult<ExecRelease> {
        if session_id.trim().is_empty() || req.item_id.trim().is_empty() {
            return Err(capture_denied("session and vault item ID required"));
        }
        validate_exec_delivery(
            &self
                .config
                .read()
                .map_err(|_| capture_error("config poisoned"))?
                .daemon
                .blocked_env_prefixes,
            req.env_var,
            req.stdin,
            req.command,
        )?;
        let cap_id = dynamic_vault_cap_id(DYNAMIC_VAULT_EXEC_PREFIX, req.item_id)
            .map_err(|_| capture_denied("invalid vault item ID"))?;
        let mut op = VaultExec {
            uid: caller_uid,
            session: session_id,
            req,
            cap_id,
            live: LiveInventory::default(),
            binding: None,
            lease: None,
        };
        let result = self.run_vault_exec(&mut op).await;
        let decision = match &result {
            Ok(ExecRelease::Pending { .. }) => DecisionCode::NeedsApproval,
            Ok(ExecRelease::Ready(..)) => DecisionCode::Ok,
            Err((code, _)) => *code,
        };
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.to_owned(),
            caller_uid,
            session_id: session_id.to_owned(),
            cap_id: op.cap_id.to_string(),
            dest_host: Some(
                op.binding
                    .as_ref()
                    .map_or_else(|| op.req.item_id.to_owned(), |b| b.item_id.clone()),
            ),
            method: op.binding.map(|b| b.field),
            path_template: Some("vault_exec".to_owned()),
            header_slot: None,
            decision,
            lease_id: op.lease.as_ref().map(|l| l.lease_id.clone()),
            approving_key_id: op.lease.and_then(|l| l.approved_by_key_id),
        });
        result
    }

    async fn run_vault_exec(
        self: &Arc<Self>,
        op: &mut VaultExec<'_>,
    ) -> CaptureResult<ExecRelease> {
        let mut phase = VaultExecPhase::Initial;
        loop {
            op.live = self
                .live_inventory(op.req.vault_id.as_deref(), Some(op.req.item_id))
                .await?;
            match self.try_vault_exec(op, &phase, unix_seconds)? {
                VaultExecStep::Live { vault, field } => {
                    let value = op
                        .live
                        .fetch(
                            self,
                            GenerationCaller {
                                uid: op.uid,
                                session: op.session,
                                lease_token: None,
                                wait_timeout_secs: None,
                            },
                            &vault,
                            op.req.item_id,
                            &field,
                            latch_vault::ResolvePurpose::Run,
                        )
                        .await?;
                    return Ok(ExecRelease::Ready(
                        single_exec_value(
                            op.req.env_var,
                            value.as_str().into(),
                            field != "username",
                        ),
                        Some(op.cap_id.clone()),
                    ));
                }
                VaultExecStep::Refresh => {
                    self.refresh_browser_cache(Duration::from_secs(6)).await;
                    phase = VaultExecPhase::Refreshed;
                }
                VaultExecStep::Prompt { binding, target } => {
                    let outcome = self
                        .request_capability_with_target_display(
                            op.uid,
                            op.session,
                            op.cap_id.clone(),
                            CapVerb::Exec,
                            None,
                            None,
                            None,
                            None,
                            Some(Binding::Exec(binding)),
                            Some(target),
                        )
                        .map_err(|e| (e.decision_code(), e.to_string()))?;
                    let (request_id, expires_at) = match outcome {
                        RequestOutcome::Pending {
                            request_id,
                            expires_at,
                        } => (request_id, expires_at),
                        RequestOutcome::Cooldown { .. } => {
                            return Err(capture_denied("recent denial cooldown active"));
                        }
                        RequestOutcome::Granted { .. } => {
                            return Err(capture_denied("vault execution policy changed"));
                        }
                    };
                    let resolution = match op.req.wait_timeout_secs {
                        Some(timeout) => {
                            self.wait_for_approval(
                                ApprovalPlane::Agent,
                                op.uid,
                                listener_scope_of(op.session),
                                &request_id,
                                timeout,
                            )
                            .await
                        }
                        None => PendingResolution::Pending,
                    };
                    match resolution {
                        PendingResolution::Approved { lease_token, .. } => {
                            op.req.lease_token = lease_token;
                            phase = VaultExecPhase::Approved;
                        }
                        PendingResolution::Pending => {
                            return Ok(ExecRelease::Pending {
                                request_id,
                                expires_at,
                            });
                        }
                        PendingResolution::Denied(_)
                        | PendingResolution::Expired
                        | PendingResolution::AdminApproved { .. } => {
                            return Err(capture_denied(
                                "vault execution approval denied or expired",
                            ));
                        }
                    }
                }
                VaultExecStep::WaitForTotp(wait, pending) => {
                    tokio::time::sleep(wait).await;
                    phase = VaultExecPhase::TotpReady(pending);
                }
                VaultExecStep::Complete(exec) => {
                    return Ok(ExecRelease::Ready(exec, Some(op.cap_id.clone())));
                }
            }
        }
    }

    fn try_vault_exec(
        &self,
        op: &mut VaultExec<'_>,
        phase: &VaultExecPhase,
        now: impl FnOnce() -> u64,
    ) -> CaptureResult<VaultExecStep> {
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| capture_error("vault lock poisoned"))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let store = guard
            .as_deref()
            .ok_or_else(|| capture_error("vault is locked"))?;
        let req = &op.req;
        op.live.check(self)?;
        let Some(Selected {
            item,
            vault,
            live_fields,
            ..
        }) = op
            .live
            .select(&cfg, store, req.vault_id.as_deref(), req.item_id)?
        else {
            if matches!(phase, VaultExecPhase::Initial)
                && cfg.effective_vault_backend() != VaultBackend::Local
                && cfg.bitwarden.is_some()
            {
                return Ok(VaultExecStep::Refresh);
            }
            return Err(capture_denied("vault item not found"));
        };
        if item.id != req.item_id {
            return Err(capture_denied("vault item ID mismatch"));
        }
        let (_, tier) = vault_exec_policy(&cfg, &vault, &item)?;
        let (field, raw) = select_vault_exec_field(&item, req.field, live_fields.as_deref())?;
        let totp = if let Some(seed) = raw.filter(|_| field == "totp") {
            Some(
                TotpConfig::parse(seed)
                    .map_err(|_| capture_denied("invalid TOTP configuration"))?,
            )
        } else {
            None
        };
        let binding = VaultExecBinding {
            item_id: bound_item_id(&vault, &item.id),
            field,
        };
        op.cap_id = dynamic_vault_cap_id(DYNAMIC_VAULT_EXEC_PREFIX, &binding.item_id)
            .map_err(|_| capture_denied("invalid vault item ID"))?;
        if op.binding.as_ref().is_some_and(|b| b != &binding) {
            return Err(capture_denied("vault field changed during approval"));
        }
        op.binding = Some(binding.clone());
        let mut table = self
            .cap_table
            .lock()
            .map_err(|_| capture_error("capability table lock poisoned"))?;
        if let VaultExecPhase::TotpReady(permit) = phase {
            let mut pending = self
                .pending_totp
                .lock()
                .map_err(|_| capture_error("TOTP lock poisoned"))?;
            let key = Arc::downgrade(permit);
            let Some(index) = pending.iter().position(|p| p.ptr_eq(&key)) else {
                return Err(capture_denied("vault execution revoked"));
            };
            pending.swap_remove(index);
            if table
                .get_rule(&op.cap_id)
                .is_none_or(|r| r.approval_tier != tier)
            {
                return Err(capture_denied("vault execution policy changed"));
            }
        } else {
            if table
                .get_rule(&op.cap_id)
                .is_some_and(|r| r.approval_tier != tier)
            {
                table.revoke_leases_for_cap(&op.cap_id);
                self.cancel_pending(|p| p.cap_id == op.cap_id);
                self.cancel_totp(|p| p.cap_id == op.cap_id);
            }
            table
                .register_dynamic_rule(CatalogRule {
                    auth_scheme: None,
                    id: op.cap_id.clone(),
                    verb: CapVerb::Exec,
                    description: "Deliver a vault item field".to_owned(),
                    target: None,
                    methods: Vec::new(),
                    approval_tier: tier,
                    state: PendingState::Active,
                    default_ttl_secs: 300,
                    default_max_uses: None,
                })
                .map_err(|_| capture_denied("vault execution capability unavailable"))?;
            if tier == ApprovalTier::SignedApproval
                || req.lease_token.is_some()
                || matches!(phase, VaultExecPhase::Approved)
            {
                match table.authorize_vault_exec(
                    op.session,
                    &op.cap_id,
                    &binding,
                    req.lease_token.as_deref(),
                ) {
                    Ok(lease) if lease.caller_uid == op.uid => op.lease = Some(lease.summary),
                    Ok(_) => return Err(capture_denied("vault execution lease owner mismatch")),
                    Err(
                        PolicyError::NeedsApproval(_)
                        | PolicyError::LeaseExpired(_)
                        | PolicyError::LeaseRevoked(_)
                        | PolicyError::UsesExhausted(_),
                    ) if req.lease_token.is_none()
                        && !matches!(phase, VaultExecPhase::Approved) =>
                    {
                        let name = sanitize_display_item_name(&item.name);
                        let id = sanitize_display_item_name(&item.id);
                        let field = sanitize_display_item_name(&binding.field);
                        let mode = req
                            .env_var
                            .map_or_else(|| "stdin".to_owned(), |v| format!("env:{v}"));
                        let program = sanitize_display_item_name(&req.command[0]);
                        let target =
                            format!("item={name} ({id}) field={field} mode={mode} cmd={program}");
                        return Ok(VaultExecStep::Prompt {
                            binding,
                            target: approval_target(&cfg, &vault, target),
                        });
                    }
                    Err(e) => {
                        return Err((
                            e.decision_code(),
                            "lease does not authorize this vault field".to_owned(),
                        ));
                    }
                }
            }
        }
        let Some(raw) = raw else {
            return Ok(VaultExecStep::Live {
                vault,
                field: binding.field,
            });
        };
        let value = if let Some(config) = totp {
            let now = now();
            if !matches!(phase, VaultExecPhase::TotpReady(_))
                && let Some(wait) = totp_wait(&config, now)
            {
                let permit = Arc::new(PendingTotp {
                    session: op.session.to_owned(),
                    cap_id: op.cap_id.clone(),
                    lease_id: op.lease.as_ref().map(|l| l.lease_id.clone()),
                });
                let mut pending = self
                    .pending_totp
                    .lock()
                    .map_err(|_| capture_error("TOTP lock poisoned"))?;
                pending.retain(|p| p.strong_count() > 0);
                pending.push(Arc::downgrade(&permit));
                return Ok(VaultExecStep::WaitForTotp(wait, permit));
            }
            config
                .generate_at(now)
                .map_err(|_| capture_error("failed generating TOTP code"))?
        } else {
            raw.to_owned()
        };
        Ok(VaultExecStep::Complete(single_exec_value(
            req.env_var,
            value,
            binding.field != "username",
        )))
    }

    fn authorize_browser_fill_or_auto(
        &self,
        session_id: &str,
        cap: &BrowserCapability,
        binding: &BrowserFillBinding,
    ) -> Result<Option<AuthorizedLease>, PolicyError> {
        let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
        let cap_id = &cap.id;
        let rule = table.check_rule(cap_id, CapVerb::BrowserFill)?;
        if let Some(rule_target) = &rule.target
            && !is_scope_attenuation(rule_target, &binding.origin)
        {
            return Err(PolicyError::ScopeMismatch {
                expected: rule_target.clone(),
                actual: binding.origin.clone(),
            });
        }
        match cap.tier {
            ApprovalTier::Auto => Ok(None),
            ApprovalTier::SignedApproval => {
                let auth = table.authorize_browser_fill(session_id, cap_id, binding)?;
                Ok(Some(auth))
            }
            ApprovalTier::Deny => Err(PolicyError::Denied(cap_id.clone())),
        }
    }

    async fn list_origin_summaries(
        &self,
        req_id: &str,
        page_origin: &str,
        requested_fields: &[String],
        rp_id: Option<&str>,
        vault_id: Option<&str>,
    ) -> Result<Vec<OriginItemSummary>, FillFailureResponse> {
        let live = self
            .live_inventory(vault_id, None)
            .await
            .map_err(|(_, message)| broker_error(req_id, &message))?;
        let cfg = self
            .config
            .read()
            .map_err(|_| broker_error(req_id, "config lock poisoned"))?;
        let matcher = origin_matcher(&cfg);
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| broker_error(req_id, "vault lock poisoned"))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let store = guard.as_deref().ok_or_else(|| vault_locked(req_id))?;
        live.check(self)
            .map_err(|(_, message)| broker_error(req_id, &message))?;
        let rows = store
            .list_neutral_metadata(vault_id.map(|id| canonical_store_vault(&cfg, id)))
            .map_err(|e| broker_error(req_id, &e.to_string()))?;
        let stored = rows
            .iter()
            .filter(|row| row.browser_fillable && visible_store_vault(&cfg, &row.vault_id))
            .map(|row| {
                let item = load_row(store, &row.vault_id, &row.item_id)
                    .map_err(|_| broker_error(req_id, "failed to read vault item"))?;
                item.filter(|i| access::in_scope(&cfg, i))
                    .map(Selected::stored)
                    .transpose()
                    .map_err(|(_, msg)| broker_error(req_id, &msg))
            });
        let listed = live
            .listed
            .iter()
            .filter(|m| m.browser_fillable)
            .map(|m| Ok(Some(Selected::live(m))));
        let requested: HashSet<_> = requested_fields
            .iter()
            .map(|name| BrowserField::parse(name))
            .collect();
        let mut tiers: [Vec<OriginItemSummary>; 3] = Default::default();
        let needs_passkey = rp_id.is_some() || requested.contains(&BrowserField::Passkey);
        let mut closer_match = false;
        for selected in stored.chain(listed) {
            let Some(Selected {
                vault,
                item,
                live_fields,
                ..
            }) = selected?
            else {
                continue;
            };
            let Some(origin_match) = item_matching_origin(&item, page_origin, &matcher) else {
                continue;
            };
            if !item.browser_fillable {
                continue;
            }
            let Some(login) = &item.login else { continue };
            let authorized = |kind| {
                let binding = item_browser_binding(&cfg, &vault, &item.id, kind);
                if binding.static_cap().is_some_and(|c| {
                    !c.browser_fillable
                        || !static_target_allows_origin(
                            c.target.as_deref(),
                            &origin_match.page_origin,
                        )
                }) {
                    return Ok(None);
                }
                match self.browser_capability(&cfg, binding, &vault, &item, kind) {
                    Ok(cap) => Ok(Some(cap)),
                    Err(FillFailureCode::BrokerError) => {
                        Err(broker_error(req_id, "capability lookup failed"))
                    }
                    Err(_) => Ok(None),
                }
            };
            let fill = authorized(BrowserFillKind::Fill)?;
            let mut passkeys = login
                .passkeys
                .iter()
                .filter(|pk| match rp_id {
                    Some(rp) => {
                        webauthn_site(rp, &origin_match.page_origin).is_some()
                            && pk.rp_id.eq_ignore_ascii_case(rp)
                    }
                    None => webauthn_site(&pk.rp_id, &origin_match.page_origin).is_some(),
                })
                .filter_map(|pk| {
                    let bytes =
                        latch_crypto::webauthn::normalize_credential_id_bytes(&pk.credential_id)
                            .ok()?;
                    Some(OriginPasskeySummary {
                        credential_id: b64::encode(&bytes),
                        rp_id: pk.rp_id.clone(),
                    })
                })
                .collect::<Vec<_>>();
            let passkey = if passkeys.is_empty() {
                None
            } else {
                authorized(BrowserFillKind::Passkey)?
            };
            let has_passkey = passkey.is_some();
            if !has_passkey {
                if needs_passkey {
                    continue;
                }
                passkeys.clear();
            }
            let mut fields = Vec::new();
            for (name, available) in [
                ("username", nonempty(&login.username).is_some()),
                ("password", nonempty(&login.password).is_some()),
                ("totp", parsed_totp(&item).is_some()),
            ] {
                if available
                    || live_fields
                        .as_ref()
                        .is_some_and(|fields| fields.iter().any(|f| f == name))
                {
                    fields.push(name.to_owned());
                }
            }
            let custom_names = item
                .fields
                .iter()
                .filter(|f| usable_custom_field(f))
                .map(|f| f.name.as_str())
                .chain(
                    live_fields
                        .iter()
                        .flatten()
                        .filter_map(|f| f.strip_prefix("field:")),
                );
            let rank = usize::from(origin_match.rank());
            let passkey_only =
                fill.is_none() || (fields.is_empty() && custom_names.clone().next().is_none());
            if !passkey_only || has_passkey {
                closer_match |= rank < 2;
            }
            let Some(cap) = (if passkey_only || needs_passkey {
                passkey
            } else {
                fill
            }) else {
                continue;
            };
            if passkey_only {
                fields.clear();
                if requested
                    .iter()
                    .any(|field| !matches!(field, BrowserField::Passkey))
                {
                    continue;
                }
            }
            if !requested.iter().all(|field| match field {
                BrowserField::Username => fields.iter().any(|f| f == "username"),
                BrowserField::Password => fields.iter().any(|f| f == "password"),
                BrowserField::Totp => fields.iter().any(|f| f == "totp"),
                BrowserField::Passkey => has_passkey,
                BrowserField::Custom(name) => custom_names.clone().any(|n| n == *name),
            }) {
                continue;
            }
            let requested_name = |name: &&str| requested.contains(&BrowserField::Custom(name));
            let names = custom_names
                .clone()
                .filter(requested_name)
                .take(requested.len())
                .chain(custom_names.filter(|name| !requested_name(name)));
            if !passkey_only {
                fields.extend(names.take(32).map(|name| format!("field:{name}")));
            }
            let passkey_credential_ids =
                passkeys.iter().map(|pk| pk.credential_id.clone()).collect();
            tiers[rank].push(OriginItemSummary {
                vault_id: Some(logical_vault_id(&cfg, &vault).into()),
                passkeys,
                item_id: item.id.clone(),
                name: item.name.clone(),
                match_kind: Some(origin_match.wire_label().to_owned()),
                saved_host: Some(origin_match.saved_host),
                source: Some(if cap.dynamic { "dynamic" } else { "static" }.to_owned()),
                revision_date: (!item.revision_date.is_empty()).then(|| item.revision_date.clone()),
                origin: origin_match.page_origin,
                fields,
                has_passkey,
                requires_approval: cap.tier == ApprovalTier::SignedApproval,
                passkey_credential_ids,
            });
        }
        drop(guard);
        for tier in &mut tiers {
            tier.sort_by_cached_key(|s| {
                (
                    newest_revision(&s.revision_date),
                    s.item_id.clone(),
                    s.vault_id.clone(),
                )
            });
        }
        let [mut exact, parent, sibling] = tiers;
        if needs_passkey || !requested.is_empty() {
            return Ok(if !exact.is_empty() {
                exact
            } else if closer_match {
                parent
            } else {
                sibling
            });
        }
        if exact.is_empty() {
            return Ok(if !parent.is_empty() { parent } else { sibling });
        }
        if !exact.iter().any(has_totp) {
            exact.extend(parent.into_iter().filter(has_totp));
        }
        Ok(exact)
    }

    async fn refresh_browser_cache(&self, timeout: Duration) {
        match tokio::time::timeout(
            timeout,
            self.try_auto_sync_if_configured(Duration::from_secs(30)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!("on-demand bitwarden auto-sync failed: {e}"),
            Err(_) => tracing::warn!(
                "on-demand bitwarden auto-sync timed out after {}ms",
                timeout.as_millis()
            ),
        }
    }

    pub async fn browser_list_for_origin(
        &self,
        req: &ListForOriginRequest,
    ) -> Result<ListForOriginResponse, FillFailureResponse> {
        self.browser_list_for_origin_with_sync_timeout(req, Duration::from_secs(8))
            .await
    }

    pub async fn browser_list_for_origin_with_sync_timeout(
        &self,
        req: &ListForOriginRequest,
        sync_timeout: Duration,
    ) -> Result<ListForOriginResponse, FillFailureResponse> {
        let matcher = self
            .config
            .read()
            .map(|cfg| origin_matcher(&cfg))
            .map_err(|_| broker_error(&req.id, "config lock poisoned"))?;
        matcher
            .verify_exact_origin(&req.origin, &req.frame_origin)
            .map_err(|_| {
                fill_err(
                    &req.id,
                    FillFailureCode::OriginMismatch,
                    None,
                    "frame_origin does not exactly match page origin",
                )
            })?;

        let mut items = self
            .list_origin_summaries(
                &req.id,
                &req.origin,
                &req.fields,
                req.rp_id.as_deref(),
                None,
            )
            .await?;
        if items.is_empty() && self.is_bitwarden_auto_sync_enabled_in_config() {
            self.refresh_browser_cache(sync_timeout).await;
            items = self
                .list_origin_summaries(
                    &req.id,
                    &req.origin,
                    &req.fields,
                    req.rp_id.as_deref(),
                    None,
                )
                .await?;
        }
        let response = ListForOriginResponse {
            v: 1,
            id: req.id.clone(),
            ok: true,
            items,
        };
        encode_ndjson_line_with_limit(&response, 60 * 1024 - 2)
            .map_err(|_| broker_error(&req.id, "origin results exceed the response limit"))?;
        Ok(response)
    }

    pub(crate) async fn list_origin_logins(
        &self,
        id: &str,
        canonical: &str,
        fields: &[String],
        refresh: bool,
        vault_id: Option<&str>,
    ) -> Result<Vec<OriginItemSummary>, FillFailureResponse> {
        if refresh {
            self.refresh_browser_cache(Duration::from_secs(6)).await;
        }
        self.list_origin_summaries(id, canonical, fields, None, vault_id)
            .await
    }

    fn browser_capability(
        &self,
        cfg: &DaemonConfig,
        binding: ItemFillBinding<'_>,
        vault: &str,
        item: &VaultItem,
        kind: BrowserFillKind,
    ) -> Result<BrowserCapability, FillFailureCode> {
        let table = self
            .cap_table
            .lock()
            .map_err(|_| FillFailureCode::BrokerError)?;
        match binding {
            ItemFillBinding::Static(cap) => {
                let id = CapId::new(cap.id.clone()).map_err(|_| FillFailureCode::BrokerError)?;
                let rule = table.check_rule(&id, cap.verb).map_err(|e| {
                    if matches!(e, PolicyError::Denied(_)) {
                        FillFailureCode::Denied
                    } else {
                        FillFailureCode::Forbidden
                    }
                })?;
                if cap.state != PendingState::Active {
                    return Err(FillFailureCode::Forbidden);
                }
                if cap.approval_tier == ApprovalTier::Deny {
                    return Err(FillFailureCode::Denied);
                }
                Ok(BrowserCapability {
                    id,
                    tier: rule.approval_tier,
                    dynamic: false,
                })
            }
            ItemFillBinding::Dynamic if cfg.daemon.allow_vault_browser_fill => {
                let id =
                    dynamic_vault_cap_id(DYNAMIC_BROWSER_PREFIX, &bound_item_id(vault, &item.id))
                        .map_err(|_| FillFailureCode::BrokerError)?;
                if table.get_rule(&id).is_some() && !table.is_dynamic_rule(&id) {
                    return Err(FillFailureCode::Forbidden);
                }
                let tier =
                    dynamic_browser_fill_tier(item, cfg.daemon.default_browser_fill_tier, kind);
                if tier == ApprovalTier::Deny {
                    return Err(FillFailureCode::Denied);
                }
                Ok(BrowserCapability {
                    id,
                    tier,
                    dynamic: true,
                })
            }
            ItemFillBinding::ServiceCredential | ItemFillBinding::Dynamic => {
                Err(FillFailureCode::Forbidden)
            }
        }
    }

    fn try_browser_request(
        &self,
        req: &BrowserRequest<'_>,
        live: &LiveInventory,
        can_refresh: bool,
        approved: bool,
    ) -> Result<BrowserStep, FillFailureResponse> {
        let id = req.id;
        let cfg = self
            .config
            .read()
            .map_err(|_| broker_error(id, "config lock poisoned"))?;
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| broker_error(id, "vault lock poisoned"))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let store = guard.as_deref().ok_or_else(|| vault_locked(id))?;
        let Some(Selected {
            item,
            vault,
            live_fields,
            ..
        }) = live
            .check(self)
            .and_then(|()| live.select(&cfg, store, req.vault_id, req.item_id))
            .map_err(|(_, message)| fill_err(id, FillFailureCode::Denied, None, &message))?
        else {
            if can_refresh {
                return Ok(BrowserStep::Refresh);
            }
            return Err(fill_err(
                id,
                FillFailureCode::NotFound,
                None,
                "credential item not found in agent vault scope",
            ));
        };

        let binding = item_fill_binding(&cfg, &vault, &item.id);
        let static_cap = binding.static_cap();
        let reject = |code, message: &str| {
            let cap_id = static_cap.map_or_else(
                || format!("latch.browser_fill.{}", bound_item_id(&vault, &item.id)),
                |c| c.id.clone(),
            );
            let decision = if code == FillFailureCode::OriginMismatch {
                DecisionCode::OriginMismatch
            } else {
                DecisionCode::Denied
            };
            let mut event = req.audit(cap_id, decision, None);
            event.path_template = static_cap.and_then(|c| c.target.clone());
            self.append_audit(event);
            fill_err(id, code, None, message)
        };
        if !item.browser_fillable
            || static_cap.is_some_and(|c| !c.browser_fillable)
            || matches!(binding, ItemFillBinding::ServiceCredential)
        {
            return Err(reject(
                FillFailureCode::Forbidden,
                "item is not authorized for browser fill",
            ));
        }

        let matcher = origin_matcher(&cfg);
        let origin_match = item_matching_origin(&item, req.origin, &matcher).ok_or_else(|| {
            reject(
                FillFailureCode::OriginMismatch,
                "requested origin does not match credential URI",
            )
        })?;
        let page_origin = &origin_match.page_origin;
        matcher
            .verify_blind_fill_origins(&origin_match.saved_origin, req.origin, req.frame, req.form)
            .map_err(|_| {
                reject(
                    FillFailureCode::OriginMismatch,
                    "frame and form must match page origin",
                )
            })?;
        if static_cap
            .is_some_and(|c| !static_target_allows_origin(c.target.as_deref(), page_origin))
        {
            return Err(reject(
                FillFailureCode::OriginMismatch,
                "requested origin is outside static browser_fill capability target",
            ));
        }
        let cap = self
            .browser_capability(&cfg, binding, &vault, &item, BrowserFillKind::Fill)
            .map_err(|code| {
                reject(
                    code,
                    "browser_fill capability is not available for this item",
                )
            })?;

        let selected = match select_login_fields(req, &item, page_origin, live_fields.as_deref()) {
            BrowserSelection::Ready(value) => value,
            _ if can_refresh => return Ok(BrowserStep::Refresh),
            BrowserSelection::Empty(value) => {
                return Ok(BrowserStep::Complete(Box::new(value), None, vault));
            }
            BrowserSelection::MissingTotp => {
                return Err(fill_err(
                    id,
                    FillFailureCode::NoTotp,
                    None,
                    "credential has no usable TOTP configured",
                ));
            }
        };
        if cap.dynamic {
            let mut table = self
                .cap_table
                .lock()
                .map_err(|_| broker_error(id, "capability table lock poisoned"))?;
            table
                .register_dynamic_rule(CatalogRule {
                    auth_scheme: None,
                    id: cap.id.clone(),
                    verb: CapVerb::BrowserFill,
                    description: format!(
                        "Dynamic vault browser fill for {}",
                        sanitize_display_item_name(&item.name)
                    ),
                    target: None,
                    methods: Vec::new(),
                    approval_tier: dynamic_rule_tier(&item, cfg.daemon.default_browser_fill_tier),
                    state: PendingState::Active,
                    default_ttl_secs: 300,
                    default_max_uses: Some(DYNAMIC_BROWSER_FILL_MAX_USES),
                })
                .map_err(|e| reject(FillFailureCode::Forbidden, &e.to_string()))?;
        }
        let binding = BrowserFillBinding {
            origin: page_origin.clone(),
            item_id: bound_item_id(&vault, &item.id),
            nonce: req.nonce.to_owned(),
        };
        match self.authorize_browser_fill_or_auto(req.session_id, &cap, &binding) {
            Ok(lease) => {
                let event = req.audit(
                    cap.id.to_string(),
                    DecisionCode::Ok,
                    lease.map(|l| l.summary.lease_id),
                );
                Ok(BrowserStep::Complete(
                    Box::new(selected),
                    Some(event),
                    vault,
                ))
            }
            Err(
                PolicyError::NeedsApproval(_)
                | PolicyError::UsesExhausted(_)
                | PolicyError::LeaseExpired(_)
                | PolicyError::LeaseRevoked(_),
            ) if !approved => {
                let target =
                    format_browser_fill_target(&origin_match, &item.name, BrowserFillKind::Fill);
                Ok(BrowserStep::Prompt {
                    cap_id: cap.id,
                    binding,
                    target: approval_target(&cfg, &vault, target),
                })
            }
            Err(e) => Err(reject(FillFailureCode::Denied, &e.to_string())),
        }
    }

    async fn resolve_browser_request(
        self: &Arc<Self>,
        req: BrowserRequest<'_>,
    ) -> Result<(SelectedFill, Option<AuditEvent>), FillFailureResponse> {
        let purpose: String = req
            .purpose
            .chars()
            .filter(|&c| !is_forbidden_display_char(c))
            .take(128)
            .collect();
        tracing::info!(kind = "fill.resolve", purpose = %purpose, "browser credential request");
        let mut refreshed = false;
        let mut approved = false;
        loop {
            let can_refresh = !refreshed && self.is_bitwarden_auto_sync_enabled_in_config();
            let live = self
                .live_inventory(req.vault_id, Some(req.item_id))
                .await
                .map_err(|(_, message)| broker_error(req.id, &message))?;
            match self.try_browser_request(&req, &live, can_refresh, approved)? {
                BrowserStep::Complete(mut selected, event, vault) => {
                    for field in &selected.live_fields {
                        let value = live
                            .fetch(
                                self,
                                GenerationCaller {
                                    uid: req.caller_uid,
                                    session: req.session_id,
                                    lease_token: None,
                                    wait_timeout_secs: None,
                                },
                                &vault,
                                req.item_id,
                                field,
                                latch_vault::ResolvePurpose::Read,
                            )
                            .await
                            .map_err(|(_, msg)| {
                                fill_err(req.id, FillFailureCode::Denied, None, &msg)
                            })?;
                        let value = value.as_str().to_owned();
                        let response = &mut selected.response;
                        match BrowserField::parse(field) {
                            BrowserField::Password => response.values.password = Some(value),
                            BrowserField::Username => response.values.username = Some(value),
                            BrowserField::Totp => response.values.totp = Some(value),
                            BrowserField::Custom(name) => {
                                response.scrub_values.push(value.clone());
                                response.values.custom.insert(name.into(), value);
                            }
                            BrowserField::Passkey => {
                                return Err(broker_error(req.id, "invalid field"));
                            }
                        }
                    }
                    if let Some(config) = &selected.totp {
                        if let Some(wait) = totp_wait(config, unix_seconds()) {
                            let mut revoked = self
                                .watch_fill(Some(&vault), req.item_id)
                                .map_err(|(_, message)| broker_error(req.id, &message))?;
                            tokio::select! {
                                _ = revoked.changed() => return Err(fill_err(req.id, FillFailureCode::Denied, None, "TOTP fill revoked")),
                                _ = tokio::time::sleep(wait) => {}
                            }
                            let slot = self
                                .vault_store
                                .lock()
                                .map_err(|_| broker_error(req.id, "vault lock poisoned"))?;
                            let store = slot
                                .as_ref()
                                .and_then(|store| store.lock().ok())
                                .ok_or_else(|| vault_locked(req.id))?;
                            if store
                                .get_neutral_item(&vault, req.item_id)
                                .map_err(|_| broker_error(req.id, "cannot recheck TOTP item"))?
                                .is_none()
                            {
                                return Err(fill_err(
                                    req.id,
                                    FillFailureCode::Denied,
                                    None,
                                    "TOTP item removed",
                                ));
                            }
                        }
                        selected.response.values.totp =
                            Some(config.generate_at(unix_seconds()).map_err(|_| {
                                broker_error(req.id, "failed generating TOTP code")
                            })?);
                    }
                    live.check(self).map_err(|(_, message)| {
                        fill_err(req.id, FillFailureCode::Denied, None, &message)
                    })?;
                    return Ok((*selected, event));
                }
                BrowserStep::Refresh => {
                    refreshed = true;
                    self.refresh_browser_cache(Duration::from_secs(6)).await;
                }
                BrowserStep::Prompt {
                    cap_id,
                    binding,
                    target,
                } => {
                    let outcome = self
                        .request_capability_with_target_display(
                            req.caller_uid,
                            req.session_id,
                            cap_id,
                            CapVerb::BrowserFill,
                            Some(binding.origin.clone()),
                            None,
                            None,
                            None,
                            Some(Binding::Fill(binding)),
                            Some(target),
                        )
                        .map_err(|e| {
                            broker_error(
                                req.id,
                                &format!("could not request browser approval: {e}"),
                            )
                        })?;
                    let request_id = match outcome {
                        RequestOutcome::Cooldown { remaining_secs } => {
                            return Err(fill_err(
                                req.id,
                                FillFailureCode::Forbidden,
                                None,
                                &format!(
                                    "recent denial cooldown active; retry after {remaining_secs} seconds"
                                ),
                            ));
                        }
                        RequestOutcome::Pending { request_id, .. } => request_id,
                        RequestOutcome::Granted { .. } => {
                            approved = true;
                            continue;
                        }
                    };
                    let resolution = match req.wait_timeout_secs {
                        Some(secs) => {
                            self.wait_for_approval(
                                ApprovalPlane::Agent,
                                req.caller_uid,
                                listener_scope_of(req.session_id),
                                &request_id,
                                secs,
                            )
                            .await
                        }
                        None => PendingResolution::Pending,
                    };
                    match resolution {
                        PendingResolution::Approved { .. } => {
                            approved = true;
                        }
                        PendingResolution::Pending => {
                            return Err(fill_err(
                                req.id,
                                FillFailureCode::NeedsApproval,
                                Some(request_id.clone()),
                                &self.approval_message(
                                    &request_id,
                                    "signed hardware approval required",
                                ),
                            ));
                        }
                        PendingResolution::Denied(reason) => {
                            return Err(fill_err(req.id, FillFailureCode::Denied, None, &reason));
                        }
                        PendingResolution::Expired => {
                            return Err(fill_err(
                                req.id,
                                FillFailureCode::Denied,
                                None,
                                "approval request expired",
                            ));
                        }
                        PendingResolution::AdminApproved { .. } => {
                            return Err(broker_error(req.id, "unexpected admin approval"));
                        }
                    }
                }
            }
        }
    }

    pub async fn browser_resolve_fill(
        self: &Arc<Self>,
        caller_uid: u32,
        req: &ResolveFillRequest,
    ) -> ResolveFillResponse {
        let request = BrowserRequest {
            caller_uid,
            id: &req.id,
            session_id: &req.session_id,
            origin: &req.origin,
            item_id: &req.item_id,
            vault_id: req.vault_id.as_deref(),
            fields: &req.fields,
            nonce: &req.nonce,
            purpose: &req.purpose,
            wait_timeout_secs: req.wait_timeout_secs,
            frame: &req.frame_origin,
            form: &req.form_action_origin,
        };
        let result = self.resolve_browser_request(request).await;
        let (SelectedFill { mut response, .. }, audit) = match result {
            Ok(success) => success,
            Err(mut err) => {
                if err.code == FillFailureCode::NoTotp
                    && !req.fields.is_empty()
                    && req
                        .fields
                        .iter()
                        .all(|f| BrowserField::parse(f) == BrowserField::Totp)
                {
                    let pool = match self
                        .list_origin_summaries(
                            &req.id,
                            &req.origin,
                            &[],
                            None,
                            req.vault_id.as_deref(),
                        )
                        .await
                    {
                        Ok(items) => items,
                        Err(e) => return ResolveFillResponse::Err(e),
                    };
                    err.candidates = pool
                        .into_iter()
                        .filter(|s| s.item_id != req.item_id && has_totp(s))
                        .map(|s| ItemCandidate {
                            item_id: s.item_id,
                            name: s.name,
                        })
                        .collect();
                    if !err.candidates.is_empty() {
                        err.code = FillFailureCode::NotFound;
                        err.message = "TOTP is available on another matching item".to_owned();
                    }
                }
                return ResolveFillResponse::Err(err);
            }
        };
        let values = &response.values;
        response
            .scrub_values
            .splice(0..0, values.password.iter().chain(&values.totp).cloned());
        if let Some(mut event) = audit {
            event.timestamp_unix = Utc::now().timestamp();
            self.append_audit(event);
        }
        ResolveFillResponse::Ok(response)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "secret_set carries explicit vault item metadata, secret fields, and replace flag"
    )]
    pub fn secret_set(
        &self,
        caller_uid: u32,
        name: String,
        kind: Option<VaultItemKind>,
        uris: Vec<String>,
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        secret_value: Option<String>,
        fields: BTreeMap<String, String>,
        browser_fillable: Option<bool>,
        replace: bool,
    ) -> Result<VaultItemSummary, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        if cfg.effective_vault_backend() == VaultBackend::Bitwarden {
            return Err((
                DecisionCode::Denied,
                "forbidden: local secret mutations are disabled on bitwarden backend".to_owned(),
            ));
        }
        if fields.keys().any(|name| is_internal_latch_field(name)) {
            return Err((
                DecisionCode::Denied,
                "latch.* fields are reserved for broker metadata".to_owned(),
            ));
        }
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err((
                DecisionCode::Denied,
                "secret name must not be empty".to_owned(),
            ));
        }

        let summary = {
            use latch_vault::{NeutralField, NeutralItem, NeutralLogin};
            let slot = self
                .vault_store
                .lock()
                .map_err(|_| capture_error("vault lock poisoned"))?;
            let store = slot
                .as_ref()
                .and_then(|store| store.lock().ok())
                .ok_or_else(|| capture_error("vault is locked, unlock latchd first"))?;
            let read = |id: &str| {
                load_row(&store, LEGACY_STORE_VAULT, id)
                    .map_err(|_| capture_error("failed to read vault item"))
            };
            let mut existing = read(trimmed_name)?;
            if existing.is_none() {
                for meta in store
                    .list_neutral_metadata(Some(LEGACY_STORE_VAULT))
                    .map_err(|_| capture_error("failed to list vault items"))?
                {
                    if let Some(item) = read(&meta.item_id)?
                        && item.name == trimmed_name
                    {
                        existing = Some(item);
                        break;
                    }
                }
            }
            let new_item = replace || existing.is_none();
            let mut item = if let Some(item) = existing {
                item
            } else {
                NeutralItem {
                    vault_id: LEGACY_STORE_VAULT.to_owned(),
                    item_id: generation_id("local-")?,
                    name: trimmed_name.to_owned(),
                    kind: VaultItemKind::Secret,
                    revision_date: String::new(),
                    browser_fillable: false,
                    login: None,
                    fields: Vec::new(),
                    notes: None,
                    provider_meta: latch_vault::LOCAL_PROVIDER_META.to_vec(),
                }
            };
            let mut mirror = None;
            if !replace && item.provider_meta != latch_vault::LOCAL_PROVIDER_META {
                let meta = latch_bitwarden::BitwardenItemMeta::from_bytes(&item.provider_meta)
                    .map_err(|_| capture_error("invalid Bitwarden metadata"))?;
                if storage::restrictive_uris(&meta) {
                    if !uris.is_empty() {
                        return Err(capture_denied(
                            "cannot change restrictive URI match rules without --replace",
                        ));
                    }
                    mirror = Some(meta);
                }
            }
            if replace {
                item.fields.clear();
                item.login = None;
                item.notes = None;
                item.kind = VaultItemKind::Secret;
            }
            let has_login =
                username.is_some() || password.is_some() || totp.is_some() || !uris.is_empty();
            item.kind = kind.unwrap_or(if has_login {
                VaultItemKind::Login
            } else {
                item.kind
            });
            item.browser_fillable = browser_fillable.unwrap_or(if new_item {
                item.kind == VaultItemKind::Login
            } else {
                item.browser_fillable
            });
            for (name, value) in fields {
                if let Some(existing) = item.fields.iter_mut().find(|f| f.name == name) {
                    existing.value = SecretString::from(value);
                } else {
                    item.fields.push(NeutralField::new(name, value, true));
                }
            }
            let password = if item.kind == VaultItemKind::Login {
                password.or(secret_value)
            } else {
                if let Some(value) = secret_value {
                    item.notes = Some(SecretString::from(value));
                }
                password
            };
            if has_login || item.kind == VaultItemKind::Login {
                let login = item.login.get_or_insert_with(NeutralLogin::default);
                if let Some(username) = username {
                    login.username = Some(username);
                }
                if let Some(password) = password {
                    login.password = Some(SecretString::from(password));
                }
                if let Some(totp) = totp {
                    login.totp = Some(SecretString::from(totp));
                }
                if !uris.is_empty() {
                    login.uris = uris;
                }
            }
            item.revision_date = Utc::now().to_rfc3339();
            if let Some(mut meta) = mirror {
                if !meta.field_types.is_empty() {
                    meta.field_types.resize(item.fields.len(), 1);
                    item.provider_meta = meta.to_bytes();
                }
                let cipher = VaultItem::try_from(&item).map_err(|_| {
                    capture_denied("cannot preserve Bitwarden metadata without --replace")
                })?;
                latch_bitwarden::write_mirror_item(&store, LEGACY_STORE_VAULT, &cipher)
                    .map_err(|_| capture_error("failed to write Bitwarden item"))?;
            } else {
                latch_vault::write_local_row(&store, LEGACY_STORE_VAULT, &item)
                    .map_err(|_| capture_error("failed to write local item"))?;
            }
            neutral_summary(&item)
        };
        self.rebuild_runtime_bindings()
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.secret_set".to_owned(),
            dest_host: None,
            method: Some("secret_set".to_owned()),
            path_template: Some(summary.id.clone()),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });
        Ok(summary)
    }

    pub fn secret_list(&self) -> Result<Vec<VaultItemSummary>, (DecisionCode, String)> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
        let guard = guard.as_ref().and_then(|store| store.lock().ok());
        let store = guard.as_deref().ok_or_else(|| {
            (
                DecisionCode::BrokerDown,
                "vault is locked; unlock latchd first".to_owned(),
            )
        })?;
        let metas = store
            .list_neutral_metadata(Some(LEGACY_STORE_VAULT))
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
        let mut items = Vec::with_capacity(metas.len());
        for meta in metas {
            if let Some(item) = load_row(store, LEGACY_STORE_VAULT, &meta.item_id)
                .map_err(|_| capture_error("failed to read vault item"))?
            {
                items.push(neutral_summary(&item));
            }
        }
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(items)
    }

    pub fn secret_delete(
        &self,
        caller_uid: u32,
        id_or_name: &str,
    ) -> Result<String, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        if cfg.effective_vault_backend() == VaultBackend::Bitwarden {
            return Err((
                DecisionCode::Denied,
                "local secret mutations are disabled on Bitwarden. Use `latch vault delete <ITEM_ID>`".to_owned(),
            ));
        }

        let target_id = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
            let guard = guard.as_ref().and_then(|store| store.lock().ok());
            let store = guard.as_deref().ok_or_else(|| {
                (
                    DecisionCode::BrokerDown,
                    "vault is locked; unlock latchd first".to_owned(),
                )
            })?;
            let metas = store
                .list_neutral_metadata(Some(LEGACY_STORE_VAULT))
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
            let mut exact_id = None;
            let mut name_matches = Vec::new();
            for meta in metas {
                if meta.item_id == id_or_name {
                    exact_id = Some(meta.item_id);
                    break;
                }
                if let Ok(Some(item)) = load_default_item(store, &meta.item_id)
                    && item.name == id_or_name
                {
                    name_matches.push(item.id.clone());
                }
            }
            let resolved = if let Some(id) = exact_id {
                id
            } else if name_matches.len() == 1 {
                name_matches
                    .into_iter()
                    .next()
                    .ok_or_else(|| (DecisionCode::NoCapability, "secret not found".to_owned()))?
            } else if name_matches.len() > 1 {
                return Err((
                    DecisionCode::Denied,
                    format!("multiple secrets match name `{id_or_name}`; delete by exact item id"),
                ));
            } else {
                return Err((
                    DecisionCode::NoCapability,
                    format!("secret `{id_or_name}` not found"),
                ));
            };
            store
                .delete_neutral_item(LEGACY_STORE_VAULT, &resolved)
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
            resolved
        };

        self.invalidate_access(Some((LEGACY_STORE_VAULT, &target_id)));
        self.rebuild_runtime_bindings()
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.secret_delete".to_owned(),
            dest_host: None,
            method: Some("secret_delete".to_owned()),
            path_template: Some(target_id.clone()),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });
        Ok(target_id)
    }

    pub async fn handover_manifest(&self) -> Result<HandoverManifest, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        let items = self.handover_inventory().await?;
        let audit_summary = self
            .audit_verify()
            .map_err(|e| (DecisionCode::Denied, format!("audit verify failed: {e}")))?;
        let backup_targets = cfg
            .backup
            .as_ref()
            .map(|b| {
                b.targets
                    .iter()
                    .map(|t| HandoverBackupTargetSummary {
                        name: t.name().to_owned(),
                        target_type: t.kind_str().to_owned(),
                        destination: t.destination_display(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(HandoverManifest {
            profile: cfg.effective_profile().to_owned(),
            backend: cfg.effective_vault_backend().as_str().to_owned(),
            capabilities: self.catalog(),
            items,
            audit_entries: audit_summary.entries_verified,
            audit_head_hash: audit_summary.head_hash,
            backup_targets,
        })
    }

    pub fn request_admin_approval(
        self: &Arc<Self>,
        caller_uid: u32,
        action: DestructiveAction,
        target: String,
    ) -> Result<(String, i64), (DecisionCode, String)> {
        if action.requires_daemon_target() {
            let msg = match action {
                DestructiveAction::PropagateSlice => {
                    "use AdminRequest::PropagateSlice for this action"
                }
                DestructiveAction::TrashVaultItem
                | DestructiveAction::PurgeVaultItem
                | DestructiveAction::DestroyProfile
                | DestructiveAction::PurgeBackups
                | DestructiveAction::PruneBackups
                | DestructiveAction::HandoverExport => {
                    "use AdminRequest::VaultDelete for this action"
                }
            };
            return Err(capture_denied(msg));
        }
        self.begin_admin_approval(caller_uid, action, target, None)
    }

    fn begin_admin_approval(
        self: &Arc<Self>,
        caller_uid: u32,
        action: DestructiveAction,
        target: String,
        approval_snapshot: Option<ApprovalSnapshot>,
    ) -> CaptureResult<(String, i64)> {
        if target.trim().is_empty() {
            return Err((
                DecisionCode::Denied,
                "admin approval target must not be empty".to_owned(),
            ));
        }
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        let cap_id = CapId::new(action.cap_id_str())
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        let enrolled_keys = load_verified_enrolled_keys(&cfg).map_err(|e| {
            (
                DecisionCode::Denied,
                format!("cannot verify hardware approvals: {e}"),
            )
        })?;
        let enrolled_ids: Vec<String> = enrolled_keys.into_iter().map(|k| k.key_id).collect();
        if enrolled_ids.is_empty() {
            return Err((
                DecisionCode::Denied,
                "no enrolled hardware keys found in keys_dir".to_owned(),
            ));
        }

        let spec = CapabilityApprovalSpec {
            id: cap_id.clone(),
            verb: "admin".to_owned(),
            target: target.clone(),
            methods: action.approval_methods(),
            lease_ttl_secs: 120,
            max_uses: 1,
        };
        let (payload, canonical_bytes) = build_capability_approval_payload(
            &cfg,
            &self.broker_key_id,
            caller_uid,
            "admin",
            spec,
            enrolled_ids,
            120,
        )
        .map_err(|e| (DecisionCode::Denied, e.to_string()))?;

        let rand_id =
            random_bytes::<16>().map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
        let request_id = format!("r_{}", hex::encode(rand_id));
        let expires_at = payload.expires_at;

        {
            let table = self.cap_table.lock().map_err(|_| {
                (
                    DecisionCode::BrokerDown,
                    "capability table poisoned".to_owned(),
                )
            })?;
            if let ApprovalPromptCheck::SilentCooldown { .. } =
                table.check_approval_prompt(caller_uid, None, &cap_id)
            {
                return Err((DecisionCode::Denied, "admin approval cooldown".to_owned()));
            }
            let mut pending = self
                .pending_approvals
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "pending lock poisoned".to_owned()))?;
            prune_expired_pending(&mut pending);
            pending.insert(
                request_id.clone(),
                PendingApproval {
                    request_id: request_id.clone(),
                    approval_snapshot,
                    kind: PendingApprovalKind::AdminAction {
                        action,
                        target: target.clone(),
                    },
                    cap_id: cap_id.clone(),
                    verb: CapVerb::Discover,
                    session_id: "admin".to_owned(),
                    caller_uid,
                    canonical_payload: canonical_bytes.clone(),
                    expires_at,
                    lease_ttl_secs: 120,
                    max_uses: Some(1),
                    target_scope: Some(target.clone()),
                    methods: action.approval_methods(),
                    listener_scope: None,
                    binding: None,
                    resolution: PendingResolution::Pending,
                    guidance: None,
                    done: watch::channel(false).0,
                },
            );
        }

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: cap_id.as_str().to_owned(),
            dest_host: Some(target),
            method: Some(format!("request_admin_approval:{}", action.as_str())),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::NeedsApproval,
            lease_id: None,
            approving_key_id: None,
        });

        fan_out(self, &cfg, &request_id, &canonical_bytes, expires_at);

        Ok((request_id, expires_at))
    }

    pub async fn wait_for_admin_approval(
        &self,
        caller_uid: u32,
        request_id: &str,
        timeout_secs: u64,
    ) -> Result<(String, String), (DecisionCode, String)> {
        match self
            .wait_for_approval(
                ApprovalPlane::Admin,
                caller_uid,
                None,
                request_id,
                timeout_secs,
            )
            .await
        {
            PendingResolution::AdminApproved {
                approval_token: Some(tok),
                approving_key_id,
            } => Ok((tok, approving_key_id)),
            PendingResolution::AdminApproved {
                approval_token: None,
                ..
            } => Err((
                DecisionCode::Denied,
                "admin approval token was already observed".to_owned(),
            )),
            PendingResolution::Approved { .. } => Err((
                DecisionCode::Denied,
                "approval request is not an admin approval".to_owned(),
            )),
            PendingResolution::Denied(reason) => Err((DecisionCode::Denied, reason)),
            PendingResolution::Expired | PendingResolution::Pending => Err((
                DecisionCode::Expired,
                self.approval_message(request_id, "admin approval request timed out or expired"),
            )),
        }
    }

    pub fn consume_admin_approval(
        &self,
        caller_uid: u32,
        approval_token: &str,
        expected_action: DestructiveAction,
        expected_target: &str,
    ) -> Result<String, (DecisionCode, String)> {
        self.consume_bound_admin_approval(
            caller_uid,
            approval_token,
            expected_action,
            expected_target,
            None,
        )
    }

    fn consume_bound_admin_approval(
        &self,
        caller_uid: u32,
        approval_token: &str,
        expected_action: DestructiveAction,
        expected_target: &str,
        snapshot: Option<&ApprovalSnapshot>,
    ) -> CaptureResult<String> {
        if approval_token.is_empty() {
            return Err((
                DecisionCode::Denied,
                "approval_token must not be empty".to_owned(),
            ));
        }
        let presented_hash: [u8; 32] = Sha256::digest(approval_token.as_bytes()).into();
        let now = Utc::now().timestamp();

        let approving_key_id = {
            let mut tokens = self.admin_approval_tokens.lock().map_err(|_| {
                (
                    DecisionCode::BrokerDown,
                    "admin approval token lock poisoned".to_owned(),
                )
            })?;
            let mut matched_idx = None;
            for (idx, row) in tokens.iter().enumerate() {
                let eq: bool = row.token_hash.ct_eq(&presented_hash).into();
                if eq {
                    matched_idx = Some(idx);
                }
            }
            let Some(idx) = matched_idx else {
                return Err((
                    DecisionCode::Denied,
                    "invalid or unknown admin approval token".to_owned(),
                ));
            };
            let Some(row) = tokens.get_mut(idx) else {
                return Err((
                    DecisionCode::Denied,
                    "invalid admin approval token".to_owned(),
                ));
            };
            if row.consumed {
                return Err((
                    DecisionCode::Denied,
                    "admin approval token already consumed".to_owned(),
                ));
            }
            if now >= row.expires_at_unix {
                row.consumed = true;
                return Err((
                    DecisionCode::Expired,
                    "admin approval token has expired".to_owned(),
                ));
            }
            if row.caller_uid != caller_uid
                || row.action != expected_action
                || row.target != expected_target
                || row.approval_snapshot.as_ref() != snapshot
            {
                return Err((
                    DecisionCode::Denied,
                    "admin approval token does not match requested action or target".to_owned(),
                ));
            }
            row.consumed = true;
            row.approving_key_id.clone()
        };

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: now,
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: expected_action.cap_id_str().to_owned(),
            dest_host: Some(expected_target.to_owned()),
            method: Some(format!(
                "consume_admin_approval:{}",
                expected_action.as_str()
            )),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: Some(approving_key_id.clone()),
        });
        Ok(approving_key_id)
    }

    pub async fn handover_export(
        &self,
        caller_uid: u32,
        approval_token: &str,
        recipient_age_pubkey: &str,
        output_path: &Path,
        allow_classical_recipient: bool,
    ) -> Result<(usize, usize), (DecisionCode, String)> {
        if allow_classical_recipient {
            validate_age_recipient(recipient_age_pubkey)
                .map_err(|e| (DecisionCode::Denied, e.to_string()))?;
        } else {
            validate_pq_age_recipient(recipient_age_pubkey)
                .map_err(|e| (DecisionCode::Denied, e.to_string()))?;
        }

        let canonical_output = canonicalize_handover_output_path(output_path)
            .map_err(|e| (DecisionCode::Denied, e))?;

        if self.is_locked() {
            return Err((
                DecisionCode::BrokerDown,
                "vault is locked; unlock latchd first".to_owned(),
            ));
        }

        let expected_target =
            format_handover_export_target(recipient_age_pubkey, &canonical_output);
        let approving_key_id = self.consume_admin_approval(
            caller_uid,
            approval_token,
            DestructiveAction::HandoverExport,
            &expected_target,
        )?;

        let (profile, age_bin) = {
            let cfg = self
                .config
                .read()
                .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?;
            (
                cfg.effective_profile().to_owned(),
                cfg.daemon
                    .age_bin
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("age")),
            )
        };

        let items = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
            let guard = guard.as_ref().and_then(|store| store.lock().ok());
            let store = guard.as_deref().ok_or_else(|| {
                (
                    DecisionCode::BrokerDown,
                    "vault is locked; unlock latchd first".to_owned(),
                )
            })?;
            let metas = store
                .list_neutral_metadata(None)
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
            let mut out = Vec::with_capacity(metas.len());
            for row in metas
                .into_iter()
                .filter(|row| row.vault_id != OAUTH_OVERLAY_VAULT)
            {
                let (meta, data) = store
                    .get_neutral_item(&row.vault_id, &row.item_id)
                    .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?
                    .ok_or_else(|| capture_error("item disappeared during handover"))?;
                out.push(HandoverRecord {
                    meta,
                    plaintext_b64: STANDARD.encode(data.as_slice()),
                });
            }
            out
        };
        let item_count = items.len();
        let bundle = HandoverBundle {
            format_version: 2,
            profile,
            exported_at: Utc::now().to_rfc3339(),
            items,
        };
        let mut plaintext = serde_json::to_vec(&bundle)
            .map_err(|e| (DecisionCode::BrokerDown, format!("serialize failed: {e}")))?;
        drop(bundle);

        let recipient_owned = recipient_age_pubkey.to_owned();
        let out_path_owned = canonical_output.clone();
        let bytes_written = tokio::task::spawn_blocking(move || {
            let result = (|| -> Result<usize, (DecisionCode, String)> {
                if let Some(parent) = out_path_owned.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
                }
                let rand_suffix = hex::encode(
                    random_bytes::<8>().map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?,
                );
                let mut tmp_os = out_path_owned.as_os_str().to_os_string();
                tmp_os.push(format!(".tmp.{rand_suffix}"));
                let tmp_path = PathBuf::from(tmp_os);

                let _precreated = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
                drop(_precreated);

                let mut child = Command::new(&age_bin)
                    .arg("-e")
                    .arg("-r")
                    .arg(&recipient_owned)
                    .arg("-o")
                    .arg(&tmp_path)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_path);
                        (
                            DecisionCode::BrokerDown,
                            format!("failed spawning `age`: {e}"),
                        )
                    })?;

                if let Some(mut stdin) = child.stdin.take() {
                    let write_res = stdin.write_all(&plaintext);
                    drop(stdin);
                    plaintext.zeroize();
                    if let Err(e) = write_res {
                        let _ = child.wait();
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err((
                            DecisionCode::BrokerDown,
                            format!("failed piping handover JSON to `age`: {e}"),
                        ));
                    }
                } else {
                    plaintext.zeroize();
                }

                let output = child.wait_with_output().map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (
                        DecisionCode::BrokerDown,
                        format!("failed waiting for `age`: {e}"),
                    )
                })?;
                if !output.status.success() {
                    let _ = std::fs::remove_file(&tmp_path);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err((
                        DecisionCode::BrokerDown,
                        format!("`age` encryption failed: {}", stderr.trim()),
                    ));
                }

                if !allow_classical_recipient {
                    let mut header_buf = Vec::new();
                    let file = std::fs::File::open(&tmp_path).map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_path);
                        (DecisionCode::BrokerDown, e.to_string())
                    })?;
                    file.take(65_536)
                        .read_to_end(&mut header_buf)
                        .map_err(|e| {
                            let _ = std::fs::remove_file(&tmp_path);
                            (DecisionCode::BrokerDown, e.to_string())
                        })?;
                    if let Err(e) = verify_age_pq_only_header(&header_buf) {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err((DecisionCode::Denied, e));
                    }
                }

                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_path);
                        (DecisionCode::BrokerDown, e.to_string())
                    })?;
                let tmp_file = std::fs::File::open(&tmp_path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (DecisionCode::BrokerDown, e.to_string())
                })?;
                tmp_file.sync_all().map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (DecisionCode::BrokerDown, e.to_string())
                })?;
                let written = usize::try_from(
                    tmp_file
                        .metadata()
                        .map_err(|e| {
                            let _ = std::fs::remove_file(&tmp_path);
                            (DecisionCode::BrokerDown, e.to_string())
                        })?
                        .len(),
                )
                .unwrap_or(usize::MAX);
                drop(tmp_file);

                std::fs::rename(&tmp_path, &out_path_owned).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (DecisionCode::BrokerDown, e.to_string())
                })?;
                Ok(written)
            })();
            plaintext.zeroize();
            result
        })
        .await
        .map_err(|e| {
            (
                DecisionCode::BrokerDown,
                format!("handover export task failed: {e}"),
            )
        })??;

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: DestructiveAction::HandoverExport.cap_id_str().to_owned(),
            dest_host: Some(recipient_age_pubkey.to_owned()),
            method: Some("handover_export".to_owned()),
            path_template: Some(canonical_output.display().to_string()),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: Some(approving_key_id),
        });
        Ok((item_count, bytes_written))
    }

    pub fn trigger_shutdown(&self) {
        self.shutdown_notify.notify_waiters();
    }
}

struct AppliedDynamicPolicy {
    browser: ApprovalTier,
    generation: [u8; 32],
    providers: [u8; 32],
    references: HashMap<CapId, access::ReferencePolicy>,
    runs: HashMap<String, HashSet<CapId>>,
}

fn generation_policy(cfg: &DaemonConfig) -> impl serde::Serialize + PartialEq + '_ {
    (
        cfg.daemon.generate_login_approval_tier,
        cfg.daemon.generate_alias_approval_tier,
        cfg.daemon.allow_loopback_http,
        &cfg.alias_providers,
        &cfg.bitwarden,
        cfg.effective_vault_backend(),
    )
}

impl AppliedDynamicPolicy {
    fn new(cfg: &DaemonConfig) -> Result<Self, DaemonError> {
        let bytes = serde_json::to_vec(&generation_policy(cfg))
            .map_err(|_| DaemonError::Config("invalid generation policy".to_owned()))?;
        let providers =
            serde_json::to_vec(&(&cfg.vaults, cfg.effective_vault_backend(), &cfg.bitwarden))
                .map_err(|_| DaemonError::Config("invalid vault provider policy".to_owned()))?;
        Ok(Self {
            browser: cfg.daemon.default_browser_fill_tier,
            generation: Sha256::digest(bytes).into(),
            providers: Sha256::digest(providers).into(),
            references: HashMap::new(),
            runs: HashMap::new(),
        })
    }
}

const GENERATION_FIELD: &str = "latch.generation_id";
const LOGIN_TTL: Duration = Duration::from_secs(600);
const ALIAS_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
struct GenerationState {
    pending: HashMap<String, Arc<PendingLogin>>,
    by_target: HashMap<LoginKey, String>,
    sessions: HashMap<(u32, String), SessionCounts>,
    hourly: HashMap<(u32, Quota), Vec<Instant>>,
    next_alias: HashMap<String, Instant>,
}

#[derive(Clone, Copy, Default)]
struct SessionCounts {
    login: usize,
    local: usize,
    external: usize,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Quota {
    Login,
    Secret,
    Local,
    External(String),
}

impl GenerationState {
    fn expire(&mut self) -> Option<Instant> {
        let now = Instant::now();
        self.pending.retain(|_, login| login.expires > now);
        self.by_target.retain(|_, id| self.pending.contains_key(id));
        self.pending.values().map(|login| login.expires).min()
    }

    fn revoke_thread(&mut self, thread: &str) {
        self.sessions.retain(|(_, session), _| session != thread);
        self.pending.retain(|_, login| login.key.session != thread);
        self.expire();
    }

    fn lookup(
        &mut self,
        key: &LoginKey,
        resume: Option<&str>,
    ) -> CaptureResult<Option<Arc<PendingLogin>>> {
        self.expire();
        let id = resume.or_else(|| self.by_target.get(key).map(String::as_str));
        id.map(|id| {
            self.pending
                .get(id)
                .filter(|login| login.key == *key)
                .cloned()
                .ok_or_else(|| capture_denied("generation unavailable for this session and target"))
        })
        .transpose()
    }

    fn remember(&mut self, login: &Arc<PendingLogin>) {
        self.by_target.insert(login.key.clone(), login.id.clone());
        self.pending.insert(login.id.clone(), Arc::clone(login));
    }

    fn check_quota(
        &mut self,
        caller: &GenerationCaller<'_>,
        login: bool,
        provider: Option<&AliasProviderConfig>,
        now: Instant,
    ) -> CaptureResult<()> {
        self.apply_quota(caller, login, provider, now, false)
    }

    fn charge(
        &mut self,
        caller: &GenerationCaller<'_>,
        login: bool,
        provider: Option<&AliasProviderConfig>,
        now: Instant,
    ) -> CaptureResult<()> {
        self.apply_quota(caller, login, provider, now, true)
    }

    fn apply_quota(
        &mut self,
        caller: &GenerationCaller<'_>,
        login: bool,
        provider: Option<&AliasProviderConfig>,
        now: Instant,
        commit: bool,
    ) -> CaptureResult<()> {
        let owner = (caller.uid, caller.session.to_owned());
        let mut counts = self.sessions.get(&owner).copied().unwrap_or_default();
        let mut charges = Vec::new();
        if login {
            charges.push((Quota::Login, 16, Some((&mut counts.login, 8))));
        }
        if let Some(p) = provider {
            if p.kind.external() {
                if self
                    .next_alias
                    .get(&p.id)
                    .is_some_and(|t| *t > now + ALIAS_INTERVAL)
                {
                    return Err(capture_denied("alias provider rate limit reached"));
                }
                charges.push((
                    Quota::External(p.id.clone()),
                    10,
                    Some((&mut counts.external, 5)),
                ));
            } else {
                charges.push((Quota::Local, 64, Some((&mut counts.local, 32))));
            }
        } else if !login {
            charges.push((Quota::Secret, 30, None));
        }
        for (quota, limit, session) in &charges {
            let recent = self.hourly.entry((caller.uid, quota.clone())).or_default();
            recent.retain(|at| now.duration_since(*at) < Duration::from_secs(3600));
            if recent.len() >= *limit
                || session.as_ref().is_some_and(|(count, max)| **count >= *max)
            {
                return Err(capture_denied("generation quota reached"));
            }
        }
        if !commit {
            return Ok(());
        }
        for (quota, _, session) in charges {
            if let Some((count, _)) = session {
                *count += 1;
            }
            if let Quota::External(id) = &quota {
                let next = self.next_alias.entry(id.clone()).or_insert(now);
                *next = (*next).max(now) + ALIAS_INTERVAL;
            }
            self.hourly
                .entry((caller.uid, quota))
                .or_default()
                .push(now);
        }
        if login || provider.is_some() {
            self.sessions.insert(owner, counts);
        }
        Ok(())
    }
}

struct GenerationReservation {
    uid: u32,
    session: Option<String>,
    capture: bool,
}

struct GenerationGuard<'a> {
    state: &'a DaemonState,
    id: String,
}

impl GenerationGuard<'_> {
    fn check(&self) -> CaptureResult<std::sync::MutexGuard<'_, CaptureStore>> {
        let store = self.state.live_captures()?;
        if !store.in_flight.contains_key(&self.id) {
            return Err(capture_denied("generation revoked"));
        }
        Ok(store)
    }
}

impl Drop for GenerationGuard<'_> {
    fn drop(&mut self) {
        self.state
            .captures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .remove(&self.id);
    }
}

pub(crate) struct GenerationCaller<'a> {
    pub uid: u32,
    pub session: &'a str,
    pub lease_token: Option<String>,
    pub wait_timeout_secs: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct LoginOptions {
    pub username: Option<UsernameSpec>,
    pub email: Option<EmailSpec>,
    pub login_with: LoginIdentifierSlot,
    pub password: Option<PasswordSpec>,
    pub capture: bool,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct LoginKey {
    uid: u32,
    session: String,
    normalized_name: String,
    origin: String,
}

struct PendingLogin {
    id: String,
    key: LoginKey,
    name: String,
    options: LoginOptions,
    provider: Option<String>,
    destination: Option<(String, String)>,
    username: Option<String>,
    email: Option<String>,
    password: GeneratedSecret,
    expires: Instant,
}

impl PendingLogin {
    fn primary(&self) -> Option<&str> {
        match self.options.login_with {
            LoginIdentifierSlot::Username => self.username.as_deref().or(self.email.as_deref()),
            LoginIdentifierSlot::Email => self.email.as_deref(),
        }
    }

    fn item(&self) -> CaptureResult<VaultItem> {
        let primary = self
            .primary()
            .ok_or_else(|| capture_denied("login identifier required"))?;
        let mut fields = vec![DecryptedField {
            name: GENERATION_FIELD.to_owned(),
            value: self.id.clone(),
            field_type: 1,
        }];
        for (name, value) in [
            ("email", self.email.as_deref()),
            ("username", self.username.as_deref()),
        ] {
            if let Some(value) = value.filter(|v| *v != primary) {
                fields.push(DecryptedField {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    field_type: 0,
                });
            }
        }
        Ok(VaultItem {
            id: String::new(),
            cipher_type: 1,
            revision_date: Utc::now().to_rfc3339(),
            organization_id: None,
            folder_id: self.destination.as_ref().map(|(_, id)| id.clone()),
            collection_ids: Vec::new(),
            browser_fillable: true,
            name: self.name.clone(),
            notes: None,
            login: Some(DecryptedLogin {
                username: Some(primary.to_owned()),
                password: Some(self.password.value().to_owned()),
                totp: None,
                uris: vec![DecryptedUri::domain_default(&self.key.origin)],
                passkeys: Vec::new(),
            }),
            fields,
        })
    }
}

fn generation_error(error: GenerateError) -> (DecisionCode, String) {
    match error {
        GenerateError::RngFailed => capture_error("random generation failed"),
        GenerateError::InvalidOptions(_)
        | GenerateError::BelowEntropyFloor { .. }
        | GenerateError::UnreachableConstraints(_)
        | GenerateError::InvalidEmail(_) => capture_denied(&error.to_string()),
    }
}

fn random_password(spec: &RandomPasswordSpec) -> Result<GeneratedSecret, GenerateError> {
    let defaults = gen_crypto::default_random_options();
    let lowercase = spec.lowercase.unwrap_or(defaults.lowercase);
    let uppercase = spec.uppercase.unwrap_or(defaults.uppercase);
    let digits = spec.digits.unwrap_or(defaults.digits);
    let symbols = spec.symbols.unwrap_or(defaults.symbols);
    gen_crypto::generate_random_password(&gen_crypto::RandomPasswordOptions {
        length: spec.length.map_or(defaults.length, usize::from),
        lowercase,
        uppercase,
        digits,
        symbols,
        symbol_set: spec.symbol_set.clone(),
        avoid_ambiguous: spec.avoid_ambiguous.unwrap_or(defaults.avoid_ambiguous),
        exclude: spec.exclude.clone().unwrap_or_default(),
        min_lowercase: spec.min_lowercase.unwrap_or(u8::from(lowercase)),
        min_uppercase: spec.min_uppercase.unwrap_or(u8::from(uppercase)),
        min_digits: spec.min_digits.unwrap_or(u8::from(digits)),
        min_symbols: spec.min_symbols.unwrap_or(u8::from(symbols)),
    })
}

fn passphrase(spec: &PassphraseSpec) -> Result<GeneratedSecret, GenerateError> {
    let defaults = gen_crypto::default_passphrase_options();
    gen_crypto::generate_passphrase(&gen_crypto::PassphraseOptions {
        words: spec.words.map_or(defaults.words, usize::from),
        separator: spec.separator.clone().unwrap_or(defaults.separator),
        capitalize: match spec.capitalize.unwrap_or_default() {
            PassphraseCapitalize::None => gen_crypto::CapitalizeMode::None,
            PassphraseCapitalize::Title => gen_crypto::CapitalizeMode::Title,
            PassphraseCapitalize::Random => gen_crypto::CapitalizeMode::Random,
        },
        include_number: spec.include_number.unwrap_or(defaults.include_number),
    })
}

fn password_preset(preset: PasswordPreset) -> Result<GeneratedSecret, GenerateError> {
    gen_crypto::generate_random_password(&match preset {
        PasswordPreset::Default => gen_crypto::default_random_options(),
        PasswordPreset::Strong => gen_crypto::strong_random_options(),
        PasswordPreset::Alnum => gen_crypto::alnum_options(),
        PasswordPreset::Legacy16 => gen_crypto::legacy16_options(),
        PasswordPreset::Passphrase => {
            return gen_crypto::generate_passphrase(&gen_crypto::default_passphrase_options());
        }
    })
}

fn generate_password(spec: Option<&PasswordSpec>) -> CaptureResult<GeneratedSecret> {
    match spec {
        Some(PasswordSpec::Random(s)) => random_password(s),
        Some(PasswordSpec::Passphrase(s)) => passphrase(s),
        Some(PasswordSpec::Preset { preset }) => password_preset(*preset),
        None => password_preset(PasswordPreset::Default),
    }
    .map_err(generation_error)
}

fn generate_secret(spec: Option<&SecretSpec>) -> CaptureResult<GeneratedSecret> {
    match spec {
        Some(SecretSpec::Random(s)) => random_password(s),
        Some(SecretSpec::Passphrase(s)) => passphrase(s),
        Some(SecretSpec::Bytes { bytes, encoding }) => {
            gen_crypto::generate_bytes_secret(&gen_crypto::BytesSecretOptions {
                bytes: bytes.map_or(gen_crypto::DEFAULT_SECRET_BYTES, usize::from),
                encoding: match encoding {
                    ByteEncoding::Hex => gen_crypto::SecretByteEncoding::Hex,
                    ByteEncoding::Base64url => gen_crypto::SecretByteEncoding::Base64Url,
                },
            })
        }
        Some(SecretSpec::Preset { preset }) => match preset {
            SecretPreset::Default => password_preset(PasswordPreset::Default),
            SecretPreset::Strong => password_preset(PasswordPreset::Strong),
            SecretPreset::Alnum => password_preset(PasswordPreset::Alnum),
            SecretPreset::Legacy16 => password_preset(PasswordPreset::Legacy16),
            SecretPreset::Passphrase => password_preset(PasswordPreset::Passphrase),
            SecretPreset::Token => {
                gen_crypto::generate_bytes_secret(&gen_crypto::default_token_options())
            }
        },
        None => password_preset(PasswordPreset::Default),
    }
    .map_err(generation_error)
}

fn generate_username(options: &LoginOptions) -> CaptureResult<Option<String>> {
    let defaults = gen_crypto::WordUsernameOptions::default();
    let value = match &options.username {
        None if options.email.is_some() => return Ok(None),
        None => gen_crypto::generate_word_username(&defaults),
        Some(UsernameSpec::Literal { value }) => {
            if value.trim().is_empty()
                || value.len() > 256
                || value.chars().any(is_forbidden_display_char)
            {
                return Err(capture_denied("invalid username"));
            }
            Ok(value.clone())
        }
        Some(UsernameSpec::Handle { length }) => gen_crypto::generate_handle(
            length.map_or(gen_crypto::HandleOptions::default().length, usize::from),
        ),
        Some(UsernameSpec::Words {
            words,
            digits,
            separator,
            max_len,
        }) => gen_crypto::generate_word_username(&gen_crypto::WordUsernameOptions {
            words: words.map_or(defaults.words, usize::from),
            digits: digits.map_or(defaults.digits, usize::from),
            separator: separator.clone().unwrap_or(defaults.separator),
            max_len: max_len.map_or(defaults.max_len, usize::from),
        }),
    };
    value.map(Some).map_err(generation_error)
}

fn generation_id(prefix: &str) -> CaptureResult<String> {
    random_bytes::<16>()
        .map(|n| format!("{prefix}{}", hex::encode(n)))
        .map_err(|_| capture_error("cannot generate identifier"))
}

fn canonical_origin(cfg: &DaemonConfig, origin: Option<&str>) -> CaptureResult<String> {
    let Some(origin) = origin else {
        return Ok(String::new());
    };
    let matcher = origin_matcher(cfg);
    if origin.chars().any(char::is_control) || origin.contains('\\') {
        return Err(capture_denied("invalid origin"));
    }
    matcher
        .verify_exact_origin(origin, origin)
        .and_then(|()| matcher.parse_origin(origin))
        .map(|p| p.canonical())
        .map_err(|_| (DecisionCode::OriginMismatch, "invalid origin".to_owned()))
}

fn generation_name(name: &str) -> CaptureResult<&str> {
    if name.trim().is_empty()
        || name.chars().any(is_forbidden_display_char)
        || name.trim().chars().count() > 256
        || is_internal_latch_field(name)
    {
        return Err(capture_denied("invalid or reserved name"));
    }
    Ok(name.trim())
}

fn alias_provider<'a>(
    cfg: &'a DaemonConfig,
    id: Option<&str>,
) -> CaptureResult<&'a AliasProviderConfig> {
    cfg.alias_providers
        .iter()
        .find(|p| id.map_or(p.default, |id| id == p.id))
        .ok_or_else(|| capture_denied("unknown provider or no default alias provider"))
}

fn login_destination(cfg: &DaemonConfig) -> CaptureResult<Option<(String, String)>> {
    if cfg.effective_vault_backend() == VaultBackend::Local {
        return Ok(None);
    }
    let bw = cfg
        .bitwarden
        .as_ref()
        .ok_or_else(|| capture_denied("Bitwarden is not configured"))?;
    let folder = bw
        .login_folder_id
        .as_deref()
        .or_else(|| capture_folder(bw).ok())
        .filter(|id| bw.login_in_scope(id))
        .ok_or_else(|| capture_denied("set bitwarden.login_folder_id to a folder in sync scope"))?;
    Ok(Some((
        normalize_bitwarden_base_url(&bw.base_url),
        folder.to_owned(),
    )))
}

#[derive(Default)]
struct LoginScan {
    shadow: bool,
    existing: Option<VaultItem>,
    exact_usernames: HashSet<String>,
}

impl LoginScan {
    fn check_identifier(&self, login: &PendingLogin) -> CaptureResult<()> {
        if login
            .primary()
            .is_some_and(|p| self.exact_usernames.contains(p))
        {
            return Err(capture_denied(
                "login already exists for this origin and username",
            ));
        }
        Ok(())
    }

    fn inspect(
        &mut self,
        store: &VaultStore,
        cfg: &DaemonConfig,
        login: &PendingLogin,
    ) -> CaptureResult<()> {
        let matcher = origin_matcher(cfg);
        for meta in store
            .list_neutral_metadata(Some(LEGACY_STORE_VAULT))
            .map_err(|_| capture_error("cannot list vault items"))?
        {
            let item = load_default_item(store, &meta.item_id)
                .ok()
                .flatten()
                .ok_or_else(|| capture_error("cannot verify vault item"))?;
            if item
                .fields
                .iter()
                .any(|f| f.name == GENERATION_FIELD && f.value == login.id)
            {
                let mut expected = login.item()?;
                expected.id.clone_from(&item.id);
                expected.revision_date.clone_from(&item.revision_date);
                if self
                    .existing
                    .as_ref()
                    .is_some_and(|saved| saved.id != item.id)
                    || !verify_created_item(&expected, item)
                {
                    return Err(capture_denied(
                        "generation record does not match pending login",
                    ));
                }
                self.existing = Some(expected);
                continue;
            }
            if item.name.trim().to_lowercase() == login.key.normalized_name {
                return Err(capture_denied("vault item name already exists"));
            }
            if let Some(saved) = &item.login
                && let Some(username) = &saved.username
                && saved.uris.iter().any(|entry| {
                    matcher
                        .match_credential_uri(&entry.uri, &login.key.origin)
                        .is_ok_and(|found| found.match_kind == OriginMatchKind::Exact)
                })
            {
                self.exact_usernames.insert(username.clone());
            }
            self.shadow |= item.browser_fillable
                && item.cipher_type == 1
                && item_matching_origin(&item, &login.key.origin, &matcher).is_some();
        }
        self.check_identifier(login)
    }
}

#[derive(Default)]
struct GenerationAudit {
    origin: String,
    provider: Option<String>,
    lease: Option<LeaseSummary>,
}

impl DaemonState {
    fn generation_state(&self) -> CaptureResult<std::sync::MutexGuard<'_, GenerationState>> {
        self.gen_state
            .lock()
            .map_err(|_| capture_error("generation lock poisoned"))
    }

    fn generation_config(
        &self,
        caller: &GenerationCaller<'_>,
        audit: &mut GenerationAudit,
        origin: Option<&str>,
    ) -> CaptureResult<DaemonConfig> {
        if caller.session.trim().is_empty() {
            return Err(capture_denied("session required"));
        }
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        audit.origin = canonical_origin(&cfg, origin)?;
        Ok(cfg.clone())
    }

    fn check_generation_config(&self, initial: &DaemonConfig) -> CaptureResult<()> {
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        if generation_policy(&cfg) != generation_policy(initial) {
            return Err(capture_denied("generation policy changed, retry"));
        }
        Ok(())
    }

    fn audit_generation(
        &self,
        caller: &GenerationCaller<'_>,
        op: &str,
        audit: GenerationAudit,
        result: &CaptureResult<AgentResponsePayload>,
    ) {
        let decision = match result {
            Ok(AgentResponsePayload::ApprovalPending { .. }) => DecisionCode::NeedsApproval,
            Ok(_) => DecisionCode::Ok,
            Err((code, _)) => *code,
        };
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: caller.session.to_owned(),
            caller_uid: caller.uid,
            session_id: caller.session.to_owned(),
            cap_id: format!("{GENERATE_PREFIX}{op}"),
            dest_host: (!audit.origin.is_empty()).then_some(audit.origin),
            method: Some(format!("generate_{op}")),
            path_template: audit.provider,
            header_slot: None,
            decision,
            lease_id: audit.lease.as_ref().map(|l| l.lease_id.clone()),
            approving_key_id: audit.lease.and_then(|l| l.approved_by_key_id),
        });
    }

    fn reserve_generation(
        &self,
        caller: &GenerationCaller<'_>,
        capture: bool,
    ) -> CaptureResult<GenerationGuard<'_>> {
        let mut store = self.live_captures()?;
        if capture && store.available_slots(caller.uid, caller.session) == 0 {
            return Err(capture_denied("capture quota reached"));
        }
        let id = generation_id("reservation_")?;
        store.in_flight.insert(
            id.clone(),
            GenerationReservation {
                uid: caller.uid,
                session: Some(caller.session.to_owned()),
                capture,
            },
        );
        Ok(GenerationGuard { state: self, id })
    }

    fn reserve_admin_generation(&self, uid: u32) -> CaptureResult<GenerationGuard<'_>> {
        let mut store = self.live_captures()?;
        let id = generation_id("reservation_")?;
        store.in_flight.insert(
            id.clone(),
            GenerationReservation {
                uid,
                session: None,
                capture: false,
            },
        );
        Ok(GenerationGuard { state: self, id })
    }

    fn authorize_generation(
        self: &Arc<Self>,
        caller: &GenerationCaller<'_>,
        audit: &mut GenerationAudit,
        tier: ApprovalTier,
        name: &str,
        login: Option<&LoginOptions>,
        cfg: &DaemonConfig,
    ) -> CaptureResult<Option<AgentResponsePayload>> {
        self.check_generation_config(cfg)?;
        match tier {
            ApprovalTier::Deny => return Err(capture_denied("generation denied by policy")),
            ApprovalTier::Auto if caller.lease_token.is_none() => return Ok(None),
            ApprovalTier::Auto | ApprovalTier::SignedApproval => {}
        }
        let op = if login.is_some() { "login" } else { "alias" };
        let cap_id = CapId::new(format!("{GENERATE_PREFIX}{op}"))
            .map_err(|_| capture_error("invalid generation capability"))?;
        let provider = audit.provider.as_deref().unwrap_or("none");
        let encoded = serde_json::to_vec(&(
            caller.uid,
            &audit.origin,
            name,
            &audit.provider,
            login,
            generation_policy(cfg),
        ))
        .map_err(|_| capture_error("invalid generation target"))?;
        let target = hex::encode(Sha256::digest(encoded));
        let binding = GenerateBinding {
            operation: op.to_owned(),
            target: target.clone(),
        };
        let result = {
            let mut table = self
                .cap_table
                .lock()
                .map_err(|_| capture_error("policy lock poisoned"))?;
            table
                .register_dynamic_rule(CatalogRule {
                    auth_scheme: None,
                    id: cap_id.clone(),
                    verb: CapVerb::Generate,
                    description: format!("Generate {op}"),
                    target: None,
                    methods: Vec::new(),
                    approval_tier: ApprovalTier::SignedApproval,
                    state: PendingState::Active,
                    default_ttl_secs: 300,
                    default_max_uses: Some(1),
                })
                .map_err(|_| capture_denied("generation capability unavailable"))?;
            table.authorize_generate(
                caller.session,
                &cap_id,
                &binding,
                caller.lease_token.as_deref(),
            )
        };
        match result {
            Ok(lease) if lease.caller_uid == caller.uid => {
                audit.lease = Some(lease.summary);
                Ok(None)
            }
            Ok(_) => Err(capture_denied("generation lease owner mismatch")),
            Err(
                PolicyError::NeedsApproval(_)
                | PolicyError::LeaseExpired(_)
                | PolicyError::UsesExhausted(_)
                | PolicyError::LeaseRevoked(_),
            ) if caller.lease_token.is_none() => {
                let capture = login.is_some_and(|options| options.capture);
                let display = format!(
                    "Generate {op} {:?} origin={} provider={provider} capture={capture} request={target}",
                    name, audit.origin
                );
                match self
                    .request_capability_with_target_display(
                        caller.uid,
                        caller.session,
                        cap_id,
                        CapVerb::Generate,
                        None,
                        None,
                        None,
                        None,
                        Some(Binding::Generate(binding)),
                        Some(display),
                    )
                    .map_err(|e| {
                        (
                            e.decision_code(),
                            "generation approval unavailable".to_owned(),
                        )
                    })? {
                    RequestOutcome::Pending {
                        request_id,
                        expires_at,
                    } => Ok(Some(AgentResponsePayload::ApprovalPending {
                        request_id,
                        expires_at,
                    })),
                    RequestOutcome::Cooldown { .. } => {
                        Err(capture_denied("recent denial cooldown active"))
                    }
                    RequestOutcome::Granted { .. } => {
                        Err(capture_denied("generation approval policy changed"))
                    }
                }
            }
            Err(e) => Err((
                e.decision_code(),
                "lease does not authorize this generation".to_owned(),
            )),
        }
    }

    async fn wait_generation(
        &self,
        caller: &mut GenerationCaller<'_>,
        result: &CaptureResult<AgentResponsePayload>,
    ) -> CaptureResult<bool> {
        let (Ok(AgentResponsePayload::ApprovalPending { request_id, .. }), Some(timeout)) =
            (result, caller.wait_timeout_secs.take())
        else {
            return Ok(false);
        };
        match self
            .wait_for_approval(
                ApprovalPlane::Agent,
                caller.uid,
                listener_scope_of(caller.session),
                request_id,
                timeout,
            )
            .await
        {
            PendingResolution::Approved {
                lease_token: Some(token),
                ..
            } => {
                caller.lease_token = Some(token);
                Ok(true)
            }
            PendingResolution::Pending => Ok(false),
            PendingResolution::Approved {
                lease_token: None, ..
            }
            | PendingResolution::AdminApproved { .. }
            | PendingResolution::Denied(_)
            | PendingResolution::Expired => {
                Err(capture_denied("generation approval denied or expired"))
            }
        }
    }

    fn alias_token(
        &self,
        cfg: &DaemonConfig,
        provider: &AliasProviderConfig,
    ) -> CaptureResult<Option<Zeroizing<String>>> {
        if !provider.kind.external() {
            return Ok(None);
        }
        let vault = self
            .vault_store
            .lock()
            .map_err(|_| capture_error("vault lock poisoned"))?;
        let vault = vault.as_ref().and_then(|store| store.lock().ok());
        let store = vault
            .as_deref()
            .ok_or_else(|| capture_error("vault is locked"))?;
        provider
            .vault_item_id
            .as_deref()
            .and_then(|id| {
                static_item(store, binding_vault(cfg, provider.vault_id.as_deref()), id)
                    .ok()
                    .flatten()
            })
            .and_then(|(_, item)| extract_secret_value(&item, provider.vault_field.as_deref()))
            .map(Zeroizing::new)
            .filter(|s| !s.trim().is_empty() && !s.chars().any(char::is_control))
            .map(Some)
            .ok_or_else(|| capture_denied("missing_vault_secret"))
    }

    pub(crate) fn handle_list_generate_providers(&self) -> CaptureResult<AgentResponsePayload> {
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?;
        let mut providers = Vec::new();
        for p in &cfg.alias_providers {
            let resolved = p
                .resolve(cfg.daemon.allow_loopback_http)
                .map_err(capture_denied)?;
            let status_detail = if self.is_locked() {
                Some("vault_locked".to_owned())
            } else {
                self.alias_token(&cfg, p).err().map(|(_, msg)| msg)
            };
            providers.push(AliasProviderSummary {
                id: p.id.clone(),
                kind: p.kind.label().to_owned(),
                external: p.kind.external(),
                default: p.default,
                approval_tier: p
                    .approval_tier
                    .unwrap_or(cfg.daemon.generate_alias_approval_tier),
                allowed_domains: resolved.domains,
                ready: status_detail.is_none(),
                status_detail,
            });
        }
        Ok(AgentResponsePayload::GenerateProviders {
            providers,
            min_password_bits: gen_crypto::MIN_PASSWORD_ENTROPY_BITS as u32,
            min_password_length: gen_crypto::MIN_PASSWORD_LENGTH as u16,
            min_passphrase_words: gen_crypto::MIN_PASSPHRASE_WORDS as u8,
            min_secret_bytes: gen_crypto::MIN_SECRET_BYTES as u16,
            presets: [
                "default",
                "strong",
                "alnum",
                "legacy16",
                "passphrase",
                "token",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        })
    }

    pub(crate) fn handle_generate_secret(
        &self,
        caller: GenerationCaller<'_>,
        label: Option<&str>,
        origin: Option<&str>,
        spec: Option<&SecretSpec>,
    ) -> CaptureResult<AgentResponsePayload> {
        let mut audit = GenerationAudit::default();
        let result = (|| {
            self.generation_config(&caller, &mut audit, origin)?;
            if caller.lease_token.is_some() {
                return Err(capture_denied("secret generation does not take a lease"));
            }
            let label = label.map(generation_name).transpose()?;
            let mut store = self.live_captures()?;
            if store.available_slots(caller.uid, caller.session) == 0 {
                return Err(capture_denied("capture quota reached"));
            }
            let secret = generate_secret(spec)?;
            let mode = secret.mode.clone();
            let entropy_bits = secret.entropy_bits;
            self.generation_state()?
                .charge(&caller, false, None, Instant::now())?;
            let capture = store.insert(
                caller.uid,
                caller.session,
                &audit.origin,
                label,
                secret.into_zeroizing(),
            )?;
            self.capture_added.notify_one();
            Ok(AgentResponsePayload::SecretGenerated {
                capture,
                mode,
                entropy_bits,
            })
        })();
        self.audit_generation(&caller, "secret", audit, &result);
        result
    }

    async fn mint_alias(
        &self,
        caller: &GenerationCaller<'_>,
        audit: &GenerationAudit,
        name: &str,
        cfg: &DaemonConfig,
        login: bool,
        guard: &GenerationGuard<'_>,
    ) -> CaptureResult<String> {
        let provider = alias_provider(cfg, audit.provider.as_deref())?;
        let resolved = provider
            .resolve(cfg.daemon.allow_loopback_http)
            .map_err(capture_denied)?;
        let token = {
            let _reservation = guard.check()?;
            self.check_generation_config(cfg)?;
            let token = self.alias_token(cfg, provider)?;
            self.generation_state()?
                .charge(caller, login, Some(provider), Instant::now())?;
            token
        };
        resolved
            .mint(&audit.origin, name, token.as_ref().map(|s| s.as_str()))
            .await
            .map_err(|category| {
                capture_error(&format!("alias provider {}: {category}", provider.id))
            })
    }

    pub(crate) async fn handle_generate_alias(
        self: &Arc<Self>,
        mut caller: GenerationCaller<'_>,
        provider: Option<&str>,
        origin: Option<&str>,
        name: Option<&str>,
    ) -> CaptureResult<AgentResponsePayload> {
        let mut audit = GenerationAudit::default();
        let result = async {
            let cfg = self.generation_config(&caller, &mut audit, origin)?;
            let p = alias_provider(&cfg, provider)?;
            audit.provider = Some(p.id.clone());
            let name = name.map(generation_name).transpose()?.unwrap_or_default();
            let guard = self.reserve_generation(&caller, false)?;
            let tier = p
                .approval_tier
                .unwrap_or(cfg.daemon.generate_alias_approval_tier);
            loop {
                let prompt = {
                    let _active = guard.check()?;
                    drop(self.alias_token(&cfg, p)?);
                    self.generation_state()?.check_quota(
                        &caller,
                        false,
                        Some(p),
                        Instant::now(),
                    )?;
                    self.authorize_generation(&caller, &mut audit, tier, name, None, &cfg)?
                };
                if let Some(prompt) = prompt {
                    let result = Ok(prompt);
                    if self.wait_generation(&mut caller, &result).await? {
                        continue;
                    }
                    return result;
                }
                let address = self
                    .mint_alias(&caller, &audit, name, &cfg, false, &guard)
                    .await?;
                let _reservation = guard.check()?;
                self.check_generation_config(&cfg)?;
                return Ok(AgentResponsePayload::AliasGenerated {
                    address,
                    provider: p.id.clone(),
                    external: p.kind.external(),
                });
            }
        }
        .await;
        self.audit_generation(&caller, "alias", audit, &result);
        result
    }

    pub(crate) async fn handle_generate_login(
        self: &Arc<Self>,
        mut caller: GenerationCaller<'_>,
        origin: &str,
        name: &str,
        options: LoginOptions,
        resume: Option<&str>,
    ) -> CaptureResult<AgentResponsePayload> {
        let mut audit = GenerationAudit::default();
        let result = async {
            let cfg = self.generation_config(&caller, &mut audit, Some(origin))?;
            let name = generation_name(name)?;
            loop {
                let result = self
                    .generate_login_once(&caller, &mut audit, &cfg, name, &options, resume)
                    .await;
                if !self.wait_generation(&mut caller, &result).await? {
                    return result;
                }
            }
        }
        .await;
        self.audit_generation(&caller, "login", audit, &result);
        result
    }

    fn scan_login(&self, cfg: &DaemonConfig, login: &PendingLogin) -> CaptureResult<LoginScan> {
        let mut scan = LoginScan::default();
        {
            let vault = self
                .vault_store
                .lock()
                .map_err(|_| capture_error("vault lock poisoned"))?;
            let vault = vault.as_ref().and_then(|store| store.lock().ok());
            scan.inspect(
                vault
                    .as_deref()
                    .ok_or_else(|| capture_error("vault is locked"))?,
                cfg,
                login,
            )?;
        }
        Ok(scan)
    }

    async fn generate_login_once(
        self: &Arc<Self>,
        caller: &GenerationCaller<'_>,
        audit: &mut GenerationAudit,
        cfg: &DaemonConfig,
        name: &str,
        options: &LoginOptions,
        resume: Option<&str>,
    ) -> CaptureResult<AgentResponsePayload> {
        let guard = self.reserve_generation(caller, options.capture)?;
        let _write = self.vault_writes.lock().await;
        drop(guard.check()?);
        let key = LoginKey {
            uid: caller.uid,
            session: caller.session.to_owned(),
            normalized_name: name.to_lowercase(),
            origin: audit.origin.clone(),
        };
        let previous = self.generation_state()?.lookup(&key, resume)?;
        let resumed = previous.is_some();
        let destination = login_destination(cfg)?;
        let mut login = if let Some(saved) = previous {
            let minimal = options.username.is_none()
                && options.email.is_none()
                && options.password.is_none()
                && options.capture == saved.options.capture
                && options.login_with == LoginIdentifierSlot::Username;
            if saved.destination != destination || (&saved.options != options && !minimal) {
                return Err(capture_denied(
                    "pending login uses different options or destination",
                ));
            }
            saved
        } else {
            if options.login_with == LoginIdentifierSlot::Email && options.email.is_none() {
                return Err(capture_denied("login_with email requires an email"));
            }
            let (email, provider) = match &options.email {
                Some(EmailSpec::Literal { value }) => (
                    Some(gen_crypto::validate_ascii_email(value, None).map_err(generation_error)?),
                    None,
                ),
                Some(EmailSpec::Provider { provider }) => (
                    None,
                    Some(alias_provider(cfg, provider.as_deref())?.id.clone()),
                ),
                None => (None, None),
            };
            Arc::new(PendingLogin {
                id: generation_id("gen_")?,
                key,
                name: name.to_owned(),
                options: options.clone(),
                provider,
                destination,
                username: generate_username(options)?,
                email,
                password: generate_password(options.password.as_ref())?,
                expires: Instant::now() + LOGIN_TTL,
            })
        };
        audit.provider.clone_from(&login.provider);
        let mut tier = cfg.daemon.generate_login_approval_tier;
        if let Some(id) = &login.provider {
            let p = alias_provider(cfg, Some(id))?;
            let alias_tier = p
                .approval_tier
                .unwrap_or(cfg.daemon.generate_alias_approval_tier);
            if tier_rank(alias_tier) > tier_rank(tier) {
                tier = alias_tier;
            }
        }
        if tier == ApprovalTier::Deny {
            return Err(capture_denied("generation denied by policy"));
        }
        self.check_generation_config(cfg)?;
        let mut scan = self.scan_login(cfg, &login)?;
        let mut folder = if let Some((_, folder_id)) = &login.destination {
            let bw = cfg
                .bitwarden
                .as_ref()
                .ok_or_else(|| capture_denied("missing Bitwarden configuration"))?;
            let remote = self.fetch_folder(bw, folder_id).await?;
            remote.check_create()?;
            scan.inspect(&remote.store, cfg, &login)?;
            Some(remote)
        } else {
            None
        };
        if scan.shadow && tier == ApprovalTier::Auto {
            tier = ApprovalTier::SignedApproval;
        }
        {
            let _active = guard.check()?;
            if !resumed {
                let provider = login
                    .provider
                    .as_deref()
                    .map(|id| alias_provider(cfg, Some(id)))
                    .transpose()?;
                if let Some(p) = provider {
                    drop(self.alias_token(cfg, p)?);
                }
                self.generation_state()?
                    .check_quota(caller, true, provider, Instant::now())?;
            }
            if let Some(prompt) = self.authorize_generation(
                caller,
                audit,
                tier,
                &login.name,
                Some(&login.options),
                cfg,
            )? {
                return Ok(prompt);
            }
        }
        if !resumed {
            if login.provider.is_some() {
                let alias = self
                    .mint_alias(caller, audit, name, cfg, true, &guard)
                    .await?;
                Arc::get_mut(&mut login)
                    .ok_or_else(|| capture_error("login already pending"))?
                    .email = Some(alias);
            }
            scan.check_identifier(&login)?;
            let _reservation = guard.check()?;
            {
                let mut state = self.generation_state()?;
                if login.provider.is_none() {
                    state.charge(caller, true, None, Instant::now())?;
                }
                state.remember(&login);
            }
            self.capture_added.notify_one();
        }
        let result = self
            .persist_login(&login, scan.existing, folder.as_mut(), &guard, cfg, resumed)
            .await;
        result.map_err(|(code, msg)| (code, format!("{msg}, generation_id={}", login.id)))
    }

    async fn persist_login(
        &self,
        login: &PendingLogin,
        existing: Option<VaultItem>,
        folder: Option<&mut CaptureFolder>,
        guard: &GenerationGuard<'_>,
        cfg: &DaemonConfig,
        resumed: bool,
    ) -> CaptureResult<AgentResponsePayload> {
        drop(guard.check()?);
        self.check_generation_config(cfg)?;
        if login.expires <= Instant::now() {
            return Err(capture_denied("pending login expired"));
        }
        let item = if let Some(existing) = existing {
            existing
        } else {
            let mut item = login.item()?;
            if let Some(remote) = folder {
                remote.create(&mut item).await?;
            } else {
                item.id = generation_id("local-")?;
            }
            item
        };
        let mut captures = guard.check()?;
        self.check_generation_config(cfg)?;
        self.store_created_item(&item, cfg.effective_vault_backend())
            .map_err(|_| capture_error("cannot store generated login"))?;
        let capture = if login.options.capture {
            let summary = captures.insert(
                login.key.uid,
                &login.key.session,
                &login.key.origin,
                Some(&login.name),
                Zeroizing::new(login.password.value().to_owned()),
            )?;
            self.capture_added.notify_one();
            Some(summary)
        } else {
            None
        };
        {
            let mut state = self.generation_state()?;
            state.pending.remove(&login.id);
            state.by_target.remove(&login.key);
        }
        let mut fill_fields = vec!["username".to_owned(), "password".to_owned()];
        fill_fields.extend(
            item.fields
                .iter()
                .filter(|f| f.field_type == 0)
                .map(|f| format!("field:{}", f.name)),
        );
        let browser_fill_enabled = self
            .browser_capability(
                cfg,
                item_fill_binding(cfg, LEGACY_STORE_VAULT, &item.id),
                LEGACY_STORE_VAULT,
                &item,
                BrowserFillKind::Fill,
            )
            .is_ok();
        Ok(AgentResponsePayload::LoginGenerated {
            item: vault_item_summary(&item),
            origin: login.key.origin.clone(),
            username: login
                .username
                .as_ref()
                .or(login.email.as_ref())
                .cloned()
                .unwrap_or_default(),
            email: login.email.clone(),
            fill_fields,
            backend: cfg.effective_vault_backend().as_str().to_owned(),
            browser_fill_enabled,
            password_mode: login.password.mode.clone(),
            password_bits: login.password.entropy_bits,
            generation_id: login.id.clone(),
            capture,
            resumed,
        })
    }
}

pub enum RequestOutcome {
    Granted {
        lease: LeaseSummary,
        lease_token: String,
    },
    Pending {
        request_id: String,
        expires_at: i64,
    },
    Cooldown {
        remaining_secs: u64,
    },
}

impl ProxyAuthorizer for DaemonState {
    fn authorize(&self, ctx: &AuthContext) -> AuthDecision {
        if self.is_locked() {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("vault is locked".to_owned()),
            };
        }
        let Some(raw_token) = ctx.lease_token.as_deref() else {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::NeedsApproval,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some(
                    "missing lease token (`x-latch-lease`, `Proxy-Authorization`, or the capability's credential header on the reverse proxy)".to_owned(),
                ),
            };
        };
        let Some(token) = LeaseToken::from_b64url(raw_token) else {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::LeaseRevoked,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("malformed lease token".to_owned()),
            };
        };
        let Ok(mut table) = self.cap_table.lock() else {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("cap table lock poisoned".to_owned()),
            };
        };
        if let Some(name) = ctx.listener_scope.as_deref()
            && !self
                .listener_scope(name)
                .is_some_and(|scope| scope.allows_cap(&ctx.cap_id))
        {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::Forbidden,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("capability outside this listener's scope".to_owned()),
            };
        }
        let result = if ctx.cap_id.as_str().starts_with("latch.route.") {
            self.authorize_route(&mut table, ctx, raw_token)
        } else {
            table.authorize_use(
                &token,
                &ctx.cap_id,
                ctx.verb,
                Some(&ctx.method),
                Some(&ctx.canonical_url),
                ctx.listener_scope.as_deref(),
            )
        };
        match result {
            Ok(auth) => AuthDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: Some(auth.summary.lease_id),
                caller_uid: Some(auth.caller_uid),
                session_id: Some(auth.session_id),
                message: None,
            },
            Err(err) => AuthDecision {
                allowed: false,
                decision: err.decision_code(),
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some(err.to_string()),
            },
        }
    }

    fn record_event(&self, ctx: &AuthContext, decision: DecisionCode, lease_id: Option<String>) {
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: ctx.session_id.clone(),
            caller_uid: ctx.caller_uid.unwrap_or_else(current_uid),
            session_id: ctx.session_id.clone(),
            cap_id: ctx.cap_id.as_str().to_owned(),
            dest_host: Some(ctx.dest_host.clone()),
            method: Some(ctx.method.clone()),
            path_template: Some(ctx.path.clone()),
            header_slot: ctx.header_slot.clone(),
            decision,
            lease_id,
            approving_key_id: None,
        });
    }
}

impl DaemonState {
    pub(crate) fn authorize_ssh_sign(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        scope: Option<&ListenerScope>,
    ) -> SshSignDecision {
        let deny = |decision| SshSignDecision {
            allowed: false,
            decision,
            lease_id: None,
        };
        if self.is_locked() {
            return deny(DecisionCode::BrokerDown);
        }
        let Ok(mut table) = self.cap_table.lock() else {
            return deny(DecisionCode::BrokerDown);
        };
        let rule = match table.check_rule(cap_id, CapVerb::Ssh) {
            Ok(r) => r.clone(),
            Err(e) => return deny(e.decision_code()),
        };
        if let Some(scope) = scope
            && scope.permits_rule(&rule).is_err()
        {
            return deny(DecisionCode::Forbidden);
        }
        match rule.approval_tier {
            ApprovalTier::Auto => SshSignDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: None,
            },
            ApprovalTier::SignedApproval => {
                match table.authorize_ssh_capability(
                    peer.uid,
                    cap_id,
                    scope.map(|scope| scope.name.as_str()),
                ) {
                    Ok(auth) => SshSignDecision {
                        allowed: true,
                        decision: DecisionCode::Ok,
                        lease_id: Some(auth.summary.lease_id),
                    },
                    Err(e) => deny(e.decision_code()),
                }
            }
            ApprovalTier::Deny => deny(DecisionCode::Denied),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "SSH audit records carry the full signing context"
    )]
    pub(crate) fn record_ssh_audit(
        &self,
        peer: &PeerIdentity,
        thread_id: &str,
        cap_id: &CapId,
        is_sshsig: bool,
        host_key_fp: Option<&str>,
        decision: DecisionCode,
        lease_id: Option<String>,
    ) {
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: thread_id.to_owned(),
            caller_uid: peer.uid,
            session_id: format!("pid-{}", peer.pid.unwrap_or(0)),
            cap_id: cap_id.as_str().to_owned(),
            dest_host: host_key_fp.map(str::to_owned),
            method: Some(if is_sshsig { "sshsig" } else { "ssh_sign" }.to_owned()),
            path_template: None,
            header_slot: None,
            decision,
            lease_id,
            approving_key_id: None,
        });
    }
}

impl SshAgentBackend for DaemonState {
    fn is_peer_allowed(&self, peer: &PeerIdentity) -> bool {
        if self.is_caller_tainted(peer) {
            return false;
        }
        let Ok(cfg) = self.config.read() else {
            return false;
        };
        let my_uid = current_uid();
        if cfg.daemon.ssh_allowed_uids.is_empty() {
            peer.uid == my_uid
        } else {
            peer.uid == my_uid || cfg.daemon.ssh_allowed_uids.contains(&peer.uid)
        }
    }

    fn list_permitted_keys(&self, peer: &PeerIdentity) -> Vec<Arc<ManagedSshKey>> {
        if !self.is_peer_allowed(peer) || self.is_locked() {
            return Vec::new();
        }
        self.ssh_keys.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn authorize_sign(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        _is_sshsig: bool,
        _host_key_fp: Option<&str>,
    ) -> SshSignDecision {
        if !self.is_peer_allowed(peer) {
            return SshSignDecision {
                allowed: false,
                decision: DecisionCode::Forbidden,
                lease_id: None,
            };
        }
        self.authorize_ssh_sign(peer, cap_id, None)
    }

    fn record_sign_audit(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        is_sshsig: bool,
        host_key_fp: Option<&str>,
        decision: DecisionCode,
        lease_id: Option<String>,
    ) {
        self.record_ssh_audit(
            peer,
            "ssh-agent",
            cap_id,
            is_sshsig,
            host_key_fp,
            decision,
            lease_id,
        );
    }
}

pub(super) trait SecretFieldSource {
    fn login_username(&self) -> Option<&str>;
    fn login_password(&self) -> Option<&str>;
    fn login_totp(&self) -> Option<&str>;
    fn item_notes(&self) -> Option<&str>;
    fn custom_field(&self, name: &str) -> Option<&str>;
}

impl SecretFieldSource for VaultItem {
    fn login_username(&self) -> Option<&str> {
        self.login.as_ref().and_then(|l| l.username.as_deref())
    }

    fn login_password(&self) -> Option<&str> {
        self.login.as_ref().and_then(|l| l.password.as_deref())
    }

    fn login_totp(&self) -> Option<&str> {
        self.login.as_ref().and_then(|l| l.totp.as_deref())
    }

    fn item_notes(&self) -> Option<&str> {
        self.notes.as_deref()
    }

    fn custom_field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }
}

impl SecretFieldSource for latch_vault::NeutralItem {
    fn login_username(&self) -> Option<&str> {
        self.login.as_ref().and_then(|l| l.username.as_deref())
    }

    fn login_password(&self) -> Option<&str> {
        self.login
            .as_ref()
            .and_then(|l| l.password.as_ref().map(SecretString::as_str))
    }

    fn login_totp(&self) -> Option<&str> {
        self.login
            .as_ref()
            .and_then(|l| l.totp.as_ref().map(SecretString::as_str))
    }

    fn item_notes(&self) -> Option<&str> {
        self.notes.as_ref().map(SecretString::as_str)
    }

    fn custom_field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelectedSecretField<'a> {
    Username,
    Password,
    Notes,
    Custom(&'a str),
}

pub(super) fn select_secret_field<'a, T: SecretFieldSource>(
    item: &'a T,
    field_name: Option<&'a str>,
) -> Option<(SelectedSecretField<'a>, &'a str)> {
    if let Some(name) = field_name {
        return match name {
            "notes" => item.item_notes().map(|v| (SelectedSecretField::Notes, v)),
            "username" => item
                .login_username()
                .map(|v| (SelectedSecretField::Username, v)),
            "password" => item
                .login_password()
                .map(|v| (SelectedSecretField::Password, v)),
            custom => item
                .custom_field(custom)
                .map(|v| (SelectedSecretField::Custom(custom), v)),
        };
    }
    if let Some(password) = item.login_password() {
        return Some((SelectedSecretField::Password, password));
    }
    item.item_notes().map(|v| (SelectedSecretField::Notes, v))
}

fn extract_secret_value(item: &VaultItem, field_name: Option<&str>) -> Option<String> {
    select_secret_field(item, field_name).map(|(_, value)| value.to_owned())
}

fn basic_credential(primary: &str, password: Option<&str>) -> SecretString {
    let bytes = Zeroizing::new(match password {
        Some(password) => format!("{primary}:{password}"),
        None => primary.to_owned(),
    });
    SecretString::from(STANDARD.encode(bytes.as_bytes()))
}

fn build_injection_for_cap(
    state: &DaemonState,
    store: Option<&latch_vault::SharedVaultStore>,
    cap: &CapabilityConfig,
    item_opt: Option<(&str, &VaultItem)>,
    registry: &mut SecretRegistry,
) -> CredentialInjection {
    let extra_roots_pem = &state.extra_upstream_roots_pem;
    let Some((vault, item)) = item_opt else {
        return CredentialInjection::None;
    };

    let field = |names: &[&str]| {
        names.iter().find_map(|name| {
            extract_secret_value(item, Some(name)).filter(|v| !v.trim().is_empty())
        })
    };
    let token_url = || {
        cap.oauth_token_url
            .clone()
            .or_else(|| field(&["token_url"]))
    };
    let client_id = || {
        cap.oauth_client_id
            .clone()
            .or_else(|| field(&["username", "client_id"]))
    };
    let configure_header = |name: &mut String, prefix: &mut String| {
        name.clone_from(&cap.slot_header);
        if let Some(value) = &cap.header_prefix {
            prefix.clone_from(value);
        }
    };
    match &cap.auth_scheme {
        AuthScheme::None | AuthScheme::Custom(_) => CredentialInjection::None,
        AuthScheme::OAuth2ClientCredentials => {
            let (Some(url), Some(id), Some(secret)) = (
                token_url(),
                client_id(),
                field(&["password", "client_secret"]),
            ) else {
                return CredentialInjection::None;
            };
            let secret = SecretString::from(secret);
            registry.register(format!("{}:client_secret", cap.id), &secret);
            let Ok(mut exchanger) = OAuth2ClientCredentialsExchanger::new(
                url,
                id,
                secret,
                cap.oauth_scope.clone().or_else(|| field(&["scope"])),
                cap.oauth_audience.clone().or_else(|| field(&["audience"])),
                extra_roots_pem,
            ) else {
                return CredentialInjection::None;
            };
            configure_header(&mut exchanger.header_name, &mut exchanger.prefix);
            CredentialInjection::OAuth2ClientCredentials(Arc::new(exchanger))
        }
        AuthScheme::OAuth2AuthorizationCode => {
            let mut secret = |name: &str, fields: &[&str]| {
                let value = SecretString::from(field(fields)?);
                registry.register(format!("oauth2:{vault}:{}:{name}", item.id), &value);
                Some(value)
            };
            let refresh = secret("refresh_token", &["refresh_token"]);
            let access = secret("access_token", &["access_token", "password"]).or_else(|| {
                if refresh.is_none() {
                    secret("access_token", &["notes"])
                } else {
                    None
                }
            });
            let url = token_url();
            if access.is_none() && (refresh.is_none() || url.is_none()) {
                return CredentialInjection::None;
            }
            let Ok(expires_at) = field(&["expires_at"]).map(|s| s.parse::<i64>()).transpose()
            else {
                return CredentialInjection::None;
            };
            let Some(store) = store else {
                return CredentialInjection::None;
            };
            let client_secret = secret("client_secret", &["client_secret"]);
            let grant = oauth::Grant {
                vault: vault.into(),
                item_id: item.id.clone(),
                token_url: url,
                client_id: client_id(),
            };
            let fingerprint = oauth::Fingerprint::new(
                client_secret.as_ref(),
                refresh.as_ref(),
                access.as_ref(),
                expires_at,
            );
            let exchanger = state.oauth_exchanger(store, grant, cap, fingerprint, |key| {
                let mut exchanger = OAuth2AuthorizationCodeExchanger::new(
                    access,
                    expires_at,
                    refresh,
                    key.token_url.clone(),
                    key.client_id.clone(),
                    client_secret,
                    extra_roots_pem,
                )
                .ok()?;
                configure_header(&mut exchanger.header_name, &mut exchanger.prefix);
                Some(exchanger)
            });
            exchanger.map_or(
                CredentialInjection::None,
                CredentialInjection::OAuth2AuthorizationCode,
            )
        }
        AuthScheme::Mtls => {
            let (Some(cert), Some(key)) = (
                field(&["client_cert", "certificate", "cert", "notes"]),
                field(&["client_key", "private_key", "key", "password"]).map(Zeroizing::new),
            ) else {
                return CredentialInjection::None;
            };
            registry.register_str(format!("{}:client_key", cap.id), &key);
            let Ok(tls_config) =
                build_upstream_tls_config_with_client_auth(extra_roots_pem, &cert, &key)
            else {
                return CredentialInjection::None;
            };
            CredentialInjection::Mtls {
                tls_config,
                cert_subject_hint: cap.id.clone(),
            }
        }
        AuthScheme::PlaceholderSwap => {
            let Some(secret_str) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            let placeholder = cap
                .placeholder
                .clone()
                .unwrap_or_else(|| format!("sk-latch-{}", cap.id));
            let slot = match &cap.slot_body_field {
                Some(bf) => latch_policy::InjectionSlot::BodyField(bf.clone()),
                None => latch_policy::InjectionSlot::Header(cap.slot_header.clone()),
            };
            let secret = SecretString::from(secret_str);
            registry.register(cap.id.clone(), &secret);
            CredentialInjection::PlaceholderSwap {
                secret_id: cap.id.clone(),
                placeholder,
                slot,
                secret,
            }
        }
        AuthScheme::Header | AuthScheme::Bearer | AuthScheme::Basic => {
            let secret = if cap.auth_scheme == AuthScheme::Basic {
                if let Some(name) = cap
                    .vault_field
                    .as_deref()
                    .filter(|name| *name != "password")
                {
                    let Some(raw) = extract_secret_value(item, Some(name)).map(Zeroizing::new)
                    else {
                        return CredentialInjection::None;
                    };
                    let Some((_, password)) = raw.split_once(':') else {
                        return CredentialInjection::None;
                    };
                    registry.register_str(format!("{}:raw", cap.id), &raw);
                    registry.register_str(format!("{}:password", cap.id), password);
                    basic_credential(&raw, None)
                } else {
                    let Some(login) = &item.login else {
                        return CredentialInjection::None;
                    };
                    let username = nonempty(&login.username);
                    let password = nonempty(&login.password);
                    if username.is_none() && password.is_none() {
                        return CredentialInjection::None;
                    }
                    let password = password.unwrap_or_default();
                    registry.register_str(format!("{}:password", cap.id), password);
                    basic_credential(username.unwrap_or_default(), Some(password))
                }
            } else {
                let Some(secret_str) = extract_secret_value(item, cap.vault_field.as_deref())
                else {
                    return CredentialInjection::None;
                };
                SecretString::from(secret_str)
            };
            registry.register(cap.id.clone(), &secret);
            CredentialInjection::InjectHeader {
                secret_id: cap.id.clone(),
                header_name: cap.slot_header.clone(),
                prefix: cap.header_prefix.clone().unwrap_or_else(|| {
                    if cap.auth_scheme == AuthScheme::Bearer {
                        "Bearer ".to_owned()
                    } else if cap.auth_scheme == AuthScheme::Basic {
                        "Basic ".to_owned()
                    } else {
                        String::new()
                    }
                }),
                secret,
            }
        }
        AuthScheme::OciRsaSha256 => {
            let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            registry.register_str(format!("{}:oci_pem", cap.id), &pem);
            let key_id = cap
                .oci_key_id
                .clone()
                .or_else(|| extract_secret_value(item, Some("oci_key_id")))
                .unwrap_or_else(|| "ocid1.tenancy/ocid1.user/00:00".to_owned());
            match OciSignerConfig::from_pem(key_id, &pem) {
                Ok(oci) => CredentialInjection::SignOci(oci),
                Err(_) => CredentialInjection::None,
            }
        }
        AuthScheme::AwsSigV4 => {
            let Some(access_key_id) = extract_secret_value(item, Some("username"))
                .or_else(|| extract_secret_value(item, Some("access_key_id")))
            else {
                return CredentialInjection::None;
            };
            let Some(secret_key) = extract_secret_value(item, Some("password"))
                .or_else(|| extract_secret_value(item, Some("secret_access_key")))
            else {
                return CredentialInjection::None;
            };
            let secret = SecretString::from(secret_key);
            registry.register(format!("{}:aws_secret", cap.id), &secret);
            let session_token =
                extract_secret_value(item, Some("session_token")).map(SecretString::from);
            if let Some(st) = &session_token {
                registry.register(format!("{}:aws_session_token", cap.id), st);
            }
            CredentialInjection::SignAws(AwsSignerConfig {
                access_key_id,
                secret_access_key: secret,
                session_token,
                default_region: cap
                    .aws_region
                    .clone()
                    .unwrap_or_else(|| "us-east-1".to_owned()),
                allowed_regions: cap.aws_allowed_regions.clone(),
                default_service: cap.aws_service.clone().unwrap_or_else(|| "s3".to_owned()),
                endpoint_override: cap.aws_endpoint_override.clone(),
            })
        }
        AuthScheme::GitHubApp => {
            let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            registry.register_str(format!("{}:gh_app_pem", cap.id), &pem);
            let app_id = cap
                .github_app_id
                .clone()
                .or_else(|| extract_secret_value(item, Some("app_id")))
                .unwrap_or_else(|| "1".to_owned());
            let installation_id = cap
                .github_installation_id
                .clone()
                .or_else(|| extract_secret_value(item, Some("installation_id")))
                .unwrap_or_else(|| "1".to_owned());
            match GitHubAppMinter::new(
                app_id,
                installation_id,
                &pem,
                cap.github_api_base.clone(),
                extra_roots_pem,
            ) {
                Ok(m) => CredentialInjection::GitHubApp(Arc::new(m)),
                Err(_) => CredentialInjection::None,
            }
        }
        AuthScheme::TailscaleOAuth => {
            let Some(client_id) = extract_secret_value(item, Some("username"))
                .or_else(|| extract_secret_value(item, Some("client_id")))
            else {
                return CredentialInjection::None;
            };
            let Some(client_secret) = extract_secret_value(item, Some("password"))
                .or_else(|| extract_secret_value(item, Some("client_secret")))
            else {
                return CredentialInjection::None;
            };
            let secret = SecretString::from(client_secret);
            registry.register(format!("{}:ts_secret", cap.id), &secret);
            match TailscaleOAuthExchanger::new(
                client_id,
                secret,
                cap.tailscale_api_base.clone(),
                extra_roots_pem,
            ) {
                Ok(t) => CredentialInjection::TailscaleOAuth(Arc::new(t)),
                Err(_) => CredentialInjection::None,
            }
        }
    }
}

fn newest_revision(date: &Option<String>) -> impl Ord + use<> {
    let timestamp = date
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
    let fallback = if timestamp.is_none() {
        date.clone()
    } else {
        None
    };
    std::cmp::Reverse((timestamp, fallback))
}

pub(crate) struct VaultExecRequest<'a> {
    pub vault_id: Option<String>,
    pub item_id: &'a str,
    pub field: Option<&'a str>,
    pub env_var: Option<&'a str>,
    pub stdin: bool,
    pub command: &'a [String],
    pub wait_timeout_secs: Option<u64>,
    pub lease_token: Option<String>,
}

struct VaultExec<'a> {
    uid: u32,
    session: &'a str,
    req: VaultExecRequest<'a>,
    live: LiveInventory,
    cap_id: CapId,
    binding: Option<VaultExecBinding>,
    lease: Option<LeaseSummary>,
}

struct PendingTotp {
    session: String,
    cap_id: CapId,
    lease_id: Option<String>,
}

enum VaultExecPhase {
    Initial,
    Refreshed,
    Approved,
    TotpReady(Arc<PendingTotp>),
}

enum VaultExecStep {
    Refresh,
    Live {
        vault: String,
        field: String,
    },
    Prompt {
        binding: VaultExecBinding,
        target: String,
    },
    WaitForTotp(Duration, Arc<PendingTotp>),
    Complete(RedactedExecEnv),
}

fn vault_exec_policy(
    cfg: &DaemonConfig,
    vault: &str,
    item: &VaultItem,
) -> CaptureResult<(VaultItemKind, ApprovalTier)> {
    if !matches!(
        item_fill_binding(cfg, vault, &item.id),
        ItemFillBinding::Dynamic
    ) {
        return Err(capture_denied(
            "item is bound to a static capability or service provider, use its configured capability ID",
        ));
    }
    let kind = match item.cipher_type {
        1 => VaultItemKind::Login,
        2 => VaultItemKind::SecureNote,
        _ => return Err(capture_denied("unsupported vault item kind")),
    };
    let floor = cfg.daemon.default_vault_exec_tier;
    let item_tier = dynamic_browser_fill_tier(item, floor, BrowserFillKind::Fill);
    let tier = std::cmp::max_by_key(floor, item_tier, |t| tier_rank(*t));
    if tier == ApprovalTier::Deny {
        return Err(capture_denied("vault execution denied by policy"));
    }
    Ok((kind, tier))
}

fn vault_exec_fields(item: &VaultItem) -> Vec<(String, &str)> {
    let mut fields = Vec::new();
    if item.cipher_type == 1
        && let Some(login) = &item.login
    {
        for (name, value) in [
            ("username", &login.username),
            ("password", &login.password),
            ("totp", &login.totp),
        ] {
            if let Some(value) = nonempty(value) {
                fields.push((name.to_owned(), value));
            }
        }
    }
    fields.extend(
        item.fields
            .iter()
            .filter(|f| usable_custom_field(f))
            .map(|f| (format!("field:{}", f.name), f.value.as_str())),
    );
    fields
}

fn select_vault_exec_field<'a>(
    item: &'a VaultItem,
    requested: Option<&str>,
    live_fields: Option<&[String]>,
) -> CaptureResult<(String, Option<&'a str>)> {
    let fields: Vec<_> = if let Some(listed) = live_fields {
        if listed.is_empty() {
            let field = requested.unwrap_or("password");
            latch_vault::FieldSelector::parse(field)
                .map_err(|_| capture_denied("invalid field"))?;
            vec![(field.into(), None)]
        } else {
            listed.iter().map(|name| (name.clone(), None)).collect()
        }
    } else {
        vault_exec_fields(item)
            .into_iter()
            .map(|(name, raw)| (name, Some(raw)))
            .collect()
    };
    let selected = match requested {
        Some(name) => name,
        None if item.cipher_type == 1 => "password",
        None => {
            let mut candidates = fields.iter().filter(|(name, _)| {
                fields.len() == 1 || matches!(name.as_str(), "field:value" | "field:token")
            });
            match (candidates.next(), candidates.next()) {
                (Some((name, _)), None) => name.as_str(),
                _ => {
                    let available = fields
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>();
                    return Err(capture_denied(&format!(
                        "select a secure note field from [{}]",
                        available.join(", ")
                    )));
                }
            }
        }
    };
    if is_internal_latch_field(selected.strip_prefix("field:").unwrap_or(selected)) {
        return Err(capture_denied("reserved vault field"));
    }
    let mut matches = fields.iter().filter(|(name, _)| name == selected);
    match (matches.next(), matches.next()) {
        (Some(field), None) => Ok(field.clone()),
        _ => Err(capture_denied("vault field missing, empty or ambiguous")),
    }
}

struct BrowserCapability {
    id: CapId,
    tier: ApprovalTier,
    dynamic: bool,
}

#[derive(Clone, Copy)]
enum BrowserFillKind {
    Fill,
    Passkey,
}

struct BrowserRequest<'a> {
    caller_uid: u32,
    id: &'a str,
    session_id: &'a str,
    origin: &'a str,
    item_id: &'a str,
    vault_id: Option<&'a str>,
    fields: &'a [String],
    nonce: &'a str,
    purpose: &'a str,
    wait_timeout_secs: Option<u64>,
    frame: &'a str,
    form: &'a str,
}

impl BrowserRequest<'_> {
    fn audit(
        &self,
        cap_id: String,
        decision: DecisionCode,
        lease_id: Option<String>,
    ) -> AuditEvent {
        AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: self.session_id.to_owned(),
            caller_uid: self.caller_uid,
            session_id: self.session_id.to_owned(),
            cap_id,
            dest_host: Some(self.origin.to_owned()),
            method: Some("fill.resolve".to_owned()),
            path_template: None,
            header_slot: None,
            decision,
            lease_id,
            approving_key_id: None,
        }
    }
}

struct SelectedFill {
    response: ResolveFillSuccess,
    totp: Option<TotpConfig>,
    live_fields: Vec<String>,
}

enum BrowserSelection {
    Ready(SelectedFill),
    Empty(SelectedFill),
    MissingTotp,
}

enum BrowserStep {
    Refresh,
    Prompt {
        cap_id: CapId,
        binding: BrowserFillBinding,
        target: String,
    },
    Complete(Box<SelectedFill>, Option<AuditEvent>, String),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum BrowserField<'a> {
    Username,
    Password,
    Totp,
    Passkey,
    Custom(&'a str),
}

impl<'a> BrowserField<'a> {
    fn parse(name: &'a str) -> Self {
        let name = name.trim();
        match name {
            n if n.eq_ignore_ascii_case("username") => Self::Username,
            n if n.eq_ignore_ascii_case("password") => Self::Password,
            n if n.eq_ignore_ascii_case("totp") => Self::Totp,
            n if n.eq_ignore_ascii_case("passkey") => Self::Passkey,
            other => Self::Custom(other.strip_prefix("field:").unwrap_or(other)),
        }
    }
}

pub(crate) fn origin_matcher(cfg: &DaemonConfig) -> OriginMatcher {
    OriginMatcher::new(OriginPolicy {
        allow_loopback_http: cfg.daemon.allow_loopback_http,
    })
}

fn broker_error(id: &str, message: &str) -> FillFailureResponse {
    fill_err(id, FillFailureCode::BrokerError, None, message)
}

fn vault_locked(id: &str) -> FillFailureResponse {
    fill_err(
        id,
        FillFailureCode::Locked,
        None,
        "vault is locked; run `latch vault unlock`",
    )
}

fn has_totp(summary: &OriginItemSummary) -> bool {
    summary.fields.iter().any(|f| f == "totp")
}

fn nonempty(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|v| !v.is_empty())
}

fn usable_custom_field(field: &DecryptedField) -> bool {
    !field.name.is_empty() && !is_internal_latch_field(&field.name) && !field.value.is_empty()
}

fn parsed_totp(item: &VaultItem) -> Option<TotpConfig> {
    TotpConfig::parse(nonempty(&item.login.as_ref()?.totp)?).ok()
}

fn unix_seconds() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or_default()
}

fn totp_wait(config: &TotpConfig, now: u64) -> Option<Duration> {
    if config.period() < 10 {
        return None;
    }
    config
        .wait_secs_if_near_expiry(now, 4)
        .map(|secs| Duration::from_secs(secs.min(4)) + Duration::from_millis(50))
}

fn select_login_fields(
    req: &BrowserRequest<'_>,
    item: &VaultItem,
    origin: &str,
    listed: Option<&[String]>,
) -> BrowserSelection {
    let mut values = ResolvedFillValues {
        username: None,
        password: None,
        totp: None,
        custom: BTreeMap::new(),
    };
    let mut totp = None;
    let mut scrub_values = Vec::new();
    let mut live_fields = Vec::new();
    for name in req.fields {
        let field = BrowserField::parse(name);
        if let Some(listed) = listed {
            let spec = match field {
                BrowserField::Username => "username".into(),
                BrowserField::Password => "password".into(),
                BrowserField::Totp => "totp".into(),
                BrowserField::Passkey => continue,
                BrowserField::Custom(name) => format!("field:{name}"),
            };
            if listed.contains(&spec) {
                if !live_fields.contains(&spec) {
                    live_fields.push(spec);
                }
            } else if field == BrowserField::Totp {
                return BrowserSelection::MissingTotp;
            }
            continue;
        }
        match field {
            BrowserField::Username => {
                values.username = item
                    .login
                    .as_ref()
                    .and_then(|l| nonempty(&l.username))
                    .map(str::to_owned)
            }
            BrowserField::Password => {
                values.password = item
                    .login
                    .as_ref()
                    .and_then(|l| nonempty(&l.password))
                    .map(str::to_owned)
            }
            BrowserField::Totp => {
                let Some(config) = parsed_totp(item) else {
                    return BrowserSelection::MissingTotp;
                };
                totp = Some(config);
            }
            BrowserField::Custom(name) => {
                if let Some(f) = item
                    .fields
                    .iter()
                    .find(|f| f.name == name && usable_custom_field(f))
                {
                    if f.field_type != 0 && !values.custom.contains_key(&f.name) {
                        scrub_values.push(f.value.clone());
                    }
                    values.custom.insert(f.name.clone(), f.value.clone());
                }
            }
            BrowserField::Passkey => {}
        }
    }
    let empty = live_fields.is_empty()
        && totp.is_none()
        && values.username.is_none()
        && values.password.is_none()
        && values.custom.is_empty();
    let response = ResolveFillSuccess {
        v: 1,
        id: req.id.to_owned(),
        ok: true,
        item_id: item.id.clone(),
        origin: origin.to_owned(),
        values,
        scrub_values,
    };
    let selected = SelectedFill {
        response,
        totp,
        live_fields,
    };
    if empty {
        BrowserSelection::Empty(selected)
    } else {
        BrowserSelection::Ready(selected)
    }
}

#[derive(Clone, Copy)]
enum ItemFillBinding<'a> {
    Static(&'a CapabilityConfig),
    ServiceCredential,
    Dynamic,
}

impl<'a> ItemFillBinding<'a> {
    const fn static_cap(self) -> Option<&'a CapabilityConfig> {
        match self {
            Self::Static(c) => Some(c),
            Self::ServiceCredential | Self::Dynamic => None,
        }
    }
}

fn item_fill_binding<'a>(cfg: &'a DaemonConfig, vault: &str, item_id: &str) -> ItemFillBinding<'a> {
    item_browser_binding(cfg, vault, item_id, BrowserFillKind::Fill)
}

fn item_browser_binding<'a>(
    cfg: &'a DaemonConfig,
    vault: &str,
    item_id: &str,
    kind: BrowserFillKind,
) -> ItemFillBinding<'a> {
    if cfg.alias_providers.iter().any(|p| {
        p.vault_item_id.as_deref() == Some(item_id)
            && binding_vault(cfg, p.vault_id.as_deref()) == vault
    }) {
        return ItemFillBinding::ServiceCredential;
    }
    let matches_item = |c: &CapabilityConfig| {
        c.vault_item_id.as_deref() == Some(item_id)
            && binding_vault(cfg, c.vault_id.as_deref()) == vault
    };
    if matches!(kind, BrowserFillKind::Passkey)
        && let Some(cap) = cfg
            .capabilities
            .iter()
            .find(|c| c.verb == CapVerb::BrowserPasskey && matches_item(c))
    {
        return ItemFillBinding::Static(cap);
    }
    let mut service_bound = false;
    for c in &cfg.capabilities {
        if !matches_item(c) {
            continue;
        }
        if c.verb == CapVerb::BrowserFill {
            return ItemFillBinding::Static(c);
        }
        service_bound = true;
    }
    if service_bound {
        ItemFillBinding::ServiceCredential
    } else {
        ItemFillBinding::Dynamic
    }
}

fn static_target_allows_origin(target: Option<&str>, page_origin: &str) -> bool {
    match target {
        Some(configured_target) => is_scope_attenuation(configured_target, page_origin),
        None => true,
    }
}

fn item_matching_origin(
    item: &VaultItem,
    requested_origin: &str,
    matcher: &OriginMatcher,
) -> Option<OriginMatch> {
    let login = item.login.as_ref()?;
    let mut best: Option<OriginMatch> = None;
    for entry in &login.uris {
        if entry.match_type == Some(5) {
            continue;
        }
        let Ok(found) = matcher.match_credential_uri(&entry.uri, requested_origin) else {
            continue;
        };
        if found.match_kind == OriginMatchKind::Exact {
            return Some(found);
        }
        if matches!(entry.match_type, None | Some(0))
            && best
                .as_ref()
                .is_none_or(|current| found.rank() < current.rank())
        {
            best = Some(found);
        }
    }
    best
}

fn is_forbidden_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn sanitize_display_item_name(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&c| !is_forbidden_display_char(c))
        .collect();
    let capped: String = filtered.trim().chars().take(64).collect();
    let trimmed = capped.trim_end();
    if trimmed.is_empty() {
        "unnamed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_browser_fill_target(
    origin_match: &OriginMatch,
    item_name: &str,
    kind: BrowserFillKind,
) -> String {
    let safe_name = sanitize_display_item_name(item_name);
    let operation = match kind {
        BrowserFillKind::Fill => "login fill",
        BrowserFillKind::Passkey => "passkey",
    };
    let via = match &origin_match.match_kind {
        OriginMatchKind::Exact => String::new(),
        OriginMatchKind::BaseDomain {
            registrable_domain, ..
        } => format!(", via {registrable_domain}"),
    };
    format!(
        "{} {operation} (item: {safe_name}{via})",
        origin_match.page_origin
    )
}

fn dynamic_vault_cap_id(prefix: &str, item_id: &str) -> Result<CapId, PolicyError> {
    let mut suffix: String = item_id
        .bytes()
        .take(48)
        .map(|b| match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => char::from(b),
            b'A'..=b'Z' => char::from(b.to_ascii_lowercase()),
            _ => '_',
        })
        .collect();
    if suffix.is_empty() || suffix != item_id {
        if suffix.is_empty() {
            suffix.push_str("item");
        }
        suffix.push('.');
        suffix.push_str(&hex::encode(&Sha256::digest(item_id.as_bytes())[..8]));
    }
    CapId::new(format!("{prefix}{suffix}")).map_err(|_| PolicyError::Rng)
}

fn tier_rank(tier: ApprovalTier) -> u8 {
    match tier {
        ApprovalTier::Auto => 0,
        ApprovalTier::SignedApproval => 1,
        ApprovalTier::Deny => 2,
    }
}

fn dynamic_browser_fill_tier(
    item: &VaultItem,
    default_tier: ApprovalTier,
    kind: BrowserFillKind,
) -> ApprovalTier {
    let fail_closed = if default_tier == ApprovalTier::Deny {
        ApprovalTier::Deny
    } else {
        ApprovalTier::SignedApproval
    };
    item.fields.iter()
        .filter(|f| f.name.trim().eq_ignore_ascii_case("latch.approval_tier"))
        .map(|field| match field.value.trim().to_ascii_lowercase().as_str() {
            "auto" => ApprovalTier::Auto,
            "signed_approval" => ApprovalTier::SignedApproval,
            "deny" => ApprovalTier::Deny,
            _ => {
                tracing::warn!(item_id = %item.id, "unknown latch.approval_tier, applying restrictive policy");
                fail_closed
            }
        })
        .max_by_key(|tier| tier_rank(*tier))
        .unwrap_or(match kind {
            BrowserFillKind::Fill => default_tier,
            BrowserFillKind::Passkey => fail_closed,
        })
}

fn dynamic_rule_tier(item: &VaultItem, default: ApprovalTier) -> ApprovalTier {
    dynamic_browser_fill_tier(item, default, BrowserFillKind::Fill)
}

fn is_internal_latch_field(name: &str) -> bool {
    name.trim()
        .get(.."latch.".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("latch."))
}

fn normalize_bitwarden_base_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let canonical = url::Url::parse(trimmed)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| trimmed.to_owned());
    canonical.trim_end_matches('/').to_owned()
}

fn vault_item_summary(item: &VaultItem) -> VaultItemSummary {
    let kind = latch_bitwarden::kind_from_cipher_type(item.cipher_type, item.login.is_some());
    let uris = item
        .login
        .as_ref()
        .map(|l| l.uris.iter().map(|u| u.uri.clone()).collect())
        .unwrap_or_default();
    let field_names = item.fields.iter().map(|f| f.name.clone()).collect();
    VaultItemSummary {
        id: item.id.clone(),
        name: item.name.clone(),
        kind,
        uris,
        field_names,
        browser_fillable: item.browser_fillable,
    }
}

fn fill_err(
    id: &str,
    code: FillFailureCode,
    request_id: Option<String>,
    message: &str,
) -> FillFailureResponse {
    FillFailureResponse {
        v: 1,
        id: id.to_owned(),
        ok: false,
        code,
        request_id,
        message: message.to_owned(),
        candidates: Vec::<ItemCandidate>::new(),
    }
}

fn parse_backup_key(material: &BackupMaterial) -> Result<BackupKey, DaemonError> {
    if let Some(raw_b64) = &material.raw_key_b64url {
        let trimmed = raw_b64.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::Config(
                "backup raw recovery key must not be empty".to_owned(),
            ));
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| hex::decode(trimmed))
            .map_err(|_| {
                DaemonError::Config(
                    "backup raw recovery key must be 32-byte base64url or 64-char hex".to_owned(),
                )
            })?;
        let raw: [u8; 32] = decoded.try_into().map_err(|_| {
            DaemonError::Config("backup raw recovery key must be exactly 32 bytes".to_owned())
        })?;
        return Ok(BackupKey::RawKey(raw));
    }
    if let Some(pass) = &material.passphrase {
        if pass.is_empty() {
            return Err(DaemonError::Config(
                "backup passphrase must not be empty".to_owned(),
            ));
        }
        return Ok(BackupKey::live_passphrase(SecretString::from(
            pass.as_str(),
        )));
    }
    Err(DaemonError::Config(
        "backup requires an explicit passphrase or 32-byte raw recovery key".to_owned(),
    ))
}

fn prune_expired_pending(pending: &mut HashMap<String, PendingApproval>) {
    let now = Utc::now().timestamp();
    pending.retain(|_, entry| {
        if matches!(entry.resolution, PendingResolution::Pending) && entry.expires_at <= now {
            entry.resolve(PendingResolution::Expired);
        }
        entry.expires_at.saturating_add(60) > now
    });
}

async fn query_browser_cookie_socket(
    socket_path: &Path,
    req: &CookieReadRequest,
) -> Result<CookieReadResponse, String> {
    let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(socket_path))
        .await
        .map_err(|_| "timed out connecting to browser_cookie_socket".to_owned())?
        .map_err(|e| format!("failed connecting to browser_cookie_socket: {e}"))?;

    let (read_half, mut write_half) = stream.into_split();
    let encoded = encode_ndjson_line(&latch_protocol::BrowserServerMessage::ReadDomainCookies(
        req.clone(),
    ))
    .map_err(|e| format!("failed encoding cookie request: {e}"))?;
    tokio::time::timeout(
        Duration::from_secs(5),
        write_half.write_all(encoded.as_bytes()),
    )
    .await
    .map_err(|_| "timed out writing to browser_cookie_socket".to_owned())?
    .map_err(|e| format!("failed writing to browser_cookie_socket: {e}"))?;
    let _ = write_half.flush().await;

    let mut reader = BufReader::new(read_half.take((MAX_NDJSON_LINE_BYTES + 1) as u64));
    let mut line = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_until(b'\n', &mut line))
        .await
        .map_err(|_| "timed out reading from browser_cookie_socket".to_owned())?
        .map_err(|e| format!("failed reading from browser_cookie_socket: {e}"))?;
    if n == 0 {
        return Err("browser_cookie_socket closed without responding".to_owned());
    }
    if line.len() > MAX_NDJSON_LINE_BYTES {
        return Err("browser_cookie_socket response exceeded 64 KiB limit".to_owned());
    }
    let line_str = std::str::from_utf8(&line)
        .map_err(|e| format!("browser_cookie_socket returned non-UTF-8 response: {e}"))?;
    decode_ndjson_line::<CookieReadResponse>(line_str)
        .map_err(|e| format!("invalid browser_cookie_socket response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_generation_burst_session_and_rolling_hour_are_independent()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = GenerationState::default();
        let provider: AliasProviderConfig = serde_json::from_value(serde_json::json!({
            "kind":"duckduckgo", "id":"duck", "vault_item_id":"vault"
        }))?;
        let start = Instant::now();
        let mut call = |uid, session, seconds| {
            let caller = GenerationCaller {
                uid,
                session,
                lease_token: None,
                wait_timeout_secs: None,
            };
            state
                .charge(
                    &caller,
                    true,
                    Some(&provider),
                    start + Duration::from_secs(seconds),
                )
                .is_ok()
        };
        assert!(call(1, "a", 0));
        assert!(call(1, "a", 0));
        assert!(!call(2, "b", 4));
        for t in [5, 10, 15] {
            assert!(call(1, "a", t));
        }
        assert!(!call(1, "a", 20));
        for t in [20, 25, 30, 35, 40] {
            assert!(call(1, "b", t));
        }
        assert!(!call(1, "c", 45));
        assert!(call(2, "c", 45));
        assert!(!call(1, "c", 3599));
        assert!(call(1, "c", 3600));
        assert_eq!(
            state
                .sessions
                .get(&(1, "c".to_owned()))
                .ok_or("session")?
                .login,
            1
        );
        Ok(())
    }

    pub(super) fn test_state(path: &Path) -> Result<Arc<DaemonState>, Box<dyn std::error::Error>> {
        let cfg = serde_json::from_value(serde_json::json!({"daemon":{
            "agent_socket": path.join("agent.sock"), "browser_socket": path.join("browser.sock"),
            "admin_socket": path.join("admin.sock"), "ssh_agent_socket": path.join("ssh.sock"),
            "reverse_proxy_addr": "127.0.0.1:0", "forward_proxy_addr": "127.0.0.1:0",
            "vault_db_path": path.join("vault.sqlite"), "keys_dirs": [path.join("keys")],
            "audit_log_path": path.join("audit.jsonl"), "audit_head_path": path.join("audit.head")
        }}))?;
        let state = DaemonState::new(cfg, None, None, Vec::new())?;
        *state.vault_store.lock().map_err(|_| "poison")? = Some(Arc::new(Mutex::new(
            VaultStore::open_in_memory(VaultMasterKey::generate()?)?,
        )));
        Ok(state)
    }

    #[tokio::test]
    async fn delayed_totp_uses_the_last_grant_once_and_respects_revocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state = test_state(tmp.path())?;
        let seed = "JBSWY3DPEHPK3PXP";
        let mut item = secure_note("test", "unused", String::new(), None, String::new());
        item.id = "login".to_owned();
        item.cipher_type = 1;
        item.login = Some(DecryptedLogin {
            username: None,
            password: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
            totp: Some(seed.to_owned()),
        });
        state.store_vault_item(&item)?;
        let command = ["test".to_owned()];
        for session in ["allow", "cancel-thread", "cancel-lease", "reload", "lock"] {
            let mut op = VaultExec {
                uid: 42,
                session,
                cap_id: dynamic_vault_cap_id(DYNAMIC_VAULT_EXEC_PREFIX, &item.id)?,
                live: state.live_inventory(None, None).await.map_err(|e| e.1)?,
                req: VaultExecRequest {
                    vault_id: None,
                    item_id: &item.id,
                    field: Some("totp"),
                    env_var: None,
                    stdin: true,
                    command: &command,
                    wait_timeout_secs: None,
                    lease_token: None,
                },
                binding: None,
                lease: None,
            };
            let first = state
                .try_vault_exec(&mut op, &VaultExecPhase::Initial, || 29)
                .map_err(|(_, msg)| msg)?;
            let VaultExecStep::Prompt { binding, .. } = first else {
                return Err("expected approval before TOTP wait".into());
            };
            let grant = state
                .cap_table
                .lock()
                .map_err(|_| "poison")?
                .mint_lease(LeaseRequest {
                    cap_id: op.cap_id.clone(),
                    verb: CapVerb::Exec,
                    caller_uid: op.uid,
                    thread_id: session.to_owned(),
                    session_id: session.to_owned(),
                    target_scope: None,
                    methods: Vec::new(),
                    ttl_secs: 300,
                    max_uses: Some(1),
                    approved_by_key_id: Some("test".to_owned()),
                    fill_binding: None,
                    capture_binding: None,
                    generate_binding: None,
                    vault_exec_binding: Some(binding),
                    http_route_binding: None,
                    passkey_binding: None,
                    reveal_binding: None,
                })?;
            let step = state
                .try_vault_exec(&mut op, &VaultExecPhase::Approved, || 29)
                .map_err(|(_, msg)| msg)?;
            let VaultExecStep::WaitForTotp(wait, permit) = step else {
                return Err("expected near-expiry wait".into());
            };
            assert_eq!(wait, Duration::from_millis(1050));
            assert!(state.active_leases().is_empty());
            match session {
                "cancel-thread" => {
                    state.revoke_thread(session);
                }
                "cancel-lease" => {
                    state.revoke_lease(&grant.lease_id);
                }
                "reload" => {
                    state.reload_policy()?;
                }
                "lock" => {
                    state.lock_vault();
                }
                _ => {}
            }
            let ready = VaultExecPhase::TotpReady(permit);
            let result = state.try_vault_exec(&mut op, &ready, || 30);
            if session == "allow" {
                let Ok(VaultExecStep::Complete(exec)) = result else {
                    return Err("failed to deliver last authorized TOTP".into());
                };
                assert_eq!(
                    exec.stdin_secret,
                    Some(TotpConfig::parse(seed)?.generate_at(30)?)
                );
                assert!(state.try_vault_exec(&mut op, &ready, || 30).is_err());
            } else {
                assert!(result.is_err());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn idle_capture_expiry_uses_monotonic_time_and_removes_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state = test_state(tmp.path())?;
        let mut req = CaptureSecretRequest {
            v: 1,
            id: "capture".to_owned(),
            session_id: "s".to_owned(),
            origin: "https://example.com".to_owned(),
            frame_origin: "https://example.com".to_owned(),
            tab_id: "tab".to_owned(),
            label: Some("x".repeat(200)),
            value: "temporary".to_owned(),
        };
        let CaptureSecretResponse::Ok(ok) = state.browser_capture_secret(42, &mut req) else {
            return Err("capture failed".into());
        };
        {
            let mut store = state.captures.lock().map_err(|_| "poison")?;
            let entry = store
                .entries
                .get_mut(&ok.capture_id)
                .ok_or("missing capture")?;
            assert_eq!(entry.label.as_deref().map(str::len), Some(128));
            entry.expires_at_unix = i64::MAX;
            entry.expires_at_mono = Instant::now() + Duration::from_millis(10);
            let action = CaptureAction::Exec {
                env_var: None,
                stdin: true,
                command: &["test".to_owned()],
            };
            let (rule, _, _) = action.approval(entry).map_err(|(_, msg)| msg)?;
            state
                .cap_table
                .lock()
                .map_err(|_| "poison")?
                .register_dynamic_rule(rule)?;
        }
        tokio::select! {
            biased;
            _ = state.expire_captures() => return Err("expiry task ended".into()),
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
        assert!(
            state
                .captures
                .lock()
                .map_err(|_| "poison")?
                .entries
                .is_empty()
        );
        assert!(
            state
                .cap_table
                .lock()
                .map_err(|_| "poison")?
                .dynamic_rule_ids()
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn dynamic_ids_preserve_clean_names_and_disambiguate_changed_names() -> Result<(), PolicyError>
    {
        for raw in ["item-a", "uuid-samsonite-001", &"z".repeat(48)] {
            assert_eq!(
                dynamic_vault_cap_id(DYNAMIC_BROWSER_PREFIX, raw)?.as_str(),
                format!("latch.browser_fill.{raw}")
            );
        }
        let prefix = "a".repeat(48);
        let mut ids = HashSet::new();
        for raw in [
            "A",
            "A!",
            "a?",
            "a!",
            "",
            &format!("{prefix}1"),
            &format!("{prefix}2"),
        ] {
            let id = dynamic_vault_cap_id(DYNAMIC_BROWSER_PREFIX, raw)?;
            let digest = hex::encode(&Sha256::digest(raw.as_bytes())[..8]);
            assert!(id.as_str().ends_with(&format!(".{digest}")));
            assert!(ids.insert(id));
        }
        Ok(())
    }

    #[test]
    fn totp_wait_skips_short_periods_and_fresh_windows() -> Result<(), Box<dyn std::error::Error>> {
        let config = TotpConfig::parse("JBSWY3DPEHPK3PXP")?;
        assert_eq!(totp_wait(&config, 26), None);
        assert_eq!(totp_wait(&config, 27), Some(Duration::from_millis(3050)));
        assert_eq!(totp_wait(&config, 29), Some(Duration::from_millis(1050)));
        assert_eq!(totp_wait(&config, 30), None);
        let short = TotpConfig::parse("otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&period=5")?;
        assert_eq!(totp_wait(&short, 4), None);
        Ok(())
    }
}
