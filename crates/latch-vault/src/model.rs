//! Neutral vault item model shared by every provider.
//!
//! Secret values live in `SecretString` (zeroized on drop, redacted `Debug`). Every type that
//! holds one is `ZeroizeOnDrop` and prints only value-free facts in `Debug`.

use crate::error::VaultError;
use latch_crypto::PasskeyAssertionOutput;
use latch_crypto::secret::SecretString;
use latch_protocol::VaultItemKind;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Custom fields with this prefix carry Latch metadata (such as `latch.browser_fillable`). They
/// are never resolvable by reference and never accepted from a create request.
pub const LATCH_METADATA_FIELD_PREFIX: &str = "latch.";

/// Custom field that overrides the default browser-fill eligibility of an item.
pub const BROWSER_FILLABLE_FIELD: &str = "latch.browser_fillable";

/// Whether a custom field name is reserved Latch metadata (`latch.*`, any case, trimmed).
pub fn is_latch_metadata_field(name: &str) -> bool {
    name.trim()
        .get(..LATCH_METADATA_FIELD_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LATCH_METADATA_FIELD_PREFIX))
}

/// Where a provider's decrypted items live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStorageMode {
    /// Synced into Latch's encrypted `VaultStore` (`local`, `bitwarden`).
    Mirrored,
    /// Queried on demand and never copied to Latch's SQLite store (`deadbolt`, `exec`).
    Live,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCapabilities {
    pub read: bool,
    pub write: bool,
    pub sync: bool,
    pub passkeys: bool,
    pub storage_mode: VaultStorageMode,
}

/// What a resolved value is for. Live providers such as Deadbolt record and tier it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvePurpose {
    /// A command's environment or stdin (`latch run`).
    Run,
    /// A rendered template file (`latch inject`).
    Inject,
    /// Disclosure of the value itself.
    #[default]
    Read,
}

/// A decrypted vault item. Never serialize or log it.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NeutralItem {
    pub item_id: String,
    pub vault_id: String,
    pub name: String,
    #[zeroize(skip)]
    pub kind: VaultItemKind,
    pub revision_date: String,
    pub browser_fillable: bool,
    pub login: Option<NeutralLogin>,
    pub notes: Option<SecretString>,
    pub fields: Vec<NeutralField>,
    /// Opaque canonical bytes owned by the provider that produced the item.
    pub provider_meta: Vec<u8>,
}

impl NeutralItem {
    /// Value-free facts about the item: field specs it can deliver and its URIs.
    pub fn meta(&self) -> NeutralItemMeta {
        let mut fields = Vec::new();
        if let Some(login) = &self.login {
            if login.username.is_some() {
                fields.push("username".to_owned());
            }
            if login.password.is_some() {
                fields.push("password".to_owned());
            }
            if login.totp.is_some() {
                fields.push("totp".to_owned());
            }
        }
        for field in &self.fields {
            if !is_latch_metadata_field(&field.name) {
                let spec = format!("field:{}", field.name);
                if !fields.contains(&spec) {
                    fields.push(spec);
                }
            }
        }
        NeutralItemMeta {
            item_id: self.item_id.clone(),
            vault_id: self.vault_id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            revision_date: self.revision_date.clone(),
            browser_fillable: self.browser_fillable,
            fields,
            uris: self
                .login
                .as_ref()
                .map(|login| login.uris.clone())
                .unwrap_or_default(),
            provider_meta: self.provider_meta.clone(),
        }
    }

    /// Returns the item bound to `vault_id`.
    pub fn with_vault(mut self, vault_id: &str) -> Self {
        vault_id.clone_into(&mut self.vault_id);
        self
    }
}

impl fmt::Debug for NeutralItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeutralItem")
            .field("item_id", &self.item_id)
            .field("vault_id", &self.vault_id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("revision_date", &self.revision_date)
            .field("browser_fillable", &self.browser_fillable)
            .field("login", &self.login)
            .field("has_notes", &self.notes.is_some())
            .field("fields", &self.fields)
            .field("provider_meta_len", &self.provider_meta.len())
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NeutralLogin {
    pub username: Option<String>,
    pub password: Option<SecretString>,
    /// TOTP seed (Base32 or `otpauth://`). Resolution only ever returns the current code.
    pub totp: Option<SecretString>,
    pub uris: Vec<String>,
    pub passkeys: Vec<NeutralPasskey>,
}

impl fmt::Debug for NeutralLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeutralLogin")
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("has_totp", &self.totp.is_some())
            .field("uri_count", &self.uris.len())
            .field("passkeys", &self.passkeys)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NeutralPasskey {
    pub credential_id: String,
    pub rp_id: String,
    pub user_handle: String,
    /// Never resolvable as a field and never sent over any socket.
    pub private_key_pkcs8: Option<SecretString>,
    pub sign_count: u32,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
    /// Backed up and synced across devices (sets WebAuthn `BE | BS`).
    pub synced: bool,
}

impl fmt::Debug for NeutralPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeutralPasskey")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("user_handle", &"[REDACTED]")
            .field("has_private_key", &self.private_key_pkcs8.is_some())
            .field("sign_count", &self.sign_count)
            .field("key_algorithm", &self.key_algorithm)
            .field("key_curve", &self.key_curve)
            .field("synced", &self.synced)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NeutralField {
    pub name: String,
    pub value: SecretString,
    pub hidden: bool,
}

impl NeutralField {
    pub fn new(name: impl Into<String>, value: impl Into<String>, hidden: bool) -> Self {
        Self {
            name: name.into(),
            value: SecretString::new(value.into()),
            hidden,
        }
    }
}

impl fmt::Debug for NeutralField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeutralField")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("hidden", &self.hidden)
            .finish()
    }
}

/// Value-free description of an item, safe for discovery and audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralItemMeta {
    pub item_id: String,
    pub vault_id: String,
    pub name: String,
    pub kind: VaultItemKind,
    pub revision_date: String,
    pub browser_fillable: bool,
    /// Field specs the item can deliver: `username`, `password`, `totp`, `field:<name>`.
    pub fields: Vec<String>,
    pub uris: Vec<String>,
    #[serde(default)]
    pub provider_meta: Vec<u8>,
}

/// Anything `resolve_item_in_list` can match by ID or name.
pub trait ItemCandidate {
    fn candidate_id(&self) -> &str;
    fn candidate_name(&self) -> &str;
}

impl ItemCandidate for NeutralItem {
    fn candidate_id(&self) -> &str {
        &self.item_id
    }

    fn candidate_name(&self) -> &str {
        &self.name
    }
}

impl ItemCandidate for NeutralItemMeta {
    fn candidate_id(&self) -> &str {
        &self.item_id
    }

    fn candidate_name(&self) -> &str {
        &self.name
    }
}

/// Create-only request for a new login, secure note, or secret.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CreateItemRequest {
    pub name: String,
    #[zeroize(skip)]
    pub kind: VaultItemKind,
    /// Only for `VaultItemKind::Login`.
    pub login: Option<NeutralLogin>,
    pub notes: Option<SecretString>,
    pub fields: Vec<NeutralField>,
    /// `None` uses the kind's default: logins are fillable, other kinds are not.
    pub browser_fillable: Option<bool>,
}

impl CreateItemRequest {
    pub fn validate(&self) -> Result<(), VaultError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(VaultError::InvalidItem(
                "item name must not be empty".to_owned(),
            ));
        }
        if self.name.chars().any(char::is_control) {
            return Err(VaultError::InvalidItem(
                "item name must not contain control characters".to_owned(),
            ));
        }
        match self.kind {
            VaultItemKind::Login => {}
            VaultItemKind::SecureNote | VaultItemKind::Secret => {
                if self.login.is_some() {
                    return Err(VaultError::InvalidItem(format!(
                        "a {} item cannot carry login data",
                        self.kind.as_str()
                    )));
                }
            }
        }
        for field in &self.fields {
            if field.name.trim().is_empty() || field.name.chars().any(char::is_control) {
                return Err(VaultError::InvalidItem(
                    "custom field names must be non-empty and free of control characters"
                        .to_owned(),
                ));
            }
            if is_latch_metadata_field(&field.name) {
                return Err(VaultError::InvalidItem(format!(
                    "custom field `{}` uses the reserved `latch.` prefix",
                    field.name
                )));
            }
        }
        Ok(())
    }

    pub fn effective_browser_fillable(&self) -> bool {
        self.browser_fillable
            .unwrap_or(matches!(self.kind, VaultItemKind::Login))
    }
}

impl fmt::Debug for CreateItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateItemRequest")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("login", &self.login)
            .field("has_notes", &self.notes.is_some())
            .field("fields", &self.fields)
            .field("browser_fillable", &self.browser_fillable)
            .finish()
    }
}

/// One resolved field value. TOTP fields hold the current code, never the seed.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedField {
    /// The Latch vault ID (registry ID) that produced the value.
    pub vault_id: String,
    pub item_id: String,
    pub item_name: String,
    /// Canonical field spec: `username`, `password`, `totp`, or `field:<name>`.
    pub field: String,
    pub value: SecretString,
    /// Seconds the TOTP code stays valid, for `totp` values computed by Latch.
    pub totp_remaining_secs: Option<u64>,
}

impl fmt::Debug for ResolvedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedField")
            .field("vault_id", &self.vault_id)
            .field("item_id", &self.item_id)
            .field("item_name", &self.item_name)
            .field("field", &self.field)
            .field("value", &"[REDACTED]")
            .field("totp_remaining_secs", &self.totp_remaining_secs)
            .finish()
    }
}

/// Provider-side passkey signing. The broker has already checked the origin against the RP ID,
/// refused approver RP IDs, and obtained approval; the provider only picks and uses the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeySignRequest {
    pub item_id: String,
    pub origin: String,
    pub rp_id: String,
    pub challenge_b64url: String,
    /// Credential IDs the relying party allows. Empty allows any credential for `rp_id`.
    pub allow_credential_ids_b64url: Vec<String>,
    /// Set only after a hardware-verified approval (WebAuthn `UV`).
    pub user_verified: bool,
}

pub type PasskeySignature = PasskeyAssertionOutput;
