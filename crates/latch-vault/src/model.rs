use crate::error::VaultError;
use latch_crypto::PasskeyAssertionOutput;
use latch_crypto::secret::SecretString;
use latch_protocol::VaultItemKind;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const LATCH_METADATA_FIELD_PREFIX: &str = "latch.";

pub const BROWSER_FILLABLE_FIELD: &str = "latch.browser_fillable";

pub fn is_latch_metadata_field(name: &str) -> bool {
    name.trim()
        .get(..LATCH_METADATA_FIELD_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LATCH_METADATA_FIELD_PREFIX))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStorageMode {
    Mirrored,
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvePurpose {
    Run,
    Inject,
    #[default]
    Read,
}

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
    pub provider_meta: Vec<u8>,
}

impl NeutralItem {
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
    pub private_key_pkcs8: Option<SecretString>,
    pub sign_count: u32,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralItemMeta {
    pub item_id: String,
    pub vault_id: String,
    pub name: String,
    pub kind: VaultItemKind,
    pub revision_date: String,
    pub browser_fillable: bool,
    pub fields: Vec<String>,
    pub uris: Vec<String>,
    #[serde(default)]
    pub provider_meta: Vec<u8>,
}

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

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CreateItemRequest {
    pub name: String,
    #[zeroize(skip)]
    pub kind: VaultItemKind,
    pub login: Option<NeutralLogin>,
    pub notes: Option<SecretString>,
    pub fields: Vec<NeutralField>,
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

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedField {
    pub vault_id: String,
    pub item_id: String,
    pub item_name: String,
    pub field: String,
    pub value: SecretString,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeySignRequest {
    pub item_id: String,
    pub origin: String,
    pub rp_id: String,
    pub challenge_b64url: String,
    pub allow_credential_ids_b64url: Vec<String>,
    pub user_verified: bool,
}

pub type PasskeySignature = PasskeyAssertionOutput;
