//! `bitwarden` provider: Bitwarden/Vaultwarden items mirrored into Latch's encrypted store.
//!
//! Every Bitwarden-specific concept (organizations, collections, folders, cipher types, URI match
//! types, custom field types) stays inside this module and [`BitwardenProviderConfig`]. Neutral
//! items carry them only as opaque `provider_meta` bytes.

use crate::error::VaultError;
use crate::mirror::{self, SharedVaultStore, lock};
use crate::model::{
    BROWSER_FILLABLE_FIELD, CreateItemRequest, NeutralField, NeutralItem, NeutralItemMeta,
    NeutralLogin, NeutralPasskey, PasskeySignRequest, PasskeySignature, ResolvedField,
    VaultCapabilities, VaultStorageMode,
};
use crate::uri::FieldSelector;
use latch_bitwarden::{
    BitwardenClient, CIPHER_TYPE_LOGIN, DecryptedField, DecryptedLogin, DecryptedPasskey,
    DecryptedUri, SyncOptions, SyncReport, SyncResponse, UserKey, VaultItem, apply_decrypted_sync,
    cipher_type_for_kind, decrypt_sync, is_browser_fillable, kind_from_cipher_type,
    write_mirror_item,
};
use latch_crypto::secret::SecretString;
use std::collections::HashSet;
use std::sync::Mutex;

const FIELD_TYPE_TEXT: u8 = 0;
const FIELD_TYPE_HIDDEN: u8 = 1;

/// Bitwarden facts of one item, owned by `latch_bitwarden::mirror` so the sync writer and this
/// provider's reader share one encoding.
pub use latch_bitwarden::BitwardenItemMeta;

/// Parses canonical Bitwarden provider metadata, refusing any other encoding.
pub(crate) fn parse_provider_meta(bytes: &[u8]) -> Result<BitwardenItemMeta, VaultError> {
    BitwardenItemMeta::from_bytes(bytes).map_err(|e| VaultError::InvalidItem(e.to_string()))
}

/// Converts a decrypted Bitwarden item into a neutral item (with an empty `vault_id`; callers
/// bind it with [`NeutralItem::with_vault`]). Bitwarden passkeys are synced passkeys.
pub(crate) fn neutral_from_vault_item(item: VaultItem) -> Result<NeutralItem, VaultError> {
    Ok(NeutralItem::from(item))
}

impl From<VaultItem> for NeutralItem {
    fn from(mut item: VaultItem) -> Self {
        let uri_match_types: Vec<Option<u8>> = item
            .login
            .as_ref()
            .map(|l| l.uris.iter().map(|u| u.match_type).collect())
            .unwrap_or_default();
        let field_types: Vec<u8> = item.fields.iter().map(|f| f.field_type).collect();
        let meta = BitwardenItemMeta {
            org_id: item.organization_id.take(),
            folder_id: item.folder_id.take(),
            collection_ids: std::mem::take(&mut item.collection_ids),
            cipher_type: item.cipher_type,
            uri_match_types: if uri_match_types.iter().any(Option::is_some) {
                uri_match_types
            } else {
                Vec::new()
            },
            field_types: if field_types
                .iter()
                .any(|t| *t != FIELD_TYPE_TEXT && *t != FIELD_TYPE_HIDDEN)
            {
                field_types
            } else {
                Vec::new()
            },
        };
        let login = item.login.as_ref().map(|login| NeutralLogin {
            username: login.username.clone(),
            password: login
                .password
                .as_ref()
                .map(|p| SecretString::new(p.clone())),
            totp: login.totp.as_ref().map(|t| SecretString::new(t.clone())),
            uris: login.uris.iter().map(|u| u.uri.clone()).collect(),
            passkeys: login
                .passkeys
                .iter()
                .map(|p| NeutralPasskey {
                    credential_id: p.credential_id.clone(),
                    rp_id: p.rp_id.clone(),
                    user_handle: p.user_handle.clone(),
                    private_key_pkcs8: (!p.private_key_pkcs8.is_empty())
                        .then(|| SecretString::new(p.private_key_pkcs8.clone())),
                    sign_count: p.sign_count,
                    key_algorithm: p.key_algorithm.clone(),
                    key_curve: p.key_curve.clone(),
                    synced: true,
                })
                .collect(),
        });
        NeutralItem {
            item_id: std::mem::take(&mut item.id),
            vault_id: String::new(),
            name: std::mem::take(&mut item.name),
            kind: kind_from_cipher_type(item.cipher_type, item.login.is_some()),
            revision_date: std::mem::take(&mut item.revision_date),
            browser_fillable: item.browser_fillable,
            login,
            notes: item.notes.as_ref().map(|n| SecretString::new(n.clone())),
            fields: item
                .fields
                .iter()
                .map(|f| NeutralField {
                    name: f.name.clone(),
                    value: SecretString::new(f.value.clone()),
                    hidden: f.field_type == FIELD_TYPE_HIDDEN,
                })
                .collect(),
            provider_meta: meta.to_bytes(),
        }
    }
}

impl TryFrom<&NeutralItem> for VaultItem {
    type Error = VaultError;

    /// Rebuilds the Bitwarden item. An item without `provider_meta` becomes a new personal
    /// cipher of the type its kind maps to.
    fn try_from(item: &NeutralItem) -> Result<Self, VaultError> {
        let meta = if item.provider_meta.is_empty() {
            BitwardenItemMeta {
                org_id: None,
                folder_id: None,
                collection_ids: Vec::new(),
                cipher_type: cipher_type_for_kind(item.kind),
                uri_match_types: Vec::new(),
                field_types: Vec::new(),
            }
        } else {
            parse_provider_meta(&item.provider_meta)?
        };
        if cipher_type_for_kind(item.kind) != meta.cipher_type
            && kind_from_cipher_type(meta.cipher_type, item.login.is_some()) != item.kind
        {
            return Err(VaultError::InvalidItem(format!(
                "a {} item cannot be Bitwarden cipher type {}",
                item.kind.as_str(),
                meta.cipher_type
            )));
        }

        let login = match &item.login {
            None => None,
            Some(login) => {
                let match_types = if meta.uri_match_types.is_empty() {
                    vec![None; login.uris.len()]
                } else if meta.uri_match_types.len() == login.uris.len() {
                    meta.uri_match_types.clone()
                } else {
                    return Err(VaultError::InvalidItem(
                        "URI match types do not line up with the item's URIs".to_owned(),
                    ));
                };
                Some(DecryptedLogin {
                    username: login.username.clone(),
                    password: login.password.as_ref().map(|p| p.as_str().to_owned()),
                    totp: login.totp.as_ref().map(|t| t.as_str().to_owned()),
                    uris: login
                        .uris
                        .iter()
                        .zip(match_types)
                        .map(|(uri, match_type)| DecryptedUri::new(uri.clone(), match_type))
                        .collect(),
                    passkeys: login
                        .passkeys
                        .iter()
                        .map(|p| DecryptedPasskey {
                            credential_id: p.credential_id.clone(),
                            rp_id: p.rp_id.clone(),
                            user_handle: p.user_handle.clone(),
                            private_key_pkcs8: p
                                .private_key_pkcs8
                                .as_ref()
                                .map(|k| k.as_str().to_owned())
                                .unwrap_or_default(),
                            sign_count: p.sign_count,
                            key_algorithm: p.key_algorithm.clone(),
                            key_curve: p.key_curve.clone(),
                        })
                        .collect(),
                })
            }
        };

        let field_types: Vec<u8> = if meta.field_types.is_empty() {
            item.fields
                .iter()
                .map(|f| {
                    if f.hidden {
                        FIELD_TYPE_HIDDEN
                    } else {
                        FIELD_TYPE_TEXT
                    }
                })
                .collect()
        } else if meta.field_types.len() == item.fields.len()
            && item
                .fields
                .iter()
                .zip(&meta.field_types)
                .all(|(f, t)| f.hidden == (*t == FIELD_TYPE_HIDDEN))
        {
            meta.field_types.clone()
        } else {
            return Err(VaultError::InvalidItem(
                "custom field types do not line up with the item's fields".to_owned(),
            ));
        };

        Ok(VaultItem {
            id: item.item_id.clone(),
            cipher_type: meta.cipher_type,
            revision_date: item.revision_date.clone(),
            organization_id: meta.org_id.clone(),
            folder_id: meta.folder_id.clone(),
            collection_ids: meta.collection_ids.clone(),
            browser_fillable: item.browser_fillable,
            name: item.name.clone(),
            notes: item.notes.as_ref().map(|n| n.as_str().to_owned()),
            login,
            fields: item
                .fields
                .iter()
                .zip(field_types)
                .map(|(f, field_type)| DecryptedField {
                    name: f.name.clone(),
                    value: f.value.as_str().to_owned(),
                    field_type,
                })
                .collect(),
        })
    }
}

/// Bitwarden scope and write targets. Only this provider interprets these fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BitwardenProviderConfig {
    /// Latch vault ID (registry ID).
    pub id: String,
    /// `VaultStore` vault the mirror lives in; defaults to `id`. Use `default` so
    /// `latch_bitwarden::load_cached_item` reads this mirror.
    pub store_vault_id: Option<String>,
    /// Organization collections whose items are mirrored.
    pub allowed_collection_ids: HashSet<String>,
    /// Personal folders whose items (of any type) are mirrored.
    pub allowed_folder_ids: HashSet<String>,
    /// Also mirror personal Login items outside the allowed folders.
    pub include_personal_logins: bool,
    /// Personal folder new secure notes and secrets are created in.
    pub capture_folder_id: Option<String>,
    /// Personal folder new logins are created in.
    pub login_folder_id: Option<String>,
}

impl BitwardenProviderConfig {
    pub fn sync_options(&self) -> SyncOptions {
        SyncOptions {
            allowed_collection_ids: self.allowed_collection_ids.clone(),
            allowed_folder_ids: self.allowed_folder_ids.clone(),
            include_personal_logins: self.include_personal_logins,
        }
    }

    pub fn store_vault(&self) -> &str {
        self.store_vault_id.as_deref().unwrap_or(&self.id)
    }

    /// Refuses a scope that mirrors nothing (a sync would prune the whole mirror) and write
    /// targets the next sync would prune.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.id.trim().is_empty() || self.store_vault().trim().is_empty() {
            return Err(VaultError::Config(
                "Bitwarden vault ID must not be empty".to_owned(),
            ));
        }
        if self.allowed_collection_ids.is_empty()
            && self.allowed_folder_ids.is_empty()
            && !self.include_personal_logins
        {
            return Err(VaultError::Config(format!(
                "Bitwarden vault `{}` has an empty scope: set allowed_collection_ids, \
                 allowed_folder_ids, or include_personal_logins",
                self.id
            )));
        }
        if let Some(folder) = &self.capture_folder_id
            && !self.allowed_folder_ids.contains(folder)
        {
            return Err(VaultError::Config(format!(
                "capture_folder_id `{folder}` must be one of allowed_folder_ids, or created \
                 items would be pruned on the next sync"
            )));
        }
        if let Some(folder) = &self.login_folder_id
            && !self.allowed_folder_ids.contains(folder)
            && !self.include_personal_logins
        {
            return Err(VaultError::Config(format!(
                "login_folder_id `{folder}` must be one of allowed_folder_ids (or set \
                 include_personal_logins), or created logins would be pruned on the next sync"
            )));
        }
        Ok(())
    }
}

/// Bitwarden client plus its `VaultStore` mirror.
pub struct BitwardenVaultProvider {
    config: BitwardenProviderConfig,
    client: tokio::sync::Mutex<BitwardenClient>,
    store: SharedVaultStore,
    user_key: Mutex<Option<UserKey>>,
}

impl BitwardenVaultProvider {
    pub fn new(
        config: BitwardenProviderConfig,
        client: BitwardenClient,
        store: SharedVaultStore,
    ) -> Result<Self, VaultError> {
        config.validate()?;
        Ok(Self {
            config,
            client: tokio::sync::Mutex::new(client),
            store,
            user_key: Mutex::new(None),
        })
    }

    pub fn id(&self) -> &str {
        &self.config.id
    }

    pub fn config(&self) -> &BitwardenProviderConfig {
        &self.config
    }

    pub(crate) fn store(&self) -> &SharedVaultStore {
        &self.store
    }

    pub fn capabilities(&self) -> VaultCapabilities {
        VaultCapabilities {
            read: true,
            write: self.config.login_folder_id.is_some() || self.config.capture_folder_id.is_some(),
            sync: true,
            passkeys: true,
            storage_mode: VaultStorageMode::Mirrored,
        }
    }

    /// Holds the unlocked user key for creates and credential-only syncs.
    pub fn set_user_key(&self, user_key: UserKey) -> Result<(), VaultError> {
        *self.user_key_slot()? = Some(user_key);
        Ok(())
    }

    /// Drops the held user key (zeroized on drop).
    pub fn clear_user_key(&self) -> Result<(), VaultError> {
        *self.user_key_slot()? = None;
        Ok(())
    }

    fn user_key_slot(&self) -> Result<std::sync::MutexGuard<'_, Option<UserKey>>, VaultError> {
        self.user_key
            .lock()
            .map_err(|_| VaultError::Config("Bitwarden user key lock is poisoned".to_owned()))
    }

    fn held_user_key(&self) -> Result<UserKey, VaultError> {
        self.user_key_slot()?.clone().ok_or(VaultError::Locked)
    }

    pub async fn set_access_token(&self, token: SecretString) {
        self.client.lock().await.set_access_token(token);
    }

    pub async fn login_api_key(
        &self,
        client_id: &str,
        client_secret: &SecretString,
    ) -> Result<(), VaultError> {
        self.client
            .lock()
            .await
            .login_api_key(client_id, client_secret)
            .await?;
        Ok(())
    }

    /// Decrypts `sync` within the configured scope and replaces the mirror with it. Every
    /// in-scope item is decrypted before the first write, so a failed sync never prunes.
    pub fn apply_sync(
        &self,
        sync: &SyncResponse,
        user_key: &UserKey,
    ) -> Result<SyncReport, VaultError> {
        let decrypted = decrypt_sync(sync, user_key, &self.config.sync_options())?;
        let store = lock(&self.store)?;
        Ok(apply_decrypted_sync(
            &store,
            self.config.store_vault(),
            &decrypted,
        )?)
    }

    /// Fetches `/api/sync` with the client's current access token and applies it.
    pub async fn sync(&self) -> Result<SyncReport, VaultError> {
        let user_key = self.held_user_key()?;
        let sync = self.client.lock().await.fetch_sync().await?;
        self.apply_sync(&sync, &user_key)
    }

    /// Fetches `/api/sync` with a one-off API-key token and applies it.
    pub async fn sync_with_api_key(
        &self,
        client_id: &str,
        client_secret: &SecretString,
    ) -> Result<SyncReport, VaultError> {
        let user_key = self.held_user_key()?;
        let sync = self
            .client
            .lock()
            .await
            .fetch_sync_with_client_credentials(client_id, client_secret.as_str())
            .await?;
        self.apply_sync(&sync, &user_key)
    }

    pub async fn list_items(&self) -> Result<Vec<NeutralItem>, VaultError> {
        mirror::read_all(&self.store, self.config.store_vault(), self.id())
    }

    pub async fn list_metadata(&self) -> Result<Vec<NeutralItemMeta>, VaultError> {
        Ok(self
            .list_items()
            .await?
            .iter()
            .map(NeutralItem::meta)
            .collect())
    }

    pub async fn get_item(&self, item_id: &str) -> Result<Option<NeutralItem>, VaultError> {
        mirror::read_one(&self.store, self.config.store_vault(), self.id(), item_id)
    }

    pub(crate) fn find_item(&self, query: &str) -> Result<NeutralItem, VaultError> {
        mirror::find_item(&self.store, self.config.store_vault(), self.id(), query)
    }

    pub async fn resolve_field(
        &self,
        item_id_or_title: &str,
        field: &str,
    ) -> Result<ResolvedField, VaultError> {
        let selector = FieldSelector::parse(field)?;
        let item = self.find_item(item_id_or_title)?;
        mirror::extract_field(&item, &selector, mirror::unix_now())
    }

    /// Creates a personal cipher in `login_folder_id` (logins) or `capture_folder_id` (secure
    /// notes and secrets), then mirrors it.
    pub async fn create_item(&self, req: &CreateItemRequest) -> Result<NeutralItem, VaultError> {
        req.validate()?;
        let cipher_type = cipher_type_for_kind(req.kind);
        let folder = if cipher_type == CIPHER_TYPE_LOGIN {
            self.config.login_folder_id.as_deref().ok_or_else(|| {
                VaultError::Unsupported(format!(
                    "Bitwarden vault `{}` has no login_folder_id for new logins",
                    self.id()
                ))
            })?
        } else {
            self.config.capture_folder_id.as_deref().ok_or_else(|| {
                VaultError::Unsupported(format!(
                    "Bitwarden vault `{}` has no capture_folder_id for new notes and secrets",
                    self.id()
                ))
            })?
        };
        let user_key = self.held_user_key()?;
        let mut item = build_vault_item(req, folder);
        let created = self
            .client
            .lock()
            .await
            .create_personal_cipher_v1(&user_key, folder, &item)
            .await?;
        item.id = created.id.clone();
        item.revision_date = created.revision_date.clone();
        if let Some(folder) = &created.folder_id {
            item.folder_id = Some(folder.clone());
        }
        {
            let store = lock(&self.store)?;
            write_mirror_item(&store, self.config.store_vault(), &item)?;
        }
        Ok(NeutralItem::from(item).with_vault(self.id()))
    }

    pub async fn sign_passkey(
        &self,
        req: &PasskeySignRequest,
    ) -> Result<PasskeySignature, VaultError> {
        let item = self
            .get_item(&req.item_id)
            .await?
            .ok_or_else(|| VaultError::NotFound(format!("item {}", req.item_id)))?;
        mirror::sign_passkey_with_item(&item, req)
    }
}

/// The personal cipher a create request becomes, before the server assigns its ID.
pub(crate) fn build_vault_item(req: &CreateItemRequest, folder_id: &str) -> VaultItem {
    let cipher_type = cipher_type_for_kind(req.kind);
    let mut fields: Vec<DecryptedField> = req
        .fields
        .iter()
        .map(|f| DecryptedField {
            name: f.name.clone(),
            value: f.value.as_str().to_owned(),
            field_type: if f.hidden {
                FIELD_TYPE_HIDDEN
            } else {
                FIELD_TYPE_TEXT
            },
        })
        .collect();
    let fillable = req.effective_browser_fillable();
    if fillable != is_browser_fillable(cipher_type, &[]) {
        fields.push(DecryptedField {
            name: BROWSER_FILLABLE_FIELD.to_owned(),
            value: fillable.to_string(),
            field_type: FIELD_TYPE_TEXT,
        });
    }
    let login = req.login.as_ref().map(|login| DecryptedLogin {
        username: login.username.clone(),
        password: login.password.as_ref().map(|p| p.as_str().to_owned()),
        totp: login.totp.as_ref().map(|t| t.as_str().to_owned()),
        uris: login
            .uris
            .iter()
            .map(|u| DecryptedUri::from(u.as_str()))
            .collect(),
        passkeys: login
            .passkeys
            .iter()
            .map(|p| DecryptedPasskey {
                credential_id: p.credential_id.clone(),
                rp_id: p.rp_id.clone(),
                user_handle: p.user_handle.clone(),
                private_key_pkcs8: p
                    .private_key_pkcs8
                    .as_ref()
                    .map(|k| k.as_str().to_owned())
                    .unwrap_or_default(),
                sign_count: p.sign_count,
                key_algorithm: p.key_algorithm.clone(),
                key_curve: p.key_curve.clone(),
            })
            .collect(),
    });
    let browser_fillable = is_browser_fillable(cipher_type, &fields);
    VaultItem {
        id: String::new(),
        cipher_type,
        revision_date: String::new(),
        organization_id: None,
        folder_id: Some(folder_id.to_owned()),
        collection_ids: Vec::new(),
        browser_fillable,
        name: req.name.trim().to_owned(),
        notes: req.notes.as_ref().map(|n| n.as_str().to_owned()),
        login,
        fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::LocalVaultProvider;
    use latch_bitwarden::{
        BitwardenClient, ClientConfig, SyncCipher, SyncFolder, SyncProfile, load_cached_item,
    };
    use latch_bitwarden::{CipherLogin, CipherLoginUri};
    use latch_crypto::bitwarden::SymmetricKey;
    use latch_crypto::store::{BackupKey, VaultMasterKey, VaultStore};
    use latch_protocol::VaultItemKind;
    use std::sync::{Arc, Mutex};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_item() -> VaultItem {
        VaultItem {
            id: "bw-1".to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-14T00:00:00Z".to_owned(),
            organization_id: Some("org-1".to_owned()),
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            browser_fillable: true,
            name: "GitHub".to_owned(),
            notes: Some("notes".to_owned()),
            login: Some(DecryptedLogin {
                username: Some("octocat".to_owned()),
                password: Some("hunter2".to_owned()),
                totp: Some("JBSWY3DPEHPK3PXP".to_owned()),
                uris: vec![
                    DecryptedUri::new("https://github.com", Some(0)),
                    DecryptedUri::new("https://api.github.com", None),
                ],
                passkeys: vec![DecryptedPasskey {
                    credential_id: "b64.AAEC".to_owned(),
                    rp_id: "github.com".to_owned(),
                    user_handle: "b64.dXNlcg".to_owned(),
                    private_key_pkcs8: "pkcs8".to_owned(),
                    sign_count: 4,
                    key_algorithm: Some("ECDSA".to_owned()),
                    key_curve: Some("P-256".to_owned()),
                }],
            }),
            fields: vec![
                DecryptedField {
                    name: "token".to_owned(),
                    value: "ghp_secret".to_owned(),
                    field_type: 1,
                },
                DecryptedField {
                    name: "enabled".to_owned(),
                    value: "true".to_owned(),
                    field_type: 2,
                },
            ],
        }
    }

    #[test]
    fn vault_items_round_trip_losslessly() -> TestResult {
        let original = sample_item();
        let neutral = NeutralItem::from(original.clone());
        assert_eq!(neutral.item_id, "bw-1");
        assert_eq!(neutral.kind, VaultItemKind::Login);
        assert!(neutral.fields.first().is_some_and(|f| f.hidden));
        assert!(neutral.fields.get(1).is_some_and(|f| !f.hidden));
        let passkey = neutral
            .login
            .as_ref()
            .and_then(|l| l.passkeys.first())
            .ok_or("passkey")?;
        assert!(passkey.synced);
        assert_eq!(passkey.key_curve.as_deref(), Some("P-256"));
        let meta = BitwardenItemMeta::from_bytes(&neutral.provider_meta)?;
        assert_eq!(meta.uri_match_types, vec![Some(0), None]);
        assert_eq!(meta.field_types, vec![1, 2]);
        assert_eq!(VaultItem::try_from(&neutral)?, original);

        // Without extra Bitwarden detail the metadata is exactly the legacy v1 JSON.
        let mut plain = original.clone();
        if let Some(login) = plain.login.as_mut() {
            for uri in &mut login.uris {
                uri.match_type = None;
            }
        }
        plain.fields.truncate(1);
        let neutral = NeutralItem::from(plain.clone());
        assert_eq!(
            neutral.provider_meta,
            br#"{"org_id":"org-1","folder_id":null,"collection_ids":["col-agents"],"cipher_type":1}"#
        );
        assert_eq!(VaultItem::try_from(&neutral)?, plain);

        // Card items keep their cipher type through the SecureNote kind.
        let mut card = original;
        card.cipher_type = 3;
        card.login = None;
        let neutral = NeutralItem::from(card.clone());
        assert_eq!(neutral.kind, VaultItemKind::SecureNote);
        assert_eq!(VaultItem::try_from(&neutral)?, card);
        Ok(())
    }

    #[test]
    fn mismatched_or_forged_metadata_is_refused() {
        let mut neutral = NeutralItem::from(sample_item());
        neutral.fields.pop();
        assert!(matches!(
            VaultItem::try_from(&neutral),
            Err(VaultError::InvalidItem(_))
        ));

        let mut neutral = NeutralItem::from(sample_item());
        neutral.provider_meta =
            br#"{"cipher_type":1,"org_id":null,"folder_id":null,"collection_ids":[]}"#.to_vec();
        assert!(matches!(
            VaultItem::try_from(&neutral),
            Err(VaultError::InvalidItem(ref m)) if m.contains("canonical")
        ));

        let mut neutral = NeutralItem::from(sample_item());
        neutral.kind = VaultItemKind::Secret;
        assert!(VaultItem::try_from(&neutral).is_err());
    }

    fn config(store_vault: &str) -> BitwardenProviderConfig {
        BitwardenProviderConfig {
            id: "bw".to_owned(),
            store_vault_id: Some(store_vault.to_owned()),
            allowed_folder_ids: HashSet::from(["folder-latch".to_owned()]),
            capture_folder_id: Some("folder-latch".to_owned()),
            ..BitwardenProviderConfig::default()
        }
    }

    #[test]
    fn config_refuses_empty_scope_and_pruned_write_targets() {
        let empty = BitwardenProviderConfig {
            id: "bw".to_owned(),
            ..BitwardenProviderConfig::default()
        };
        assert!(matches!(empty.validate(), Err(VaultError::Config(_))));

        let mut bad_capture = config("bw");
        bad_capture.capture_folder_id = Some("elsewhere".to_owned());
        assert!(bad_capture.validate().is_err());

        let mut login = config("bw");
        login.login_folder_id = Some("personal".to_owned());
        assert!(login.validate().is_err());
        login.include_personal_logins = true;
        assert!(login.validate().is_ok());
    }

    fn personal_cipher(
        key: &SymmetricKey,
        id: &str,
        folder: &str,
    ) -> Result<SyncCipher, Box<dyn std::error::Error>> {
        Ok(SyncCipher {
            reprompt: 0,
            attachments: Vec::new(),
            id: id.to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-14T00:00:00Z".to_owned(),
            deleted_date: None,
            organization_id: None,
            folder_id: Some(folder.to_owned()),
            collection_ids: Vec::new(),
            key: None,
            data: None,
            name: Some(key.encrypt(id.as_bytes())?),
            notes: None,
            login: Some(CipherLogin {
                username: Some(key.encrypt(format!("{id}-user").as_bytes())?),
                password: Some(key.encrypt(format!("{id}-pw").as_bytes())?),
                totp: Some(key.encrypt(b"JBSWY3DPEHPK3PXP")?),
                uris: vec![CipherLoginUri {
                    uri: Some(key.encrypt(b"https://example.com")?),
                    r#match: Some(3),
                }],
                fido2_credentials: Vec::new(),
            }),
            fields: Vec::new(),
        })
    }

    fn provider(store_vault: &str) -> Result<BitwardenVaultProvider, Box<dyn std::error::Error>> {
        let store = Arc::new(Mutex::new(VaultStore::open_in_memory(
            VaultMasterKey::generate()?,
        )?));
        let client = BitwardenClient::new(ClientConfig::new("http://127.0.0.1:9", "dev"))?;
        Ok(BitwardenVaultProvider::new(
            config(store_vault),
            client,
            store,
        )?)
    }

    #[tokio::test]
    async fn sync_mirrors_scope_into_its_vault_and_prunes() -> TestResult {
        let key = SymmetricKey::generate_v1()?;
        let mut sync = SyncResponse {
            profile: SyncProfile {
                id: "u1".to_owned(),
                email: "u@example.invalid".to_owned(),
                key: String::new(),
                private_key: None,
                organizations: Vec::new(),
            },
            folders: vec![SyncFolder {
                id: "folder-latch".to_owned(),
                name: key.encrypt(b"latch")?,
                revision_date: String::new(),
            }],
            collections: Vec::new(),
            ciphers: vec![
                personal_cipher(&key, "in-1", "folder-latch")?,
                personal_cipher(&key, "in-2", "folder-latch")?,
                personal_cipher(&key, "out-1", "folder-other")?,
            ],
        };

        // The `default` store vault keeps `load_cached_item` working on the mirror.
        let bw = provider("default")?;
        let report = bw.apply_sync(&sync, &key)?;
        assert_eq!(report.items_synced, 2);
        assert_eq!(report.items_skipped_out_of_scope, 1);
        {
            let store = lock(bw.store())?;
            let cached = load_cached_item(&store, "in-1")?.ok_or("cached mirror item")?;
            assert_eq!(
                cached.login.as_ref().and_then(|l| l.password.as_deref()),
                Some("in-1-pw")
            );
            assert_eq!(store.list_neutral_metadata(Some("default"))?.len(), 2);
        }

        let item = bw.get_item("in-1").await?.ok_or("in-1")?;
        assert_eq!(item.vault_id, "bw");
        assert_eq!(
            item.login.as_ref().map(|l| l.uris.clone()),
            Some(vec!["https://example.com".to_owned()])
        );
        assert_eq!(
            BitwardenItemMeta::from_bytes(&item.provider_meta)?.uri_match_types,
            vec![Some(3)]
        );

        let password = bw.resolve_field("in-2", "password").await?;
        assert_eq!(password.value.as_str(), "in-2-pw");
        let totp = bw.resolve_field("in-2", "totp").await?;
        assert_eq!(totp.value.len(), 6);
        assert_ne!(totp.value.as_str(), "JBSWY3DPEHPK3PXP");
        assert!(matches!(
            bw.resolve_field("out-1", "password").await,
            Err(VaultError::NotFound(_))
        ));

        sync.ciphers.remove(1);
        let report = bw.apply_sync(&sync, &key)?;
        assert_eq!(report.items_pruned, 1);
        assert!(bw.get_item("in-2").await?.is_none());

        // A failed decryption leaves the mirror untouched.
        let mut tampered = sync.clone();
        if let Some(cipher) = tampered.ciphers.first_mut() {
            cipher.name = Some(SymmetricKey::generate_v1()?.encrypt(b"x")?);
        }
        assert!(bw.apply_sync(&tampered, &key).is_err());
        assert!(bw.get_item("in-1").await?.is_some());

        // A dedicated store vault is isolated from the `default` store vault.
        let isolated = provider("bw")?;
        isolated.apply_sync(&sync, &key)?;
        {
            let store = lock(isolated.store())?;
            assert!(store.list_neutral_metadata(Some("default"))?.is_empty());
            assert_eq!(store.list_neutral_metadata(Some("bw"))?.len(), 1);
            assert!(load_cached_item(&store, "in-1")?.is_none());
        }
        assert_eq!(isolated.list_metadata().await?.len(), 1);
        Ok(())
    }

    fn folder_sync(
        key: &SymmetricKey,
        ciphers: Vec<SyncCipher>,
    ) -> Result<SyncResponse, Box<dyn std::error::Error>> {
        Ok(SyncResponse {
            profile: SyncProfile {
                id: "u1".to_owned(),
                email: "u@example.invalid".to_owned(),
                key: String::new(),
                private_key: None,
                organizations: Vec::new(),
            },
            folders: vec![SyncFolder {
                id: "folder-latch".to_owned(),
                name: key.encrypt(b"latch")?,
                revision_date: String::new(),
            }],
            collections: Vec::new(),
            ciphers,
        })
    }

    /// Both sync paths (the registry provider and `apply_sync_response_with_user_key`) replace
    /// stale mirror rows in place with fresh neutral v2 rows, keep `local` rows sharing the store
    /// vault, and export everything as v2.
    #[tokio::test]
    async fn syncs_replace_stale_mirror_rows_and_keep_local_rows() -> TestResult {
        let key = SymmetricKey::generate_v1()?;
        let sync = folder_sync(
            &key,
            vec![
                personal_cipher(&key, "in-1", "folder-latch")?,
                personal_cipher(&key, "in-2", "folder-latch")?,
            ],
        )?;
        let mut stale = sample_item();
        stale.id = "in-1".to_owned();
        stale.revision_date = "2026-01-01T00:00:00Z".to_owned();
        let mut gone = sample_item();
        gone.id = "gone".to_owned();

        for direct_sync in [false, true] {
            let bw = provider("default")?;
            let local =
                LocalVaultProvider::with_store_vault("personal", "default", bw.store().clone())?;
            let note = local
                .create_item(&CreateItemRequest {
                    name: "Deploy".to_owned(),
                    kind: VaultItemKind::Secret,
                    login: None,
                    notes: None,
                    fields: vec![NeutralField::new("key", "deploy-value", true)],
                    browser_fillable: None,
                })
                .await?;
            {
                let store = lock(bw.store())?;
                for item in [&stale, &gone] {
                    write_mirror_item(&store, "default", item)?;
                }
            }

            let report = if direct_sync {
                let store = lock(bw.store())?;
                BitwardenClient::apply_sync_response_with_user_key(
                    &sync,
                    &key,
                    &store,
                    &bw.config().sync_options(),
                )?
            } else {
                bw.apply_sync(&sync, &key)?
            };
            assert_eq!(report.items_synced, 2, "direct sync: {direct_sync}");
            assert_eq!(report.items_pruned, 1, "direct sync: {direct_sync}");

            {
                let store = lock(bw.store())?;
                let rows = store.list_neutral_metadata(None)?;
                let mut ids: Vec<_> = rows.iter().map(|r| r.item_id.clone()).collect();
                ids.sort();
                let mut expected = vec!["in-1".to_owned(), "in-2".to_owned(), note.item_id.clone()];
                expected.sort();
                assert_eq!(ids, expected, "direct sync: {direct_sync}");
                let upgraded = load_cached_item(&store, "in-1")?.ok_or("in-1")?;
                assert_eq!(upgraded.revision_date, "2026-12-14T00:00:00Z");
                assert_eq!(
                    upgraded.login.as_ref().and_then(|l| l.password.as_deref()),
                    Some("in-1-pw")
                );

                let backup_key = BackupKey::RawKey([3; 32]);
                let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
                restored.import_backup(&store.export_neutral_backup(&backup_key)?, &backup_key)?;
                assert_eq!(restored.list_neutral_metadata(None)?, rows);
            }

            assert_eq!(local.list_items().await?.len(), 3);
            assert_eq!(local.get_item(&note.item_id).await?, Some(note.clone()));
            let item = bw.get_item("in-1").await?.ok_or("in-1 via provider")?;
            assert_eq!(
                BitwardenItemMeta::from_bytes(&item.provider_meta)?.uri_match_types,
                vec![Some(3)]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn create_needs_an_unlocked_user_key_and_a_target_folder() -> TestResult {
        let bw = provider("bw")?;
        let note = CreateItemRequest {
            name: "Deploy key".to_owned(),
            kind: VaultItemKind::Secret,
            login: None,
            notes: None,
            fields: vec![NeutralField::new("key", "value", true)],
            browser_fillable: None,
        };
        assert!(matches!(
            bw.create_item(&note).await,
            Err(VaultError::Locked)
        ));
        let mut login = note.clone();
        login.kind = VaultItemKind::Login;
        assert!(matches!(
            bw.create_item(&login).await,
            Err(VaultError::Unsupported(_))
        ));

        let item = build_vault_item(&note, "folder-latch");
        assert_eq!(item.cipher_type, 2);
        assert_eq!(item.folder_id.as_deref(), Some("folder-latch"));
        assert!(!item.browser_fillable);
        assert_eq!(item.fields.len(), 1);

        let mut fillable_note = note.clone();
        fillable_note.browser_fillable = Some(true);
        let item = build_vault_item(&fillable_note, "folder-latch");
        assert!(item.browser_fillable);
        assert!(
            item.fields
                .iter()
                .any(|f| f.name == BROWSER_FILLABLE_FIELD && f.value == "true")
        );
        Ok(())
    }
}
