//! All routes for one grant share the proxy's refresh lock. The callback
//! commits the new token set before the proxy exposes the access token.
use super::*;
use latch_proxy::OAuth2TokenUpdate;
use latch_vault::{
    LOCAL_PROVIDER_META, NeutralField, NeutralItem, SharedVaultStore, write_local_row,
};

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Grant {
    pub vault: String,
    pub item_id: String,
    pub token_url: Option<String>,
    pub client_id: Option<String>,
}

pub(super) type Exchanges = Arc<Mutex<HashMap<Grant, Entry>>>;

pub(super) struct Entry {
    store: Weak<Mutex<VaultStore>>,
    exchanger: Arc<OAuth2AuthorizationCodeExchanger>,
    fingerprint: Fingerprint,
}

// Grant already keys the exchange by token URL and client ID. Only the
// remaining OAuth inputs can change its token set or refresh credentials.
#[derive(PartialEq, Eq)]
pub(super) struct Fingerprint {
    client_secret: Option<String>,
    refresh: Option<String>,
    access: Option<String>,
    expires_at: Option<i64>,
}

impl Fingerprint {
    pub fn new(
        client_secret: Option<&SecretString>,
        refresh: Option<&SecretString>,
        access: Option<&SecretString>,
        expires_at: Option<i64>,
    ) -> Self {
        let hash = |secret: &SecretString| token_hash(secret.as_str());
        Self {
            client_secret: client_secret.map(hash),
            refresh: refresh.map(hash),
            access: access.map(hash),
            expires_at,
        }
    }
}

fn header_view(
    base: &Arc<OAuth2AuthorizationCodeExchanger>,
    cap: &CapabilityConfig,
) -> Arc<OAuth2AuthorizationCodeExchanger> {
    let prefix = cap.header_prefix.as_deref().unwrap_or("Bearer ");
    if base.header_name == cap.slot_header && base.prefix == prefix {
        return Arc::clone(base);
    }
    Arc::new(base.with_header_slot(&cap.slot_header, prefix))
}

impl DaemonState {
    pub(super) fn oauth_exchanger(
        &self,
        store: &SharedVaultStore,
        key: Grant,
        cap: &CapabilityConfig,
        fingerprint: Fingerprint,
        create: impl FnOnce(&Grant) -> Option<OAuth2AuthorizationCodeExchanger>,
    ) -> Option<Arc<OAuth2AuthorizationCodeExchanger>> {
        let owner = Arc::downgrade(store);
        let mut cache = self.oauth2_auth_code_exchangers.lock().ok()?;
        if let Some(entry) = cache
            .get(&key)
            .filter(|e| e.store.ptr_eq(&owner) && e.fingerprint == fingerprint)
        {
            return Some(header_view(&entry.exchanger, cap));
        }
        let exchanger = create(&key)?;
        let store = owner.clone();
        let registry = Arc::downgrade(&self.secret_registry);
        let exchanges = Arc::downgrade(&self.oauth2_auth_code_exchangers);
        let callback_key = key.clone();
        let exchanger = Arc::new_cyclic(|this: &Weak<OAuth2AuthorizationCodeExchanger>| {
            let this = this.clone();
            exchanger.with_rotation_callback(Arc::new(move |update| {
                let failed = || "OAuth2 grant unavailable".to_owned();
                let store = store.upgrade().ok_or_else(failed)?;
                let registry = registry.upgrade().ok_or_else(failed)?;
                let exchanges = exchanges.upgrade().ok_or_else(failed)?;
                // Same order as route construction. A late refresh cannot
                // write into a replacement item, policy or unlocked store.
                let store = store.lock().map_err(|_| failed())?;
                let mut registry = registry.write().map_err(|_| failed())?;
                let mut cache = exchanges.lock().map_err(|_| failed())?;
                let entry = cache
                    .get_mut(&callback_key)
                    .filter(|e| this.ptr_eq(&Arc::downgrade(&e.exchanger)))
                    .ok_or_else(failed)?;
                entry
                    .persist(&store, &callback_key, &update)
                    .ok_or_else(failed)?;
                let grant = format!("oauth2:{}:{}", callback_key.vault, callback_key.item_id);
                registry.register_runtime(format!("{grant}:access_token"), &update.access_token);
                if let Some(refresh) = &update.refresh_token {
                    registry.register_runtime(format!("{grant}:refresh_token"), refresh);
                }
                Ok(())
            }))
        });
        let view = header_view(&exchanger, cap);
        cache.insert(
            key,
            Entry {
                store: owner,
                exchanger,
                fingerprint,
            },
        );
        Some(view)
    }

    // Without a fresh server snapshot (unlock or restore), also recover a
    // crash between writing the encrypted rotation and updating its mirror.
    pub(super) fn reconcile_rotations(
        &self,
        store: &VaultStore,
        synced_vault: Option<&str>,
    ) -> Result<(), DaemonError> {
        for row in store.list_neutral_metadata(Some(OAUTH_OVERLAY_VAULT))? {
            let (vault, id) = row.item_id.split_once(':').ok_or_else(invalid_overlay)?;
            let vault = vault.replace("%3A", ":").replace("%25", "%");
            if synced_vault.is_some_and(|v| v != vault) {
                continue;
            }
            let Some(neutral) = load_row(store, &vault, id)? else {
                // Out-of-scope ciphers can reappear with the same spent token.
                continue;
            };
            if neutral.provider_meta == LOCAL_PROVIDER_META {
                store.delete_neutral_item(OAUTH_OVERLAY_VAULT, &row.item_id)?;
                continue;
            }
            let mut item = policy_item(neutral)?;
            let overlay =
                load_row(store, OAUTH_OVERLAY_VAULT, &row.item_id)?.ok_or_else(invalid_overlay)?;
            let current = refresh_hash(&item);
            if current.as_deref() == Some(overlay_value(&overlay, "base_refresh_hash")?)
                || (synced_vault.is_none()
                    && current.as_deref()
                        == Some(overlay_value(&overlay, "previous_refresh_hash")?))
            {
                let update = OAuth2TokenUpdate {
                    access_token: overlay_value(&overlay, "access_token")?.into(),
                    refresh_token: Some(overlay_value(&overlay, "refresh_token")?.into()),
                    expires_at_unix: overlay_value(&overlay, "expires_at_unix")?
                        .parse()
                        .map_err(|_| invalid_overlay())?,
                };
                apply_tokens(&mut item, &update);
                latch_bitwarden::write_mirror_item(store, &vault, &item)?;
            } else if synced_vault.is_some()
                || current != Some(token_hash(overlay_value(&overlay, "refresh_token")?))
            {
                // A new server grant or an unrelated replacement supersedes
                // every view over the old one.
                store.delete_neutral_item(OAUTH_OVERLAY_VAULT, &row.item_id)?;
                self.oauth2_auth_code_exchangers
                    .lock()
                    .map_err(|_| DaemonError::Config("OAuth2 cache lock poisoned".into()))?
                    .retain(|key, _| key.vault != vault || key.item_id != id);
            }
        }
        Ok(())
    }
}

fn invalid_overlay() -> DaemonError {
    DaemonError::Config("invalid OAuth2 rotation record".into())
}

fn overlay_value<'a>(item: &'a NeutralItem, name: &str) -> Result<&'a str, DaemonError> {
    item.fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
        .ok_or_else(invalid_overlay)
}

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn refresh_hash(item: &VaultItem) -> Option<String> {
    let field = item.fields.iter().find(|f| f.name == "refresh_token")?;
    Some(token_hash(&field.value))
}

fn save_rotation(
    store: &VaultStore,
    vault: &str,
    item: &VaultItem,
    update: &OAuth2TokenUpdate,
) -> Result<(), DaemonError> {
    let vault = vault.replace('%', "%25").replace(':', "%3A");
    let id = format!("{vault}:{}", item.id);
    let previous = refresh_hash(item).ok_or_else(invalid_overlay)?;
    // The mirror already contains the last rotation. Keep the original
    // server hash across successive refreshes, including after a restart.
    let old = load_row(store, OAUTH_OVERLAY_VAULT, &id)?;
    let base = match &old {
        Some(overlay) => overlay_value(overlay, "base_refresh_hash")?,
        None => &previous,
    };
    let refresh = update.refresh_token.as_ref().ok_or_else(invalid_overlay)?;
    let overlay = NeutralItem {
        item_id: id,
        vault_id: OAUTH_OVERLAY_VAULT.into(),
        kind: VaultItemKind::Secret,
        name: String::new(),
        revision_date: item.revision_date.clone(),
        browser_fillable: false,
        login: None,
        notes: None,
        fields: vec![
            NeutralField::new("base_refresh_hash", base, true),
            NeutralField::new("previous_refresh_hash", previous, true),
            NeutralField::new("access_token", update.access_token.as_str(), true),
            NeutralField::new("refresh_token", refresh.as_str(), true),
            NeutralField::new("expires_at_unix", update.expires_at_unix.to_string(), true),
        ],
        provider_meta: LOCAL_PROVIDER_META.to_vec(),
    };
    write_local_row(store, OAUTH_OVERLAY_VAULT, &overlay)?;
    Ok(())
}

fn apply_tokens(item: &mut VaultItem, update: &OAuth2TokenUpdate) {
    let expiry = update.expires_at_unix.to_string();
    for (name, value) in [
        ("access_token", Some(update.access_token.as_str())),
        ("expires_at", Some(expiry.as_str())),
        (
            "refresh_token",
            update.refresh_token.as_ref().map(SecretString::as_str),
        ),
    ] {
        let Some(value) = value else { continue };
        if let Some(field) = item.fields.iter_mut().find(|f| f.name == name) {
            field.value.zeroize();
            value.clone_into(&mut field.value);
        } else {
            item.fields.push(DecryptedField {
                name: name.into(),
                value: value.into(),
                field_type: 1,
            });
        }
    }
}

impl Entry {
    fn persist(
        &mut self,
        store: &VaultStore,
        key: &Grant,
        update: &OAuth2TokenUpdate,
    ) -> Option<()> {
        let mut neutral = load_row(store, &key.vault, &key.item_id).ok()??;
        let mut item = policy_item(neutral.clone()).ok()?;
        // Sync reapplies outstanding rotations before releasing the store lock.
        // Compare against the token we spent, then merge into the latest row.
        if refresh_hash(&item) != self.fingerprint.refresh {
            return None;
        }
        let local = neutral.provider_meta == LOCAL_PROVIDER_META;
        if !local {
            save_rotation(store, &key.vault, &item, update).ok()?;
        }
        apply_tokens(&mut item, update);
        if local {
            // Retain the native kind, passkey sync flags and unrelated fields.
            neutral.fields = item
                .fields
                .iter()
                .map(|f| NeutralField::new(&f.name, f.value.as_str(), f.field_type == 1))
                .collect();
            write_local_row(store, &key.vault, &neutral).ok()?;
        } else {
            latch_bitwarden::write_mirror_item(store, &key.vault, &item).ok()?;
        }
        self.fingerprint.refresh = refresh_hash(&item);
        self.fingerprint.access = Some(token_hash(update.access_token.as_str()));
        self.fingerprint.expires_at = Some(update.expires_at_unix);
        Some(())
    }
}
