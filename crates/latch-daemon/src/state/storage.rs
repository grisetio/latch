//! Read both generations of the encrypted store using authenticated row metadata.
use super::*;
use latch_bitwarden::BitwardenItemMeta;
use latch_vault::{LOCAL_PROVIDER_META, NeutralItem, VaultError, decode_row, write_local_row};

// A named primary provider is an alias for the original database vault.
// Additional named providers without a default flag keep their own rows.
fn explicit_primary(cfg: &DaemonConfig) -> Option<&str> {
    let backend = cfg.effective_vault_backend();
    cfg.default_provider()
        .filter(|provider| provider.matches_backend(backend))
        .map(|provider| provider.entry().0)
}

pub(super) fn canonical_store_vault<'a>(cfg: &DaemonConfig, id: &'a str) -> &'a str {
    if id == explicit_primary(cfg).unwrap_or(cfg.effective_vault_backend().as_str()) {
        LEGACY_STORE_VAULT
    } else {
        id
    }
}

/// Logical provider for an omitted vault ID, before mapping aliases to stored rows.
pub fn default_vault_id(cfg: &DaemonConfig) -> &str {
    cfg.default_provider()
        .map_or(LEGACY_STORE_VAULT, |provider| provider.entry().0)
}

pub(crate) fn default_store_vault(cfg: &DaemonConfig) -> &str {
    canonical_store_vault(cfg, default_vault_id(cfg))
}

pub(crate) fn logical_vault_id<'a>(cfg: &'a DaemonConfig, store_vault: &'a str) -> &'a str {
    if store_vault == LEGACY_STORE_VAULT {
        return explicit_primary(cfg).unwrap_or(LEGACY_STORE_VAULT);
    }
    store_vault
}

pub(super) fn binding_vault<'a>(cfg: &DaemonConfig, id: Option<&'a str>) -> &'a str {
    id.map_or(LEGACY_STORE_VAULT, |id| canonical_store_vault(cfg, id))
}

// A restored literal row shadowed by a primary alias cannot be selected
// through that alias. Never advertise it as the primary's credential.
pub(super) fn visible_store_vault(cfg: &DaemonConfig, vault: &str) -> bool {
    vault != OAUTH_OVERLAY_VAULT && canonical_store_vault(cfg, vault) == vault
}

pub(super) fn load_row(
    store: &VaultStore,
    vault: &str,
    id: &str,
) -> Result<Option<NeutralItem>, VaultError> {
    store
        .get_neutral_item(vault, id)?
        .map(|(meta, bytes)| decode_row(&meta, &bytes, vault))
        .transpose()
}

pub(super) fn restrictive_uris(meta: &BitwardenItemMeta) -> bool {
    meta.uri_match_types
        .iter()
        .any(|mode| !matches!(mode, None | Some(0)))
}

// Existing policy and signer code uses VaultItem. Only Bitwarden's provider
// metadata encodes URI match types and custom field types.
pub(super) fn policy_item(mut item: NeutralItem) -> Result<VaultItem, VaultError> {
    if item.provider_meta == LOCAL_PROVIDER_META {
        item.provider_meta.clear();
    }
    VaultItem::try_from(&item)
}

pub(super) fn load_default_item(
    store: &VaultStore,
    id: &str,
) -> Result<Option<VaultItem>, VaultError> {
    load_row(store, LEGACY_STORE_VAULT, id)?
        .map(policy_item)
        .transpose()
}

pub(super) fn neutral_summary(item: &NeutralItem) -> VaultItemSummary {
    VaultItemSummary {
        id: item.item_id.clone(),
        name: item.name.clone(),
        kind: item.kind,
        uris: item
            .login
            .as_ref()
            .map(|login| login.uris.clone())
            .unwrap_or_default(),
        field_names: item.fields.iter().map(|field| field.name.clone()).collect(),
        browser_fillable: item.browser_fillable,
    }
}

// Keep ordinary default IDs stable. Length-prefix vault IDs to make the pair
// unambiguous even if a component contains separators or starts with '@'.
pub(super) fn bound_item_id(vault: &str, id: &str) -> String {
    if vault == LEGACY_STORE_VAULT && !id.starts_with('@') {
        id.to_owned()
    } else {
        format!("@{}:{vault}:{id}", vault.len())
    }
}

pub(super) fn approval_target(cfg: &DaemonConfig, vault: &str, target: String) -> String {
    let vault = logical_vault_id(cfg, vault);
    if vault == LEGACY_STORE_VAULT {
        target
    } else {
        format!("vault={} {target}", sanitize_display_item_name(vault))
    }
}

impl DaemonState {
    // Both sync paths replace the entire mirror while holding the store lock.
    // Reconcile just the outstanding rotations before releasing that lock.
    pub(super) fn apply_mirror_sync<T>(
        &self,
        store: &VaultStore,
        apply: impl FnOnce() -> Result<T, BitwardenError>,
    ) -> Result<T, DaemonError> {
        let result = apply()?;
        self.reconcile_rotations(store, Some(LEGACY_STORE_VAULT))?;
        Ok(result)
    }

    /// Import a decrypted item. Preserve Bitwarden-only facts, in particular
    /// collection scope and restrictive URI match modes, on mirror imports.
    pub fn store_vault_item(&self, item: &VaultItem) -> Result<(), DaemonError> {
        let mirror = item.organization_id.is_some()
            || item.folder_id.is_some()
            || !item.collection_ids.is_empty()
            || !matches!(item.cipher_type, 1 | 2)
            || item.fields.iter().any(|f| f.field_type > 1)
            || item
                .login
                .iter()
                .flat_map(|l| &l.uris)
                .any(|u| u.match_type.unwrap_or_default() != 0);
        self.store_created_item(
            item,
            if mirror {
                VaultBackend::Bitwarden
            } else {
                VaultBackend::Local
            },
        )
    }

    pub(super) fn store_created_item(
        &self,
        item: &VaultItem,
        backend: VaultBackend,
    ) -> Result<(), DaemonError> {
        {
            let slot = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".into()))?;
            let store = slot
                .as_ref()
                .and_then(|store| store.lock().ok())
                .ok_or_else(|| DaemonError::Config("vault is locked".into()))?;
            match backend {
                VaultBackend::Local => {
                    let neutral = NeutralItem::from(item.clone());
                    write_local_row(&store, LEGACY_STORE_VAULT, &neutral)?;
                }
                VaultBackend::Bitwarden => {
                    latch_bitwarden::write_mirror_item(&store, LEGACY_STORE_VAULT, item)?;
                }
            }
        }
        self.rebuild_runtime_bindings()
    }
}

// An omitted vault resolves only when the default vault contains the item or a
// single other vault can be identified.
pub(super) fn choose_vault<'a>(
    candidates: impl Iterator<Item = &'a str>,
    default_vault: &str,
) -> CaptureResult<Option<&'a str>> {
    let mut selected = None;
    let mut ambiguous = false;
    for vault in candidates {
        if vault == default_vault {
            return Ok(Some(vault));
        }
        ambiguous |= selected.replace(vault).is_some();
    }
    if ambiguous {
        return Err(capture_denied("ambiguous vault item ID, specify vault_id"));
    }
    Ok(selected)
}

pub(super) fn static_item(
    store: &VaultStore,
    vault: &str,
    id: &str,
) -> CaptureResult<Option<(String, VaultItem)>> {
    if vault == OAUTH_OVERLAY_VAULT {
        return Err(capture_denied("reserved vault"));
    }
    load_row(store, vault, id)
        .and_then(|item| item.map(policy_item).transpose())
        .map(|item| item.map(|item| (vault.to_owned(), item)))
        .map_err(|_| capture_error("cannot read vault item"))
}
