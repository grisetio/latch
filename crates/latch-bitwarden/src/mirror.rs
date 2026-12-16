//! Rows of Latch's encrypted `VaultStore` that mirror Bitwarden items.
//!
//! Every Bitwarden sync writes through this module, so there is one encoding of a mirrored row:
//! a neutral v2 record whose payload is the decrypted `VaultItem` JSON and whose
//! `provider_meta_bytes` are the canonical [`BitwardenItemMeta`] of the cipher. The four-field
//! form of that metadata matches the canonical JSON projected from pre-existing v1 rows, so a
//! mirrored row in the `default` store vault stays readable through [`crate::load_cached_item`].

use crate::client::DecryptedSync;
use crate::error::BitwardenError;
use crate::kind::cipher_kind_label;
use crate::models::{SyncReport, VaultItem};
use latch_crypto::store::{NeutralItemMetadata, VaultStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::Zeroize as _;

/// The store vault the legacy (pre-registry) sync path mirrors into.
pub const LEGACY_STORE_VAULT: &str = "default";

/// Bitwarden facts of one item, encoded as canonical JSON in provider metadata.
///
/// The first four fields match the canonical JSON projected from pre-existing v1 rows.
/// `uri_match_types` and `field_types` appear only when they carry information a neutral item
/// cannot express (a URI match type, or a Boolean or Linked custom field).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitwardenItemMeta {
    pub org_id: Option<String>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub cipher_type: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_match_types: Vec<Option<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_types: Vec<u8>,
}

impl BitwardenItemMeta {
    /// The four-field metadata of `item`. Match types and field types stay in the payload.
    pub fn of_item(item: &VaultItem) -> Self {
        Self {
            org_id: item.organization_id.clone(),
            folder_id: item.folder_id.clone(),
            collection_ids: item.collection_ids.clone(),
            cipher_type: item.cipher_type,
            uri_match_types: Vec::new(),
            field_types: Vec::new(),
        }
    }

    /// Parses canonical metadata; any other encoding of the same facts is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BitwardenError> {
        let meta: Self = serde_json::from_slice(bytes).map_err(|e| {
            BitwardenError::InvalidProviderMeta(format!("not Bitwarden provider metadata: {e}"))
        })?;
        if meta.to_bytes() != bytes {
            return Err(BitwardenError::InvalidProviderMeta(
                "Bitwarden provider metadata is not canonical".to_owned(),
            ));
        }
        Ok(meta)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // Serializing a struct of strings, integers, and vectors cannot fail.
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// Whether a stored row belongs to a Bitwarden mirror: every pre-existing v1 row projected to
/// neutral metadata, and every v2 row whose provider metadata is canonical [`BitwardenItemMeta`].
/// Rows of other providers (for example `local` items sharing the store vault) are never
/// overwritten or pruned by a sync.
pub fn is_mirror_row(meta: &NeutralItemMetadata) -> bool {
    BitwardenItemMeta::from_bytes(&meta.provider_meta_bytes).is_ok()
}

/// The neutral v2 row metadata of `item` in store vault `vault_id`.
pub fn mirror_row_metadata(item: &VaultItem, vault_id: &str) -> NeutralItemMetadata {
    NeutralItemMetadata {
        item_id: item.id.clone(),
        vault_id: vault_id.to_owned(),
        revision_date: item.revision_date.clone(),
        kind: cipher_kind_label(item.cipher_type).to_owned(),
        browser_fillable: item.browser_fillable,
        provider_meta_bytes: BitwardenItemMeta::of_item(item).to_bytes(),
    }
}

/// Writes `item` as a neutral v2 row of store vault `vault_id`. A row with the same
/// `(vault_id, item_id)`, including a legacy v1 row, is replaced in place.
pub fn write_mirror_item(
    store: &VaultStore,
    vault_id: &str,
    item: &VaultItem,
) -> Result<(), BitwardenError> {
    let row = mirror_row_metadata(item, vault_id);
    let mut json = serde_json::to_vec(item)?;
    let written = store.put_neutral_item(&row, &json);
    json.zeroize();
    Ok(written?)
}

/// Replaces the Bitwarden mirror in store vault `vault_id` with an already decrypted sync: writes
/// every item as a neutral v2 row, then prunes mirror rows the sync no longer contains. Rows of
/// other providers in the vault are kept, and a sync that would overwrite one fails before the
/// first write.
pub fn apply_decrypted_sync(
    store: &VaultStore,
    vault_id: &str,
    decrypted: &DecryptedSync,
) -> Result<SyncReport, BitwardenError> {
    let mut keep: HashSet<String> = HashSet::with_capacity(decrypted.items.len());
    for row in store.list_neutral_metadata(Some(vault_id))? {
        if !is_mirror_row(&row) {
            keep.insert(row.item_id);
        }
    }
    if let Some(item) = decrypted.items.iter().find(|item| keep.contains(&item.id)) {
        return Err(BitwardenError::MirrorConflict {
            vault_id: vault_id.to_owned(),
            item_id: item.id.clone(),
        });
    }
    for item in &decrypted.items {
        write_mirror_item(store, vault_id, item)?;
        keep.insert(item.id.clone());
    }
    let mut report = decrypted.report.clone();
    report.items_pruned = store.prune_vault_except(vault_id, &keep)?;
    Ok(report)
}
