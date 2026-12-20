use crate::client::DecryptedSync;
use crate::error::BitwardenError;
use crate::kind::cipher_kind_label;
use crate::models::{SyncReport, VaultItem};
use latch_crypto::store::{NeutralItemMetadata, VaultStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::Zeroize as _;

pub const LEGACY_STORE_VAULT: &str = "default";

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
        serde_json::to_vec(self).unwrap_or_default()
    }
}

pub fn is_mirror_row(meta: &NeutralItemMetadata) -> bool {
    BitwardenItemMeta::from_bytes(&meta.provider_meta_bytes).is_ok()
}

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
