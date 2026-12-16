//! Shared logic of the Mirrored providers (`local`, `bitwarden`): reading and writing rows of
//! Latch's encrypted `VaultStore`, extracting fields, and signing passkeys in the broker.
//!
//! A row's payload format follows from its authenticated metadata, never from trial parsing:
//! rows whose `provider_meta_bytes` equal [`LOCAL_PROVIDER_META`] hold a neutral payload, and rows
//! carrying Bitwarden cipher metadata (including every legacy v1 row) hold a Bitwarden
//! `VaultItem`.

use crate::bitwarden::{neutral_from_vault_item, parse_provider_meta};
use crate::error::VaultError;
use crate::model::{
    NeutralField, NeutralItem, NeutralLogin, NeutralPasskey, PasskeySignRequest, PasskeySignature,
    ResolvedField,
};
use crate::uri::{FieldSelector, resolve_item_in_list};
use latch_bitwarden::VaultItem;
use latch_crypto::secret::{SecretBytes, SecretString};
use latch_crypto::store::{NeutralItemMetadata, VaultStore};
use latch_crypto::totp::TotpConfig;
use latch_crypto::{PasskeyAssertionInput, normalize_credential_id_bytes, sign_webauthn_assertion};
use latch_protocol::VaultItemKind;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// One `VaultStore` shared by every Mirrored provider bound to it.
pub type SharedVaultStore = Arc<Mutex<VaultStore>>;

/// Provider metadata of items the `local` provider writes (canonical JSON, bound into the AAD).
pub const LOCAL_PROVIDER_META: &[u8] = br#"{"format":"latch-neutral-v1"}"#;

pub(crate) fn lock(store: &SharedVaultStore) -> Result<MutexGuard<'_, VaultStore>, VaultError> {
    store
        .lock()
        .map_err(|_| VaultError::Config("vault store lock is poisoned".to_owned()))
}

/// Decodes one authenticated row into a neutral item bound to `vault_id`.
pub fn decode_row(
    meta: &NeutralItemMetadata,
    plaintext: &SecretBytes,
    vault_id: &str,
) -> Result<NeutralItem, VaultError> {
    if meta.provider_meta_bytes == LOCAL_PROVIDER_META {
        let payload: NeutralPayload = serde_json::from_slice(plaintext.as_slice())
            .map_err(|e| VaultError::InvalidItem(format!("item {}: {e}", meta.item_id)))?;
        let kind = kind_from_label(&meta.kind).ok_or_else(|| {
            VaultError::InvalidItem(format!(
                "item {} has unknown kind `{}`",
                meta.item_id, meta.kind
            ))
        })?;
        return Ok(payload.into_item(meta, kind, vault_id));
    }
    let legacy_local = meta.provider_meta_bytes == latch_crypto::store::LEGACY_LOCAL_V1_META;
    if !legacy_local {
        // Validates that the row carries Bitwarden cipher metadata before reading the payload.
        parse_provider_meta(&meta.provider_meta_bytes)?;
    }
    let item: VaultItem = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| VaultError::InvalidItem(format!("item {}: {e}", meta.item_id)))?;
    if item.id != meta.item_id {
        return Err(VaultError::InvalidItem(format!(
            "item {} holds the payload of item {}",
            meta.item_id, item.id
        )));
    }
    if legacy_local
        && (item.organization_id.is_some()
            || item.folder_id.is_some()
            || !item.collection_ids.is_empty())
    {
        return Err(VaultError::InvalidItem(format!(
            "item {} carries Bitwarden scope in a local v1 record",
            meta.item_id
        )));
    }
    let mut neutral = neutral_from_vault_item(item)?.with_vault(vault_id);
    if legacy_local {
        neutral.provider_meta = LOCAL_PROVIDER_META.to_vec();
    }
    // The authenticated metadata is authoritative for policy-relevant flags.
    neutral.browser_fillable = meta.browser_fillable;
    Ok(neutral)
}

pub(crate) fn read_all(
    store: &SharedVaultStore,
    store_vault: &str,
    vault_id: &str,
) -> Result<Vec<NeutralItem>, VaultError> {
    let store = lock(store)?;
    let mut items = Vec::new();
    for meta in store.list_neutral_metadata(Some(store_vault))? {
        // A row deleted between the two reads is simply skipped.
        if let Some((meta, plaintext)) = store.get_neutral_item(store_vault, &meta.item_id)? {
            items.push(decode_row(&meta, &plaintext, vault_id)?);
        }
    }
    Ok(items)
}

pub(crate) fn read_one(
    store: &SharedVaultStore,
    store_vault: &str,
    vault_id: &str,
    item_id: &str,
) -> Result<Option<NeutralItem>, VaultError> {
    let store = lock(store)?;
    store
        .get_neutral_item(store_vault, item_id)?
        .map(|(meta, plaintext)| decode_row(&meta, &plaintext, vault_id))
        .transpose()
}

pub(crate) fn find_item(
    store: &SharedVaultStore,
    store_vault: &str,
    vault_id: &str,
    query: &str,
) -> Result<NeutralItem, VaultError> {
    let items = read_all(store, store_vault, vault_id)?;
    resolve_item_in_list(&items, query).cloned()
}

/// Writes a `local` item as a v2 row with a neutral payload onto an already-locked store.
pub fn write_local_row(
    store: &VaultStore,
    store_vault: &str,
    item: &NeutralItem,
) -> Result<(), VaultError> {
    let meta = NeutralItemMetadata {
        item_id: item.item_id.clone(),
        vault_id: store_vault.to_owned(),
        revision_date: item.revision_date.clone(),
        kind: item.kind.as_str().to_owned(),
        browser_fillable: item.browser_fillable,
        provider_meta_bytes: LOCAL_PROVIDER_META.to_vec(),
    };
    let payload = NeutralPayload::from_item(item);
    let mut json = serde_json::to_vec(&payload)
        .map_err(|e| VaultError::InvalidItem(format!("cannot encode item: {e}")))?;
    let written = store
        .put_neutral_item(&meta, &json)
        .map_err(VaultError::from);
    json.zeroize();
    written
}

/// Writes a `local` item as a v2 row with a neutral payload.
pub(crate) fn write_local(
    store: &SharedVaultStore,
    store_vault: &str,
    item: &NeutralItem,
) -> Result<(), VaultError> {
    let store = lock(store)?;
    write_local_row(&store, store_vault, item)
}

fn kind_from_label(label: &str) -> Option<VaultItemKind> {
    [
        VaultItemKind::Login,
        VaultItemKind::SecureNote,
        VaultItemKind::Secret,
    ]
    .into_iter()
    .find(|kind| kind.as_str() == label)
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Extracts `selector` from `item`. TOTP seeds (the login TOTP, or a custom field holding an
/// `otpauth://` URI) yield the code current at `now`, never the seed.
pub(crate) fn extract_field(
    item: &NeutralItem,
    selector: &FieldSelector,
    now: u64,
) -> Result<ResolvedField, VaultError> {
    let missing = || {
        VaultError::NotFound(format!(
            "item {} has no `{}` field",
            item.item_id,
            selector.spec()
        ))
    };
    let login = item.login.as_ref();
    let (value, totp_remaining_secs) = match selector {
        FieldSelector::Username => (
            SecretString::new(login.and_then(|l| l.username.clone()).ok_or_else(missing)?),
            None,
        ),
        FieldSelector::Password => (
            login.and_then(|l| l.password.clone()).ok_or_else(missing)?,
            None,
        ),
        FieldSelector::Totp => {
            let seed = login.and_then(|l| l.totp.as_ref()).ok_or_else(missing)?;
            let (code, remaining) = totp_code(seed, now)?;
            (code, Some(remaining))
        }
        FieldSelector::Custom(name) => {
            let matches: Vec<&NeutralField> =
                item.fields.iter().filter(|f| &f.name == name).collect();
            match matches.as_slice() {
                [] => return Err(missing()),
                [field] => {
                    if is_otpauth(&field.value) {
                        let (code, remaining) = totp_code(&field.value, now)?;
                        (code, Some(remaining))
                    } else {
                        (field.value.clone(), None)
                    }
                }
                [_, _, ..] => {
                    return Err(VaultError::AmbiguousField {
                        field: name.clone(),
                        count: matches.len(),
                    });
                }
            }
        }
    };
    Ok(ResolvedField {
        vault_id: item.vault_id.clone(),
        item_id: item.item_id.clone(),
        item_name: item.name.clone(),
        field: selector.spec(),
        value,
        totp_remaining_secs,
    })
}

fn is_otpauth(value: &SecretString) -> bool {
    value
        .as_str()
        .trim()
        .get(..10)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("otpauth://"))
}

pub(crate) fn totp_code(seed: &SecretString, now: u64) -> Result<(SecretString, u64), VaultError> {
    let config = TotpConfig::parse(seed.as_str())?;
    let code = SecretString::new(config.generate_at(now)?);
    Ok((code, config.remaining_secs(now)))
}

/// Signs a WebAuthn assertion with the one passkey of `item` that matches the request.
pub(crate) fn sign_passkey_with_item(
    item: &NeutralItem,
    req: &PasskeySignRequest,
) -> Result<PasskeySignature, VaultError> {
    let passkeys = item
        .login
        .as_ref()
        .map_or(&[][..], |l| l.passkeys.as_slice());
    let allowed = req
        .allow_credential_ids_b64url
        .iter()
        .map(|id| normalize_credential_id_bytes(id))
        .collect::<Result<Vec<_>, _>>()?;
    let mut matching = Vec::new();
    for passkey in passkeys.iter().filter(|p| p.rp_id == req.rp_id) {
        // A stored ID Latch cannot decode can never be one the RP allows.
        let Ok(id) = normalize_credential_id_bytes(&passkey.credential_id) else {
            continue;
        };
        if allowed.is_empty() || allowed.contains(&id) {
            matching.push(passkey);
        }
    }
    let passkey: &NeutralPasskey = match matching.as_slice() {
        [one] => one,
        [] => {
            return Err(VaultError::NotFound(format!(
                "item {} has no allowed passkey for RP `{}`",
                item.item_id, req.rp_id
            )));
        }
        [_, _, ..] => {
            return Err(VaultError::AmbiguousItem {
                candidates: matching.iter().map(|p| p.credential_id.clone()).collect(),
            });
        }
    };
    let private_key = passkey.private_key_pkcs8.as_ref().ok_or_else(|| {
        VaultError::Unsupported(format!(
            "passkey {} of item {} has no private key",
            passkey.credential_id, item.item_id
        ))
    })?;
    Ok(sign_webauthn_assertion(&PasskeyAssertionInput {
        origin: &req.origin,
        rp_id: &passkey.rp_id,
        challenge_b64url: &req.challenge_b64url,
        credential_id_raw: &passkey.credential_id,
        user_handle_raw: Some(passkey.user_handle.as_str()),
        private_key_pkcs8_b64: private_key.as_str(),
        sign_count: passkey.sign_count,
        user_verified: req.user_verified,
        synced: passkey.synced,
    })?)
}

/// Plaintext JSON of a `local` item, encrypted at rest by `VaultStore`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct NeutralPayload {
    name: String,
    notes: Option<String>,
    login: Option<PayloadLogin>,
    fields: Vec<PayloadField>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PayloadLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Vec<String>,
    passkeys: Vec<PayloadPasskey>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PayloadPasskey {
    credential_id: String,
    rp_id: String,
    user_handle: String,
    private_key_pkcs8: Option<String>,
    sign_count: u32,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    synced: bool,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PayloadField {
    name: String,
    value: String,
    hidden: bool,
}

fn expose(secret: Option<&SecretString>) -> Option<String> {
    secret.map(|s| s.as_str().to_owned())
}

fn wrap(value: Option<&String>) -> Option<SecretString> {
    value.map(|v| SecretString::new(v.clone()))
}

impl NeutralPayload {
    fn from_item(item: &NeutralItem) -> Self {
        Self {
            name: item.name.clone(),
            notes: expose(item.notes.as_ref()),
            login: item.login.as_ref().map(|login| PayloadLogin {
                username: login.username.clone(),
                password: expose(login.password.as_ref()),
                totp: expose(login.totp.as_ref()),
                uris: login.uris.clone(),
                passkeys: login
                    .passkeys
                    .iter()
                    .map(|p| PayloadPasskey {
                        credential_id: p.credential_id.clone(),
                        rp_id: p.rp_id.clone(),
                        user_handle: p.user_handle.clone(),
                        private_key_pkcs8: expose(p.private_key_pkcs8.as_ref()),
                        sign_count: p.sign_count,
                        key_algorithm: p.key_algorithm.clone(),
                        key_curve: p.key_curve.clone(),
                        synced: p.synced,
                    })
                    .collect(),
            }),
            fields: item
                .fields
                .iter()
                .map(|f| PayloadField {
                    name: f.name.clone(),
                    value: f.value.as_str().to_owned(),
                    hidden: f.hidden,
                })
                .collect(),
        }
    }

    fn into_item(
        self,
        meta: &NeutralItemMetadata,
        kind: VaultItemKind,
        vault_id: &str,
    ) -> NeutralItem {
        NeutralItem {
            item_id: meta.item_id.clone(),
            vault_id: vault_id.to_owned(),
            name: self.name.clone(),
            kind,
            revision_date: meta.revision_date.clone(),
            browser_fillable: meta.browser_fillable,
            login: self.login.as_ref().map(|login| NeutralLogin {
                username: login.username.clone(),
                password: wrap(login.password.as_ref()),
                totp: wrap(login.totp.as_ref()),
                uris: login.uris.clone(),
                passkeys: login
                    .passkeys
                    .iter()
                    .map(|p| NeutralPasskey {
                        credential_id: p.credential_id.clone(),
                        rp_id: p.rp_id.clone(),
                        user_handle: p.user_handle.clone(),
                        private_key_pkcs8: wrap(p.private_key_pkcs8.as_ref()),
                        sign_count: p.sign_count,
                        key_algorithm: p.key_algorithm.clone(),
                        key_curve: p.key_curve.clone(),
                        synced: p.synced,
                    })
                    .collect(),
            }),
            notes: wrap(self.notes.as_ref()),
            fields: self
                .fields
                .iter()
                .map(|f| NeutralField {
                    name: f.name.clone(),
                    value: SecretString::new(f.value.clone()),
                    hidden: f.hidden,
                })
                .collect(),
            provider_meta: meta.provider_meta_bytes.clone(),
        }
    }
}
