//! Bitwarden/Vaultwarden API wire models and decrypted vault item types.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfType {
    Pbkdf2Sha256 = 0,
    Argon2id = 1,
}

impl TryFrom<u8> for KdfType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pbkdf2Sha256),
            1 => Ok(Self::Argon2id),
            other => Err(other),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginRequest {
    pub email: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginResponse {
    pub kdf: u8,
    pub kdf_iterations: u32,
    #[serde(default)]
    pub kdf_memory: Option<u32>,
    #[serde(default)]
    pub kdf_parallelism: Option<u32>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub token_type: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default, rename = "Key")]
    pub key: Option<String>,
    #[serde(default, rename = "PrivateKey")]
    pub private_key: Option<String>,
    #[serde(default, rename = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(default, rename = "KdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, rename = "KdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(default, rename = "KdfParallelism")]
    pub kdf_parallelism: Option<u32>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("token_type", &self.token_type)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    pub profile: SyncProfile,
    #[serde(default, deserialize_with = "null_as_default")]
    pub folders: Vec<SyncFolder>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub collections: Vec<SyncCollection>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub ciphers: Vec<SyncCipher>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncProfile {
    pub id: String,
    pub email: String,
    pub key: String,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub organizations: Vec<SyncOrganization>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncOrganization {
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncFolder {
    pub id: String,
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub revision_date: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncCollection {
    pub id: String,
    pub organization_id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncCipher {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    #[serde(default, deserialize_with = "null_as_default")]
    pub revision_date: String,
    #[serde(default)]
    pub deleted_date: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub collection_ids: Vec<String>,
    /// Optional per-item symmetric key (v1 Type 2 or v2 Type 7).
    #[serde(default)]
    pub key: Option<String>,
    /// v2 encrypted JSON envelope (`7.<cose>`). When present, item fields live inside this envelope.
    #[serde(default)]
    pub data: Option<String>,
    /// v1 field-level encrypted name.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub login: Option<CipherLogin>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<CipherField>,
    /// Master password re-prompt flag (`0` none, `1` password).
    #[serde(default, deserialize_with = "null_as_default")]
    pub reprompt: u8,
    #[serde(default, deserialize_with = "null_as_default")]
    pub attachments: Vec<SyncAttachment>,
}

/// Attachment reference on a synced cipher; only the id is needed to account for it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncAttachment {
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherLogin {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uris: Vec<CipherLoginUri>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fido2_credentials: Vec<CipherFido2Credential>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherLoginUri {
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub r#match: Option<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherField {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "null_as_default")]
    pub field_type: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherFido2Credential {
    #[serde(default, deserialize_with = "null_as_default")]
    pub credential_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub key_type: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub key_algorithm: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub key_curve: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub key_value: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub rp_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub user_handle: String,
    #[serde(default)]
    pub counter: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCipherRequest {
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub encrypted_for: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<CipherLogin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CipherField>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCipherRequest {
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub encrypted_for: String,
    pub revision_date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<CipherLogin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CipherField>,
}

/// `POST /api/folders` body: a personal folder whose name is encrypted with the user key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateFolderRequest {
    pub name: String,
}

/// `POST /api/ciphers` v1 body for a personal cipher (`organizationId: null`) whose fields are
/// each encrypted with the user key. Absent values serialize as explicit `null`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePersonalCipherRequest {
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub notes: Option<String>,
    pub login: Option<LoginRequest>,
    pub secure_note: Option<SecureNoteRequest>,
    pub fields: Vec<CipherField>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Vec<CipherLoginUri>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fido2_credentials: Vec<Fido2CredentialRequest>,
}

/// Encrypted passkey for cipher creation. Every value except `creationDate` is an EncString.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fido2CredentialRequest {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String,
    pub rp_id: String,
    pub user_handle: String,
    pub counter: String,
    pub discoverable: String,
    pub creation_date: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecureNoteRequest {
    #[serde(rename = "type")]
    pub note_type: u8,
}

/// Value-free result of copying collection items into a personal folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderMigrationReport {
    pub folder_id: String,
    pub folder_name: String,
    pub folder_created: bool,
    pub items: Vec<FolderMigrationEntry>,
}

/// One source item: `created == false` means a personal copy with the same name already existed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderMigrationEntry {
    pub old_id: String,
    pub new_id: String,
    pub name: String,
    pub created: bool,
}

/// Decrypted v2 `data` envelope payload (plaintext JSON encrypted inside `cipher.data`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub(crate) struct V2CipherDataPayload {
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub login: Option<DecryptedLogin>,
    #[serde(default)]
    pub fields: Vec<DecryptedField>,
}

/// Decrypted vault item stored encrypted-at-rest inside `VaultStore`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItem {
    pub id: String,
    pub cipher_type: u8,
    pub revision_date: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub browser_fillable: bool,
    pub name: String,
    pub notes: Option<String>,
    pub login: Option<DecryptedLogin>,
    pub fields: Vec<DecryptedField>,
}

impl fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("cipher_type", &self.cipher_type)
            .field("revision_date", &self.revision_date)
            .field("organization_id", &self.organization_id)
            .field("collection_ids", &self.collection_ids)
            .field("browser_fillable", &self.browser_fillable)
            .field("name", &self.name)
            .field("has_notes", &self.notes.is_some())
            .field("has_login", &self.login.is_some())
            .field("field_count", &self.fields.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedUri {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_type: Option<u8>,
}

impl DecryptedUri {
    pub fn new(uri: impl Into<String>, match_type: Option<u8>) -> Self {
        Self {
            uri: uri.into(),
            match_type,
        }
    }

    pub fn domain_default(uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            match_type: None,
        }
    }
}

impl From<String> for DecryptedUri {
    fn from(uri: String) -> Self {
        Self::domain_default(uri)
    }
}

impl From<&str> for DecryptedUri {
    fn from(uri: &str) -> Self {
        Self::domain_default(uri)
    }
}

impl fmt::Debug for DecryptedUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedUri")
            .field("uri", &self.uri)
            .field("match_type", &self.match_type)
            .finish()
    }
}

impl<'de> Deserialize<'de> for DecryptedUri {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum UriRepr {
            Plain(String),
            Structured {
                uri: String,
                #[serde(default, alias = "match", alias = "matchType")]
                match_type: Option<u8>,
            },
        }
        match UriRepr::deserialize(deserializer)? {
            UriRepr::Plain(uri) => Ok(Self {
                uri,
                match_type: None,
            }),
            UriRepr::Structured { uri, match_type } => Ok(Self { uri, match_type }),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Vec<DecryptedUri>,
    pub passkeys: Vec<DecryptedPasskey>,
}

impl fmt::Debug for DecryptedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedLogin")
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("has_totp", &self.totp.is_some())
            .field("uri_count", &self.uris.len())
            .field("passkey_count", &self.passkeys.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedField {
    pub name: String,
    pub value: String,
    pub field_type: u8,
}

impl fmt::Debug for DecryptedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedField")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("field_type", &self.field_type)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedPasskey {
    pub credential_id: String,
    pub rp_id: String,
    pub user_handle: String,
    pub private_key_pkcs8: String,
    pub sign_count: u32,
    /// Bitwarden `keyAlgorithm` (such as `ECDSA`), kept so a write-back never rewrites it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<String>,
    /// Bitwarden `keyCurve` (such as `P-256`), kept so a write-back never rewrites it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_curve: Option<String>,
}

impl fmt::Debug for DecryptedPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedPasskey")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("user_handle", &"[REDACTED]")
            .field("private_key_pkcs8", &"[REDACTED]")
            .field("sign_count", &self.sign_count)
            .field("key_algorithm", &self.key_algorithm)
            .field("key_curve", &self.key_curve)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReport {
    pub user_id: String,
    pub folders_decrypted: usize,
    pub collections_decrypted: usize,
    pub org_keys_unwrapped: usize,
    pub items_synced: usize,
    pub items_skipped_out_of_scope: usize,
    pub items_skipped_deleted: usize,
    pub items_pruned: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_response_accepts_null_arrays_from_bitwarden_cloud() {
        let json = r#"{
            "profile": {
                "id": "u1",
                "email": "u@example.invalid",
                "key": "2.a|b|c",
                "privateKey": null,
                "organizations": null
            },
            "folders": null,
            "collections": null,
            "ciphers": [
                {
                    "id": "c1",
                    "type": 1,
                    "revisionDate": "2026-12-11T00:00:00Z",
                    "collectionIds": null,
                    "fields": null,
                    "login": {
                        "username": null,
                        "password": null,
                        "totp": null,
                        "uris": null,
                        "fido2Credentials": null
                    }
                }
            ]
        }"#;
        let parsed: Result<SyncResponse, _> = serde_json::from_str(json);
        assert!(
            parsed.is_ok(),
            "expected null-array Bitwarden Cloud sync JSON to parse: {parsed:?}"
        );
        if let Ok(sync) = parsed {
            assert_eq!(sync.ciphers.len(), 1);
            assert!(sync.folders.is_empty());
            assert!(sync.collections.is_empty());
        }
    }

    #[test]
    fn decrypted_uri_deserializes_legacy_strings_and_structured_match_types()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy_json = r#"{
            "username": "alice",
            "password": "pw",
            "totp": null,
            "uris": ["https://samsonite.com", "https://example.com"],
            "passkeys": []
        }"#;
        let legacy: DecryptedLogin = serde_json::from_str(legacy_json)?;
        assert_eq!(
            legacy.uris,
            vec![
                DecryptedUri::new("https://samsonite.com", None),
                DecryptedUri::new("https://example.com", None),
            ]
        );

        let structured_json = r#"{
            "username": "alice",
            "password": "pw",
            "totp": null,
            "uris": [
                {"uri": "https://samsonite.com", "match_type": 0},
                {"uri": "https://exact.example.com", "match": 3},
                {"uri": "https://never.example.com", "matchType": 5}
            ],
            "passkeys": []
        }"#;
        let structured: DecryptedLogin = serde_json::from_str(structured_json)?;
        assert_eq!(
            structured.uris,
            vec![
                DecryptedUri::new("https://samsonite.com", Some(0)),
                DecryptedUri::new("https://exact.example.com", Some(3)),
                DecryptedUri::new("https://never.example.com", Some(5)),
            ]
        );
        Ok(())
    }
}
