//! Native async Bitwarden/Vaultwarden HTTP sync client.

use crate::error::BitwardenError;
use crate::models::{
    CipherFido2Credential, CipherField, CipherLogin, CipherLoginUri, CreateCipherRequest,
    DecryptedField, DecryptedLogin, DecryptedPasskey, DecryptedUri, PreloginRequest,
    PreloginResponse, SyncCipher, SyncReport, SyncResponse, TokenResponse, UpdateCipherRequest,
    V2CipherDataPayload, VaultItem,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch_crypto::bitwarden::{
    EncString, SymmetricKey, decrypt_type2, decrypt_type7_cose, decrypt_v2_data_envelope,
    encrypt_v2_data_envelope, unwrap_rsa_key,
};
use latch_crypto::kdf::{
    KdfPolicy, KdfSpec, derive_master_key_with_policy, derive_master_password_hash,
    stretch_master_key,
};
use latch_crypto::secret::{SecretBytes, SecretString};
use latch_crypto::store::{StoredItemMetadata, VaultStore};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use rsa::RsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey as _;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use zeroize::Zeroize as _;

const BROWSER_FILLABLE_FIELD: &str = "latch.browser_fillable";
const CIPHER_TYPE_LOGIN: u8 = 1;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub base_url: String,
    pub client_name: String,
    pub client_version: String,
    pub device_type: String,
    pub device_identifier: String,
    pub device_name: String,
    pub kdf_policy: KdfPolicy,
}

impl ClientConfig {
    pub fn new(base_url: impl Into<String>, device_identifier: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            client_name: "cli".to_owned(),
            client_version: "2026.1.0".to_owned(),
            device_type: "21".to_owned(),
            device_identifier: device_identifier.into(),
            device_name: "latchd".to_owned(),
            kdf_policy: KdfPolicy::live(),
        }
    }
}

pub type UserKey = SymmetricKey;

pub struct SyncResult {
    pub report: SyncReport,
    pub user_key: UserKey,
}

impl std::fmt::Debug for SyncResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncResult")
            .field("report", &self.report)
            .field("user_key", &self.user_key)
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub struct SyncOptions {
    /// Strict collection ID allowlist. Only ciphers belonging to at least one
    /// listed collection are decrypted and persisted into the local `VaultStore`.
    pub allowed_collection_ids: HashSet<String>,
    /// Also include personal (no organization) Login items (`cipher_type == 1`), decrypted
    /// with the user key. Other personal item types stay out of scope unless allowlisted.
    pub include_personal_logins: bool,
}

impl SyncOptions {
    fn in_scope(&self, cipher: &SyncCipher) -> bool {
        let in_allowed_collection = cipher
            .collection_ids
            .iter()
            .any(|cid| self.allowed_collection_ids.contains(cid));
        let personal_login = self.include_personal_logins
            && cipher.organization_id.is_none()
            && cipher.cipher_type == CIPHER_TYPE_LOGIN;
        in_allowed_collection || personal_login
    }
}

pub struct BitwardenClient {
    http: reqwest::Client,
    config: ClientConfig,
    access_token: Option<SecretString>,
}

impl BitwardenClient {
    pub fn new(config: ClientConfig) -> Result<Self, BitwardenError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            config,
            access_token: None,
        })
    }

    pub fn set_access_token(&mut self, token: SecretString) {
        self.access_token = Some(token);
    }

    fn standard_headers(&self, email: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.config.client_name) {
            headers.insert(HeaderName::from_static("bitwarden-client-name"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&self.config.client_version) {
            headers.insert(HeaderName::from_static("bitwarden-client-version"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&self.config.device_type) {
            headers.insert(HeaderName::from_static("device-type"), v);
        }
        if let Some(email) = email {
            let encoded = URL_SAFE_NO_PAD.encode(email.trim().to_ascii_lowercase().as_bytes());
            if let Ok(v) = HeaderValue::from_str(&encoded) {
                headers.insert(HeaderName::from_static("auth-email"), v);
            }
        }
        headers
    }

    fn bearer_headers(&self) -> Result<HeaderMap, BitwardenError> {
        let token = self
            .access_token
            .as_ref()
            .ok_or(BitwardenError::Unauthenticated)?;
        let mut headers = self.standard_headers(None);
        let value = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
            .map_err(|_| BitwardenError::Unauthenticated)?;
        headers.insert(AUTHORIZATION, value);
        Ok(headers)
    }

    pub async fn prelogin(&self, email: &str) -> Result<PreloginResponse, BitwardenError> {
        let url = format!("{}/identity/accounts/prelogin", self.config.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(self.standard_headers(Some(email)))
            .json(&PreloginRequest {
                email: email.trim().to_ascii_lowercase(),
            })
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Authenticates with a Bitwarden Personal API key (`client_credentials` grant).
    pub async fn login_api_key(
        &mut self,
        client_id: &str,
        client_secret: &SecretString,
    ) -> Result<TokenResponse, BitwardenError> {
        let url = format!("{}/identity/connect/token", self.config.base_url);
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id),
            ("client_secret", client_secret.as_str()),
            ("deviceType", self.config.device_type.as_str()),
            ("deviceIdentifier", self.config.device_identifier.as_str()),
            ("deviceName", self.config.device_name.as_str()),
        ];
        let resp = self
            .http
            .post(&url)
            .headers(self.standard_headers(None))
            .form(&form)
            .send()
            .await?;
        let token: TokenResponse = parse_json_response(resp).await?;
        self.access_token = Some(SecretString::from(token.access_token.as_str()));
        Ok(token)
    }

    /// Fetches prelogin KDF params and derives the 32-byte Bitwarden master key for `email`.
    /// Used alongside `login_api_key` so API-key authenticated sessions can decrypt the vault.
    pub async fn derive_master_key_for_email(
        &self,
        email: &str,
        master_password: &SecretString,
    ) -> Result<SecretBytes, BitwardenError> {
        let prelogin = self.prelogin(email).await?;
        let spec = prelogin_to_kdf_spec(&prelogin)?;
        Ok(derive_master_key_with_policy(
            master_password.as_bytes(),
            email,
            spec,
            self.config.kdf_policy,
        )?)
    }

    /// Authenticates with email + master password (`password` grant), deriving master key via prelogin KDF.
    pub async fn login_password(
        &mut self,
        email: &str,
        master_password: &SecretString,
    ) -> Result<(TokenResponse, SecretBytes), BitwardenError> {
        let prelogin = self.prelogin(email).await?;
        let spec = prelogin_to_kdf_spec(&prelogin)?;
        let master_key = derive_master_key_with_policy(
            master_password.as_bytes(),
            email,
            spec,
            self.config.kdf_policy,
        )?;
        let password_hash = derive_master_password_hash(&master_key, master_password.as_bytes())?;

        let url = format!("{}/identity/connect/token", self.config.base_url);
        let normalized_email = email.trim().to_ascii_lowercase();
        let form = [
            ("grant_type", "password"),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("username", normalized_email.as_str()),
            ("password", password_hash.as_str()),
            ("deviceType", self.config.device_type.as_str()),
            ("deviceIdentifier", self.config.device_identifier.as_str()),
            ("deviceName", self.config.device_name.as_str()),
        ];
        let resp = self
            .http
            .post(&url)
            .headers(self.standard_headers(Some(&normalized_email)))
            .form(&form)
            .send()
            .await?;
        let token: TokenResponse = parse_json_response(resp).await?;
        self.access_token = Some(SecretString::from(token.access_token.as_str()));
        Ok((token, master_key))
    }

    pub async fn fetch_sync(&self) -> Result<SyncResponse, BitwardenError> {
        let url = format!("{}/api/sync", self.config.base_url);
        let resp = self
            .http
            .get(&url)
            .headers(self.bearer_headers()?)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Authenticates with `grant_type=client_credentials` using a fresh local bearer token and
    /// fetches `GET /api/sync` without mutating `self` or requiring a master password.
    pub async fn fetch_sync_with_client_credentials(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<SyncResponse, BitwardenError> {
        let token_url = format!("{}/identity/connect/token", self.config.base_url);
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("deviceType", self.config.device_type.as_str()),
            ("deviceIdentifier", self.config.device_identifier.as_str()),
            ("deviceName", self.config.device_name.as_str()),
        ];
        let token_resp = self
            .http
            .post(&token_url)
            .headers(self.standard_headers(None))
            .form(&form)
            .send()
            .await?;
        let token: TokenResponse = parse_json_response(token_resp).await?;

        let mut headers = self.standard_headers(None);
        let value = HeaderValue::from_str(&format!("Bearer {}", token.access_token))
            .map_err(|_| BitwardenError::Unauthenticated)?;
        headers.insert(AUTHORIZATION, value);

        let sync_url = format!("{}/api/sync", self.config.base_url);
        let resp = self.http.get(&sync_url).headers(headers).send().await?;
        parse_json_response(resp).await
    }

    /// Decrypts a fetched `SyncResponse`, returning both the `SyncReport` and derived `UserKey`.
    pub fn apply_sync_response_returning_user_key(
        sync: &SyncResponse,
        master_key: &SecretBytes,
        store: &VaultStore,
        options: &SyncOptions,
    ) -> Result<SyncResult, BitwardenError> {
        let user_key = unlock_user_key(master_key, &sync.profile.key)?;
        let report = Self::apply_sync_response_with_user_key(sync, &user_key, store, options)?;
        Ok(SyncResult { report, user_key })
    }

    /// Decrypts a fetched `SyncResponse` using an already-derived `UserKey` (zero master password!)
    /// and writes all in-scope items into `store` synchronously.
    pub fn apply_sync_response_with_user_key(
        sync: &SyncResponse,
        user_key: &UserKey,
        store: &VaultStore,
        options: &SyncOptions,
    ) -> Result<SyncReport, BitwardenError> {
        let rsa_private_key = match &sync.profile.private_key {
            Some(enc_priv) => {
                let der = user_key.decrypt(enc_priv)?;
                let pk = RsaPrivateKey::from_pkcs8_der(der.as_slice()).map_err(|e| {
                    BitwardenError::Crypto(latch_crypto::CryptoError::Rsa(e.to_string()))
                })?;
                Some(pk)
            }
            None => None,
        };

        let mut org_keys: HashMap<String, SymmetricKey> = HashMap::new();
        for org in &sync.profile.organizations {
            if org.key.is_empty() {
                continue;
            }
            let parsed = EncString::parse(&org.key)?;
            let raw_key = match parsed {
                EncString::Rsa2048OaepSha1 { .. } | EncString::Rsa2048OaepSha256 { .. } => {
                    let pk = rsa_private_key
                        .as_ref()
                        .ok_or(BitwardenError::MissingPrivateKey)?;
                    unwrap_rsa_key(pk, &org.key)?
                }
                EncString::AesCbc256HmacSha256 { .. } | EncString::CoseEncrypt0 { .. } => {
                    user_key.decrypt(&org.key)?
                }
            };
            org_keys.insert(
                org.id.clone(),
                SymmetricKey::from_bytes(raw_key.as_slice())?,
            );
        }

        // Verify folder and collection encryption integrity as part of sync.
        let mut folders_decrypted = 0usize;
        for folder in &sync.folders {
            let _ = decrypt_utf8(user_key, &folder.name)?;
            folders_decrypted += 1;
        }
        let mut collections_decrypted = 0usize;
        for col in &sync.collections {
            let key = org_keys
                .get(&col.organization_id)
                .ok_or_else(|| BitwardenError::MissingOrgKey(col.organization_id.clone()))?;
            let _ = decrypt_utf8(key, &col.name)?;
            collections_decrypted += 1;
        }

        let mut items_synced = 0usize;
        let mut items_skipped_out_of_scope = 0usize;
        let mut items_skipped_deleted = 0usize;
        let mut synced_ids: HashSet<String> = HashSet::new();

        // Decrypt all in-scope items first so a partial/tampered sync never prunes valid local items.
        let mut decrypted_batch: Vec<(StoredItemMetadata, Vec<u8>)> = Vec::new();
        for cipher in &sync.ciphers {
            if cipher.deleted_date.is_some() {
                items_skipped_deleted += 1;
                continue;
            }
            if !options.in_scope(cipher) {
                items_skipped_out_of_scope += 1;
                continue;
            }

            let base_key = match &cipher.organization_id {
                Some(org_id) => org_keys
                    .get(org_id)
                    .ok_or_else(|| BitwardenError::MissingOrgKey(org_id.clone()))?,
                None => user_key,
            };

            let item = decrypt_cipher(cipher, base_key)?;
            let meta = StoredItemMetadata {
                item_id: item.id.clone(),
                revision_date: item.revision_date.clone(),
                org_id: item.organization_id.clone(),
                folder_id: item.folder_id.clone(),
                collection_ids: item.collection_ids.clone(),
                browser_fillable: item.browser_fillable,
                cipher_type: item.cipher_type,
            };
            let item_json = serde_json::to_vec(&item)?;
            synced_ids.insert(item.id.clone());
            decrypted_batch.push((meta, item_json));
        }

        for (meta, mut item_json) in decrypted_batch {
            store.upsert_item(&meta, &item_json)?;
            item_json.zeroize();
            items_synced += 1;
        }

        // Prune any previously cached items that were deleted or moved out of scope on the server.
        let mut items_pruned = 0usize;
        for existing in store.list_metadata()? {
            if !synced_ids.contains(&existing.item_id) && store.delete_item(&existing.item_id)? {
                items_pruned += 1;
            }
        }

        store.set_sync_meta("user_id", &sync.profile.id)?;
        Ok(SyncReport {
            user_id: sync.profile.id.clone(),
            folders_decrypted,
            collections_decrypted,
            org_keys_unwrapped: org_keys.len(),
            items_synced,
            items_skipped_out_of_scope,
            items_skipped_deleted,
            items_pruned,
        })
    }

    /// Encrypts a new cipher using v2 COSE Encrypt0 and creates it via `POST /api/ciphers`.
    pub async fn create_cipher_v2(
        &self,
        parent_key: &SymmetricKey,
        encrypted_for: &str,
        item: &VaultItem,
    ) -> Result<SyncCipher, BitwardenError> {
        let payload = V2CipherDataPayload {
            name: item.name.clone(),
            notes: item.notes.clone(),
            login: item.login.clone(),
            fields: item.fields.clone(),
        };
        let mut payload_json = serde_json::to_vec(&payload)?;
        let (wrapped_key, data_env) =
            encrypt_v2_data_envelope(parent_key, item.id.as_bytes(), &payload_json)?;
        payload_json.zeroize();

        let req = CreateCipherRequest {
            cipher_type: item.cipher_type,
            encrypted_for: encrypted_for.to_owned(),
            organization_id: item.organization_id.clone(),
            folder_id: item.folder_id.clone(),
            collection_ids: item.collection_ids.clone(),
            key: Some(wrapped_key),
            data: Some(data_env),
            name: None,
            notes: None,
            login: None,
            fields: Vec::new(),
        };
        let url = format!("{}/api/ciphers", self.config.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(self.bearer_headers()?)
            .json(&req)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Updates an existing cipher via `PUT /api/ciphers/{id}` with `encryptedFor` and
    /// `revisionDate` conflict detection (HTTP 409 maps to `BitwardenError::RevisionConflict`).
    pub async fn update_cipher_v2(
        &self,
        parent_key: &SymmetricKey,
        encrypted_for: &str,
        expected_revision_date: &str,
        item: &VaultItem,
    ) -> Result<SyncCipher, BitwardenError> {
        let payload = V2CipherDataPayload {
            name: item.name.clone(),
            notes: item.notes.clone(),
            login: item.login.clone(),
            fields: item.fields.clone(),
        };
        let mut payload_json = serde_json::to_vec(&payload)?;
        let (wrapped_key, data_env) =
            encrypt_v2_data_envelope(parent_key, item.id.as_bytes(), &payload_json)?;
        payload_json.zeroize();

        let req = UpdateCipherRequest {
            cipher_type: item.cipher_type,
            encrypted_for: encrypted_for.to_owned(),
            revision_date: expected_revision_date.to_owned(),
            organization_id: item.organization_id.clone(),
            folder_id: item.folder_id.clone(),
            collection_ids: item.collection_ids.clone(),
            key: Some(wrapped_key),
            data: Some(data_env),
            name: None,
            notes: None,
            login: None,
            fields: Vec::new(),
        };
        let url = format!("{}/api/ciphers/{}", self.config.base_url, item.id);
        let resp = self
            .http
            .put(&url)
            .headers(self.bearer_headers()?)
            .json(&req)
            .send()
            .await?;

        if resp.status().as_u16() == 409 {
            let body = resp.text().await.unwrap_or_default();
            let actual = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("revisionDate")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or(body);
            return Err(BitwardenError::RevisionConflict {
                item_id: item.id.clone(),
                expected: expected_revision_date.to_owned(),
                actual,
            });
        }
        parse_json_response(resp).await
    }
}

/// Reads and decrypts a `VaultItem` offline from `VaultStore` (zero network access).
pub fn load_cached_item(
    store: &VaultStore,
    item_id: &str,
) -> Result<Option<VaultItem>, BitwardenError> {
    let Some((_, plaintext)) = store.get_item(item_id)? else {
        return Ok(None);
    };
    let item: VaultItem = serde_json::from_slice(plaintext.as_slice())?;
    Ok(Some(item))
}

fn prelogin_to_kdf_spec(prelogin: &PreloginResponse) -> Result<KdfSpec, BitwardenError> {
    match prelogin.kdf {
        0 => Ok(KdfSpec::Pbkdf2Sha256 {
            iterations: prelogin.kdf_iterations,
        }),
        1 => {
            let memory_mb = prelogin.kdf_memory.unwrap_or(64);
            let memory_kib = memory_mb.saturating_mul(1024);
            let parallelism = prelogin.kdf_parallelism.unwrap_or(4);
            Ok(KdfSpec::Argon2id {
                iterations: prelogin.kdf_iterations,
                memory_kib,
                parallelism,
            })
        }
        other => Err(BitwardenError::UnsupportedKdfType(other)),
    }
}

fn unlock_user_key(
    master_key: &SecretBytes,
    protected_user_key: &str,
) -> Result<SymmetricKey, BitwardenError> {
    match EncString::parse(protected_user_key)? {
        EncString::AesCbc256HmacSha256 { .. } => {
            let stretched = stretch_master_key(master_key)?;
            let raw = decrypt_type2(stretched.enc_key(), stretched.mac_key(), protected_user_key)?;
            Ok(SymmetricKey::from_bytes(raw.as_slice())?)
        }
        EncString::CoseEncrypt0 { .. } => {
            let mk_arr: [u8; 32] = master_key.as_slice().try_into().map_err(|_| {
                BitwardenError::Crypto(latch_crypto::CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: master_key.len(),
                })
            })?;
            let raw = decrypt_type7_cose(&mk_arr, &[], protected_user_key)?;
            Ok(SymmetricKey::from_bytes(raw.as_slice())?)
        }
        EncString::Rsa2048OaepSha1 { .. } | EncString::Rsa2048OaepSha256 { .. } => Err(
            BitwardenError::Crypto(latch_crypto::CryptoError::DecryptionFailed(
                "user symmetric key must be Type 2 or Type 7".to_owned(),
            )),
        ),
    }
}

fn decrypt_cipher(
    cipher: &SyncCipher,
    parent_key: &SymmetricKey,
) -> Result<VaultItem, BitwardenError> {
    if let Some(data_env) = &cipher.data
        && data_env.starts_with("7.")
    {
        let wrapped_key = cipher.key.as_deref().ok_or_else(|| {
            BitwardenError::Crypto(latch_crypto::CryptoError::DecryptionFailed(
                "v2 cipher data envelope requires per-item key".to_owned(),
            ))
        })?;
        let pt = decrypt_v2_data_envelope(parent_key, wrapped_key, cipher.id.as_bytes(), data_env)?;
        let mut payload: V2CipherDataPayload = serde_json::from_slice(pt.as_slice())?;
        let browser_fillable = is_browser_fillable(cipher.cipher_type, &payload.fields);
        return Ok(VaultItem {
            id: cipher.id.clone(),
            cipher_type: cipher.cipher_type,
            revision_date: cipher.revision_date.clone(),
            organization_id: cipher.organization_id.clone(),
            folder_id: cipher.folder_id.clone(),
            collection_ids: cipher.collection_ids.clone(),
            browser_fillable,
            name: std::mem::take(&mut payload.name),
            notes: payload.notes.take(),
            login: payload.login.take(),
            fields: std::mem::take(&mut payload.fields),
        });
    }

    // v1 field-level decryption (with optional per-item key)
    let item_key_owned = match &cipher.key {
        Some(wrapped) => {
            let raw = parent_key.decrypt(wrapped)?;
            Some(SymmetricKey::from_bytes(raw.as_slice())?)
        }
        None => None,
    };
    let eff_key = item_key_owned.as_ref().unwrap_or(parent_key);

    let name = match &cipher.name {
        Some(enc) => decrypt_utf8(eff_key, enc)?,
        None => String::new(),
    };
    let notes = match &cipher.notes {
        Some(enc) => Some(decrypt_utf8(eff_key, enc)?),
        None => None,
    };
    let login = match &cipher.login {
        Some(enc_login) => Some(decrypt_login(eff_key, enc_login)?),
        None => None,
    };
    let mut fields = Vec::with_capacity(cipher.fields.len());
    for field in &cipher.fields {
        fields.push(decrypt_field(eff_key, field)?);
    }
    let browser_fillable = is_browser_fillable(cipher.cipher_type, &fields);

    Ok(VaultItem {
        id: cipher.id.clone(),
        cipher_type: cipher.cipher_type,
        revision_date: cipher.revision_date.clone(),
        organization_id: cipher.organization_id.clone(),
        folder_id: cipher.folder_id.clone(),
        collection_ids: cipher.collection_ids.clone(),
        browser_fillable,
        name,
        notes,
        login,
        fields,
    })
}

fn decrypt_login(key: &SymmetricKey, enc: &CipherLogin) -> Result<DecryptedLogin, BitwardenError> {
    let username = match &enc.username {
        Some(s) => Some(decrypt_utf8(key, s)?),
        None => None,
    };
    let password = match &enc.password {
        Some(s) => Some(decrypt_utf8(key, s)?),
        None => None,
    };
    let totp = match &enc.totp {
        Some(s) => Some(decrypt_utf8(key, s)?),
        None => None,
    };
    let mut uris = Vec::with_capacity(enc.uris.len());
    for CipherLoginUri { uri, r#match } in &enc.uris {
        if let Some(u) = uri {
            uris.push(DecryptedUri {
                uri: decrypt_utf8(key, u)?,
                match_type: *r#match,
            });
        }
    }
    let mut passkeys = Vec::with_capacity(enc.fido2_credentials.len());
    for cred in &enc.fido2_credentials {
        passkeys.push(decrypt_passkey(key, cred)?);
    }
    Ok(DecryptedLogin {
        username,
        password,
        totp,
        uris,
        passkeys,
    })
}

fn decrypt_passkey(
    key: &SymmetricKey,
    enc: &CipherFido2Credential,
) -> Result<DecryptedPasskey, BitwardenError> {
    let sign_count = match &enc.counter {
        Some(c) => decrypt_utf8(key, c)?.parse::<u32>().unwrap_or(0),
        None => 0,
    };
    Ok(DecryptedPasskey {
        credential_id: decrypt_utf8(key, &enc.credential_id)?,
        rp_id: decrypt_utf8(key, &enc.rp_id)?,
        user_handle: decrypt_utf8(key, &enc.user_handle)?,
        private_key_pkcs8: decrypt_utf8(key, &enc.key_value)?,
        sign_count,
    })
}

fn decrypt_field(key: &SymmetricKey, enc: &CipherField) -> Result<DecryptedField, BitwardenError> {
    let name = match &enc.name {
        Some(s) => decrypt_utf8(key, s)?,
        None => String::new(),
    };
    let value = match &enc.value {
        Some(s) => decrypt_utf8(key, s)?,
        None => String::new(),
    };
    Ok(DecryptedField {
        name,
        value,
        field_type: enc.field_type,
    })
}

fn decrypt_utf8(key: &SymmetricKey, enc: &str) -> Result<String, BitwardenError> {
    let bytes = key.decrypt(enc)?;
    String::from_utf8(bytes.into_vec()).map_err(|_| BitwardenError::InvalidUtf8)
}

/// Login items (`cipher_type == 1`) are browser-fillable by default UNLESS custom field
/// `latch.browser_fillable` is explicitly `"false"` (case-insensitive, trimmed).
/// Non-Login items (Secure Notes, Cards, Identities) are NOT browser-fillable unless
/// custom field `latch.browser_fillable` is explicitly `"true"` (case-insensitive, trimmed).
pub fn is_browser_fillable(cipher_type: u8, fields: &[DecryptedField]) -> bool {
    if let Some(explicit) = fields
        .iter()
        .rev()
        .find(|f| f.name.trim().eq_ignore_ascii_case(BROWSER_FILLABLE_FIELD))
    {
        let val = explicit.value.trim();
        if val.eq_ignore_ascii_case("true") {
            return true;
        }
        if val.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    cipher_type == CIPHER_TYPE_LOGIN
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, BitwardenError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(BitwardenError::ApiStatus {
            status: status.as_u16(),
            body,
        });
    }
    let bytes = resp.bytes().await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(org: Option<&str>, cipher_type: u8, collections: &[&str]) -> SyncCipher {
        SyncCipher {
            id: format!("c-{cipher_type}"),
            cipher_type,
            revision_date: String::new(),
            deleted_date: None,
            organization_id: org.map(str::to_owned),
            folder_id: None,
            collection_ids: collections.iter().map(|c| (*c).to_owned()).collect(),
            key: None,
            data: None,
            name: None,
            notes: None,
            login: None,
            fields: Vec::new(),
        }
    }

    fn options(include_personal_logins: bool) -> SyncOptions {
        SyncOptions {
            allowed_collection_ids: HashSet::from(["col-agents".to_owned()]),
            include_personal_logins,
        }
    }

    #[test]
    fn personal_logins_are_out_of_scope_by_default() {
        let opts = options(false);
        for t in 1..=5 {
            assert!(!opts.in_scope(&cipher(None, t, &[])), "type {t}");
        }
        assert!(opts.in_scope(&cipher(Some("org"), 1, &["col-agents"])));
        assert!(!opts.in_scope(&cipher(Some("org"), 1, &["col-human"])));
    }

    #[test]
    fn include_personal_logins_admits_only_personal_login_type() {
        let opts = options(true);
        assert!(opts.in_scope(&cipher(None, 1, &[])));
        for t in 2..=5 {
            assert!(!opts.in_scope(&cipher(None, t, &[])), "type {t}");
        }
        assert!(!opts.in_scope(&cipher(Some("org"), 1, &[])));
        assert!(!opts.in_scope(&cipher(Some("org"), 1, &["col-human"])));
        assert!(opts.in_scope(&cipher(Some("org"), 2, &["col-agents"])));

        let personal_only = SyncOptions {
            allowed_collection_ids: HashSet::new(),
            include_personal_logins: true,
        };
        assert!(personal_only.in_scope(&cipher(None, 1, &[])));
        assert!(!personal_only.in_scope(&cipher(None, 2, &[])));
    }
}
