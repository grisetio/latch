use crate::error::BitwardenError;
use crate::mirror::{LEGACY_STORE_VAULT, apply_decrypted_sync, is_mirror_row};
use crate::models::{
    CipherFido2Credential, CipherField, CipherLogin, CipherLoginUri, CreateCipherRequest,
    CreateFolderRequest, CreatePersonalCipherRequest, DecryptedField, DecryptedLogin,
    DecryptedPasskey, DecryptedUri, Fido2CredentialRequest, FolderMigrationEntry,
    FolderMigrationReport, LoginRequest, PreloginRequest, PreloginResponse, SecureNoteRequest,
    SyncCipher, SyncFolder, SyncReport, SyncResponse, TokenResponse, UpdateCipherRequest,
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
use latch_crypto::store::VaultStore;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use rsa::RsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey as _;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;
use zeroize::Zeroize as _;

const BROWSER_FILLABLE_FIELD: &str = "latch.browser_fillable";
use crate::kind::{CIPHER_TYPE_LOGIN, CIPHER_TYPE_SECURE_NOTE};
const SECURE_NOTE_TYPE_GENERIC: u8 = 0;
const PASSKEY_KEY_TYPE: &str = "public-key";
const PASSKEY_KEY_ALGORITHM: &str = "ECDSA";
const PASSKEY_KEY_CURVE: &str = "P-256";
const PASSKEY_DISCOVERABLE: &str = "true";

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
    pub allowed_collection_ids: HashSet<String>,
    pub allowed_folder_ids: HashSet<String>,
    pub include_personal_logins: bool,
}

impl SyncOptions {
    fn in_scope(&self, cipher: &SyncCipher) -> bool {
        let in_allowed_collection = cipher
            .collection_ids
            .iter()
            .any(|cid| self.allowed_collection_ids.contains(cid));
        let in_allowed_folder = cipher.organization_id.is_none()
            && cipher
                .folder_id
                .as_deref()
                .is_some_and(|fid| self.allowed_folder_ids.contains(fid));
        let personal_login = self.include_personal_logins
            && cipher.organization_id.is_none()
            && cipher.cipher_type == CIPHER_TYPE_LOGIN;
        in_allowed_collection || in_allowed_folder || personal_login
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

    pub async fn sync_strict(&self) -> Result<SyncResponse, BitwardenError> {
        let url = format!("{}/api/sync", self.config.base_url);
        let resp = self
            .http
            .get(&url)
            .headers(self.bearer_headers()?)
            .send()
            .await?;
        let value: serde_json::Value = parse_json_response(resp).await?;
        if value
            .get("ciphers")
            .and_then(serde_json::Value::as_array)
            .is_none()
        {
            return Err(BitwardenError::MalformedSyncResponse(
                "sync response missing ciphers array".to_owned(),
            ));
        }
        Ok(serde_json::from_value(value)?)
    }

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

    pub fn apply_sync_response_with_user_key(
        sync: &SyncResponse,
        user_key: &UserKey,
        store: &VaultStore,
        options: &SyncOptions,
    ) -> Result<SyncReport, BitwardenError> {
        let report =
            Self::apply_sync_response_to_vault(sync, user_key, store, options, LEGACY_STORE_VAULT)?;
        store.set_sync_meta("user_id", &sync.profile.id)?;
        Ok(report)
    }

    pub fn apply_sync_response_to_vault(
        sync: &SyncResponse,
        user_key: &UserKey,
        store: &VaultStore,
        options: &SyncOptions,
        vault_id: &str,
    ) -> Result<SyncReport, BitwardenError> {
        let decrypted = decrypt_sync(sync, user_key, options)?;
        apply_decrypted_sync(store, vault_id, &decrypted)
    }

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

    pub async fn update_cipher_v2(
        &self,
        parent_key: &SymmetricKey,
        encrypted_for: &str,
        expected_revision_date: &str,
        item: &VaultItem,
    ) -> Result<SyncCipher, BitwardenError> {
        validate_cipher_id(&item.id)?;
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

    pub async fn soft_delete_cipher(&self, cipher_id: &str) -> Result<(), BitwardenError> {
        validate_cipher_id(cipher_id)?;
        let url = format!("{}/api/ciphers/{cipher_id}/delete", self.config.base_url);
        let resp = self
            .http
            .put(&url)
            .headers(self.bearer_headers()?)
            .send()
            .await?;
        parse_empty_response(resp, cipher_id).await
    }

    pub async fn delete_cipher_permanent(&self, cipher_id: &str) -> Result<(), BitwardenError> {
        validate_cipher_id(cipher_id)?;
        let url = format!("{}/api/ciphers/{cipher_id}", self.config.base_url);
        let resp = self
            .http
            .delete(&url)
            .headers(self.bearer_headers()?)
            .send()
            .await?;
        parse_empty_response(resp, cipher_id).await
    }

    pub async fn create_folder(
        &self,
        user_key: &UserKey,
        name: &str,
    ) -> Result<SyncFolder, BitwardenError> {
        let req = CreateFolderRequest {
            name: user_key.encrypt(name.as_bytes())?,
        };
        let url = format!("{}/api/folders", self.config.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(self.bearer_headers()?)
            .json(&req)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    pub async fn create_personal_cipher_v1(
        &self,
        user_key: &UserKey,
        folder_id: &str,
        item: &VaultItem,
    ) -> Result<SyncCipher, BitwardenError> {
        let req = personal_cipher_request(user_key, folder_id, item)?;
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

    pub async fn migrate_collections_to_folder(
        &self,
        sync: &SyncResponse,
        user_key: &UserKey,
        allowed_collection_ids: &HashSet<String>,
        folder_name: &str,
    ) -> Result<FolderMigrationReport, BitwardenError> {
        ensure_v1_user_key(user_key)?;
        let folder_name = folder_name.trim();
        if folder_name.is_empty() {
            return Err(BitwardenError::EmptyFolderName);
        }

        let mut sources: Vec<&SyncCipher> = sync
            .ciphers
            .iter()
            .filter(|c| {
                c.deleted_date.is_none()
                    && c.collection_ids
                        .iter()
                        .any(|cid| allowed_collection_ids.contains(cid))
            })
            .collect();
        sources.sort_by(|a, b| a.id.cmp(&b.id));

        let needed_orgs: HashSet<&str> = sources
            .iter()
            .filter_map(|c| c.organization_id.as_deref())
            .collect();
        let org_keys = unwrap_org_keys(sync, user_key, |org_id| needed_orgs.contains(org_id))?;

        let mut items = Vec::with_capacity(sources.len());
        for cipher in sources {
            if cipher.cipher_type != CIPHER_TYPE_LOGIN
                && cipher.cipher_type != CIPHER_TYPE_SECURE_NOTE
            {
                return Err(BitwardenError::UnsupportedCipherType {
                    item_id: cipher.id.clone(),
                    cipher_type: cipher.cipher_type,
                });
            }
            let key = match &cipher.organization_id {
                Some(org_id) => org_keys
                    .get(org_id)
                    .ok_or_else(|| BitwardenError::MissingOrgKey(org_id.clone()))?,
                None => user_key,
            };
            items.push(decrypt_cipher(cipher, key)?);
        }

        let mut name_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for item in &items {
            *name_counts.entry(item.name.as_str()).or_default() += 1;
        }
        if let Some((name, count)) = name_counts.into_iter().find(|(_, count)| *count > 1) {
            return Err(BitwardenError::DuplicateItemName {
                name: name.to_owned(),
                count,
            });
        }

        let mut folders: Vec<&SyncFolder> = sync.folders.iter().collect();
        folders.sort_by(|a, b| a.id.cmp(&b.id));
        let mut existing_folder_id = None;
        for folder in folders {
            if decrypt_utf8(user_key, &folder.name)? == folder_name {
                existing_folder_id = Some(folder.id.clone());
                break;
            }
        }
        let (folder_id, folder_created) = match existing_folder_id {
            Some(id) => (id, false),
            None => (self.create_folder(user_key, folder_name).await?.id, true),
        };

        let mut copies: Vec<&SyncCipher> = sync
            .ciphers
            .iter()
            .filter(|c| {
                c.deleted_date.is_none()
                    && c.organization_id.is_none()
                    && c.folder_id.as_deref() == Some(folder_id.as_str())
            })
            .collect();
        copies.sort_by(|a, b| a.id.cmp(&b.id));
        let mut existing_copies: HashMap<String, String> = HashMap::new();
        for cipher in copies {
            let copy = decrypt_cipher(cipher, user_key)?;
            existing_copies
                .entry(copy.name.clone())
                .or_insert_with(|| copy.id.clone());
        }

        let mut entries = Vec::with_capacity(items.len());
        for item in &items {
            let (new_id, created) = match existing_copies.get(&item.name) {
                Some(existing_id) => (existing_id.clone(), false),
                None => (
                    self.create_personal_cipher_v1(user_key, &folder_id, item)
                        .await?
                        .id,
                    true,
                ),
            };
            entries.push(FolderMigrationEntry {
                old_id: item.id.clone(),
                new_id,
                name: item.name.clone(),
                created,
            });
        }

        Ok(FolderMigrationReport {
            folder_id,
            folder_name: folder_name.to_owned(),
            folder_created,
            items: entries,
        })
    }
}

pub struct DecryptedSync {
    pub items: Vec<VaultItem>,
    pub report: SyncReport,
}

impl std::fmt::Debug for DecryptedSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedSync")
            .field("item_count", &self.items.len())
            .field("report", &self.report)
            .finish()
    }
}

pub fn decrypt_sync(
    sync: &SyncResponse,
    user_key: &UserKey,
    options: &SyncOptions,
) -> Result<DecryptedSync, BitwardenError> {
    let org_keys = if options.allowed_collection_ids.is_empty() {
        HashMap::new()
    } else {
        unwrap_org_keys(sync, user_key, |_| true)?
    };

    let mut folders_decrypted = 0usize;
    for folder in &sync.folders {
        let _ = decrypt_utf8(user_key, &folder.name)?;
        folders_decrypted += 1;
    }
    let mut collections_decrypted = 0usize;
    if !options.allowed_collection_ids.is_empty() {
        for col in &sync.collections {
            let key = org_keys
                .get(&col.organization_id)
                .ok_or_else(|| BitwardenError::MissingOrgKey(col.organization_id.clone()))?;
            let _ = decrypt_utf8(key, &col.name)?;
            collections_decrypted += 1;
        }
    }

    let mut items_skipped_out_of_scope = 0usize;
    let mut items_skipped_deleted = 0usize;
    let mut items = Vec::new();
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
        items.push(decrypt_cipher(cipher, base_key)?);
    }

    let report = SyncReport {
        user_id: sync.profile.id.clone(),
        folders_decrypted,
        collections_decrypted,
        org_keys_unwrapped: org_keys.len(),
        items_synced: items.len(),
        items_skipped_out_of_scope,
        items_skipped_deleted,
        items_pruned: 0,
    };
    Ok(DecryptedSync { items, report })
}

pub fn load_cached_item(
    store: &VaultStore,
    item_id: &str,
) -> Result<Option<VaultItem>, BitwardenError> {
    let Some((meta, plaintext)) = store.get_neutral_item(LEGACY_STORE_VAULT, item_id)? else {
        return Ok(None);
    };
    if !is_mirror_row(&meta) {
        return Ok(None);
    }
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

fn unwrap_org_keys(
    sync: &SyncResponse,
    user_key: &UserKey,
    wanted: impl Fn(&str) -> bool,
) -> Result<HashMap<String, SymmetricKey>, BitwardenError> {
    let mut rsa_private_key: Option<RsaPrivateKey> = None;
    let mut org_keys: HashMap<String, SymmetricKey> = HashMap::new();
    for org in &sync.profile.organizations {
        if org.key.is_empty() || !wanted(&org.id) {
            continue;
        }
        let raw_key = match EncString::parse(&org.key)? {
            EncString::Rsa2048OaepSha1 { .. } | EncString::Rsa2048OaepSha256 { .. } => {
                if rsa_private_key.is_none() {
                    rsa_private_key = Some(decrypt_private_key(sync, user_key)?);
                }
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
    Ok(org_keys)
}

fn decrypt_private_key(
    sync: &SyncResponse,
    user_key: &UserKey,
) -> Result<RsaPrivateKey, BitwardenError> {
    let enc_priv = sync
        .profile
        .private_key
        .as_deref()
        .ok_or(BitwardenError::MissingPrivateKey)?;
    let der = user_key.decrypt(enc_priv)?;
    RsaPrivateKey::from_pkcs8_der(der.as_slice())
        .map_err(|e| BitwardenError::Crypto(latch_crypto::CryptoError::Rsa(e.to_string())))
}

fn ensure_v1_user_key(user_key: &UserKey) -> Result<(), BitwardenError> {
    match user_key {
        SymmetricKey::V1 { .. } => Ok(()),
        SymmetricKey::V2 { .. } => Err(BitwardenError::UnsupportedV2PersonalCreate),
    }
}

fn personal_cipher_request(
    user_key: &UserKey,
    folder_id: &str,
    item: &VaultItem,
) -> Result<CreatePersonalCipherRequest, BitwardenError> {
    ensure_v1_user_key(user_key)?;
    let secure_note = match item.cipher_type {
        CIPHER_TYPE_LOGIN => None,
        CIPHER_TYPE_SECURE_NOTE => Some(SecureNoteRequest {
            note_type: SECURE_NOTE_TYPE_GENERIC,
        }),
        other => {
            return Err(BitwardenError::UnsupportedCipherType {
                item_id: item.id.clone(),
                cipher_type: other,
            });
        }
    };
    let login = match &item.login {
        Some(login) => Some(encrypt_login(user_key, login)?),
        None if item.cipher_type == CIPHER_TYPE_LOGIN => Some(LoginRequest {
            username: None,
            password: None,
            totp: None,
            uris: Vec::new(),
            fido2_credentials: Vec::new(),
        }),
        None => None,
    };
    let mut fields = Vec::with_capacity(item.fields.len());
    for field in &item.fields {
        fields.push(CipherField {
            name: Some(user_key.encrypt(field.name.as_bytes())?),
            value: Some(user_key.encrypt(field.value.as_bytes())?),
            field_type: field.field_type,
        });
    }
    Ok(CreatePersonalCipherRequest {
        cipher_type: item.cipher_type,
        organization_id: None,
        folder_id: Some(folder_id.to_owned()),
        name: user_key.encrypt(item.name.as_bytes())?,
        notes: encrypt_opt(user_key, item.notes.as_deref())?,
        login,
        secure_note,
        fields,
    })
}

fn encrypt_login(key: &UserKey, login: &DecryptedLogin) -> Result<LoginRequest, BitwardenError> {
    let mut uris = Vec::with_capacity(login.uris.len());
    for uri in &login.uris {
        uris.push(CipherLoginUri {
            uri: Some(key.encrypt(uri.uri.as_bytes())?),
            r#match: uri.match_type,
        });
    }
    let creation_date = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut fido2_credentials = Vec::with_capacity(login.passkeys.len());
    for passkey in &login.passkeys {
        fido2_credentials.push(encrypt_passkey(key, passkey, &creation_date)?);
    }
    Ok(LoginRequest {
        username: encrypt_opt(key, login.username.as_deref())?,
        password: encrypt_opt(key, login.password.as_deref())?,
        totp: encrypt_opt(key, login.totp.as_deref())?,
        uris,
        fido2_credentials,
    })
}

fn encrypt_passkey(
    key: &UserKey,
    passkey: &DecryptedPasskey,
    creation_date: &str,
) -> Result<Fido2CredentialRequest, BitwardenError> {
    Ok(Fido2CredentialRequest {
        credential_id: key.encrypt(passkey.credential_id.as_bytes())?,
        key_type: key.encrypt(PASSKEY_KEY_TYPE.as_bytes())?,
        key_algorithm: key.encrypt(
            passkey
                .key_algorithm
                .as_deref()
                .unwrap_or(PASSKEY_KEY_ALGORITHM)
                .as_bytes(),
        )?,
        key_curve: key.encrypt(
            passkey
                .key_curve
                .as_deref()
                .unwrap_or(PASSKEY_KEY_CURVE)
                .as_bytes(),
        )?,
        key_value: key.encrypt(passkey.private_key_pkcs8.as_bytes())?,
        rp_id: key.encrypt(passkey.rp_id.as_bytes())?,
        user_handle: key.encrypt(passkey.user_handle.as_bytes())?,
        counter: key.encrypt(passkey.sign_count.to_string().as_bytes())?,
        discoverable: key.encrypt(PASSKEY_DISCOVERABLE.as_bytes())?,
        creation_date: creation_date.to_owned(),
    })
}

fn encrypt_opt(key: &UserKey, value: Option<&str>) -> Result<Option<String>, BitwardenError> {
    value
        .map(|v| key.encrypt(v.as_bytes()).map_err(BitwardenError::from))
        .transpose()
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
        key_algorithm: decrypt_nonempty(key, &enc.key_algorithm)?,
        key_curve: decrypt_nonempty(key, &enc.key_curve)?,
    })
}

fn decrypt_nonempty(key: &SymmetricKey, enc: &str) -> Result<Option<String>, BitwardenError> {
    if enc.is_empty() {
        return Ok(None);
    }
    decrypt_utf8(key, enc).map(Some)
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

const MAX_CIPHER_ID_LEN: usize = 128;

pub fn validate_cipher_id(cipher_id: &str) -> Result<(), BitwardenError> {
    let valid = !cipher_id.is_empty()
        && cipher_id.len() <= MAX_CIPHER_ID_LEN
        && cipher_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        return Ok(());
    }
    let shown: String = cipher_id
        .chars()
        .take(MAX_CIPHER_ID_LEN)
        .flat_map(char::escape_default)
        .collect();
    Err(BitwardenError::InvalidCipherId(shown))
}

async fn parse_empty_response(
    resp: reqwest::Response,
    cipher_id: &str,
) -> Result<(), BitwardenError> {
    let status = resp.status();
    let bytes = resp.bytes().await?;
    let body = String::from_utf8_lossy(&bytes).into_owned();
    match status {
        reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT if body.trim().is_empty() => {
            Ok(())
        }
        reqwest::StatusCode::NOT_FOUND => Err(BitwardenError::CipherNotFound(cipher_id.to_owned())),
        reqwest::StatusCode::BAD_REQUEST if is_vaultwarden_cipher_missing(&body) => {
            Err(BitwardenError::CipherNotFound(cipher_id.to_owned()))
        }
        _ => Err(BitwardenError::ApiStatus {
            status: status.as_u16(),
            body,
        }),
    }
}

fn is_vaultwarden_cipher_missing(body: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let message_of = |v: &serde_json::Value| {
        ["message", "Message"]
            .iter()
            .find_map(|k| v.get(*k).and_then(serde_json::Value::as_str))
            .map(str::to_ascii_lowercase)
    };
    let nested = ["errorModel", "ErrorModel"]
        .iter()
        .find_map(|k| value.get(*k))
        .and_then(message_of);
    [message_of(&value), nested]
        .into_iter()
        .flatten()
        .any(|m| m.contains("cipher doesn't exist"))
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
            reprompt: 0,
            attachments: Vec::new(),
        }
    }

    fn options(include_personal_logins: bool) -> SyncOptions {
        SyncOptions {
            allowed_collection_ids: HashSet::from(["col-agents".to_owned()]),
            allowed_folder_ids: HashSet::new(),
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
            allowed_folder_ids: HashSet::new(),
            include_personal_logins: true,
        };
        assert!(personal_only.in_scope(&cipher(None, 1, &[])));
        assert!(!personal_only.in_scope(&cipher(None, 2, &[])));
    }

    use crate::mirror::{BitwardenItemMeta, mirror_row_metadata, write_mirror_item};
    use crate::models::{SyncCollection, SyncFolder, SyncOrganization, SyncProfile};
    use latch_crypto::store::{BackupKey, NeutralItemMetadata, VaultMasterKey};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn in_folder(mut c: SyncCipher, id: &str, folder: Option<&str>) -> SyncCipher {
        c.id = id.to_owned();
        c.folder_id = folder.map(str::to_owned);
        c
    }

    fn folder_options(folders: &[&str]) -> SyncOptions {
        SyncOptions {
            allowed_collection_ids: HashSet::new(),
            allowed_folder_ids: folders.iter().map(|f| (*f).to_owned()).collect(),
            include_personal_logins: false,
        }
    }

    #[test]
    fn allowed_folder_admits_every_personal_type_but_never_org_ciphers() {
        let opts = folder_options(&["folder-latch"]);
        for t in 1..=5 {
            assert!(
                opts.in_scope(&in_folder(cipher(None, t, &[]), "p", Some("folder-latch"))),
                "type {t}"
            );
            assert!(
                !opts.in_scope(&in_folder(cipher(None, t, &[]), "p", Some("folder-other"))),
                "type {t}"
            );
            assert!(
                !opts.in_scope(&in_folder(cipher(None, t, &[]), "p", None)),
                "type {t}"
            );
        }
        assert!(!opts.in_scope(&in_folder(
            cipher(Some("org"), 1, &["col-agents"]),
            "o",
            Some("folder-latch")
        )));
    }

    fn personal_v1(
        key: &SymmetricKey,
        id: &str,
        cipher_type: u8,
        folder: Option<&str>,
    ) -> Result<SyncCipher, Box<dyn std::error::Error>> {
        let login = if cipher_type == CIPHER_TYPE_LOGIN {
            Some(CipherLogin {
                username: Some(key.encrypt(format!("{id}-user").as_bytes())?),
                password: Some(key.encrypt(format!("{id}-pw").as_bytes())?),
                totp: None,
                uris: Vec::new(),
                fido2_credentials: Vec::new(),
            })
        } else {
            None
        };
        Ok(SyncCipher {
            id: id.to_owned(),
            cipher_type,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            deleted_date: None,
            organization_id: None,
            folder_id: folder.map(str::to_owned),
            collection_ids: Vec::new(),
            key: None,
            data: None,
            name: Some(key.encrypt(id.as_bytes())?),
            notes: Some(key.encrypt(format!("{id}-notes").as_bytes())?),
            login,
            fields: Vec::new(),
            reprompt: 0,
            attachments: Vec::new(),
        })
    }

    #[test]
    fn folder_only_sync_never_touches_rsa_or_organization_keys() -> TestResult {
        let user_key = SymmetricKey::generate_v1()?;
        let org_key = SymmetricKey::generate_v1()?;
        let mut org_cipher = personal_v1(&org_key, "org-item", 1, None)?;
        org_cipher.organization_id = Some("org-1".to_owned());
        org_cipher.collection_ids = vec!["col-agents".to_owned()];
        let sync = SyncResponse {
            profile: SyncProfile {
                id: "u1".to_owned(),
                email: "u@example.invalid".to_owned(),
                key: String::new(),
                private_key: None,
                organizations: vec![SyncOrganization {
                    id: "org-1".to_owned(),
                    name: "Org".to_owned(),
                    key: "4.AAAA".to_owned(),
                }],
            },
            folders: vec![SyncFolder {
                id: "folder-latch".to_owned(),
                name: user_key.encrypt(b"latch")?,
                revision_date: String::new(),
            }],
            collections: vec![SyncCollection {
                id: "col-agents".to_owned(),
                organization_id: "org-1".to_owned(),
                name: "2.not|a|collection".to_owned(),
            }],
            ciphers: vec![
                personal_v1(&user_key, "folder-login", 1, Some("folder-latch"))?,
                personal_v1(&user_key, "folder-note", 2, Some("folder-latch"))?,
                personal_v1(&user_key, "loose-note", 2, None)?,
                personal_v1(&user_key, "other-folder-note", 2, Some("folder-other"))?,
                org_cipher,
            ],
        };

        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let report = BitwardenClient::apply_sync_response_with_user_key(
            &sync,
            &user_key,
            &store,
            &folder_options(&["folder-latch"]),
        )?;
        assert_eq!(report.org_keys_unwrapped, 0);
        assert_eq!(report.collections_decrypted, 0);
        assert_eq!(report.folders_decrypted, 1);
        assert_eq!(report.items_synced, 2);
        assert_eq!(report.items_skipped_out_of_scope, 3);
        let login = load_cached_item(&store, "folder-login")?.ok_or("folder-login")?;
        assert_eq!(
            login.login.as_ref().and_then(|l| l.password.as_deref()),
            Some("folder-login-pw")
        );
        assert_eq!(login.folder_id.as_deref(), Some("folder-latch"));
        let note = load_cached_item(&store, "folder-note")?.ok_or("folder-note")?;
        assert_eq!(note.notes.as_deref(), Some("folder-note-notes"));
        for skipped in ["loose-note", "other-folder-note", "org-item"] {
            assert!(load_cached_item(&store, skipped)?.is_none(), "{skipped}");
        }

        let with_collections = SyncOptions {
            allowed_collection_ids: HashSet::from(["col-agents".to_owned()]),
            ..folder_options(&["folder-latch"])
        };
        let err = BitwardenClient::apply_sync_response_with_user_key(
            &sync,
            &user_key,
            &store,
            &with_collections,
        );
        assert!(
            matches!(err, Err(BitwardenError::MissingPrivateKey)),
            "{err:?}"
        );
        Ok(())
    }

    fn folder_sync(
        user_key: &SymmetricKey,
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
                name: user_key.encrypt(b"latch")?,
                revision_date: String::new(),
            }],
            collections: Vec::new(),
            ciphers,
        })
    }

    fn local_row(item_id: &str) -> NeutralItemMetadata {
        NeutralItemMetadata {
            item_id: item_id.to_owned(),
            vault_id: LEGACY_STORE_VAULT.to_owned(),
            revision_date: "2026-12-01T00:00:00Z".to_owned(),
            kind: "secret".to_owned(),
            browser_fillable: false,
            provider_meta_bytes: br#"{"format":"latch-neutral-v1"}"#.to_vec(),
        }
    }

    #[test]
    fn sync_writes_neutral_v2_rows_replaces_stale_and_preserves_local_rows() -> TestResult {
        let user_key = SymmetricKey::generate_v1()?;
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;

        let mut stale = sample_login_item();
        stale.id = "folder-login".to_owned();
        stale.revision_date = "2026-01-01T00:00:00Z".to_owned();
        write_mirror_item(&store, LEGACY_STORE_VAULT, &stale)?;
        let mut gone = sample_login_item();
        gone.id = "gone".to_owned();
        write_mirror_item(&store, LEGACY_STORE_VAULT, &gone)?;
        store.put_neutral_item(&local_row("local-1"), br#"{"name":"Deploy"}"#)?;

        let sync = folder_sync(
            &user_key,
            vec![
                personal_v1(&user_key, "folder-login", 1, Some("folder-latch"))?,
                personal_v1(&user_key, "folder-note", 2, Some("folder-latch"))?,
            ],
        )?;
        let report = BitwardenClient::apply_sync_response_with_user_key(
            &sync,
            &user_key,
            &store,
            &folder_options(&["folder-latch"]),
        )?;
        assert_eq!(report.items_synced, 2);
        assert_eq!(report.items_pruned, 1);
        assert_eq!(store.get_sync_meta("user_id")?.as_deref(), Some("u1"));

        let rows = store.list_neutral_metadata(None)?;
        let ids: Vec<_> = rows.iter().map(|r| r.item_id.as_str()).collect();
        assert_eq!(ids, ["folder-login", "folder-note", "local-1"]);
        for row in rows.iter().filter(|r| is_mirror_row(r)) {
            let item = load_cached_item(&store, &row.item_id)?.ok_or("cached mirror item")?;
            assert_eq!(row, &mirror_row_metadata(&item, LEGACY_STORE_VAULT));
        }
        let login = load_cached_item(&store, "folder-login")?.ok_or("folder-login")?;
        assert_eq!(login.revision_date, "2026-12-11T00:00:00Z");
        assert_eq!(
            login.login.as_ref().and_then(|l| l.password.as_deref()),
            Some("folder-login-pw")
        );
        let mirror_types: Vec<_> = store
            .list_neutral_metadata(Some(LEGACY_STORE_VAULT))?
            .iter()
            .filter(|r| is_mirror_row(r))
            .map(|r| {
                Ok::<_, BitwardenError>((
                    r.item_id.clone(),
                    BitwardenItemMeta::from_bytes(&r.provider_meta_bytes)?.cipher_type,
                ))
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(
            mirror_types,
            [
                ("folder-login".to_owned(), 1),
                ("folder-note".to_owned(), 2)
            ]
        );
        assert!(store.get_neutral_item("default", "local-1")?.is_some());
        assert!(load_cached_item(&store, "local-1")?.is_none());

        let key = BackupKey::RawKey([7; 32]);
        let backup = store.export_neutral_backup(&key)?;
        let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        assert_eq!(restored.import_backup(&backup, &key)?, 3);
        assert_eq!(restored.list_neutral_metadata(None)?, rows);
        assert_eq!(
            load_cached_item(&restored, "folder-note")?,
            load_cached_item(&store, "folder-note")?
        );

        let again = BitwardenClient::apply_sync_response_with_user_key(
            &sync,
            &user_key,
            &store,
            &folder_options(&["folder-latch"]),
        )?;
        assert_eq!(again.items_pruned, 0);
        assert_eq!(store.list_neutral_metadata(None)?.len(), 3);
        Ok(())
    }

    #[test]
    fn mirror_rows_keep_every_cipher_field_and_target_their_vault() -> TestResult {
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let item = sample_login_item();
        write_mirror_item(&store, "work", &item)?;
        write_mirror_item(&store, LEGACY_STORE_VAULT, &item)?;

        let (row, plaintext) = store
            .get_neutral_item("work", &item.id)?
            .ok_or("work row")?;
        assert_eq!(row.kind, "login");
        assert_eq!(
            BitwardenItemMeta::from_bytes(&row.provider_meta_bytes)?,
            BitwardenItemMeta::of_item(&item)
        );
        assert_eq!(
            serde_json::from_slice::<VaultItem>(plaintext.as_slice())?,
            item,
            "Login, URIs with match types, passkeys, custom field types, notes, folder, organization, collections, cipher type, and revision all survive"
        );
        assert_eq!(load_cached_item(&store, &item.id)?, Some(item.clone()));

        let user_key = SymmetricKey::generate_v1()?;
        let report = BitwardenClient::apply_sync_response_to_vault(
            &folder_sync(&user_key, Vec::new())?,
            &user_key,
            &store,
            &folder_options(&["folder-latch"]),
            "work",
        )?;
        assert_eq!(report.items_pruned, 1);
        assert!(store.get_neutral_item("work", &item.id)?.is_none());
        assert_eq!(load_cached_item(&store, &item.id)?, Some(item));
        assert_eq!(store.get_sync_meta("user_id")?, None);
        Ok(())
    }

    #[test]
    fn sync_refuses_to_overwrite_another_providers_row() -> TestResult {
        let user_key = SymmetricKey::generate_v1()?;
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        store.put_neutral_item(&local_row("local-1"), br#"{"name":"Deploy"}"#)?;
        let sync = folder_sync(
            &user_key,
            vec![
                personal_v1(&user_key, "folder-note", 2, Some("folder-latch"))?,
                personal_v1(&user_key, "local-1", 1, Some("folder-latch"))?,
            ],
        )?;
        let err = BitwardenClient::apply_sync_response_with_user_key(
            &sync,
            &user_key,
            &store,
            &folder_options(&["folder-latch"]),
        );
        assert!(
            matches!(&err, Err(BitwardenError::MirrorConflict { item_id, .. }) if item_id == "local-1"),
            "{err:?}"
        );
        let rows = store.list_neutral_metadata(None)?;
        assert_eq!(rows, [local_row("local-1")]);
        Ok(())
    }

    fn sample_login_item() -> VaultItem {
        VaultItem {
            id: "org-hf".to_owned(),
            cipher_type: CIPHER_TYPE_LOGIN,
            revision_date: "2026-12-11T00:00:00Z".to_owned(),
            organization_id: Some("org-1".to_owned()),
            folder_id: None,
            collection_ids: vec!["col-agents".to_owned()],
            browser_fillable: true,
            name: "latch: hf".to_owned(),
            notes: Some("hf notes".to_owned()),
            login: Some(DecryptedLogin {
                username: Some("hf-user".to_owned()),
                password: Some("hf-password".to_owned()),
                totp: Some("otpauth://totp/hf?secret=JBSWY3DPEHPK3PXP".to_owned()),
                uris: vec![
                    DecryptedUri::new("https://huggingface.co", Some(0)),
                    DecryptedUri::new("https://hf.co/api", None),
                ],
                passkeys: vec![DecryptedPasskey {
                    credential_id: "cred-1".to_owned(),
                    rp_id: "huggingface.co".to_owned(),
                    user_handle: "handle-1".to_owned(),
                    private_key_pkcs8: "pkcs8-value".to_owned(),
                    sign_count: 7,
                    key_algorithm: Some("ECDSA".to_owned()),
                    key_curve: Some("P-256".to_owned()),
                }],
            }),
            fields: vec![
                DecryptedField {
                    name: "api_key".to_owned(),
                    value: "hf_secret_token".to_owned(),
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
    fn personal_cipher_request_is_user_key_v1_and_round_trips() -> TestResult {
        let user_key = SymmetricKey::generate_v1()?;
        let mut note = sample_login_item();
        note.id = "org-cf".to_owned();
        note.cipher_type = CIPHER_TYPE_SECURE_NOTE;
        note.name = "latch: cloudflare.dns".to_owned();
        note.login = None;
        note.browser_fillable = false;

        for item in [sample_login_item(), note] {
            let req = personal_cipher_request(&user_key, "folder-latch", &item)?;
            let mut json = serde_json::to_value(&req)?;
            assert_eq!(json["organizationId"], serde_json::Value::Null);
            assert_eq!(json["folderId"], "folder-latch");
            assert_eq!(json["type"], item.cipher_type);
            assert!(json.get("collectionIds").is_none());
            for enc in [&json["name"], &json["notes"], &json["fields"][0]["value"]] {
                assert!(enc.as_str().is_some_and(|s| s.starts_with("2.")), "{enc}");
            }
            if item.cipher_type == CIPHER_TYPE_SECURE_NOTE {
                assert_eq!(json["secureNote"], serde_json::json!({"type": 0}));
                assert_eq!(json["login"], serde_json::Value::Null);
            } else {
                assert_eq!(json["secureNote"], serde_json::Value::Null);
                assert_eq!(json["login"]["uris"][0]["match"], 0);
                assert_eq!(json["login"]["uris"][1]["match"], serde_json::Value::Null);
                let passkey = &json["login"]["fido2Credentials"][0];
                assert!(passkey["creationDate"].as_str().is_some());
                assert_eq!(
                    decrypt_utf8(&user_key, passkey["keyCurve"].as_str().ok_or("curve")?)?,
                    "P-256"
                );
            }

            json["id"] = serde_json::json!("personal-copy");
            let created: SyncCipher = serde_json::from_value(json)?;
            let copy = decrypt_cipher(&created, &user_key)?;
            assert_eq!(copy.organization_id, None);
            assert_eq!(copy.folder_id.as_deref(), Some("folder-latch"));
            assert_eq!(copy.cipher_type, item.cipher_type);
            assert_eq!(copy.browser_fillable, item.browser_fillable);
            assert_eq!(copy.name, item.name);
            assert_eq!(copy.notes, item.notes);
            assert_eq!(copy.login, item.login);
            assert_eq!(copy.fields, item.fields);
        }

        let v2_user_key = SymmetricKey::generate_v2()?;
        assert!(matches!(
            personal_cipher_request(&v2_user_key, "folder-latch", &sample_login_item()),
            Err(BitwardenError::UnsupportedV2PersonalCreate)
        ));

        let mut card = sample_login_item();
        card.cipher_type = 3;
        assert!(matches!(
            personal_cipher_request(&user_key, "folder-latch", &card),
            Err(BitwardenError::UnsupportedCipherType { cipher_type: 3, .. })
        ));
        Ok(())
    }

    #[test]
    fn passkey_algorithm_and_curve_survive_decryption_and_write_back() -> TestResult {
        let key = SymmetricKey::generate_v1()?;
        let mut passkey = DecryptedPasskey {
            credential_id: "cred-1".to_owned(),
            rp_id: "example.com".to_owned(),
            user_handle: "handle".to_owned(),
            private_key_pkcs8: "pkcs8".to_owned(),
            sign_count: 3,
            key_algorithm: Some("EdDSA".to_owned()),
            key_curve: Some("Ed25519".to_owned()),
        };
        let as_wire = |req: Fido2CredentialRequest| CipherFido2Credential {
            credential_id: req.credential_id,
            key_type: req.key_type,
            key_algorithm: req.key_algorithm,
            key_curve: req.key_curve,
            key_value: req.key_value,
            rp_id: req.rp_id,
            user_handle: req.user_handle,
            counter: Some(req.counter),
        };

        let enc = as_wire(encrypt_passkey(&key, &passkey, "2026-12-14T00:00:00.000Z")?);
        assert_eq!(decrypt_passkey(&key, &enc)?, passkey);

        passkey.key_algorithm = None;
        passkey.key_curve = None;
        let enc = as_wire(encrypt_passkey(&key, &passkey, "2026-12-14T00:00:00.000Z")?);
        let back = decrypt_passkey(&key, &enc)?;
        assert_eq!(back.key_algorithm.as_deref(), Some("ECDSA"));
        assert_eq!(back.key_curve.as_deref(), Some("P-256"));

        let mut blank = enc;
        blank.key_algorithm = String::new();
        blank.key_curve = String::new();
        let back = decrypt_passkey(&key, &blank)?;
        assert_eq!((&back.key_algorithm, &back.key_curve), (&None, &None));
        Ok(())
    }

    #[tokio::test]
    async fn migration_refuses_ambiguous_or_unsupported_sources_before_any_request() -> TestResult {
        let user_key = SymmetricKey::generate_v1()?;
        let org_key = SymmetricKey::generate_v1()?;
        let org_cipher = |id: &str, name: &str, cipher_type: u8| {
            let mut c = personal_v1(&org_key, id, cipher_type, None)?;
            c.name = Some(org_key.encrypt(name.as_bytes())?);
            c.organization_id = Some("org-1".to_owned());
            c.collection_ids = vec!["col-agents".to_owned()];
            Ok::<_, Box<dyn std::error::Error>>(c)
        };
        let mut sync = SyncResponse {
            profile: SyncProfile {
                id: "u1".to_owned(),
                email: "u@example.invalid".to_owned(),
                key: String::new(),
                private_key: None,
                organizations: vec![SyncOrganization {
                    id: "org-1".to_owned(),
                    name: "Org".to_owned(),
                    key: user_key.encrypt(org_key.to_secret_bytes().as_slice())?,
                }],
            },
            folders: Vec::new(),
            collections: Vec::new(),
            ciphers: vec![
                org_cipher("a", "latch: hf", 1)?,
                org_cipher("b", "latch: hf", 2)?,
            ],
        };
        let client = BitwardenClient::new(ClientConfig::new("http://127.0.0.1:9", "dev"))?;
        let allowed = HashSet::from(["col-agents".to_owned()]);

        let dup = client
            .migrate_collections_to_folder(&sync, &user_key, &allowed, "latch")
            .await;
        assert!(
            matches!(&dup, Err(BitwardenError::DuplicateItemName { name, count: 2 }) if name == "latch: hf"),
            "{dup:?}"
        );

        sync.ciphers = vec![
            org_cipher("a", "latch: hf", 1)?,
            org_cipher("c", "latch: card", 3)?,
        ];
        let card = client
            .migrate_collections_to_folder(&sync, &user_key, &allowed, "latch")
            .await;
        assert!(
            matches!(&card, Err(BitwardenError::UnsupportedCipherType { item_id, cipher_type: 3 }) if item_id == "c"),
            "{card:?}"
        );

        let blank = client
            .migrate_collections_to_folder(&sync, &user_key, &allowed, "  ")
            .await;
        assert!(matches!(blank, Err(BitwardenError::EmptyFolderName)));

        sync.ciphers = vec![org_cipher("a", "latch: hf", 1)?];
        let v2_user_key = SymmetricKey::generate_v2()?;
        let v2 = client
            .migrate_collections_to_folder(&sync, &v2_user_key, &allowed, "latch")
            .await;
        assert!(
            matches!(v2, Err(BitwardenError::UnsupportedV2PersonalCreate)),
            "{v2:?}"
        );
        Ok(())
    }
}
