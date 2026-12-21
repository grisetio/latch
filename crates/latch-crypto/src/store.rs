use crate::kdf::{ARGON2_LIVE_MIN_ITERATIONS, ARGON2_LIVE_MIN_MEMORY_KIB};
use crate::secret::{SecretBytes, SecretString};
use crate::{CryptoError, random_bytes, xaes};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::{Connection, OptionalExtension as _, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DEFAULT_VAULT: &str = "default";
pub const LEGACY_LOCAL_V1_META: &[u8] = br#"{"format":"latch-local-v1"}"#;
const BACKUP_MAGIC: &[u8; 8] = b"LATCHBK1";
const BACKUP_MODE_RAW_KEY: u8 = 1;
const BACKUP_MODE_PASSPHRASE: u8 = 2;
const KEY_CHECK_META_KEY: &str = "vault_key_check_v1";
const KEY_CHECK_PLAINTEXT: &[u8] = b"latch-vault-key-check-v1";
const KDF_SALT_META_KEY: &str = "vault_kdf_salt_v1";
const KDF_PARAMS_META_KEY: &str = "vault_kdf_params_v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredItemMetadata {
    item_id: String,
    revision_date: String,
    org_id: Option<String>,
    folder_id: Option<String>,
    collection_ids: Vec<String>,
    browser_fillable: bool,
    cipher_type: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralItemMetadata {
    pub item_id: String,
    pub vault_id: String,
    pub revision_date: String,
    pub kind: String,
    pub browser_fillable: bool,
    #[serde(default)]
    pub provider_meta_bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyProviderMetadata {
    org_id: Option<String>,
    folder_id: Option<String>,
    collection_ids: Vec<String>,
    cipher_type: u8,
}

impl LegacyProviderMetadata {
    fn kind(&self) -> &'static str {
        match self.cipher_type {
            1 => "login",
            2 => "secure_note",
            3 => "card",
            4 => "identity",
            5 => "ssh_key",
            _ => "unknown",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum ItemMetadata {
    V1(StoredItemMetadata),
    V2(NeutralItemMetadata),
}

fn is_legacy_local_v1(meta: &StoredItemMetadata, plaintext: &[u8]) -> bool {
    if !meta.item_id.starts_with("local-")
        || meta.org_id.is_some()
        || meta.folder_id.is_some()
        || !meta.collection_ids.is_empty()
        || !matches!(meta.cipher_type, 1 | 2)
    {
        return false;
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum UriEntry {
        Plain(String),
        Structured {
            #[serde(default, alias = "match", alias = "matchType")]
            match_type: Option<u8>,
        },
    }
    #[derive(Deserialize)]
    struct LoginShape {
        #[serde(default)]
        uris: Vec<UriEntry>,
    }
    #[derive(Deserialize)]
    struct FieldShape {
        #[serde(default)]
        field_type: u8,
    }
    #[derive(Deserialize)]
    struct PayloadShape {
        id: String,
        #[serde(default)]
        cipher_type: u8,
        #[serde(default)]
        organization_id: Option<String>,
        #[serde(default)]
        folder_id: Option<String>,
        #[serde(default)]
        collection_ids: Vec<String>,
        #[serde(default)]
        login: Option<LoginShape>,
        #[serde(default)]
        fields: Vec<FieldShape>,
    }
    let Ok(payload) = serde_json::from_slice::<PayloadShape>(plaintext) else {
        return false;
    };
    payload.id == meta.item_id
        && payload.cipher_type == meta.cipher_type
        && payload.organization_id.is_none()
        && payload.folder_id.is_none()
        && payload.collection_ids.is_empty()
        && payload.fields.iter().all(|f| f.field_type <= 1)
        && payload.login.as_ref().is_none_or(|login| {
            login.uris.iter().all(|uri| match uri {
                UriEntry::Plain(s) => {
                    let _ = s.len();
                    true
                }
                UriEntry::Structured { match_type } => matches!(match_type, None | Some(0)),
            })
        })
}

fn is_legacy_local_v2(meta: &NeutralItemMetadata, plaintext: &[u8]) -> bool {
    if meta.vault_id != DEFAULT_VAULT || !meta.item_id.starts_with("local-") {
        return false;
    }
    let Ok(provider) = serde_json::from_slice::<LegacyProviderMetadata>(&meta.provider_meta_bytes)
    else {
        return false;
    };
    if provider.kind() != meta.kind
        || serde_json::to_vec(&provider).ok().as_deref()
            != Some(meta.provider_meta_bytes.as_slice())
    {
        return false;
    }
    let stored = StoredItemMetadata {
        item_id: meta.item_id.clone(),
        revision_date: meta.revision_date.clone(),
        org_id: provider.org_id,
        folder_id: provider.folder_id,
        collection_ids: provider.collection_ids,
        browser_fillable: meta.browser_fillable,
        cipher_type: provider.cipher_type,
    };
    is_legacy_local_v1(&stored, plaintext)
}

impl ItemMetadata {
    fn into_neutral(self, plaintext: &[u8]) -> Result<NeutralItemMetadata, CryptoError> {
        match self {
            Self::V1(legacy) => {
                let provider = LegacyProviderMetadata {
                    org_id: legacy.org_id.clone(),
                    folder_id: legacy.folder_id.clone(),
                    collection_ids: legacy.collection_ids.clone(),
                    cipher_type: legacy.cipher_type,
                };
                let kind = provider.kind().to_owned();
                let provider_meta_bytes = if is_legacy_local_v1(&legacy, plaintext) {
                    LEGACY_LOCAL_V1_META.to_vec()
                } else {
                    serde_json::to_vec(&provider).map_err(store_error)?
                };
                Ok(NeutralItemMetadata {
                    item_id: legacy.item_id,
                    vault_id: DEFAULT_VAULT.to_owned(),
                    revision_date: legacy.revision_date,
                    kind,
                    browser_fillable: legacy.browser_fillable,
                    provider_meta_bytes,
                })
            }
            Self::V2(mut meta) => {
                if is_legacy_local_v2(&meta, plaintext) {
                    meta.provider_meta_bytes = LEGACY_LOCAL_V1_META.to_vec();
                }
                Ok(meta)
            }
        }
    }
}

fn store_error(err: impl fmt::Display) -> CryptoError {
    CryptoError::Store(err.to_string())
}

impl From<rusqlite::Error> for CryptoError {
    fn from(err: rusqlite::Error) -> Self {
        store_error(err)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultMasterKey([u8; 32]);

impl VaultMasterKey {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(random_bytes::<32>()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for VaultMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultMasterKey([REDACTED])")
    }
}

pub enum BackupKey {
    RawKey([u8; 32]),
    Passphrase {
        passphrase: SecretString,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    },
}

impl BackupKey {
    pub fn live_passphrase(passphrase: SecretString) -> Self {
        Self::Passphrase {
            passphrase,
            memory_kib: ARGON2_LIVE_MIN_MEMORY_KIB,
            iterations: ARGON2_LIVE_MIN_ITERATIONS,
            parallelism: 2,
        }
    }
}

impl Zeroize for BackupKey {
    fn zeroize(&mut self) {
        match self {
            Self::RawKey(key) => key.zeroize(),
            Self::Passphrase { passphrase, .. } => passphrase.zeroize(),
        }
    }
}

impl Drop for BackupKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for BackupKey {}

impl fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RawKey(_) => f.write_str("BackupKey::RawKey([REDACTED])"),
            Self::Passphrase {
                memory_kib,
                iterations,
                parallelism,
                ..
            } => f
                .debug_struct("BackupKey::Passphrase")
                .field("passphrase", &"[REDACTED]")
                .field("memory_kib", memory_kib)
                .field("iterations", iterations)
                .field("parallelism", parallelism)
                .finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileSliceReport {
    pub imported: usize,
    pub pruned: usize,
}

#[derive(Serialize, Deserialize)]
struct BackupSnapshot {
    format_version: u32,
    items: Vec<BackupRecord>,
}

#[derive(Serialize, Deserialize)]
struct BackupRecord {
    meta: ItemMetadata,
    plaintext_b64: String,
}

impl Drop for BackupRecord {
    fn drop(&mut self) {
        self.plaintext_b64.zeroize();
    }
}

pub struct VaultStore {
    conn: Connection,
    master_key: VaultMasterKey,
}

impl VaultStore {
    pub fn open_file(path: &Path, master_key: VaultMasterKey) -> Result<Self, CryptoError> {
        let conn = Self::open_connection(Some(path))?;
        Self::init(conn, master_key)
    }

    pub fn open_in_memory(master_key: VaultMasterKey) -> Result<Self, CryptoError> {
        let conn = Self::open_connection(None)?;
        Self::init(conn, master_key)
    }

    pub fn open_with_passphrase(
        path: &Path,
        passphrase: &SecretString,
    ) -> Result<Self, CryptoError> {
        Self::open_with_passphrase_params(
            path,
            passphrase,
            ARGON2_LIVE_MIN_MEMORY_KIB,
            ARGON2_LIVE_MIN_ITERATIONS,
            2,
        )
    }

    pub fn open_with_passphrase_params(
        path: &Path,
        passphrase: &SecretString,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self, CryptoError> {
        if passphrase.as_str().is_empty() {
            return Err(CryptoError::Kdf(
                "vault passphrase must not be empty".to_owned(),
            ));
        }
        let conn = Self::open_connection(Some(path))?;

        let existing_salt: Option<String> = conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![KDF_SALT_META_KEY],
                |r| r.get(0),
            )
            .optional()?;
        let existing_params: Option<String> = conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![KDF_PARAMS_META_KEY],
                |r| r.get(0),
            )
            .optional()?;

        let (salt, eff_mem, eff_iter, eff_par, persist_kdf) = match (existing_salt, existing_params)
        {
            (Some(salt_b64), Some(params_str)) => {
                let salt_vec = STANDARD
                    .decode(salt_b64)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                let salt: [u8; 16] = salt_vec.try_into().map_err(|_| {
                    CryptoError::Store("corrupted vault KDF salt length".to_owned())
                })?;
                let parts: Vec<&str> = params_str.split(':').collect();
                let (Some(m), Some(t), Some(p)) = (parts.first(), parts.get(1), parts.get(2))
                else {
                    return Err(CryptoError::Store("corrupted vault KDF params".to_owned()));
                };
                let m = m
                    .parse::<u32>()
                    .map_err(|_| CryptoError::Store("invalid KDF memory".to_owned()))?;
                let t = t
                    .parse::<u32>()
                    .map_err(|_| CryptoError::Store("invalid KDF iterations".to_owned()))?;
                let p = p
                    .parse::<u32>()
                    .map_err(|_| CryptoError::Store("invalid KDF parallelism".to_owned()))?;
                (salt, m, t, p, false)
            }
            (None, None) => (
                random_bytes::<16>()?,
                memory_kib,
                iterations,
                parallelism,
                true,
            ),
            _ => {
                return Err(CryptoError::Store(
                    "inconsistent vault KDF metadata".to_owned(),
                ));
            }
        };

        let mut derived = [0u8; 32];
        let params = Params::new(eff_mem, eff_iter, eff_par, Some(32))
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut derived)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let master_key = VaultMasterKey::from_bytes(derived);
        derived.zeroize();

        let store = Self::init(conn, master_key)?;
        if persist_kdf {
            store.set_sync_meta(KDF_SALT_META_KEY, &STANDARD.encode(salt))?;
            store.set_sync_meta(
                KDF_PARAMS_META_KEY,
                &format!("{eff_mem}:{eff_iter}:{eff_par}"),
            )?;
        }
        Ok(store)
    }

    fn open_connection(path: Option<&Path>) -> Result<Connection, CryptoError> {
        let conn = match path {
            Some(path) => Connection::open(path)?,
            None => Connection::open_in_memory()?,
        };
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS vault_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )?;
        Ok(conn)
    }

    fn ensure_item_schema(conn: &mut Connection) -> Result<(), CryptoError> {
        const CREATE_ITEMS: &str = "CREATE TABLE IF NOT EXISTS vault_items (
                 item_id TEXT NOT NULL,
                 revision_date TEXT NOT NULL,
                 org_id TEXT,
                 folder_id TEXT,
                 collection_ids_json TEXT NOT NULL,
                 browser_fillable INTEGER NOT NULL,
                 cipher_type INTEGER NOT NULL,
                 nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL,
                 aad_version INTEGER NOT NULL DEFAULT 1,
                 vault_id TEXT NOT NULL DEFAULT 'default',
                 item_kind TEXT NOT NULL DEFAULT 'login',
                 provider_meta_bytes BLOB NOT NULL DEFAULT X'',
                 PRIMARY KEY (vault_id, item_id)
             );";

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(CREATE_ITEMS)?;
        let columns = tx
            .prepare("PRAGMA table_info(vault_items)")?
            .query_map([], |row| {
                Ok((row.get::<_, String>("name")?, row.get::<_, u32>("pk")?))
            })?
            .collect::<Result<HashMap<_, _>, _>>()?;
        for (name, definition) in [
            ("aad_version", "INTEGER NOT NULL DEFAULT 1"),
            ("vault_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("item_kind", "TEXT NOT NULL DEFAULT 'login'"),
            ("provider_meta_bytes", "BLOB NOT NULL DEFAULT X''"),
        ] {
            if !columns.contains_key(name) {
                tx.execute_batch(&format!(
                    "ALTER TABLE vault_items ADD COLUMN {name} {definition}"
                ))?;
            }
        }

        if columns.get("vault_id") != Some(&1) || columns.get("item_id") != Some(&2) {
            tx.execute_batch("ALTER TABLE vault_items RENAME TO vault_items_old;")?;
            tx.execute_batch(CREATE_ITEMS)?;
            tx.execute_batch(
                "INSERT INTO vault_items (
                     item_id, revision_date, org_id, folder_id, collection_ids_json,
                     browser_fillable, cipher_type, nonce, ciphertext,
                     aad_version, vault_id, item_kind, provider_meta_bytes
                 ) SELECT item_id, revision_date, org_id, folder_id, collection_ids_json,
                          browser_fillable, cipher_type, nonce, ciphertext,
                          aad_version, vault_id, item_kind, provider_meta_bytes
                   FROM vault_items_old;
                 DROP TABLE vault_items_old;",
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn init(mut conn: Connection, master_key: VaultMasterKey) -> Result<Self, CryptoError> {
        Self::ensure_item_schema(&mut conn)?;
        let store = Self { conn, master_key };
        store.verify_or_init_key_check()?;
        Ok(store)
    }

    pub fn verify_or_init_key_check(&self) -> Result<(), CryptoError> {
        if let Some(pt) = self.get_sealed_meta(KEY_CHECK_META_KEY)? {
            if pt.as_slice() != KEY_CHECK_PLAINTEXT {
                return Err(CryptoError::AuthenticationFailed);
            }
            return Ok(());
        }
        let mut stmt = self.conn.prepare("SELECT * FROM vault_items LIMIT 1")?;
        if let Some(row) = stmt.query([])?.next()? {
            self.decrypt_row(row)?;
        }
        self.set_sealed_meta(KEY_CHECK_META_KEY, KEY_CHECK_PLAINTEXT)?;
        Ok(())
    }

    fn seal_meta_value(&self, key: &str, plaintext: &[u8]) -> Result<String, CryptoError> {
        let nonce = random_bytes::<24>()?;
        let aad = format!("latch-meta-v1\0{key}");
        let ct = xaes::encrypt(
            self.master_key.as_bytes(),
            &nonce,
            aad.as_bytes(),
            plaintext,
        )?;
        Ok(format!(
            "{}:{}",
            STANDARD.encode(nonce),
            STANDARD.encode(ct)
        ))
    }

    pub fn set_sealed_meta(&self, key: &str, plaintext: &[u8]) -> Result<(), CryptoError> {
        let encoded = self.seal_meta_value(key, plaintext)?;
        self.set_sync_meta(key, &encoded)
    }

    pub fn get_sealed_meta(&self, key: &str) -> Result<Option<SecretBytes>, CryptoError> {
        let Some(encoded) = self.get_sync_meta(key)? else {
            return Ok(None);
        };
        let Some((nonce_b64, ct_b64)) = encoded.split_once(':') else {
            return Err(CryptoError::AuthenticationFailed);
        };
        let nonce_vec = STANDARD
            .decode(nonce_b64)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let nonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let ct = STANDARD
            .decode(ct_b64)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let aad = format!("latch-meta-v1\0{key}");
        let pt = xaes::decrypt(self.master_key.as_bytes(), &nonce, aad.as_bytes(), &ct)?;
        Ok(Some(pt))
    }

    fn build_v1_aad(meta: &StoredItemMetadata, collection_ids_json: &str) -> Vec<u8> {
        let org = meta.org_id.as_deref().unwrap_or("");
        let folder = meta.folder_id.as_deref().unwrap_or("");
        let fillable = if meta.browser_fillable { "1" } else { "0" };
        format!(
            "latch-vault-v1\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            meta.item_id,
            meta.revision_date,
            org,
            folder,
            collection_ids_json,
            fillable,
            meta.cipher_type
        )
        .into_bytes()
    }

    fn build_v2_aad(meta: &NeutralItemMetadata) -> Result<Vec<u8>, CryptoError> {
        if [
            &meta.item_id,
            &meta.vault_id,
            &meta.revision_date,
            &meta.kind,
        ]
        .iter()
        .any(|field| field.contains('\0'))
        {
            return Err(CryptoError::Store("NUL in v2 metadata field".to_owned()));
        }
        let len = u32::try_from(meta.provider_meta_bytes.len())
            .map_err(|_| CryptoError::Store("provider metadata exceeds u32 length".to_owned()))?;
        let mut aad = format!(
            "latch-vault-v2\0{}\0{}\0{}\0{}\0{}\0",
            meta.item_id,
            meta.vault_id,
            meta.revision_date,
            meta.kind,
            u8::from(meta.browser_fillable)
        )
        .into_bytes();
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(&meta.provider_meta_bytes);
        Ok(aad)
    }

    pub fn set_sync_meta(&self, key: &str, value: &str) -> Result<(), CryptoError> {
        self.conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_sync_meta(&self, key: &str) -> Result<Option<String>, CryptoError> {
        self.conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(CryptoError::from)
    }

    pub fn delete_sync_meta(&self, key: &str) -> Result<bool, CryptoError> {
        let count = self
            .conn
            .execute("DELETE FROM vault_meta WHERE key = ?1", params![key])?;
        Ok(count > 0)
    }

    pub fn delete_sealed_meta(&self, key: &str) -> Result<bool, CryptoError> {
        self.delete_sync_meta(key)
    }

    pub fn put_neutral_item(
        &self,
        meta: &NeutralItemMetadata,
        plaintext: &[u8],
    ) -> Result<(), CryptoError> {
        let aad = Self::build_v2_aad(meta)?;
        let nonce = random_bytes::<24>()?;
        let ciphertext = xaes::encrypt(self.master_key.as_bytes(), &nonce, &aad, plaintext)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO vault_items (
                item_id, vault_id, revision_date, item_kind, browser_fillable,
                provider_meta_bytes, nonce, ciphertext, aad_version, collection_ids_json, cipher_type
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2, '[]', 0)",
            params![meta.item_id, meta.vault_id, meta.revision_date, meta.kind,
                meta.browser_fillable, meta.provider_meta_bytes, nonce.as_slice(), ciphertext],
        )?;
        Ok(())
    }

    fn decrypt_row(&self, row: &Row<'_>) -> Result<(ItemMetadata, SecretBytes), CryptoError> {
        let nonce = row.get_ref("nonce")?.as_blob().map_err(store_error)?;
        let nonce: &[u8; 24] = nonce
            .try_into()
            .map_err(|_| CryptoError::InvalidNonceLength {
                expected: 24,
                actual: nonce.len(),
            })?;
        let ciphertext = row.get_ref("ciphertext")?.as_blob().map_err(store_error)?;
        let decrypt =
            |aad: &[u8]| xaes::decrypt(self.master_key.as_bytes(), nonce, aad, ciphertext);
        let browser_fillable = match row.get::<_, i64>("browser_fillable")? {
            0 => false,
            1 => true,
            _ => return Err(CryptoError::AuthenticationFailed),
        };
        let vault_id: String = row.get("vault_id")?;
        let kind: String = row.get("item_kind")?;
        let provider_meta_bytes: Vec<u8> = row.get("provider_meta_bytes")?;
        match row.get::<_, i64>("aad_version")? {
            1 => {
                if vault_id != DEFAULT_VAULT || kind != "login" || !provider_meta_bytes.is_empty() {
                    return Err(CryptoError::AuthenticationFailed);
                }
                let mut meta = StoredItemMetadata {
                    item_id: row.get("item_id")?,
                    revision_date: row.get("revision_date")?,
                    org_id: row.get("org_id")?,
                    folder_id: row.get("folder_id")?,
                    collection_ids: Vec::new(),
                    browser_fillable,
                    cipher_type: row.get("cipher_type")?,
                };
                let collections = row
                    .get_ref("collection_ids_json")?
                    .as_str()
                    .map_err(store_error)?;
                let plaintext = decrypt(&Self::build_v1_aad(&meta, collections))?;
                meta.collection_ids = serde_json::from_str(collections).map_err(store_error)?;
                Ok((ItemMetadata::V1(meta), plaintext))
            }
            2 => {
                let meta = NeutralItemMetadata {
                    item_id: row.get("item_id")?,
                    vault_id,
                    revision_date: row.get("revision_date")?,
                    kind,
                    browser_fillable,
                    provider_meta_bytes,
                };
                let plaintext = decrypt(&Self::build_v2_aad(&meta)?)?;
                Ok((ItemMetadata::V2(meta), plaintext))
            }
            version => Err(CryptoError::Store(format!(
                "unsupported item AAD version {version}"
            ))),
        }
    }

    fn read_item(
        &self,
        vault_id: &str,
        item_id: &str,
    ) -> Result<Option<(ItemMetadata, SecretBytes)>, CryptoError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT * FROM vault_items WHERE vault_id = ?1 AND item_id = ?2")?;
        let mut rows = stmt.query(params![vault_id, item_id])?;
        rows.next()?.map(|row| self.decrypt_row(row)).transpose()
    }

    pub fn get_neutral_item(
        &self,
        vault_id: &str,
        item_id: &str,
    ) -> Result<Option<(NeutralItemMetadata, SecretBytes)>, CryptoError> {
        let Some((meta, plaintext)) = self.read_item(vault_id, item_id)? else {
            return Ok(None);
        };
        Ok(Some((meta.into_neutral(plaintext.as_slice())?, plaintext)))
    }

    fn visit_items(
        &self,
        vault_id: Option<&str>,
        mut visit: impl FnMut(ItemMetadata, SecretBytes) -> Result<(), CryptoError>,
    ) -> Result<(), CryptoError> {
        let sql = if vault_id.is_some() {
            "SELECT * FROM vault_items WHERE vault_id = ?1 ORDER BY item_id"
        } else {
            "SELECT * FROM vault_items ORDER BY vault_id, item_id"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(vault_id))?;
        while let Some(row) = rows.next()? {
            let (meta, plaintext) = self.decrypt_row(row)?;
            visit(meta, plaintext)?;
        }
        Ok(())
    }

    pub fn list_neutral_metadata(
        &self,
        vault_id: Option<&str>,
    ) -> Result<Vec<NeutralItemMetadata>, CryptoError> {
        let mut out = Vec::new();
        self.visit_items(vault_id, |meta, plaintext| {
            out.push(meta.into_neutral(plaintext.as_slice())?);
            Ok(())
        })?;
        Ok(out)
    }

    pub fn delete_neutral_item(&self, vault_id: &str, item_id: &str) -> Result<bool, CryptoError> {
        Ok(self.conn.execute(
            "DELETE FROM vault_items WHERE vault_id = ?1 AND item_id = ?2",
            params![vault_id, item_id],
        )? != 0)
    }

    pub fn reconcile_slice(
        &self,
        items: &[(NeutralItemMetadata, SecretBytes)],
        prune: bool,
        sealed_meta: Option<(&str, &[u8])>,
    ) -> Result<ReconcileSliceReport, CryptoError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let mut keep = HashSet::with_capacity(items.len());
        {
            let mut upsert = tx.prepare(
                "INSERT OR REPLACE INTO vault_items (
                    item_id, vault_id, revision_date, item_kind, browser_fillable,
                    provider_meta_bytes, nonce, ciphertext, aad_version, collection_ids_json, cipher_type
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2, '[]', 0)",
            )?;
            for (meta, plaintext) in items {
                if !keep.insert((meta.vault_id.as_str(), meta.item_id.as_str())) {
                    return Err(CryptoError::Store(format!(
                        "duplicate slice item ({}, {})",
                        meta.vault_id, meta.item_id
                    )));
                }
                let aad = Self::build_v2_aad(meta)?;
                let nonce = random_bytes::<24>()?;
                let ciphertext = xaes::encrypt(
                    self.master_key.as_bytes(),
                    &nonce,
                    &aad,
                    plaintext.as_slice(),
                )?;
                upsert.execute(params![
                    meta.item_id,
                    meta.vault_id,
                    meta.revision_date,
                    meta.kind,
                    meta.browser_fillable,
                    meta.provider_meta_bytes,
                    nonce.as_slice(),
                    ciphertext
                ])?;
            }
        }
        let mut pruned = 0usize;
        if prune {
            let existing = tx
                .prepare("SELECT vault_id, item_id FROM vault_items")?
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let mut delete =
                tx.prepare("DELETE FROM vault_items WHERE vault_id = ?1 AND item_id = ?2")?;
            for (vault_id, item_id) in existing {
                if !keep.contains(&(vault_id.as_str(), item_id.as_str())) {
                    pruned += delete.execute(params![vault_id, item_id])?;
                }
            }
        }
        if let Some((key, plaintext)) = sealed_meta {
            let encoded = self.seal_meta_value(key, plaintext)?;
            tx.execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, encoded],
            )?;
        }
        tx.commit()?;
        Ok(ReconcileSliceReport {
            imported: items.len(),
            pruned,
        })
    }

    pub fn prune_vault_except(
        &self,
        vault_id: &str,
        keep_ids: &HashSet<String>,
    ) -> Result<usize, CryptoError> {
        let tx = self.conn.unchecked_transaction()?;
        let ids = tx
            .prepare("SELECT item_id FROM vault_items WHERE vault_id = ?1")?
            .query_map([vault_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut pruned = 0;
        {
            let mut delete =
                tx.prepare("DELETE FROM vault_items WHERE vault_id = ?1 AND item_id = ?2")?;
            for id in ids {
                if !keep_ids.contains(&id) {
                    pruned += delete.execute(params![vault_id, id])?;
                }
            }
        }
        tx.commit()?;
        Ok(pruned)
    }

    pub fn export_neutral_backup(&self, recovery: &BackupKey) -> Result<Vec<u8>, CryptoError> {
        let mut items = Vec::new();
        self.visit_items(None, |meta, plaintext| {
            items.push(BackupRecord {
                meta: ItemMetadata::V2(meta.into_neutral(plaintext.as_slice())?),
                plaintext_b64: STANDARD.encode(plaintext.as_slice()),
            });
            Ok(())
        })?;
        Self::seal_backup_snapshot(
            BackupSnapshot {
                format_version: 2,
                items,
            },
            recovery,
        )
    }

    fn seal_backup_snapshot(
        snapshot: BackupSnapshot,
        recovery: &BackupKey,
    ) -> Result<Vec<u8>, CryptoError> {
        let snapshot_json = Zeroizing::new(serde_json::to_vec(&snapshot).map_err(store_error)?);
        drop(snapshot);
        let nonce = random_bytes::<24>()?;
        let mut header = Vec::new();
        header.extend_from_slice(BACKUP_MAGIC);

        let mut derived_key = Zeroizing::new([0u8; 32]);
        match recovery {
            BackupKey::RawKey(k) => {
                header.push(BACKUP_MODE_RAW_KEY);
                derived_key.copy_from_slice(k);
            }
            BackupKey::Passphrase {
                passphrase,
                memory_kib,
                iterations,
                parallelism,
            } => {
                let salt = random_bytes::<16>()?;
                header.push(BACKUP_MODE_PASSPHRASE);
                header.extend_from_slice(&memory_kib.to_be_bytes());
                header.extend_from_slice(&iterations.to_be_bytes());
                header.extend_from_slice(&parallelism.to_be_bytes());
                header.extend_from_slice(&salt);
                let params = Params::new(*memory_kib, *iterations, *parallelism, Some(32))
                    .map_err(|e| CryptoError::Kdf(e.to_string()))?;
                let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                argon2
                    .hash_password_into(passphrase.as_bytes(), &salt, &mut *derived_key)
                    .map_err(|e| CryptoError::Kdf(e.to_string()))?;
            }
        }
        header.extend_from_slice(&nonce);

        let ciphertext = xaes::encrypt(&derived_key, &nonce, &header, &snapshot_json)?;

        let mut out = header;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn import_encrypted_backup(
        &self,
        backup_bytes: &[u8],
        recovery: &BackupKey,
    ) -> Result<usize, CryptoError> {
        self.import_backup(backup_bytes, recovery)
    }

    pub fn import_backup(
        &self,
        backup_bytes: &[u8],
        recovery: &BackupKey,
    ) -> Result<usize, CryptoError> {
        let Some(rest) = backup_bytes.strip_prefix(BACKUP_MAGIC) else {
            return Err(CryptoError::Store("invalid backup magic header".to_owned()));
        };
        let Some(&mode) = rest.first() else {
            return Err(CryptoError::Store("truncated backup header".to_owned()));
        };

        let mut derived_key = Zeroizing::new([0u8; 32]);
        let header_len: usize;
        let nonce_start: usize;

        match (mode, recovery) {
            (BACKUP_MODE_RAW_KEY, BackupKey::RawKey(k)) => {
                nonce_start = 9;
                header_len = nonce_start + 24;
                derived_key.copy_from_slice(k);
            }
            (BACKUP_MODE_PASSPHRASE, BackupKey::Passphrase { passphrase, .. }) => {
                let Some(kdf_header) = backup_bytes.get(9..37) else {
                    return Err(CryptoError::Store(
                        "truncated passphrase backup header".to_owned(),
                    ));
                };
                let memory_kib = u32::from_be_bytes([
                    kdf_header[0],
                    kdf_header[1],
                    kdf_header[2],
                    kdf_header[3],
                ]);
                let iterations = u32::from_be_bytes([
                    kdf_header[4],
                    kdf_header[5],
                    kdf_header[6],
                    kdf_header[7],
                ]);
                let parallelism = u32::from_be_bytes([
                    kdf_header[8],
                    kdf_header[9],
                    kdf_header[10],
                    kdf_header[11],
                ]);
                let salt = &kdf_header[12..28];
                let params = Params::new(memory_kib, iterations, parallelism, Some(32))
                    .map_err(|e| CryptoError::Kdf(e.to_string()))?;
                let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                argon2
                    .hash_password_into(passphrase.as_bytes(), salt, &mut *derived_key)
                    .map_err(|e| CryptoError::Kdf(e.to_string()))?;
                nonce_start = 37;
                header_len = nonce_start + 24;
            }
            _ => {
                return Err(CryptoError::Store(
                    "backup recovery key mode does not match backup file".to_owned(),
                ));
            }
        }

        let Some(header) = backup_bytes.get(..header_len) else {
            return Err(CryptoError::Store("truncated backup nonce".to_owned()));
        };
        let Some(nonce_slice) = backup_bytes.get(nonce_start..header_len) else {
            return Err(CryptoError::Store("truncated backup nonce".to_owned()));
        };
        let nonce: [u8; 24] =
            nonce_slice
                .try_into()
                .map_err(|_| CryptoError::InvalidNonceLength {
                    expected: 24,
                    actual: nonce_slice.len(),
                })?;
        let ciphertext = backup_bytes
            .get(header_len..)
            .ok_or_else(|| CryptoError::Store("missing backup ciphertext".to_owned()))?;

        let plaintext = xaes::decrypt(&derived_key, &nonce, header, ciphertext)?;
        let snapshot: BackupSnapshot =
            serde_json::from_slice(plaintext.as_slice()).map_err(store_error)?;
        if !matches!(snapshot.format_version, 1 | 2) {
            return Err(CryptoError::Store(format!(
                "unsupported backup format version {}",
                snapshot.format_version
            )));
        }

        let tx = self.conn.unchecked_transaction()?;
        for record in &snapshot.items {
            let mut item_pt = Zeroizing::new(Vec::new());
            STANDARD
                .decode_vec(&record.plaintext_b64, &mut item_pt)
                .map_err(|_| CryptoError::InvalidBase64)?;
            match (snapshot.format_version, &record.meta) {
                (1, ItemMetadata::V1(meta)) => {
                    let neutral = ItemMetadata::V1(meta.clone()).into_neutral(&item_pt)?;
                    self.put_neutral_item(&neutral, &item_pt)?;
                }
                (2, ItemMetadata::V2(meta)) => {
                    let neutral = ItemMetadata::V2(meta.clone()).into_neutral(&item_pt)?;
                    self.put_neutral_item(&neutral, &item_pt)?;
                }
                _ => {
                    return Err(CryptoError::Store(
                        "backup metadata version mismatch".to_owned(),
                    ));
                }
            }
        }
        tx.commit()?;
        Ok(snapshot.items.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn legacy() -> StoredItemMetadata {
        StoredItemMetadata {
            item_id: "shared".into(),
            revision_date: "rev".into(),
            org_id: Some("org".into()),
            folder_id: None,
            collection_ids: vec!["one".into(), "two".into()],
            browser_fillable: true,
            cipher_type: 1,
        }
    }

    fn expected_legacy_neutral() -> NeutralItemMetadata {
        NeutralItemMetadata {
            item_id: "shared".into(),
            vault_id: "default".into(),
            revision_date: "rev".into(),
            kind: "login".into(),
            browser_fillable: true,
            provider_meta_bytes:
                br#"{"org_id":"org","folder_id":null,"collection_ids":["one","two"],"cipher_type":1}"#
                    .to_vec(),
        }
    }

    fn neutral(vault: &str, id: &str) -> NeutralItemMetadata {
        NeutralItemMetadata {
            item_id: id.into(),
            vault_id: vault.into(),
            revision_date: "r2".into(),
            kind: "secure_note".into(),
            browser_fillable: false,
            provider_meta_bytes: vec![0, 0xff, 0x80, 0],
        }
    }

    fn make_v1_backup(
        records: Vec<(StoredItemMetadata, &[u8])>,
        recovery: &BackupKey,
    ) -> Result<Vec<u8>, CryptoError> {
        let items = records
            .into_iter()
            .map(|(meta, pt)| BackupRecord {
                meta: ItemMetadata::V1(meta),
                plaintext_b64: STANDARD.encode(pt),
            })
            .collect();
        VaultStore::seal_backup_snapshot(
            BackupSnapshot {
                format_version: 1,
                items,
            },
            recovery,
        )
    }

    #[test]
    fn opens_preexisting_v1_database_read_only_and_rejects_v1_tampering() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v1.sqlite");
        let key = VaultMasterKey::from_bytes([7; 32]);
        let nonce = hex::decode("7145C37A56957579DC942CBBDE4FA62096F75F26CD5CC0C1")?;
        let ciphertext =
            hex::decode("64DB50AC06D14A0F9DD1F70E34EDDFDFFEDD85385C4D43713B520973AB32")?;
        {
            let conn = Connection::open(&path)?;
            conn.execute_batch(
                "CREATE TABLE vault_items (
                     item_id TEXT PRIMARY KEY, revision_date TEXT NOT NULL, org_id TEXT, folder_id TEXT,
                     collection_ids_json TEXT NOT NULL, browser_fillable INTEGER NOT NULL,
                     cipher_type INTEGER NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL
                 );"
            )?;
            conn.execute(
                r#"INSERT INTO vault_items VALUES ('shared','rev','org',NULL,'["one","two"]',1,1,?1,?2)"#,
                params![nonce, ciphertext],
            )?;
        }
        let store = VaultStore::open_file(&path, key.clone())?;
        let stored = store.conn.query_row(
            "SELECT aad_version, nonce, ciphertext FROM vault_items",
            [],
            |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )?;
        assert_eq!(stored, (1, nonce, ciphertext));

        let projected = store
            .get_neutral_item("default", "shared")?
            .ok_or("missing v1 projection")?;
        assert_eq!(
            projected,
            (
                expected_legacy_neutral(),
                SecretBytes::from_slice(b"legacy payload")
            )
        );
        assert_eq!(
            store.list_neutral_metadata(Some("default"))?,
            vec![expected_legacy_neutral()]
        );

        let other = neutral("other", "shared");
        store.put_neutral_item(&other, b"other vault")?;
        drop(store);

        let store = VaultStore::open_file(&path, key)?;
        assert_eq!(
            store.get_neutral_item("default", "shared")?,
            Some(projected)
        );
        assert_eq!(
            store.get_neutral_item("other", "shared")?,
            Some((other, SecretBytes::from_slice(b"other vault")))
        );
        assert_eq!(store.list_neutral_metadata(None)?.len(), 2);

        store.conn.execute(
            r#"UPDATE vault_items SET collection_ids_json = '[ "one", "two" ]' WHERE vault_id = 'default' AND item_id = 'shared'"#,
            [],
        )?;
        assert!(matches!(
            store.get_neutral_item("default", "shared"),
            Err(CryptoError::AuthenticationFailed)
        ));
        store.conn.execute(
            r#"UPDATE vault_items SET collection_ids_json = '["one","two"]', vault_id = 'moved' WHERE vault_id = 'default' AND item_id = 'shared'"#,
            [],
        )?;
        assert!(matches!(
            store.get_neutral_item("moved", "shared"),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn v2_aad_is_length_delimited_and_rejects_tampered_bindings() -> TestResult {
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let default_meta = neutral("default", "other");
        store.put_neutral_item(&default_meta, b"default payload")?;
        let meta = neutral("work", "shared");
        store.put_neutral_item(&meta, b"v2")?;
        assert_eq!(
            VaultStore::build_v2_aad(&meta)?,
            b"latch-vault-v2\0shared\0work\0r2\0secure_note\0\x30\0\0\0\0\x04\x00\xff\x80\x00"
        );
        store.conn.execute(
            "UPDATE vault_items SET vault_id='moved' WHERE vault_id='work'",
            [],
        )?;
        assert!(matches!(
            store.get_neutral_item("moved", "shared"),
            Err(CryptoError::AuthenticationFailed)
        ));
        store.conn.execute(
            "UPDATE vault_items SET vault_id='work' WHERE vault_id='moved'",
            [],
        )?;
        for change in [
            "provider_meta_bytes=X'00FF8100'",
            "provider_meta_bytes=X'00FF80'",
            "item_kind='login'",
            "revision_date='r3'",
            "browser_fillable=1",
            "browser_fillable=2",
        ] {
            store.conn.execute(
                &format!("UPDATE vault_items SET {change} WHERE vault_id='work'"),
                [],
            )?;
            assert!(
                matches!(
                    store.get_neutral_item("work", "shared"),
                    Err(CryptoError::AuthenticationFailed)
                ),
                "{change}"
            );
            assert!(matches!(
                store.list_neutral_metadata(None),
                Err(CryptoError::AuthenticationFailed)
            ));
            assert_eq!(
                store.list_neutral_metadata(Some("default"))?,
                vec![default_meta.clone()]
            );
            store.put_neutral_item(&meta, b"v2")?;
        }
        store.conn.execute(
            "UPDATE vault_items SET aad_version=99 WHERE vault_id='work'",
            [],
        )?;
        assert!(store.get_neutral_item("work", "shared").is_err());
        assert!(
            store
                .put_neutral_item(&neutral("work\0suffix", "x"), b"x")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn scoped_upsert_delete_and_prune_never_touch_a_namesake_in_another_vault() -> TestResult {
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let default_row = neutral("default", "shared");
        store.put_neutral_item(&default_row, b"original")?;
        let work = neutral("work", "shared");
        store.put_neutral_item(&work, b"first")?;
        store.put_neutral_item(&work, b"second")?;
        store.put_neutral_item(&neutral("work", "remove"), b"remove")?;
        store.put_neutral_item(&neutral("home", "shared"), b"home")?;
        assert_eq!(store.list_neutral_metadata(None)?.len(), 4);
        assert_eq!(
            store.prune_vault_except("work", &HashSet::from(["shared".to_owned()]))?,
            1
        );
        assert_eq!(
            store.list_neutral_metadata(Some("work"))?,
            vec![work.clone()]
        );
        assert_eq!(
            store.get_neutral_item("work", "shared")?,
            Some((work, SecretBytes::from_slice(b"second")))
        );
        assert_eq!(store.prune_vault_except("work", &HashSet::new())?, 1);
        assert!(!store.delete_neutral_item("work", "shared")?);
        assert!(store.delete_neutral_item("home", "shared")?);
        assert_eq!(
            store.get_neutral_item("default", "shared")?,
            Some((default_row, SecretBytes::from_slice(b"original")))
        );
        assert!(store.delete_neutral_item("default", "shared")?);
        assert!(!store.delete_neutral_item("default", "shared")?);
        assert!(store.list_neutral_metadata(None)?.is_empty());
        Ok(())
    }

    #[test]
    fn restores_historical_v1_latchbk1_as_neutral_v2_rows() -> TestResult {
        let old_backup = STANDARD.decode(concat!(
            "TEFUQ0hCSzEB9aeZQiT7s2Gr6eEDXD3DjaZvJDOXbTQjR8FFOn0lxpcxcjfSW3ZHtpA5bG1Sv1am1/2BVFNz5b2P",
            "ZlRCCIYl1m/3h1I6mQsiMEXxBFtkc+6N+gwoRg7ejcUmM21s90nsjzXSxnFY9GWpMXPnucu2aflErs8zDJmNa/7F",
            "kuCKrPIz2efFavGxzIviuN36D+8guavD6fY5+6p7kwKR48XXW3hP62+dVFamsBTpDrvv5W/Vafjzz9runregEqhFS",
            "z8dIxPpcJ6V5Tjg8TUQ+peJ7eS72p2kdvWi/LCZQDM+Ebbv7j4uLenchHnOCKz0LsfZnQ8C9MStdcjI23OqHDKQfVczDbY2j3AH"
        ))?;
        let captured_key = BackupKey::RawKey([8; 32]);
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        assert_eq!(
            store.import_encrypted_backup(&old_backup, &captured_key)?,
            1
        );
        assert_eq!(
            store.get_neutral_item("default", "shared")?,
            Some((
                expected_legacy_neutral(),
                SecretBytes::from_slice(b"legacy payload")
            ))
        );
        let aad_version: u32 = store.conn.query_row(
            "SELECT aad_version FROM vault_items WHERE vault_id = 'default' AND item_id = 'shared'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(aad_version, 2);

        let note_meta = StoredItemMetadata {
            item_id: "hist-note".into(),
            revision_date: "2025-06-01T00:00:00Z".into(),
            org_id: None,
            folder_id: Some("folder-1".into()),
            collection_ids: Vec::new(),
            browser_fillable: false,
            cipher_type: 2,
        };
        let expected_note = NeutralItemMetadata {
            item_id: "hist-note".into(),
            vault_id: "default".into(),
            revision_date: "2025-06-01T00:00:00Z".into(),
            kind: "secure_note".into(),
            browser_fillable: false,
            provider_meta_bytes:
                br#"{"org_id":null,"folder_id":"folder-1","collection_ids":[],"cipher_type":2}"#
                    .to_vec(),
        };
        let keys = [
            BackupKey::RawKey([11; 32]),
            BackupKey::Passphrase {
                passphrase: SecretString::from("historical-v1-passphrase"),
                memory_kib: 1024,
                iterations: 1,
                parallelism: 1,
            },
        ];
        for key in &keys {
            let blob = make_v1_backup(
                vec![
                    (legacy(), b"legacy payload"),
                    (note_meta.clone(), b"secret note body"),
                ],
                key,
            )?;
            let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
            assert_eq!(restored.import_encrypted_backup(&blob, key)?, 2);
            let v1_rows: u32 = restored.conn.query_row(
                "SELECT COUNT(*) FROM vault_items WHERE aad_version != 2",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(v1_rows, 0);
            assert_eq!(
                restored.get_neutral_item("default", "shared")?,
                Some((
                    expected_legacy_neutral(),
                    SecretBytes::from_slice(b"legacy payload")
                ))
            );
            assert_eq!(
                restored.get_neutral_item("default", "hist-note")?,
                Some((
                    expected_note.clone(),
                    SecretBytes::from_slice(b"secret note body")
                ))
            );
        }

        let passphrase_blob = make_v1_backup(vec![(legacy(), b"legacy payload")], &keys[1])?;
        let wrong_key = BackupKey::Passphrase {
            passphrase: SecretString::from("wrong-passphrase"),
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        assert!(matches!(
            store.import_encrypted_backup(&passphrase_blob, &wrong_key),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn v2_neutral_backup_roundtrips_passphrase_and_raw_key_and_rejects_corruption() -> TestResult {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("vault.sqlite");
        let store = VaultStore::open_file(&db_path, VaultMasterKey::generate()?)?;

        let default_meta = NeutralItemMetadata {
            item_id: "bw-item-1".to_owned(),
            vault_id: "default".to_owned(),
            revision_date: "2026-12-10T10:00:00Z".to_owned(),
            kind: "login".to_owned(),
            browser_fillable: true,
            provider_meta_bytes:
                br#"{"org_id":"org-1","folder_id":null,"collection_ids":["col-agent"],"cipher_type":1}"#
                    .to_vec(),
        };
        let secret_json = br#"{"password":"SUPER_SECRET_PASSWORD_XYZ_999"}"#;
        store.put_neutral_item(&default_meta, secret_json)?;
        store.put_neutral_item(&neutral("work", "shared"), b"work payload")?;

        let disk_bytes = std::fs::read(&db_path)?;
        let needle = b"SUPER_SECRET_PASSWORD_XYZ_999";
        assert!(!disk_bytes.windows(needle.len()).any(|w| w == needle));

        for key in [
            BackupKey::RawKey([42; 32]),
            BackupKey::Passphrase {
                passphrase: SecretString::from("offline-nas-recovery-passphrase"),
                memory_kib: 1024,
                iterations: 1,
                parallelism: 1,
            },
        ] {
            let mut blob = store.export_neutral_backup(&key)?;
            assert!(blob.starts_with(b"LATCHBK1"));
            assert!(!blob.windows(needle.len()).any(|w| w == needle));

            let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
            assert_eq!(restored.import_encrypted_backup(&blob, &key)?, 2);
            assert_eq!(
                restored.list_neutral_metadata(None)?,
                store.list_neutral_metadata(None)?
            );
            assert_eq!(
                restored.get_neutral_item("default", "bw-item-1")?,
                Some((default_meta.clone(), SecretBytes::from_slice(secret_json)))
            );
            assert_eq!(
                restored.get_neutral_item("work", "shared")?,
                store.get_neutral_item("work", "shared")?
            );

            if matches!(key, BackupKey::Passphrase { .. }) {
                let wrong_key = BackupKey::Passphrase {
                    passphrase: SecretString::from("wrong-passphrase"),
                    memory_kib: 1024,
                    iterations: 1,
                    parallelism: 1,
                };
                assert!(matches!(
                    restored.import_encrypted_backup(&blob, &wrong_key),
                    Err(CryptoError::AuthenticationFailed)
                ));
            }

            *blob.last_mut().ok_or("empty backup")? ^= 1;
            assert!(matches!(
                restored.import_backup(&blob, &key),
                Err(CryptoError::AuthenticationFailed)
            ));
        }
        Ok(())
    }

    #[test]
    fn malformed_backup_is_rejected_without_partial_writes() -> TestResult {
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let key = [6; 32];
        let nonce = [2; 24];
        for (version, first, second) in [
            (
                1,
                serde_json::json!({"meta": legacy(), "plaintext_b64": "YQ=="}),
                serde_json::json!({"meta": legacy(), "plaintext_b64": "!"}),
            ),
            (
                1,
                serde_json::json!({"meta": legacy(), "plaintext_b64": "YQ=="}),
                serde_json::json!({"meta": neutral("work", "id"), "plaintext_b64": "AQ=="}),
            ),
            (
                2,
                serde_json::json!({"meta": neutral("work", "ok"), "plaintext_b64": "YQ=="}),
                serde_json::json!({"meta": legacy(), "plaintext_b64": "AQ=="}),
            ),
            (
                7,
                serde_json::json!({"meta": legacy(), "plaintext_b64": "YQ=="}),
                serde_json::json!({"meta": legacy(), "plaintext_b64": "AQ=="}),
            ),
        ] {
            let bad = serde_json::to_vec(&serde_json::json!({
                "format_version": version,
                "items": [first, second],
            }))?;
            let mut blob = b"LATCHBK1\x01".to_vec();
            blob.extend_from_slice(&nonce);
            let ciphertext = xaes::encrypt(&key, &nonce, &blob, &bad)?;
            blob.extend_from_slice(&ciphertext);
            assert!(store.import_backup(&blob, &BackupKey::RawKey(key)).is_err());
            assert!(store.list_neutral_metadata(None)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn passphrase_unlock_uses_argon2id_salt_and_verifies_key_check() -> TestResult {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("passphrase.sqlite");
        let good = SecretString::from("correct-horse-battery-staple");
        let bad = SecretString::from("wrong-passphrase");

        {
            let store = VaultStore::open_with_passphrase_params(&db_path, &good, 1024, 1, 1)?;
            store.set_sealed_meta("test_secret", b"top-secret-value")?;
        }

        {
            let store = VaultStore::open_with_passphrase_params(&db_path, &good, 1024, 1, 1)?;
            let val = store
                .get_sealed_meta("test_secret")?
                .ok_or("missing sealed meta")?;
            assert_eq!(val.as_slice(), b"top-secret-value");
        }

        assert!(matches!(
            VaultStore::open_with_passphrase_params(&db_path, &bad, 1024, 1, 1),
            Err(CryptoError::AuthenticationFailed)
        ));

        assert!(matches!(
            VaultStore::open_with_passphrase_params(&db_path, &SecretString::from(""), 1024, 1, 1),
            Err(CryptoError::Kdf(_))
        ));
        Ok(())
    }

    #[test]
    fn historical_v1_local_rows_and_backups_preserve_local_ownership() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v1-local.sqlite");
        let key = VaultMasterKey::from_bytes([9; 32]);
        let make_payload =
            |id: &str, match_type: Option<u8>| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
                Ok(serde_json::to_vec(&serde_json::json!({
                    "id": id,
                    "cipher_type": 1,
                    "revision_date": "rev",
                    "organization_id": null,
                    "folder_id": null,
                    "collection_ids": [],
                    "browser_fillable": true,
                    "name": id,
                    "notes": null,
                    "login": {
                        "username": "u",
                        "password": "p",
                        "totp": null,
                        "uris": [{"uri": "https://example.com", "match_type": match_type}],
                        "passkeys": [],
                    },
                    "fields": [],
                }))?)
            };
        let local_pt = make_payload("local-db-1", None)?;
        let mirror_pt = make_payload("local-db-2", Some(5))?;
        let make_meta = |id: &str| StoredItemMetadata {
            item_id: id.into(),
            revision_date: "rev".into(),
            org_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: true,
            cipher_type: 1,
        };
        {
            let conn = Connection::open(&path)?;
            conn.execute_batch(
                "CREATE TABLE vault_items (
                     item_id TEXT PRIMARY KEY, revision_date TEXT NOT NULL, org_id TEXT, folder_id TEXT,
                     collection_ids_json TEXT NOT NULL, browser_fillable INTEGER NOT NULL,
                     cipher_type INTEGER NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL
                 );",
            )?;
            for (i, (id, pt)) in [("local-db-1", &local_pt), ("local-db-2", &mirror_pt)]
                .into_iter()
                .enumerate()
            {
                let meta = make_meta(id);
                let aad = VaultStore::build_v1_aad(&meta, "[]");
                let nonce = [i as u8 + 1; 24];
                let ct = xaes::encrypt(key.as_bytes(), &nonce, &aad, pt)?;
                conn.execute(
                    "INSERT INTO vault_items VALUES (?1, 'rev', NULL, NULL, '[]', 1, 1, ?2, ?3)",
                    params![id, nonce.as_slice(), ct],
                )?;
            }
        }
        let store = VaultStore::open_file(&path, key)?;
        let (local_meta, _) = store
            .get_neutral_item("default", "local-db-1")?
            .ok_or("missing local-db-1")?;
        assert_eq!(local_meta.provider_meta_bytes, LEGACY_LOCAL_V1_META);
        let (mirror_meta, _) = store
            .get_neutral_item("default", "local-db-2")?
            .ok_or("missing local-db-2")?;
        assert_ne!(mirror_meta.provider_meta_bytes, LEGACY_LOCAL_V1_META);

        let listed = store.list_neutral_metadata(Some("default"))?;
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed
                .iter()
                .find(|m| m.item_id == "local-db-1")
                .map(|m| m.provider_meta_bytes.as_slice()),
            Some(LEGACY_LOCAL_V1_META)
        );
        assert_ne!(
            listed
                .iter()
                .find(|m| m.item_id == "local-db-2")
                .map(|m| m.provider_meta_bytes.as_slice()),
            Some(LEGACY_LOCAL_V1_META)
        );

        let backup_key = BackupKey::RawKey([3; 32]);
        let snapshot = serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "items": [
                {"meta": make_meta("local-db-1"), "plaintext_b64": STANDARD.encode(&local_pt)},
                {"meta": make_meta("local-db-2"), "plaintext_b64": STANDARD.encode(&mirror_pt)},
            ],
        }))?;
        let mut blob = b"LATCHBK1\x01".to_vec();
        let nonce = [4; 24];
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&xaes::encrypt(&[3; 32], &nonce, &blob, &snapshot)?);
        let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        assert_eq!(restored.import_encrypted_backup(&blob, &backup_key)?, 2);
        assert_eq!(
            restored
                .get_neutral_item("default", "local-db-1")?
                .map(|(m, _)| m.provider_meta_bytes),
            Some(LEGACY_LOCAL_V1_META.to_vec())
        );
        assert_ne!(
            restored
                .get_neutral_item("default", "local-db-2")?
                .map(|(m, _)| m.provider_meta_bytes),
            Some(LEGACY_LOCAL_V1_META.to_vec())
        );

        let bw_meta = serde_json::to_vec(&LegacyProviderMetadata {
            org_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            cipher_type: 1,
        })?;
        let v2_meta = |id: &str| NeutralItemMetadata {
            item_id: id.into(),
            vault_id: "default".into(),
            revision_date: "rev".into(),
            kind: "login".into(),
            browser_fillable: true,
            provider_meta_bytes: bw_meta.clone(),
        };
        let v2_snapshot = serde_json::to_vec(&serde_json::json!({
            "format_version": 2,
            "items": [
                {"meta": v2_meta("local-db-1"), "plaintext_b64": STANDARD.encode(&local_pt)},
                {"meta": v2_meta("local-db-2"), "plaintext_b64": STANDARD.encode(&mirror_pt)},
            ],
        }))?;
        let mut v2_blob = b"LATCHBK1\x01".to_vec();
        let v2_nonce = [5; 24];
        v2_blob.extend_from_slice(&v2_nonce);
        v2_blob.extend_from_slice(&xaes::encrypt(&[3; 32], &v2_nonce, &v2_blob, &v2_snapshot)?);
        let restored_v2 = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        assert_eq!(
            restored_v2.import_encrypted_backup(&v2_blob, &backup_key)?,
            2
        );
        assert_eq!(
            restored_v2
                .get_neutral_item("default", "local-db-1")?
                .map(|(m, _)| m.provider_meta_bytes),
            Some(LEGACY_LOCAL_V1_META.to_vec())
        );
        assert_ne!(
            restored_v2
                .get_neutral_item("default", "local-db-2")?
                .map(|(m, _)| m.provider_meta_bytes),
            Some(LEGACY_LOCAL_V1_META.to_vec())
        );
        Ok(())
    }

    #[test]
    fn reconcile_slice_upserts_prunes_and_rolls_back_atomically() -> TestResult {
        let store = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let item_a = neutral("default", "a");
        let item_b = neutral("default", "b");
        let item_c = neutral("work", "c");
        store.put_neutral_item(&item_a, b"old-a")?;
        store.put_neutral_item(&item_b, b"old-b")?;

        let report = store.reconcile_slice(
            &[
                (item_a.clone(), SecretBytes::from_slice(b"new-a")),
                (item_c.clone(), SecretBytes::from_slice(b"new-c")),
            ],
            false,
            Some(("fleet_active_slice_caps_v1", br#"["cap.a","cap.c"]"#)),
        )?;
        assert_eq!(
            report,
            ReconcileSliceReport {
                imported: 2,
                pruned: 0
            }
        );
        assert_eq!(
            store.get_neutral_item("default", "a")?,
            Some((item_a.clone(), SecretBytes::from_slice(b"new-a")))
        );
        assert!(store.get_neutral_item("default", "b")?.is_some());
        assert!(store.get_neutral_item("work", "c")?.is_some());
        assert_eq!(
            store
                .get_sealed_meta("fleet_active_slice_caps_v1")?
                .map(|b| b.as_slice().to_vec()),
            Some(br#"["cap.a","cap.c"]"#.to_vec())
        );

        let report = store.reconcile_slice(
            &[(item_a.clone(), SecretBytes::from_slice(b"pruned-a"))],
            true,
            Some(("fleet_active_slice_caps_v1", br#"["cap.a"]"#)),
        )?;
        assert_eq!(
            report,
            ReconcileSliceReport {
                imported: 1,
                pruned: 2
            }
        );
        assert_eq!(
            store.get_neutral_item("default", "a")?,
            Some((item_a.clone(), SecretBytes::from_slice(b"pruned-a")))
        );
        assert!(store.get_neutral_item("default", "b")?.is_none());
        assert!(store.get_neutral_item("work", "c")?.is_none());
        assert_eq!(
            store
                .get_sealed_meta("fleet_active_slice_caps_v1")?
                .map(|b| b.as_slice().to_vec()),
            Some(br#"["cap.a"]"#.to_vec())
        );

        let bad_meta = neutral("default", "bad\0id");
        assert!(
            store
                .reconcile_slice(
                    &[
                        (item_b.clone(), SecretBytes::from_slice(b"never-committed")),
                        (bad_meta, SecretBytes::from_slice(b"bad")),
                    ],
                    true,
                    Some(("fleet_active_slice_caps_v1", br#"["never"]"#)),
                )
                .is_err()
        );
        assert_eq!(
            store.get_neutral_item("default", "a")?,
            Some((item_a.clone(), SecretBytes::from_slice(b"pruned-a")))
        );
        assert!(store.get_neutral_item("default", "b")?.is_none());
        assert_eq!(
            store
                .get_sealed_meta("fleet_active_slice_caps_v1")?
                .map(|b| b.as_slice().to_vec()),
            Some(br#"["cap.a"]"#.to_vec())
        );

        assert!(
            store
                .reconcile_slice(
                    &[
                        (item_b.clone(), SecretBytes::from_slice(b"dup-1")),
                        (item_b, SecretBytes::from_slice(b"dup-2")),
                    ],
                    true,
                    None,
                )
                .is_err()
        );
        assert_eq!(
            store.get_neutral_item("default", "a")?,
            Some((item_a, SecretBytes::from_slice(b"pruned-a")))
        );
        Ok(())
    }

    #[test]
    fn backup_key_raw_zeroizes_and_redacts_debug() {
        let mut raw = BackupKey::RawKey([0x5a; 32]);
        assert_eq!(format!("{raw:?}"), "BackupKey::RawKey([REDACTED])");
        raw.zeroize();
        assert!(matches!(raw, BackupKey::RawKey(bytes) if bytes == [0u8; 32]));
    }
}
