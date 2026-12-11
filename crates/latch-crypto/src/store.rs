//! Encrypted local SQLite vault mirror (XAES-256-GCM at rest) and offline encrypted NAS backup.

use crate::kdf::{ARGON2_LIVE_MIN_ITERATIONS, ARGON2_LIVE_MIN_MEMORY_KIB};
use crate::secret::{SecretBytes, SecretString};
use crate::{CryptoError, random_bytes, xaes};
use argon2::{Algorithm, Argon2, Params, Version};
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

const BACKUP_MAGIC: &[u8; 8] = b"LATCHBK1";
const BACKUP_MODE_RAW_KEY: u8 = 1;
const BACKUP_MODE_PASSPHRASE: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredItemMetadata {
    pub item_id: String,
    pub revision_date: String,
    pub org_id: Option<String>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub browser_fillable: bool,
    pub cipher_type: u8,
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

#[derive(Serialize, Deserialize)]
struct BackupSnapshot {
    format_version: u32,
    items: Vec<BackupRecord>,
}

#[derive(Serialize, Deserialize)]
struct BackupRecord {
    meta: StoredItemMetadata,
    plaintext_b64: String,
}

/// Encrypted SQLite vault mirror. Never writes plaintext secrets to disk.
pub struct VaultStore {
    conn: Connection,
    master_key: VaultMasterKey,
}

impl VaultStore {
    pub fn open_file(path: &Path, master_key: VaultMasterKey) -> Result<Self, CryptoError> {
        let conn = Connection::open(path).map_err(|e| CryptoError::Store(e.to_string()))?;
        Self::init(conn, master_key)
    }

    pub fn open_in_memory(master_key: VaultMasterKey) -> Result<Self, CryptoError> {
        let conn = Connection::open_in_memory().map_err(|e| CryptoError::Store(e.to_string()))?;
        Self::init(conn, master_key)
    }

    fn init(conn: Connection, master_key: VaultMasterKey) -> Result<Self, CryptoError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS vault_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vault_items (
                 item_id TEXT PRIMARY KEY,
                 revision_date TEXT NOT NULL,
                 org_id TEXT,
                 folder_id TEXT,
                 collection_ids_json TEXT NOT NULL,
                 browser_fillable INTEGER NOT NULL,
                 cipher_type INTEGER NOT NULL,
                 nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL
             );",
        )
        .map_err(|e| CryptoError::Store(e.to_string()))?;
        Ok(Self { conn, master_key })
    }

    fn build_item_aad(meta: &StoredItemMetadata, collection_ids_json: &str) -> Vec<u8> {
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

    pub fn set_sync_meta(&self, key: &str, value: &str) -> Result<(), CryptoError> {
        self.conn
            .execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| CryptoError::Store(e.to_string()))?;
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
            .map_err(|e| CryptoError::Store(e.to_string()))
    }

    /// Encrypts `plaintext_payload` with XAES-256-GCM (fresh 192-bit nonce, metadata-bound AAD)
    /// and upserts it into SQLite.
    pub fn upsert_item(
        &self,
        meta: &StoredItemMetadata,
        plaintext_payload: &[u8],
    ) -> Result<(), CryptoError> {
        let collection_ids_json = serde_json::to_string(&meta.collection_ids)
            .map_err(|e| CryptoError::Store(e.to_string()))?;
        let aad = Self::build_item_aad(meta, &collection_ids_json);
        let nonce = random_bytes::<24>()?;
        let ciphertext =
            xaes::encrypt(self.master_key.as_bytes(), &nonce, &aad, plaintext_payload)?;

        self.conn
            .execute(
                "INSERT INTO vault_items (
                    item_id, revision_date, org_id, folder_id, collection_ids_json,
                    browser_fillable, cipher_type, nonce, ciphertext
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(item_id) DO UPDATE SET
                    revision_date = excluded.revision_date,
                    org_id = excluded.org_id,
                    folder_id = excluded.folder_id,
                    collection_ids_json = excluded.collection_ids_json,
                    browser_fillable = excluded.browser_fillable,
                    cipher_type = excluded.cipher_type,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext",
                params![
                    meta.item_id,
                    meta.revision_date,
                    meta.org_id,
                    meta.folder_id,
                    collection_ids_json,
                    i64::from(meta.browser_fillable),
                    i64::from(meta.cipher_type),
                    nonce.as_slice(),
                    ciphertext.as_slice(),
                ],
            )
            .map_err(|e| CryptoError::Store(e.to_string()))?;
        Ok(())
    }

    /// Decrypts and authenticates a stored item by ID.
    pub fn get_item(
        &self,
        item_id: &str,
    ) -> Result<Option<(StoredItemMetadata, SecretBytes)>, CryptoError> {
        let row = self
            .conn
            .query_row(
                "SELECT item_id, revision_date, org_id, folder_id, collection_ids_json,
                        browser_fillable, cipher_type, nonce, ciphertext
                 FROM vault_items WHERE item_id = ?1",
                params![item_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| CryptoError::Store(e.to_string()))?;

        let Some((
            id,
            revision_date,
            org_id,
            folder_id,
            collection_ids_json,
            browser_fillable_int,
            cipher_type_int,
            nonce_vec,
            ciphertext,
        )) = row
        else {
            return Ok(None);
        };

        let collection_ids: Vec<String> = serde_json::from_str(&collection_ids_json)
            .map_err(|e| CryptoError::Store(e.to_string()))?;
        let cipher_type = u8::try_from(cipher_type_int)
            .map_err(|_| CryptoError::Store("invalid cipher_type".to_owned()))?;
        let meta = StoredItemMetadata {
            item_id: id,
            revision_date,
            org_id,
            folder_id,
            collection_ids,
            browser_fillable: browser_fillable_int != 0,
            cipher_type,
        };
        let aad = Self::build_item_aad(&meta, &collection_ids_json);
        let nonce: [u8; 24] =
            nonce_vec
                .try_into()
                .map_err(|v: Vec<u8>| CryptoError::InvalidNonceLength {
                    expected: 24,
                    actual: v.len(),
                })?;
        let plaintext = xaes::decrypt(self.master_key.as_bytes(), &nonce, &aad, &ciphertext)?;
        Ok(Some((meta, plaintext)))
    }

    pub fn list_metadata(&self) -> Result<Vec<StoredItemMetadata>, CryptoError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT item_id, revision_date, org_id, folder_id, collection_ids_json,
                        browser_fillable, cipher_type
                 FROM vault_items ORDER BY item_id ASC",
            )
            .map_err(|e| CryptoError::Store(e.to_string()))?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| CryptoError::Store(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (id, revision_date, org_id, folder_id, col_json, fillable_int, ct_int) =
                row.map_err(|e| CryptoError::Store(e.to_string()))?;
            let collection_ids: Vec<String> =
                serde_json::from_str(&col_json).map_err(|e| CryptoError::Store(e.to_string()))?;
            let cipher_type = u8::try_from(ct_int)
                .map_err(|_| CryptoError::Store("invalid cipher_type".to_owned()))?;
            out.push(StoredItemMetadata {
                item_id: id,
                revision_date,
                org_id,
                folder_id,
                collection_ids,
                browser_fillable: fillable_int != 0,
                cipher_type,
            });
        }
        Ok(out)
    }

    pub fn list_browser_fillable(&self) -> Result<Vec<StoredItemMetadata>, CryptoError> {
        Ok(self
            .list_metadata()?
            .into_iter()
            .filter(|m| m.browser_fillable)
            .collect())
    }

    pub fn delete_item(&self, item_id: &str) -> Result<bool, CryptoError> {
        let count = self
            .conn
            .execute(
                "DELETE FROM vault_items WHERE item_id = ?1",
                params![item_id],
            )
            .map_err(|e| CryptoError::Store(e.to_string()))?;
        Ok(count > 0)
    }

    /// Exports an encrypted offline backup snapshot (suitable for NAS storage)
    /// authenticated with XAES-256-GCM and keyed by either a 32-byte recovery key
    /// or an Argon2id-derived passphrase key.
    pub fn export_encrypted_backup(&self, recovery: &BackupKey) -> Result<Vec<u8>, CryptoError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let metas = self.list_metadata()?;
        let mut records = Vec::with_capacity(metas.len());
        for meta in metas {
            if let Some((item_meta, pt)) = self.get_item(&meta.item_id)? {
                records.push(BackupRecord {
                    meta: item_meta,
                    plaintext_b64: STANDARD.encode(pt.as_slice()),
                });
            }
        }
        let snapshot = BackupSnapshot {
            format_version: 1,
            items: records,
        };
        let mut snapshot_json =
            serde_json::to_vec(&snapshot).map_err(|e| CryptoError::Store(e.to_string()))?;

        let nonce = random_bytes::<24>()?;
        let mut header = Vec::new();
        header.extend_from_slice(BACKUP_MAGIC);

        let mut derived_key = [0u8; 32];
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
                    .hash_password_into(passphrase.as_bytes(), &salt, &mut derived_key)
                    .map_err(|e| CryptoError::Kdf(e.to_string()))?;
            }
        }
        header.extend_from_slice(&nonce);

        let ciphertext = xaes::encrypt(&derived_key, &nonce, &header, &snapshot_json)?;
        derived_key.zeroize();
        snapshot_json.zeroize();

        let mut out = header;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts an offline encrypted backup snapshot and imports all items into this store.
    pub fn import_encrypted_backup(
        &self,
        backup_bytes: &[u8],
        recovery: &BackupKey,
    ) -> Result<usize, CryptoError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let Some(rest) = backup_bytes.strip_prefix(BACKUP_MAGIC) else {
            return Err(CryptoError::Store("invalid backup magic header".to_owned()));
        };
        let Some(&mode) = rest.first() else {
            return Err(CryptoError::Store("truncated backup header".to_owned()));
        };

        let mut derived_key = [0u8; 32];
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
                    .hash_password_into(passphrase.as_bytes(), salt, &mut derived_key)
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

        let plaintext = xaes::decrypt(&derived_key, &nonce, header, ciphertext);
        derived_key.zeroize();
        let plaintext = plaintext?;

        let snapshot: BackupSnapshot = serde_json::from_slice(plaintext.as_slice())
            .map_err(|e| CryptoError::Store(e.to_string()))?;
        if snapshot.format_version != 1 {
            return Err(CryptoError::Store(format!(
                "unsupported backup format version {}",
                snapshot.format_version
            )));
        }

        let mut imported = 0usize;
        for record in snapshot.items {
            let mut item_pt = STANDARD
                .decode(&record.plaintext_b64)
                .map_err(|_| CryptoError::InvalidBase64)?;
            self.upsert_item(&record.meta, &item_pt)?;
            item_pt.zeroize();
            imported += 1;
        }
        Ok(imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn sqlite_store_encrypts_at_rest_and_exports_backup() -> TestResult {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("vault.sqlite");
        let mk = VaultMasterKey::generate()?;
        let store = VaultStore::open_file(&db_path, mk)?;

        let meta = StoredItemMetadata {
            item_id: "bw-item-1".to_owned(),
            revision_date: "2026-12-10T10:00:00Z".to_owned(),
            org_id: Some("org-1".to_owned()),
            folder_id: None,
            collection_ids: vec!["col-agent".to_owned()],
            browser_fillable: true,
            cipher_type: 1,
        };
        let secret_json = br#"{"password":"SUPER_SECRET_PASSWORD_XYZ_999"}"#;
        store.upsert_item(&meta, secret_json)?;

        // Verify plaintext never appears in the SQLite file on disk
        let disk_bytes = std::fs::read(&db_path)?;
        let needle = b"SUPER_SECRET_PASSWORD_XYZ_999";
        assert!(!disk_bytes.windows(needle.len()).any(|w| w == needle));

        let (loaded_meta, loaded_pt) = store.get_item("bw-item-1")?.ok_or("missing stored item")?;
        assert_eq!(loaded_meta, meta);
        assert_eq!(loaded_pt.as_slice(), secret_json);
        assert_eq!(store.list_browser_fillable()?.len(), 1);

        // Export encrypted offline backup with passphrase and restore into fresh store
        let backup_key = BackupKey::Passphrase {
            passphrase: SecretString::from("offline-nas-recovery-passphrase"),
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        let backup_blob = store.export_encrypted_backup(&backup_key)?;
        assert!(!backup_blob.windows(needle.len()).any(|w| w == needle));

        let restored = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        let count = restored.import_encrypted_backup(&backup_blob, &backup_key)?;
        assert_eq!(count, 1);
        let (_, restored_pt) = restored
            .get_item("bw-item-1")?
            .ok_or("missing restored item")?;
        assert_eq!(restored_pt.as_slice(), secret_json);

        // Wrong passphrase must fail authentication
        let wrong_key = BackupKey::Passphrase {
            passphrase: SecretString::from("wrong-passphrase"),
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        assert!(matches!(
            restored.import_encrypted_backup(&backup_blob, &wrong_key),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Raw 32-byte recovery key backup round-trip
        let raw_recovery = BackupKey::RawKey(random_bytes::<32>()?);
        let raw_backup = store.export_encrypted_backup(&raw_recovery)?;
        let restored_raw = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        assert_eq!(
            restored_raw.import_encrypted_backup(&raw_backup, &raw_recovery)?,
            1
        );

        // Tampering with SQLite metadata (`browser_fillable` flag) must fail AEAD AAD check!
        store.conn.execute(
            "UPDATE vault_items SET browser_fillable = 0 WHERE item_id = 'bw-item-1'",
            [],
        )?;
        assert!(matches!(
            store.get_item("bw-item-1"),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }
}
