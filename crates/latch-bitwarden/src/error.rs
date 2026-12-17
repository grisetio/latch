//! Error types for Bitwarden/Vaultwarden API and sync operations.

use latch_crypto::CryptoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BitwardenError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Bitwarden API returned HTTP {status}: {body}")]
    ApiStatus { status: u16, body: String },
    #[error("not authenticated: call login before making authenticated API requests")]
    Unauthenticated,
    #[error("unsupported KDF type: {0}")]
    UnsupportedKdfType(u8),
    #[error("revision conflict on cipher {item_id}: expected {expected}, server has {actual}")]
    RevisionConflict {
        item_id: String,
        expected: String,
        actual: String,
    },
    #[error("missing organization key for organization {0}")]
    MissingOrgKey(String),
    #[error("missing private key required to unwrap organization keys")]
    MissingPrivateKey,
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid UTF-8 in decrypted vault field")]
    InvalidUtf8,
    #[error(
        "cipher {item_id} has type {cipher_type}; only Login (1) and Secure Note (2) items can be copied into a personal folder"
    )]
    UnsupportedCipherType { item_id: String, cipher_type: u8 },
    #[error(
        "{count} collection items share the name `{name}`; rename them so each personal copy maps to exactly one source"
    )]
    DuplicateItemName { name: String, count: usize },
    #[error("folder name must not be empty")]
    EmptyFolderName,
    #[error(
        "personal cipher creation needs a v1 (Type 2) user key; this account has a v2 user key, which requires a Type 7 data envelope that latch does not create"
    )]
    UnsupportedV2PersonalCreate,
    #[error("invalid Bitwarden provider metadata: {0}")]
    InvalidProviderMeta(String),
    #[error(
        "synced cipher {item_id} would overwrite an item of another provider in store vault {vault_id}"
    )]
    MirrorConflict { vault_id: String, item_id: String },
    #[error("invalid Bitwarden cipher id `{0}`")]
    InvalidCipherId(String),
    #[error("Bitwarden cipher `{0}` was not found")]
    CipherNotFound(String),
    #[error("malformed Bitwarden sync response: {0}")]
    MalformedSyncResponse(String),
}
