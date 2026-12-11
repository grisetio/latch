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
}
