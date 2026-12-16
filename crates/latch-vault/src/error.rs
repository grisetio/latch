//! Value-free errors shared by every vault provider.
//!
//! No variant ever carries a secret value: messages name vaults, items, fields, and codes only.

use latch_bitwarden::BitwardenError;
use latch_crypto::CryptoError;
use latch_platform::PlatformError;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid secret reference: {0}")]
    InvalidReference(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error(
        "item reference matches {} items; use one of these item IDs: {}",
        .candidates.len(),
        .candidates.join(", ")
    )]
    AmbiguousItem { candidates: Vec<String> },
    #[error("item has {count} fields named `{field}`; rename them so the reference names one")]
    AmbiguousField { field: String, count: usize },
    #[error("vault is locked")]
    Locked,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not supported by this vault provider: {0}")]
    Unsupported(String),
    #[error("invalid vault configuration: {0}")]
    Config(String),
    #[error("invalid vault item: {0}")]
    InvalidItem(String),
    #[error("vault provider protocol error: {0}")]
    Protocol(String),
    #[error("vault provider did not answer within {0:?}")]
    Timeout(Duration),
    #[error("vault provider failed ({code}): {message}")]
    Provider { code: String, message: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault store error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Bitwarden error: {0}")]
    Bitwarden(#[from] BitwardenError),
    #[error("platform check failed: {0}")]
    Platform(#[from] PlatformError),
}
