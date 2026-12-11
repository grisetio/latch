//! Native async Bitwarden and Vaultwarden HTTP sync client (v1 and v2 vaults).

pub mod client;
pub mod error;
pub mod models;

pub use client::{
    BitwardenClient, ClientConfig, SyncOptions, SyncResult, UserKey, is_browser_fillable,
    load_cached_item,
};
pub use error::BitwardenError;
pub use models::{
    CipherFido2Credential, CipherField, CipherLogin, CipherLoginUri, CreateCipherRequest,
    DecryptedField, DecryptedLogin, DecryptedPasskey, DecryptedUri, KdfType, PreloginRequest,
    PreloginResponse, SyncCipher, SyncCollection, SyncFolder, SyncOrganization, SyncProfile,
    SyncReport, SyncResponse, TokenResponse, UpdateCipherRequest, VaultItem,
};
