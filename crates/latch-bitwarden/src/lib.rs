//! Native async Bitwarden and Vaultwarden HTTP sync client (v1 and v2 vaults).

pub mod client;
pub mod error;
pub mod kind;
pub mod mirror;
pub mod models;

pub use client::{
    BitwardenClient, ClientConfig, DecryptedSync, SyncOptions, SyncResult, UserKey, decrypt_sync,
    is_browser_fillable, load_cached_item, validate_cipher_id,
};
pub use error::BitwardenError;
pub use kind::{
    CIPHER_TYPE_CARD, CIPHER_TYPE_IDENTITY, CIPHER_TYPE_LOGIN, CIPHER_TYPE_SECURE_NOTE,
    CIPHER_TYPE_SSH_KEY, cipher_kind_label, cipher_type_for_kind, kind_from_cipher_type,
};
pub use mirror::{
    BitwardenItemMeta, LEGACY_STORE_VAULT, apply_decrypted_sync, is_mirror_row,
    mirror_row_metadata, write_mirror_item,
};
pub use models::{
    CipherFido2Credential, CipherField, CipherLogin, CipherLoginUri, CreateCipherRequest,
    CreateFolderRequest, CreatePersonalCipherRequest, DecryptedField, DecryptedLogin,
    DecryptedPasskey, DecryptedUri, Fido2CredentialRequest, FolderMigrationEntry,
    FolderMigrationReport, KdfType, LoginRequest, PreloginRequest, PreloginResponse,
    SecureNoteRequest, SyncAttachment, SyncCipher, SyncCollection, SyncFolder, SyncOrganization,
    SyncProfile, SyncReport, SyncResponse, TokenResponse, UpdateCipherRequest, VaultItem,
};
