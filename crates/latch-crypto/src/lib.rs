//! Cryptographic primitives, Bitwarden v1/v2 ciphers, TOTP, SSH keys, and encrypted vault store.

pub mod bitwarden;
pub mod generate;
pub mod kdf;
pub mod secret;
pub mod ssh_keys;
pub mod store;
pub mod totp;
pub mod webauthn;
pub mod xaes;

pub use webauthn::{
    PasskeyAssertionInput, PasskeyAssertionOutput, build_client_data_json,
    decode_pkcs8_p256_signing_key, normalize_credential_id_bytes, sign_webauthn_assertion,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("random number generation failed")]
    Rng,
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid nonce length: expected {expected} bytes, got {actual}")]
    InvalidNonceLength { expected: usize, actual: usize },
    #[error("KDF parameter below minimum security floor: {0}")]
    WeakKdfParameter(String),
    #[error("KDF computation failed: {0}")]
    Kdf(String),
    #[error("unauthenticated Bitwarden cipher type {0} is rejected")]
    UnauthenticatedCipherType(u8),
    #[error("unsupported Bitwarden cipher type {0}")]
    UnsupportedCipherType(u8),
    #[error("malformed Bitwarden EncString: {0}")]
    MalformedEncString(String),
    #[error("invalid base64 encoding")]
    InvalidBase64,
    #[error("MAC or AEAD authentication tag verification failed")]
    AuthenticationFailed,
    #[error("decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("COSE envelope error: {0}")]
    Cose(String),
    #[error("RSA operation failed: {0}")]
    Rsa(String),
    #[error("TOTP error: {0}")]
    Totp(String),
    #[error("SSH key or signature error: {0}")]
    Ssh(String),
    #[error("WebAuthn error: {0}")]
    WebAuthn(&'static str),
    #[error("vault store error: {0}")]
    Store(String),
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|_| CryptoError::Rng)?;
    Ok(buf)
}
