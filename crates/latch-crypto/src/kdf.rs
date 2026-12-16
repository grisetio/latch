//! Bitwarden KDF primitives (PBKDF2-HMAC-SHA256, Argon2id) and HKDF-SHA256 key stretching.

use crate::CryptoError;
use crate::secret::SecretBytes;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest as _, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Minimum PBKDF2-HMAC-SHA256 iterations enforced for live Bitwarden vaults.
pub const PBKDF2_LIVE_MIN_ITERATIONS: u32 = 600_000;
/// Minimum Argon2id memory (32 MiB in KiB) enforced for live Bitwarden vaults.
pub const ARGON2_LIVE_MIN_MEMORY_KIB: u32 = 32 * 1024;
/// Minimum Argon2id iterations enforced for live Bitwarden vaults.
pub const ARGON2_LIVE_MIN_ITERATIONS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfSpec {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_kib: u32,
        parallelism: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfPolicy {
    pub min_pbkdf2_iterations: u32,
    pub min_argon2_memory_kib: u32,
    pub min_argon2_iterations: u32,
}

impl KdfPolicy {
    /// Strict production KDF floors for live vaults.
    pub const fn live() -> Self {
        Self {
            min_pbkdf2_iterations: PBKDF2_LIVE_MIN_ITERATIONS,
            min_argon2_memory_kib: ARGON2_LIVE_MIN_MEMORY_KIB,
            min_argon2_iterations: ARGON2_LIVE_MIN_ITERATIONS,
        }
    }

    /// Explicit relaxed bounds for fast automated test suites only.
    pub const fn custom_for_tests(
        min_pbkdf2_iterations: u32,
        min_argon2_memory_kib: u32,
        min_argon2_iterations: u32,
    ) -> Self {
        Self {
            min_pbkdf2_iterations,
            min_argon2_memory_kib,
            min_argon2_iterations,
        }
    }
}

/// 64-byte stretched Bitwarden master key split into 32-byte `enc` and 32-byte `mac` keys.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StretchedMasterKey {
    enc: [u8; 32],
    mac: [u8; 32],
}

impl StretchedMasterKey {
    pub fn enc_key(&self) -> &[u8; 32] {
        &self.enc
    }

    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac
    }
}

impl fmt::Debug for StretchedMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StretchedMasterKey([REDACTED])")
    }
}

fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Derives a 32-byte Bitwarden master key using strict live KDF floors.
pub fn derive_master_key(
    password: &[u8],
    email: &str,
    spec: KdfSpec,
) -> Result<SecretBytes, CryptoError> {
    derive_master_key_with_policy(password, email, spec, KdfPolicy::live())
}

/// Derives a 32-byte Bitwarden master key validating against an explicit `KdfPolicy`.
pub fn derive_master_key_with_policy(
    password: &[u8],
    email: &str,
    spec: KdfSpec,
    policy: KdfPolicy,
) -> Result<SecretBytes, CryptoError> {
    let salt_email = normalize_email(email);
    match spec {
        KdfSpec::Pbkdf2Sha256 { iterations } => {
            if iterations < policy.min_pbkdf2_iterations {
                return Err(CryptoError::WeakKdfParameter(format!(
                    "PBKDF2 iterations {iterations} below minimum {}",
                    policy.min_pbkdf2_iterations
                )));
            }
            let mut key = vec![0u8; 32];
            pbkdf2_hmac::<Sha256>(password, salt_email.as_bytes(), iterations, &mut key);
            Ok(SecretBytes::new(key))
        }
        KdfSpec::Argon2id {
            iterations,
            memory_kib,
            parallelism,
        } => {
            if memory_kib < policy.min_argon2_memory_kib {
                return Err(CryptoError::WeakKdfParameter(format!(
                    "Argon2id memory {memory_kib} KiB below minimum {} KiB",
                    policy.min_argon2_memory_kib
                )));
            }
            if iterations < policy.min_argon2_iterations {
                return Err(CryptoError::WeakKdfParameter(format!(
                    "Argon2id iterations {iterations} below minimum {}",
                    policy.min_argon2_iterations
                )));
            }
            if parallelism == 0 {
                return Err(CryptoError::WeakKdfParameter(
                    "Argon2id parallelism must be >= 1".to_owned(),
                ));
            }
            let salt = Sha256::digest(salt_email.as_bytes());
            let params = Params::new(memory_kib, iterations, parallelism, Some(32))
                .map_err(|e| CryptoError::Kdf(e.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut key = vec![0u8; 32];
            argon2
                .hash_password_into(password, &salt, &mut key)
                .map_err(|e| CryptoError::Kdf(e.to_string()))?;
            Ok(SecretBytes::new(key))
        }
    }
}

/// Computes Bitwarden's 1-iteration PBKDF2-HMAC-SHA256 master password hash (base64).
pub fn derive_master_password_hash(
    master_key: &SecretBytes,
    password: &[u8],
) -> Result<String, CryptoError> {
    if master_key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: master_key.len(),
        });
    }
    let mut hash = [0u8; 32];
    pbkdf2_hmac::<Sha256>(master_key.as_slice(), password, 1, &mut hash);
    let encoded = STANDARD.encode(hash);
    hash.zeroize();
    Ok(encoded)
}

/// Stretches a 32-byte master key via HKDF-SHA256-Expand (`info = "enc"` / `"mac"`).
pub fn stretch_master_key(master_key: &SecretBytes) -> Result<StretchedMasterKey, CryptoError> {
    if master_key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: master_key.len(),
        });
    }
    let hk = Hkdf::<Sha256>::from_prk(master_key.as_slice())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    hk.expand(b"enc", &mut enc)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    hk.expand(b"mac", &mut mac)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(StretchedMasterKey { enc, mac })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rejects_weak_live_kdf_parameters() {
        let weak_pbkdf2 = derive_master_key(
            b"password",
            "user@example.com",
            KdfSpec::Pbkdf2Sha256 {
                iterations: 599_999,
            },
        );
        assert!(matches!(weak_pbkdf2, Err(CryptoError::WeakKdfParameter(_))));

        let weak_argon_mem = derive_master_key(
            b"password",
            "user@example.com",
            KdfSpec::Argon2id {
                iterations: 3,
                memory_kib: 16 * 1024,
                parallelism: 4,
            },
        );
        assert!(matches!(
            weak_argon_mem,
            Err(CryptoError::WeakKdfParameter(_))
        ));

        let weak_argon_iter = derive_master_key(
            b"password",
            "user@example.com",
            KdfSpec::Argon2id {
                iterations: 2,
                memory_kib: 64 * 1024,
                parallelism: 4,
            },
        );
        assert!(matches!(
            weak_argon_iter,
            Err(CryptoError::WeakKdfParameter(_))
        ));
    }

    #[test]
    fn argon2id_live_floor_and_hkdf_stretch_work() -> TestResult {
        let mk = derive_master_key(
            b"correct horse battery staple",
            "  Alice@Example.COM ",
            KdfSpec::Argon2id {
                iterations: 3,
                memory_kib: 32 * 1024,
                parallelism: 2,
            },
        )?;
        assert_eq!(mk.len(), 32);

        let mk_same = derive_master_key(
            b"correct horse battery staple",
            "alice@example.com",
            KdfSpec::Argon2id {
                iterations: 3,
                memory_kib: 32 * 1024,
                parallelism: 2,
            },
        )?;
        assert_eq!(mk, mk_same);

        let stretched = stretch_master_key(&mk)?;
        assert_ne!(stretched.enc_key(), stretched.mac_key());
        assert_eq!(format!("{stretched:?}"), "StretchedMasterKey([REDACTED])");

        let hash = derive_master_password_hash(&mk, b"correct horse battery staple")?;
        assert_eq!(STANDARD.decode(hash)?.len(), 32);
        Ok(())
    }

    #[test]
    fn pbkdf2_test_policy_and_live_floor_work() -> TestResult {
        let mk = derive_master_key_with_policy(
            b"hunter2",
            "bob@example.com",
            KdfSpec::Pbkdf2Sha256 { iterations: 1_000 },
            KdfPolicy::custom_for_tests(1_000, 1024, 1),
        )?;
        assert_eq!(mk.len(), 32);

        let stretched = stretch_master_key(&mk)?;
        assert_ne!(stretched.enc_key(), &[0u8; 32]);
        assert_ne!(stretched.mac_key(), &[0u8; 32]);
        Ok(())
    }
}
