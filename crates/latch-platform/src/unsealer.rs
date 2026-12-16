//! Vault master key unsealers: `age-plugin-se` (macOS Secure Enclave Touch ID),
//! passphrase-sealed file (headless Linux), and in-memory (tests).

use crate::PlatformError;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use latch_crypto::kdf::{ARGON2_LIVE_MIN_ITERATIONS, ARGON2_LIVE_MIN_MEMORY_KIB};
use latch_crypto::secret::SecretString;
use latch_crypto::store::VaultMasterKey;
use latch_crypto::{random_bytes, xaes};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroize as _;

const SEALED_MAGIC: &[u8; 8] = b"LATCHMK1";

const SE_LINUX_HINT: &str = "age-plugin-se requires the macOS Secure Enclave. \
    On Linux, configure passphrase unsealing for the vault master key.";

pub trait KeyUnsealer: Send + Sync {
    fn kind(&self) -> &'static str;
    fn unseal(&self) -> Result<VaultMasterKey, PlatformError>;
}

/// Unseals the vault master key using `age -d -i <se_identity> <sealed_key_file>`
/// so `age-plugin-se` invokes Touch ID / Secure Enclave on macOS.
#[derive(Clone, Debug)]
pub struct AgeSeUnsealer {
    pub age_bin: PathBuf,
    pub se_identity_path: PathBuf,
    pub sealed_key_path: PathBuf,
}

impl AgeSeUnsealer {
    pub fn new(se_identity_path: impl Into<PathBuf>, sealed_key_path: impl Into<PathBuf>) -> Self {
        Self {
            age_bin: PathBuf::from("age"),
            se_identity_path: se_identity_path.into(),
            sealed_key_path: sealed_key_path.into(),
        }
    }
}

impl KeyUnsealer for AgeSeUnsealer {
    fn kind(&self) -> &'static str {
        "age-se"
    }

    fn unseal(&self) -> Result<VaultMasterKey, PlatformError> {
        let output = Command::new(&self.age_bin)
            .arg("-d")
            .arg("-i")
            .arg(&self.se_identity_path)
            .arg(&self.sealed_key_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| {
                if cfg!(target_os = "linux") && error.kind() == std::io::ErrorKind::NotFound {
                    return PlatformError::Unseal(format!(
                        "could not run `{}`: {error}. {SE_LINUX_HINT}",
                        self.age_bin.display()
                    ));
                }
                PlatformError::Io(error)
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let message = format!(
                "age decryption failed (status {}): {}",
                output.status,
                stderr.trim()
            );
            if cfg!(target_os = "linux")
                && (stderr.contains("age-plugin-se") || stderr.contains("\"se\" plugin"))
            {
                return Err(PlatformError::Unseal(format!("{message}\n{SE_LINUX_HINT}")));
            }
            return Err(PlatformError::Unseal(message));
        }
        let mut raw = output.stdout;
        let parsed = parse_master_key_bytes(&raw);
        raw.zeroize();
        parsed
    }
}

fn parse_master_key_bytes(raw: &[u8]) -> Result<VaultMasterKey, PlatformError> {
    if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(raw);
        return Ok(VaultMasterKey::from_bytes(arr));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| {
            PlatformError::Unseal("unsealed master key is not 32 raw bytes or UTF-8".to_owned())
        })?
        .trim();
    if text.len() == 64
        && let Ok(mut decoded) = hex::decode(text)
    {
        if decoded.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            decoded.zeroize();
            return Ok(VaultMasterKey::from_bytes(arr));
        }
        decoded.zeroize();
    }
    for mut decoded in [
        URL_SAFE_NO_PAD.decode(text).ok(),
        STANDARD.decode(text).ok(),
    ]
    .into_iter()
    .flatten()
    {
        if decoded.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            decoded.zeroize();
            return Ok(VaultMasterKey::from_bytes(arr));
        }
        decoded.zeroize();
    }
    Err(PlatformError::Unseal(
        "unsealed master key must be 32 raw bytes, 64 hex chars, or 32-byte base64".to_owned(),
    ))
}

/// Seals a `VaultMasterKey` with an Argon2id-derived passphrase key + XAES-256-GCM.
pub fn seal_master_key_with_passphrase(
    master_key: &VaultMasterKey,
    passphrase: &SecretString,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, PlatformError> {
    let salt = random_bytes::<16>()?;
    let nonce = random_bytes::<24>()?;
    let mut kek = [0u8; 32];
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| PlatformError::Unseal(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut kek)
        .map_err(|e| PlatformError::Unseal(e.to_string()))?;

    let mut header = Vec::with_capacity(8 + 12 + 16 + 24);
    header.extend_from_slice(SEALED_MAGIC);
    header.extend_from_slice(&memory_kib.to_be_bytes());
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&parallelism.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);

    let ct = xaes::encrypt(&kek, &nonce, &header, master_key.as_bytes())?;
    kek.zeroize();

    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Passphrase unsealer for headless Linux servers (reads sealed master key file or derives directly).
#[derive(Clone)]
pub struct PassphraseUnsealer {
    sealed_key_path: PathBuf,
    passphrase: SecretString,
}

impl std::fmt::Debug for PassphraseUnsealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassphraseUnsealer")
            .field("sealed_key_path", &self.sealed_key_path)
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

impl PassphraseUnsealer {
    pub fn new(sealed_key_path: impl Into<PathBuf>, passphrase: SecretString) -> Self {
        Self {
            sealed_key_path: sealed_key_path.into(),
            passphrase,
        }
    }

    pub fn seal_new_live(
        sealed_key_path: &Path,
        master_key: &VaultMasterKey,
        passphrase: &SecretString,
    ) -> Result<(), PlatformError> {
        let blob = seal_master_key_with_passphrase(
            master_key,
            passphrase,
            ARGON2_LIVE_MIN_MEMORY_KIB,
            ARGON2_LIVE_MIN_ITERATIONS,
            2,
        )?;
        std::fs::write(sealed_key_path, blob)?;
        Ok(())
    }
}

impl KeyUnsealer for PassphraseUnsealer {
    fn kind(&self) -> &'static str {
        "passphrase"
    }

    fn unseal(&self) -> Result<VaultMasterKey, PlatformError> {
        let blob = std::fs::read(&self.sealed_key_path)?;
        let Some(rest) = blob.strip_prefix(SEALED_MAGIC) else {
            return Err(PlatformError::Unseal(
                "invalid sealed master key header".to_owned(),
            ));
        };
        let Some(hdr_rest) = rest.get(..52) else {
            return Err(PlatformError::Unseal(
                "truncated sealed master key header".to_owned(),
            ));
        };
        let memory_kib = u32::from_be_bytes([hdr_rest[0], hdr_rest[1], hdr_rest[2], hdr_rest[3]]);
        let iterations = u32::from_be_bytes([hdr_rest[4], hdr_rest[5], hdr_rest[6], hdr_rest[7]]);
        let parallelism =
            u32::from_be_bytes([hdr_rest[8], hdr_rest[9], hdr_rest[10], hdr_rest[11]]);
        let salt = &hdr_rest[12..28];
        let nonce: [u8; 24] = hdr_rest[28..52]
            .try_into()
            .map_err(|_| PlatformError::Unseal("invalid nonce".to_owned()))?;
        let header = blob
            .get(..60)
            .ok_or_else(|| PlatformError::Unseal("missing header".to_owned()))?;
        let ciphertext = blob
            .get(60..)
            .ok_or_else(|| PlatformError::Unseal("missing ciphertext".to_owned()))?;

        let mut kek = [0u8; 32];
        let params = Params::new(memory_kib, iterations, parallelism, Some(32))
            .map_err(|e| PlatformError::Unseal(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon2
            .hash_password_into(self.passphrase.as_bytes(), salt, &mut kek)
            .map_err(|e| PlatformError::Unseal(e.to_string()))?;

        let pt_res = xaes::decrypt(&kek, &nonce, header, ciphertext);
        kek.zeroize();
        let pt = pt_res?;
        let arr: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| PlatformError::Unseal("decrypted master key wrong length".to_owned()))?;
        Ok(VaultMasterKey::from_bytes(arr))
    }
}

/// In-memory unsealer for tests and ephemeral instances.
#[derive(Clone, Debug)]
pub struct MemoryUnsealer {
    key: VaultMasterKey,
}

impl MemoryUnsealer {
    pub fn new(key: VaultMasterKey) -> Self {
        Self { key }
    }
}

impl KeyUnsealer for MemoryUnsealer {
    fn kind(&self) -> &'static str {
        "memory"
    }

    fn unseal(&self) -> Result<VaultMasterKey, PlatformError> {
        Ok(self.key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_explains_missing_age_and_se_plugin() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut unsealer = AgeSeUnsealer::new("identity", "sealed");
        unsealer.age_bin = dir.path().join("fake-age");
        let failure = || unsealer.unseal().err().map(|error| error.to_string());
        let missing = failure().ok_or("missing executable unexpectedly succeeded")?;
        assert!(missing.contains("fake-age"));
        assert!(missing.contains("passphrase"));

        for (stderr, needs_hint) in [
            (
                "exec: \"age-plugin-se\": executable file not found in $PATH",
                true,
            ),
            ("\"se\" plugin not found", true),
            ("invalid ciphertext", false),
        ] {
            std::fs::write(
                &unsealer.age_bin,
                format!("#!/bin/sh\necho '{stderr}' >&2\nexit 1\n"),
            )?;
            std::fs::set_permissions(&unsealer.age_bin, std::fs::Permissions::from_mode(0o700))?;
            let error = failure().ok_or("failing age unexpectedly succeeded")?;
            assert!(error.contains(stderr), "{error}");
            for term in ["macOS Secure Enclave", "Linux", "passphrase"] {
                assert_eq!(error.contains(term), needs_hint, "{error}");
            }
        }
        Ok(())
    }

    #[test]
    fn passphrase_memory_and_age_se_unsealers_work() -> Result<(), Box<dyn std::error::Error>> {
        let mk = VaultMasterKey::generate()?;

        // MemoryUnsealer
        let mem = MemoryUnsealer::new(mk.clone());
        assert_eq!(mem.unseal()?.as_bytes(), mk.as_bytes());

        // PassphraseUnsealer
        let dir = tempfile::tempdir()?;
        let sealed_path = dir.path().join("master.sealed");
        let pass = SecretString::from("headless-server-passphrase");
        let blob = seal_master_key_with_passphrase(&mk, &pass, 1024, 1, 1)?;
        std::fs::write(&sealed_path, blob)?;
        let pass_unsealer = PassphraseUnsealer::new(&sealed_path, pass);
        assert_eq!(pass_unsealer.unseal()?.as_bytes(), mk.as_bytes());

        let wrong_unsealer =
            PassphraseUnsealer::new(&sealed_path, SecretString::from("wrong-pass"));
        assert!(wrong_unsealer.unseal().is_err());

        // AgeSeUnsealer using a mock `age` binary script
        let fake_age = dir.path().join("fake-age");
        let hex_key = hex::encode(mk.as_bytes());
        std::fs::write(
            &fake_age,
            format!("#!/bin/sh\nprintf '%s\\n' '{hex_key}'\n"),
        )?;
        std::fs::set_permissions(&fake_age, std::fs::Permissions::from_mode(0o755))?;
        let identity_file = dir.path().join("se-identity.txt");
        let age_file = dir.path().join("master.age");
        std::fs::write(&identity_file, b"AGE-PLUGIN-SE-1DUMMY")?;
        std::fs::write(&age_file, b"age-sealed-bytes")?;

        let mut age_unsealer = AgeSeUnsealer::new(&identity_file, &age_file);
        age_unsealer.age_bin = fake_age;
        assert_eq!(age_unsealer.unseal()?.as_bytes(), mk.as_bytes());
        Ok(())
    }
}
