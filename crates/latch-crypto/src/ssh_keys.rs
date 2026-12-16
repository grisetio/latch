//! OpenSSH `openssh-key-v1` parser/writer and signer/verifier for
//! `rsa-sha2-256` / `rsa-sha2-512` and post-quantum hybrid `ssh-mldsa44-ed25519` (FIPS-204 ML-DSA-44 + Ed25519).

use crate::{CryptoError, random_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey, Verifier as _,
    VerifyingKey as Ed25519VerifyingKey,
};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use rand::rngs::OsRng;
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::signature::SignatureEncoding as _;
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use sha2::{Sha256, Sha512};
use std::fmt;
use zeroize::Zeroize as _;

const OPENSSH_KEY_V1_MAGIC: &[u8] = b"openssh-key-v1\0";
const PEM_HEADER: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_FOOTER: &str = "-----END OPENSSH PRIVATE KEY-----";

pub const KEY_TYPE_SSH_RSA: &str = "ssh-rsa";
pub const KEY_TYPE_SSH_ED25519: &str = "ssh-ed25519";
pub const SIG_ALG_RSA_SHA2_256: &str = "rsa-sha2-256";
pub const SIG_ALG_RSA_SHA2_512: &str = "rsa-sha2-512";
pub const KEY_TYPE_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaHashAlg {
    Sha256,
    Sha512,
}

impl RsaHashAlg {
    pub const fn ssh_alg_name(self) -> &'static str {
        match self {
            Self::Sha256 => SIG_ALG_RSA_SHA2_256,
            Self::Sha512 => SIG_ALG_RSA_SHA2_512,
        }
    }
}

pub struct HybridMlDsa44Ed25519PrivateKey {
    mldsa_pk: ml_dsa_44::PublicKey,
    mldsa_sk: ml_dsa_44::PrivateKey,
    ed25519_sk: Ed25519SigningKey,
}

impl fmt::Debug for HybridMlDsa44Ed25519PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridMlDsa44Ed25519PrivateKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct HybridMlDsa44Ed25519PublicKey {
    mldsa_pk: ml_dsa_44::PublicKey,
    ed25519_vk: Ed25519VerifyingKey,
}

impl fmt::Debug for HybridMlDsa44Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridMlDsa44Ed25519PublicKey(..)")
    }
}

impl HybridMlDsa44Ed25519PrivateKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let (mldsa_pk, mldsa_sk) = ml_dsa_44::KG::try_keygen()
            .map_err(|e| CryptoError::Ssh(format!("ML-DSA-44 keygen failed: {e}")))?;
        let ed25519_seed = random_bytes::<32>()?;
        let ed25519_sk = Ed25519SigningKey::from_bytes(&ed25519_seed);
        Ok(Self {
            mldsa_pk,
            mldsa_sk,
            ed25519_sk,
        })
    }

    pub fn public_key(&self) -> HybridMlDsa44Ed25519PublicKey {
        HybridMlDsa44Ed25519PublicKey {
            mldsa_pk: self.mldsa_pk.clone(),
            ed25519_vk: self.ed25519_sk.verifying_key(),
        }
    }

    /// Signs `message` with both FIPS-204 ML-DSA-44 and Ed25519 and encodes an SSH signature blob.
    pub fn sign_ssh_blob(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mldsa_sig = self
            .mldsa_sk
            .try_sign(message, &[])
            .map_err(|e| CryptoError::Ssh(format!("ML-DSA-44 sign failed: {e}")))?;
        let ed_sig = self.ed25519_sk.sign(message);

        let mut inner = Vec::new();
        write_ssh_bytes(&mut inner, &mldsa_sig);
        write_ssh_bytes(&mut inner, &ed_sig.to_bytes());

        let mut out = Vec::new();
        write_ssh_str(&mut out, KEY_TYPE_MLDSA44_ED25519);
        write_ssh_bytes(&mut out, &inner);
        Ok(out)
    }
}

impl HybridMlDsa44Ed25519PublicKey {
    pub fn to_ssh_pubkey_blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_ssh_str(&mut out, KEY_TYPE_MLDSA44_ED25519);
        write_ssh_bytes(&mut out, &self.mldsa_pk.clone().into_bytes());
        write_ssh_bytes(&mut out, self.ed25519_vk.as_bytes());
        out
    }

    pub fn from_ssh_pubkey_blob(blob: &[u8]) -> Result<Self, CryptoError> {
        let mut cursor = WireReader::new(blob);
        let key_type = cursor.read_str()?;
        if key_type != KEY_TYPE_MLDSA44_ED25519 {
            return Err(CryptoError::Ssh(format!(
                "expected {KEY_TYPE_MLDSA44_ED25519}, got {key_type}"
            )));
        }
        let mldsa_bytes = cursor.read_bytes()?;
        let ed_bytes = cursor.read_bytes()?;
        cursor.expect_eof()?;

        let mldsa_arr: [u8; ml_dsa_44::PK_LEN] = mldsa_bytes
            .try_into()
            .map_err(|_| CryptoError::Ssh("invalid ML-DSA-44 public key length".to_owned()))?;
        let mldsa_pk = ml_dsa_44::PublicKey::try_from_bytes(mldsa_arr)
            .map_err(|e| CryptoError::Ssh(format!("invalid ML-DSA-44 public key: {e}")))?;

        let ed_arr: [u8; 32] = ed_bytes
            .try_into()
            .map_err(|_| CryptoError::Ssh("invalid Ed25519 public key length".to_owned()))?;
        let ed25519_vk = Ed25519VerifyingKey::from_bytes(&ed_arr)
            .map_err(|e| CryptoError::Ssh(format!("invalid Ed25519 public key: {e}")))?;

        Ok(Self {
            mldsa_pk,
            ed25519_vk,
        })
    }

    /// Verifies BOTH the ML-DSA-44 and Ed25519 halves of an SSH signature blob.
    pub fn verify_ssh_blob(&self, message: &[u8], sig_blob: &[u8]) -> Result<(), CryptoError> {
        let mut outer = WireReader::new(sig_blob);
        let alg = outer.read_str()?;
        if alg != KEY_TYPE_MLDSA44_ED25519 {
            return Err(CryptoError::Ssh(format!(
                "unexpected signature algorithm: {alg}"
            )));
        }
        let inner_bytes = outer.read_bytes()?;
        outer.expect_eof()?;

        let mut inner = WireReader::new(inner_bytes);
        let mldsa_sig_slice = inner.read_bytes()?;
        let ed_sig_slice = inner.read_bytes()?;
        inner.expect_eof()?;

        let mldsa_sig: [u8; ml_dsa_44::SIG_LEN] = mldsa_sig_slice
            .try_into()
            .map_err(|_| CryptoError::Ssh("invalid ML-DSA-44 signature length".to_owned()))?;
        let ed_sig = Ed25519Signature::from_slice(ed_sig_slice)
            .map_err(|e| CryptoError::Ssh(format!("invalid Ed25519 signature: {e}")))?;

        let mldsa_ok = self.mldsa_pk.verify(message, &mldsa_sig, &[]);
        let ed_ok = self.ed25519_vk.verify(message, &ed_sig).is_ok();
        if !mldsa_ok || !ed_ok {
            return Err(CryptoError::Ssh(
                "hybrid ssh-mldsa44-ed25519 signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }
}

pub enum SshPrivateKey {
    Rsa {
        key: Box<RsaPrivateKey>,
        comment: String,
    },
    Ed25519 {
        key: Box<Ed25519SigningKey>,
        comment: String,
    },
    HybridMlDsa44Ed25519 {
        key: Box<HybridMlDsa44Ed25519PrivateKey>,
        comment: String,
    },
}

impl fmt::Debug for SshPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa { comment, .. } => f
                .debug_struct("SshPrivateKey::Rsa")
                .field("comment", comment)
                .field("key", &"[REDACTED]")
                .finish(),
            Self::Ed25519 { comment, .. } => f
                .debug_struct("SshPrivateKey::Ed25519")
                .field("comment", comment)
                .field("key", &"[REDACTED]")
                .finish(),
            Self::HybridMlDsa44Ed25519 { comment, .. } => f
                .debug_struct("SshPrivateKey::HybridMlDsa44Ed25519")
                .field("comment", comment)
                .field("key", &"[REDACTED]")
                .finish(),
        }
    }
}

pub enum SshPublicKey {
    Rsa(RsaPublicKey),
    Ed25519(Ed25519VerifyingKey),
    HybridMlDsa44Ed25519(Box<HybridMlDsa44Ed25519PublicKey>),
}

impl SshPublicKey {
    pub fn key_type(&self) -> &'static str {
        match self {
            Self::Rsa(_) => KEY_TYPE_SSH_RSA,
            Self::Ed25519(_) => KEY_TYPE_SSH_ED25519,
            Self::HybridMlDsa44Ed25519(_) => KEY_TYPE_MLDSA44_ED25519,
        }
    }

    pub fn from_ssh_wire_blob(blob: &[u8]) -> Result<Self, CryptoError> {
        let mut cursor = WireReader::new(blob);
        let key_type = cursor.read_str()?;
        match key_type {
            KEY_TYPE_SSH_RSA => {
                let e = cursor.read_mpint()?;
                let n = cursor.read_mpint()?;
                cursor.expect_eof()?;
                let pk = RsaPublicKey::new(n, e)
                    .map_err(|err| CryptoError::Ssh(format!("invalid RSA public key: {err}")))?;
                Ok(Self::Rsa(pk))
            }
            KEY_TYPE_SSH_ED25519 => {
                let pk_bytes = cursor.read_bytes()?;
                cursor.expect_eof()?;
                let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
                    CryptoError::Ssh("invalid ssh-ed25519 public key length".to_owned())
                })?;
                let vk = Ed25519VerifyingKey::from_bytes(&pk_arr).map_err(|err| {
                    CryptoError::Ssh(format!("invalid Ed25519 public key: {err}"))
                })?;
                Ok(Self::Ed25519(vk))
            }
            KEY_TYPE_MLDSA44_ED25519 => Ok(Self::HybridMlDsa44Ed25519(Box::new(
                HybridMlDsa44Ed25519PublicKey::from_ssh_pubkey_blob(blob)?,
            ))),
            other => Err(CryptoError::Ssh(format!(
                "unsupported SSH public key type: {other}"
            ))),
        }
    }

    pub fn to_ssh_wire_blob(&self) -> Vec<u8> {
        match self {
            Self::Rsa(pk) => {
                let mut out = Vec::new();
                write_ssh_str(&mut out, KEY_TYPE_SSH_RSA);
                write_ssh_mpint(&mut out, pk.e());
                write_ssh_mpint(&mut out, pk.n());
                out
            }
            Self::Ed25519(vk) => {
                let mut out = Vec::new();
                write_ssh_str(&mut out, KEY_TYPE_SSH_ED25519);
                write_ssh_bytes(&mut out, vk.as_bytes());
                out
            }
            Self::HybridMlDsa44Ed25519(pk) => pk.to_ssh_pubkey_blob(),
        }
    }

    pub fn verify_ssh_signature(&self, message: &[u8], sig_blob: &[u8]) -> Result<(), CryptoError> {
        match self {
            Self::Rsa(pk) => {
                let mut reader = WireReader::new(sig_blob);
                let alg = reader.read_str()?;
                let raw_sig = reader.read_bytes()?;
                reader.expect_eof()?;
                let sig = RsaSignature::try_from(raw_sig)
                    .map_err(|e| CryptoError::Ssh(format!("invalid RSA signature: {e}")))?;
                match alg {
                    SIG_ALG_RSA_SHA2_256 => {
                        let vk = RsaVerifyingKey::<Sha256>::new(pk.clone());
                        vk.verify(message, &sig).map_err(|_| {
                            CryptoError::Ssh("rsa-sha2-256 verification failed".to_owned())
                        })
                    }
                    SIG_ALG_RSA_SHA2_512 => {
                        let vk = RsaVerifyingKey::<Sha512>::new(pk.clone());
                        vk.verify(message, &sig).map_err(|_| {
                            CryptoError::Ssh("rsa-sha2-512 verification failed".to_owned())
                        })
                    }
                    other => Err(CryptoError::Ssh(format!(
                        "unsupported RSA signature algorithm: {other}"
                    ))),
                }
            }
            Self::Ed25519(vk) => {
                let mut reader = WireReader::new(sig_blob);
                let alg = reader.read_str()?;
                if alg != KEY_TYPE_SSH_ED25519 {
                    return Err(CryptoError::Ssh(format!(
                        "unexpected Ed25519 signature algorithm: {alg}"
                    )));
                }
                let raw_sig = reader.read_bytes()?;
                reader.expect_eof()?;
                let sig = Ed25519Signature::from_slice(raw_sig)
                    .map_err(|e| CryptoError::Ssh(format!("invalid Ed25519 signature: {e}")))?;
                vk.verify(message, &sig)
                    .map_err(|_| CryptoError::Ssh("ssh-ed25519 verification failed".to_owned()))
            }
            Self::HybridMlDsa44Ed25519(pk) => pk.verify_ssh_blob(message, sig_blob),
        }
    }
}

impl SshPrivateKey {
    pub fn generate_rsa_2048(comment: impl Into<String>) -> Result<Self, CryptoError> {
        let mut rng = OsRng;
        let key =
            RsaPrivateKey::new(&mut rng, 2048).map_err(|e| CryptoError::Rsa(e.to_string()))?;
        Ok(Self::Rsa {
            key: Box::new(key),
            comment: comment.into(),
        })
    }

    pub fn generate_ed25519(comment: impl Into<String>) -> Result<Self, CryptoError> {
        let mut seed = random_bytes::<32>()?;
        let key = Ed25519SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self::Ed25519 {
            key: Box::new(key),
            comment: comment.into(),
        })
    }

    pub fn generate_hybrid_mldsa44_ed25519(
        comment: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let key = HybridMlDsa44Ed25519PrivateKey::generate()?;
        Ok(Self::HybridMlDsa44Ed25519 {
            key: Box::new(key),
            comment: comment.into(),
        })
    }

    pub fn public_key(&self) -> SshPublicKey {
        match self {
            Self::Rsa { key, .. } => SshPublicKey::Rsa(RsaPublicKey::from(key.as_ref())),
            Self::Ed25519 { key, .. } => SshPublicKey::Ed25519(key.verifying_key()),
            Self::HybridMlDsa44Ed25519 { key, .. } => {
                SshPublicKey::HybridMlDsa44Ed25519(Box::new(key.public_key()))
            }
        }
    }

    pub fn comment(&self) -> &str {
        match self {
            Self::Rsa { comment, .. }
            | Self::Ed25519 { comment, .. }
            | Self::HybridMlDsa44Ed25519 { comment, .. } => comment,
        }
    }

    pub fn sign_ssh(&self, message: &[u8], rsa_hash: RsaHashAlg) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::Rsa { key, .. } => {
                let sig_bytes = match rsa_hash {
                    RsaHashAlg::Sha256 => {
                        let sk = RsaSigningKey::<Sha256>::new(key.as_ref().clone());
                        sk.sign(message).to_bytes().to_vec()
                    }
                    RsaHashAlg::Sha512 => {
                        let sk = RsaSigningKey::<Sha512>::new(key.as_ref().clone());
                        sk.sign(message).to_bytes().to_vec()
                    }
                };
                let mut out = Vec::new();
                write_ssh_str(&mut out, rsa_hash.ssh_alg_name());
                write_ssh_bytes(&mut out, &sig_bytes);
                Ok(out)
            }
            Self::Ed25519 { key, .. } => {
                let sig = key.sign(message);
                let mut out = Vec::new();
                write_ssh_str(&mut out, KEY_TYPE_SSH_ED25519);
                write_ssh_bytes(&mut out, &sig.to_bytes());
                Ok(out)
            }
            Self::HybridMlDsa44Ed25519 { key, .. } => key.sign_ssh_blob(message),
        }
    }

    /// Serializes this key into an unencrypted `openssh-key-v1` PEM string.
    pub fn to_openssh_pem(&self) -> Result<String, CryptoError> {
        let pub_blob = self.public_key().to_ssh_wire_blob();
        let check = random_bytes::<4>()?;

        let mut priv_section = Vec::new();
        priv_section.extend_from_slice(&check);
        priv_section.extend_from_slice(&check);

        match self {
            Self::Rsa { key, comment } => {
                let primes = key.primes();
                let (Some(p), Some(q)) = (primes.first(), primes.get(1)) else {
                    return Err(CryptoError::Ssh("RSA key missing p/q primes".to_owned()));
                };
                let iqmp = key
                    .crt_coefficient()
                    .ok_or_else(|| CryptoError::Ssh("RSA key missing CRT iqmp".to_owned()))?;
                write_ssh_str(&mut priv_section, KEY_TYPE_SSH_RSA);
                write_ssh_mpint(&mut priv_section, key.n());
                write_ssh_mpint(&mut priv_section, key.e());
                write_ssh_mpint(&mut priv_section, key.d());
                write_ssh_mpint(&mut priv_section, &iqmp);
                write_ssh_mpint(&mut priv_section, p);
                write_ssh_mpint(&mut priv_section, q);
                write_ssh_str(&mut priv_section, comment);
            }
            Self::Ed25519 { key, comment } => {
                let mut ed_sk_combined = [0u8; 64];
                ed_sk_combined[..32].copy_from_slice(&key.to_bytes());
                ed_sk_combined[32..64].copy_from_slice(key.verifying_key().as_bytes());
                write_ssh_str(&mut priv_section, KEY_TYPE_SSH_ED25519);
                write_ssh_bytes(&mut priv_section, key.verifying_key().as_bytes());
                write_ssh_bytes(&mut priv_section, &ed_sk_combined);
                write_ssh_str(&mut priv_section, comment);
                ed_sk_combined.zeroize();
            }
            Self::HybridMlDsa44Ed25519 { key, comment } => {
                let mut ed_sk_combined = [0u8; 64];
                ed_sk_combined[..32].copy_from_slice(&key.ed25519_sk.to_bytes());
                ed_sk_combined[32..64].copy_from_slice(key.ed25519_sk.verifying_key().as_bytes());
                let mut mldsa_sk_bytes = key.mldsa_sk.clone().into_bytes();

                write_ssh_str(&mut priv_section, KEY_TYPE_MLDSA44_ED25519);
                write_ssh_bytes(&mut priv_section, &key.mldsa_pk.clone().into_bytes());
                write_ssh_bytes(&mut priv_section, key.ed25519_sk.verifying_key().as_bytes());
                write_ssh_bytes(&mut priv_section, &mldsa_sk_bytes);
                write_ssh_bytes(&mut priv_section, &ed_sk_combined);
                write_ssh_str(&mut priv_section, comment);

                ed_sk_combined.zeroize();
                mldsa_sk_bytes.zeroize();
            }
        }

        // OpenSSH deterministic padding to 8-byte block boundary (1, 2, 3, ...).
        let block_size = 8usize;
        let rem = priv_section.len() % block_size;
        if rem != 0 {
            let pad_len = block_size - rem;
            for i in 1..=pad_len {
                priv_section.push(i as u8);
            }
        }

        let mut blob = Vec::new();
        blob.extend_from_slice(OPENSSH_KEY_V1_MAGIC);
        write_ssh_str(&mut blob, "none");
        write_ssh_str(&mut blob, "none");
        write_ssh_bytes(&mut blob, &[]);
        blob.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_bytes(&mut blob, &pub_blob);
        write_ssh_bytes(&mut blob, &priv_section);

        priv_section.zeroize();

        let b64 = STANDARD.encode(&blob);
        blob.zeroize();

        let mut pem = String::new();
        pem.push_str(PEM_HEADER);
        pem.push('\n');
        for chunk in b64.as_bytes().chunks(70) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str(PEM_FOOTER);
        pem.push('\n');
        Ok(pem)
    }

    /// Parses an unencrypted `openssh-key-v1` PEM private key.
    pub fn from_openssh_pem(pem: &str) -> Result<Self, CryptoError> {
        let mut b64 = String::new();
        let mut in_body = false;
        let mut saw_footer = false;
        for line in pem.lines() {
            let trimmed = line.trim();
            if trimmed == PEM_HEADER {
                in_body = true;
                continue;
            }
            if trimmed == PEM_FOOTER {
                saw_footer = true;
                break;
            }
            if in_body {
                b64.push_str(trimmed);
            }
        }
        if !in_body || !saw_footer {
            return Err(CryptoError::Ssh(
                "invalid OPENSSH PRIVATE KEY PEM framing".to_owned(),
            ));
        }

        let mut raw = STANDARD
            .decode(&b64)
            .map_err(|_| CryptoError::InvalidBase64)?;
        let parsed = Self::parse_openssh_blob(&raw);
        raw.zeroize();
        parsed
    }

    fn parse_openssh_blob(raw: &[u8]) -> Result<Self, CryptoError> {
        let Some(rest) = raw.strip_prefix(OPENSSH_KEY_V1_MAGIC) else {
            return Err(CryptoError::Ssh(
                "missing openssh-key-v1 magic header".to_owned(),
            ));
        };
        let mut reader = WireReader::new(rest);
        let ciphername = reader.read_str()?;
        let kdfname = reader.read_str()?;
        let _kdfoptions = reader.read_bytes()?;
        if ciphername != "none" || kdfname != "none" {
            return Err(CryptoError::Ssh(format!(
                "encrypted OpenSSH private keys are not supported (cipher={ciphername}, kdf={kdfname})"
            )));
        }
        let num_keys = reader.read_u32()?;
        if num_keys != 1 {
            return Err(CryptoError::Ssh(format!(
                "expected 1 key in openssh-key-v1 container, got {num_keys}"
            )));
        }
        let _pub_blob = reader.read_bytes()?;
        let priv_blob = reader.read_bytes()?;
        reader.expect_eof()?;

        let mut p = WireReader::new(priv_blob);
        let check1 = p.read_u32()?;
        let check2 = p.read_u32()?;
        if check1 != check2 {
            return Err(CryptoError::Ssh(
                "openssh-key-v1 checkint mismatch".to_owned(),
            ));
        }

        let key_type = p.read_str()?;
        let result = match key_type {
            KEY_TYPE_SSH_RSA => {
                let n = p.read_mpint()?;
                let e = p.read_mpint()?;
                let d = p.read_mpint()?;
                let _iqmp = p.read_mpint()?;
                let prime_p = p.read_mpint()?;
                let prime_q = p.read_mpint()?;
                let comment = p.read_str()?.to_owned();
                let mut key = RsaPrivateKey::from_components(n, e, d, vec![prime_p, prime_q])
                    .map_err(|err| CryptoError::Rsa(err.to_string()))?;
                key.precompute()
                    .map_err(|err| CryptoError::Rsa(err.to_string()))?;
                Self::Rsa {
                    key: Box::new(key),
                    comment,
                }
            }
            KEY_TYPE_SSH_ED25519 => {
                let ed_pk_bytes = p.read_bytes()?;
                let ed_sk_bytes = p.read_bytes()?;
                let comment = p.read_str()?.to_owned();
                if ed_sk_bytes.len() != 64 || ed_pk_bytes.len() != 32 {
                    return Err(CryptoError::Ssh(
                        "invalid Ed25519 key material length".to_owned(),
                    ));
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&ed_sk_bytes[..32]);
                let ed25519_sk = Ed25519SigningKey::from_bytes(&seed);
                seed.zeroize();
                if ed25519_sk.verifying_key().as_bytes() != ed_pk_bytes
                    || ed25519_sk.verifying_key().as_bytes() != &ed_sk_bytes[32..64]
                {
                    return Err(CryptoError::Ssh(
                        "Ed25519 public/private key mismatch".to_owned(),
                    ));
                }
                Self::Ed25519 {
                    key: Box::new(ed25519_sk),
                    comment,
                }
            }
            KEY_TYPE_MLDSA44_ED25519 => {
                let mldsa_pk_bytes = p.read_bytes()?;
                let ed_pk_bytes = p.read_bytes()?;
                let mldsa_sk_bytes = p.read_bytes()?;
                let ed_sk_bytes = p.read_bytes()?;
                let comment = p.read_str()?.to_owned();

                let mldsa_pk_arr: [u8; ml_dsa_44::PK_LEN] = mldsa_pk_bytes
                    .try_into()
                    .map_err(|_| CryptoError::Ssh("invalid ML-DSA-44 pk length".to_owned()))?;
                let mldsa_sk_arr: [u8; ml_dsa_44::SK_LEN] = mldsa_sk_bytes
                    .try_into()
                    .map_err(|_| CryptoError::Ssh("invalid ML-DSA-44 sk length".to_owned()))?;
                let mldsa_pk = ml_dsa_44::PublicKey::try_from_bytes(mldsa_pk_arr)
                    .map_err(|e| CryptoError::Ssh(format!("invalid ML-DSA-44 pk: {e}")))?;
                let mldsa_sk = ml_dsa_44::PrivateKey::try_from_bytes(mldsa_sk_arr)
                    .map_err(|e| CryptoError::Ssh(format!("invalid ML-DSA-44 sk: {e}")))?;

                if ed_sk_bytes.len() != 64 || ed_pk_bytes.len() != 32 {
                    return Err(CryptoError::Ssh(
                        "invalid Ed25519 key material length".to_owned(),
                    ));
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&ed_sk_bytes[..32]);
                let ed25519_sk = Ed25519SigningKey::from_bytes(&seed);
                seed.zeroize();
                if ed25519_sk.verifying_key().as_bytes() != ed_pk_bytes
                    || ed25519_sk.verifying_key().as_bytes() != &ed_sk_bytes[32..64]
                {
                    return Err(CryptoError::Ssh(
                        "Ed25519 public/private key mismatch".to_owned(),
                    ));
                }

                Self::HybridMlDsa44Ed25519 {
                    key: Box::new(HybridMlDsa44Ed25519PrivateKey {
                        mldsa_pk,
                        mldsa_sk,
                        ed25519_sk,
                    }),
                    comment,
                }
            }
            other => {
                return Err(CryptoError::Ssh(format!(
                    "unsupported SSH key type: {other}"
                )));
            }
        };

        // Verify deterministic OpenSSH padding bytes (1, 2, 3, ...).
        let padding = p.remaining();
        for (idx, &byte) in padding.iter().enumerate() {
            let expected = u8::try_from(idx + 1)
                .map_err(|_| CryptoError::Ssh("invalid OpenSSH padding".to_owned()))?;
            if byte != expected {
                return Err(CryptoError::Ssh("invalid OpenSSH key padding".to_owned()));
            }
        }
        Ok(result)
    }
}

fn write_ssh_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn write_ssh_str(out: &mut Vec<u8>, text: &str) {
    write_ssh_bytes(out, text.as_bytes());
}

fn write_ssh_mpint(out: &mut Vec<u8>, value: &BigUint) {
    let bytes = value.to_bytes_be();
    if bytes.is_empty() || bytes == [0] {
        write_ssh_bytes(out, &[]);
        return;
    }
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        let mut padded = Vec::with_capacity(bytes.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(&bytes);
        write_ssh_bytes(out, &padded);
    } else {
        write_ssh_bytes(out, &bytes);
    }
}

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u32(&mut self) -> Result<u32, CryptoError> {
        let slice = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| CryptoError::Ssh("unexpected EOF reading u32".to_owned()))?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], CryptoError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| CryptoError::Ssh("length overflow".to_owned()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CryptoError::Ssh("length overflow".to_owned()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| CryptoError::Ssh("unexpected EOF reading SSH blob".to_owned()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_str(&mut self) -> Result<&'a str, CryptoError> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map_err(|_| CryptoError::Ssh("SSH string is not valid UTF-8".to_owned()))
    }

    fn read_mpint(&mut self) -> Result<BigUint, CryptoError> {
        let bytes = self.read_bytes()?;
        if bytes.first().is_some_and(|b| b & 0x80 != 0) {
            return Err(CryptoError::Ssh(
                "negative mpint is invalid for RSA".to_owned(),
            ));
        }
        Ok(BigUint::from_bytes_be(bytes))
    }

    fn remaining(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    fn expect_eof(&self) -> Result<(), CryptoError> {
        if self.pos != self.data.len() {
            return Err(CryptoError::Ssh(
                "trailing bytes in SSH wire structure".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rsa_openssh_roundtrip_and_sha256_sha512_sign_verify() -> TestResult {
        let key = SshPrivateKey::generate_rsa_2048("latch-rsa-test")?;
        let pem = key.to_openssh_pem()?;
        let parsed = SshPrivateKey::from_openssh_pem(&pem)?;
        assert_eq!(parsed.comment(), "latch-rsa-test");
        assert!(!format!("{parsed:?}").contains("BEGIN OPENSSH"));

        let pubkey = parsed.public_key();
        let message = b"git-commit-or-ssh-auth-challenge";

        for alg in [RsaHashAlg::Sha256, RsaHashAlg::Sha512] {
            let sig = parsed.sign_ssh(message, alg)?;
            pubkey.verify_ssh_signature(message, &sig)?;
            assert!(pubkey.verify_ssh_signature(b"tampered", &sig).is_err());
        }
        Ok(())
    }

    #[test]
    fn hybrid_mldsa44_ed25519_openssh_roundtrip_sign_verify_and_tamper() -> TestResult {
        let key = SshPrivateKey::generate_hybrid_mldsa44_ed25519("latch-pq-test")?;
        let pem = key.to_openssh_pem()?;
        let parsed = SshPrivateKey::from_openssh_pem(&pem)?;
        assert_eq!(parsed.comment(), "latch-pq-test");

        let pubkey = parsed.public_key();
        assert_eq!(pubkey.key_type(), KEY_TYPE_MLDSA44_ED25519);

        let pub_blob = pubkey.to_ssh_wire_blob();
        let reparsed_pk = HybridMlDsa44Ed25519PublicKey::from_ssh_pubkey_blob(&pub_blob)?;

        let message = b"ssh-userauth-session-id-and-payload";
        let sig = parsed.sign_ssh(message, RsaHashAlg::Sha512)?;
        pubkey.verify_ssh_signature(message, &sig)?;
        reparsed_pk.verify_ssh_blob(message, &sig)?;

        // Tampering with the message fails verification
        assert!(pubkey.verify_ssh_signature(b"wrong-message", &sig).is_err());

        // Tampering with the Ed25519 tail byte fails verification (both halves required!)
        let mut tampered_ed = sig.clone();
        if let Some(last) = tampered_ed.last_mut() {
            *last ^= 0x01;
        }
        assert!(pubkey.verify_ssh_signature(message, &tampered_ed).is_err());

        // Tampering with a byte inside the ML-DSA-44 signature fails verification
        let mut tampered_mldsa = sig;
        if let Some(byte) = tampered_mldsa.get_mut(40) {
            *byte ^= 0x80;
        }
        assert!(
            pubkey
                .verify_ssh_signature(message, &tampered_mldsa)
                .is_err()
        );
        Ok(())
    }
}
