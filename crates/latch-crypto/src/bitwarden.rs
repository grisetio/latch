//! Native Bitwarden v1 (Type 2, Types 4/6) and v2 (Type 7 COSE Encrypt0: XAES-256-GCM / XChaCha20-Poly1305) ciphers.

use crate::secret::SecretBytes;
use crate::{CryptoError, random_bytes, xaes};
use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _};
use chacha20poly1305::aead::{Aead as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value as CborValue;
use coset::{
    CborSerializable as _, CoseEncrypt0, CoseEncrypt0Builder, HeaderBuilder, Label,
    ProtectedHeader, TaggedCborSerializable as _, enc_structure_data,
};
use hmac::{Hmac, Mac as _};
use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::Sha256;
use std::fmt;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Official Bitwarden v2 COSE algorithm ID for XChaCha20-Poly1305 (`bitwarden-crypto/src/cose/mod.rs`).
pub const COSE_ALG_XCHACHA20_POLY1305: i64 = -70_000;
/// Official Bitwarden v2 COSE algorithm ID for XAES-256-GCM (`bitwarden-crypto/src/cose/mod.rs`).
pub const COSE_ALG_XAES_256_GCM: i64 = -70_010;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type7CoseAlg {
    XChaCha20Poly1305,
    Xaes256Gcm,
}

impl Type7CoseAlg {
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::XChaCha20Poly1305 => COSE_ALG_XCHACHA20_POLY1305,
            Self::Xaes256Gcm => COSE_ALG_XAES_256_GCM,
        }
    }

    pub const fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            COSE_ALG_XCHACHA20_POLY1305 => Some(Self::XChaCha20Poly1305),
            COSE_ALG_XAES_256_GCM => Some(Self::Xaes256Gcm),
            _ => None,
        }
    }
}

/// Symmetric key used by Bitwarden v1 (64-byte enc+mac) or v2 (32-byte XAES-256-GCM).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum SymmetricKey {
    V1 { enc: [u8; 32], mac: [u8; 32] },
    V2 { key: [u8; 32] },
}

impl SymmetricKey {
    pub fn generate_v1() -> Result<Self, CryptoError> {
        Ok(Self::V1 {
            enc: random_bytes::<32>()?,
            mac: random_bytes::<32>()?,
        })
    }

    pub fn generate_v2() -> Result<Self, CryptoError> {
        Ok(Self::V2 {
            key: random_bytes::<32>()?,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(bytes);
                Ok(Self::V2 { key })
            }
            64 => {
                let mut enc = [0u8; 32];
                let mut mac = [0u8; 32];
                enc.copy_from_slice(&bytes[..32]);
                mac.copy_from_slice(&bytes[32..64]);
                Ok(Self::V1 { enc, mac })
            }
            actual => Err(CryptoError::InvalidKeyLength {
                expected: 64,
                actual,
            }),
        }
    }

    pub fn to_secret_bytes(&self) -> SecretBytes {
        match self {
            Self::V1 { enc, mac } => {
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(enc);
                out.extend_from_slice(mac);
                SecretBytes::new(out)
            }
            Self::V2 { key } => SecretBytes::from_slice(key),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, CryptoError> {
        match self {
            Self::V1 { enc, mac } => encrypt_type2(enc, mac, plaintext),
            Self::V2 { key } => encrypt_type7_cose(key, None, &[], plaintext),
        }
    }

    pub fn decrypt(&self, enc_string: &str) -> Result<SecretBytes, CryptoError> {
        let parsed = EncString::parse(enc_string)?;
        match (self, &parsed) {
            (Self::V1 { enc, mac }, EncString::AesCbc256HmacSha256 { iv, ct, mac: tag }) => {
                decrypt_type2_parts(enc, mac, iv, ct, tag)
            }
            (Self::V2 { key }, EncString::CoseEncrypt0 { cose_bytes }) => {
                decrypt_type7_cose_bytes(key, &[], cose_bytes)
            }
            (Self::V1 { enc, .. }, EncString::CoseEncrypt0 { cose_bytes }) => {
                decrypt_type7_cose_bytes(enc, &[], cose_bytes)
            }
            _ => Err(CryptoError::DecryptionFailed(
                "symmetric key version does not match EncString cipher type".to_owned(),
            )),
        }
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1 { .. } => f.write_str("SymmetricKey::V1([REDACTED])"),
            Self::V2 { .. } => f.write_str("SymmetricKey::V2([REDACTED])"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaCipherType {
    /// Type 4: RSA-2048 OAEP-SHA1
    OaepSha1 = 4,
    /// Type 6: RSA-2048 OAEP-SHA256
    OaepSha256 = 6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncString {
    /// Type 2: AES-256-CBC + Encrypt-then-MAC HMAC-SHA256
    AesCbc256HmacSha256 {
        iv: [u8; 16],
        ct: Vec<u8>,
        mac: [u8; 32],
    },
    /// Type 4: RSA-2048 OAEP-SHA1
    Rsa2048OaepSha1 { ct: Vec<u8> },
    /// Type 6: RSA-2048 OAEP-SHA256
    Rsa2048OaepSha256 { ct: Vec<u8> },
    /// Type 7: COSE_Encrypt0 (Bitwarden v2 / XAES-256-GCM)
    CoseEncrypt0 { cose_bytes: Vec<u8> },
}

impl EncString {
    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        let Some((type_str, body)) = raw.split_once('.') else {
            return Err(CryptoError::MalformedEncString(
                "missing cipher type prefix".to_owned(),
            ));
        };
        let cipher_type: u8 = type_str
            .parse()
            .map_err(|_| CryptoError::MalformedEncString("non-numeric cipher type".to_owned()))?;

        match cipher_type {
            // Type 0 (AesCbc256_B64) has no MAC; Type 1 (AesCbc128_HmacSha256_B64) is obsolete/legacy.
            0 => Err(CryptoError::UnauthenticatedCipherType(0)),
            2 => {
                let mut parts = body.split('|');
                let (Some(iv_b64), Some(ct_b64), Some(mac_b64), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err(CryptoError::MalformedEncString(
                        "Type 2 must have 3 pipe-separated parts".to_owned(),
                    ));
                };
                let iv_vec = STANDARD
                    .decode(iv_b64)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                let ct = STANDARD
                    .decode(ct_b64)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                let mac_vec = STANDARD
                    .decode(mac_b64)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                let iv: [u8; 16] =
                    iv_vec
                        .try_into()
                        .map_err(|v: Vec<u8>| CryptoError::InvalidNonceLength {
                            expected: 16,
                            actual: v.len(),
                        })?;
                let mac: [u8; 32] = mac_vec.try_into().map_err(|_| {
                    CryptoError::MalformedEncString("Type 2 MAC must be 32 bytes".to_owned())
                })?;
                Ok(Self::AesCbc256HmacSha256 { iv, ct, mac })
            }
            4 => {
                let ct = STANDARD
                    .decode(body)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                Ok(Self::Rsa2048OaepSha1 { ct })
            }
            6 => {
                let ct = STANDARD
                    .decode(body)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                Ok(Self::Rsa2048OaepSha256 { ct })
            }
            7 => {
                let cose_bytes = STANDARD
                    .decode(body)
                    .map_err(|_| CryptoError::InvalidBase64)?;
                Ok(Self::CoseEncrypt0 { cose_bytes })
            }
            other => Err(CryptoError::UnsupportedCipherType(other)),
        }
    }
}

/// Encrypts `plaintext` as a Bitwarden Type 2 EncString (`2.<iv>|<ct>|<mac>`).
pub fn encrypt_type2(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    let iv = random_bytes::<16>()?;
    let ct =
        Aes256CbcEnc::new(enc_key.into(), (&iv).into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut hmac = HmacSha256::new_from_slice(mac_key)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
    hmac.update(&iv);
    hmac.update(&ct);
    let mac = hmac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        STANDARD.encode(iv),
        STANDARD.encode(ct),
        STANDARD.encode(mac)
    ))
}

fn decrypt_type2_parts(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8; 16],
    ct: &[u8],
    expected_mac: &[u8; 32],
) -> Result<SecretBytes, CryptoError> {
    // Encrypt-then-MAC: ALWAYS verify HMAC in constant time BEFORE decrypting.
    let mut hmac = HmacSha256::new_from_slice(mac_key)
        .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
    hmac.update(iv);
    hmac.update(ct);
    let computed = hmac.finalize().into_bytes();
    let mac_valid: bool = computed.as_slice().ct_eq(expected_mac).into();
    if !mac_valid {
        return Err(CryptoError::AuthenticationFailed);
    }

    let plaintext = Aes256CbcDec::new(enc_key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| CryptoError::DecryptionFailed("AES-CBC padding error".to_owned()))?;
    Ok(SecretBytes::new(plaintext))
}

/// Decrypts a Bitwarden Type 2 EncString (`2.<iv>|<ct>|<mac>`).
pub fn decrypt_type2(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    enc_string: &str,
) -> Result<SecretBytes, CryptoError> {
    match EncString::parse(enc_string)? {
        EncString::AesCbc256HmacSha256 { iv, ct, mac } => {
            decrypt_type2_parts(enc_key, mac_key, &iv, &ct, &mac)
        }
        EncString::Rsa2048OaepSha1 { .. }
        | EncString::Rsa2048OaepSha256 { .. }
        | EncString::CoseEncrypt0 { .. } => Err(CryptoError::DecryptionFailed(
            "expected Bitwarden Type 2 EncString".to_owned(),
        )),
    }
}

/// Wraps a symmetric key with RSA-2048 OAEP-SHA1 (Type 4) or OAEP-SHA256 (Type 6).
pub fn wrap_rsa_key(
    public_key: &RsaPublicKey,
    cipher_type: RsaCipherType,
    symmetric_key: &[u8],
) -> Result<String, CryptoError> {
    let mut rng = OsRng;
    let (prefix, ct) = match cipher_type {
        RsaCipherType::OaepSha1 => (
            4u8,
            public_key
                .encrypt(&mut rng, Oaep::new::<Sha1>(), symmetric_key)
                .map_err(|e| CryptoError::Rsa(e.to_string()))?,
        ),
        RsaCipherType::OaepSha256 => (
            6u8,
            public_key
                .encrypt(&mut rng, Oaep::new::<Sha256>(), symmetric_key)
                .map_err(|e| CryptoError::Rsa(e.to_string()))?,
        ),
    };
    Ok(format!("{prefix}.{}", STANDARD.encode(ct)))
}

/// Unwraps a Bitwarden Type 4 (RSA OAEP-SHA1) or Type 6 (RSA OAEP-SHA256) EncString.
pub fn unwrap_rsa_key(
    private_key: &RsaPrivateKey,
    enc_string: &str,
) -> Result<SecretBytes, CryptoError> {
    match EncString::parse(enc_string)? {
        EncString::Rsa2048OaepSha1 { ct } => private_key
            .decrypt(Oaep::new::<Sha1>(), &ct)
            .map(SecretBytes::new)
            .map_err(|e| CryptoError::Rsa(e.to_string())),
        EncString::Rsa2048OaepSha256 { ct } => private_key
            .decrypt(Oaep::new::<Sha256>(), &ct)
            .map(SecretBytes::new)
            .map_err(|e| CryptoError::Rsa(e.to_string())),
        EncString::AesCbc256HmacSha256 { .. } | EncString::CoseEncrypt0 { .. } => {
            Err(CryptoError::DecryptionFailed(
                "expected Bitwarden Type 4 or Type 6 RSA EncString".to_owned(),
            ))
        }
    }
}

/// Encrypts `plaintext` as a Bitwarden v2 Type 7 COSE_Encrypt0 EncString using XAES-256-GCM (`-70010`).
pub fn encrypt_type7_cose(
    key: &[u8; 32],
    key_id: Option<&[u8]>,
    external_aad: &[u8],
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    encrypt_type7_cose_with_alg(
        key,
        Type7CoseAlg::Xaes256Gcm,
        key_id,
        external_aad,
        plaintext,
    )
}

/// Encrypts `plaintext` as a Bitwarden v2 Type 7 COSE_Encrypt0 EncString using the specified algorithm
/// (`Xaes256Gcm` = `-70010` or `XChaCha20Poly1305` = `-70000`).
pub fn encrypt_type7_cose_with_alg(
    key: &[u8; 32],
    alg: Type7CoseAlg,
    key_id: Option<&[u8]>,
    external_aad: &[u8],
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    let nonce = random_bytes::<24>()?;

    let protected_header = coset::Header {
        alg: Some(coset::RegisteredLabelWithPrivate::PrivateUse(alg.cose_id())),
        key_id: key_id.map(<[u8]>::to_vec).unwrap_or_default(),
        ..Default::default()
    };
    let protected = ProtectedHeader {
        original_data: None,
        header: protected_header,
    };

    let unprotected = HeaderBuilder::new().iv(nonce.to_vec()).build();

    let aad = enc_structure_data(
        coset::EncryptionContext::CoseEncrypt0,
        protected.clone(),
        external_aad,
    );
    let ciphertext = match alg {
        Type7CoseAlg::Xaes256Gcm => xaes::encrypt(key, &nonce, &aad, plaintext)?,
        Type7CoseAlg::XChaCha20Poly1305 => {
            let cipher = <XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(key.into());
            cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?
        }
    };

    let cose = CoseEncrypt0Builder::new()
        .protected(protected.header)
        .unprotected(unprotected)
        .ciphertext(ciphertext)
        .build();

    let cose_bytes = cose
        .to_vec()
        .map_err(|e| CryptoError::Cose(e.to_string()))?;
    Ok(format!("7.{}", STANDARD.encode(cose_bytes)))
}

fn extract_cose_alg(cose: &CoseEncrypt0) -> Option<Type7CoseAlg> {
    if let Some(coset::RegisteredLabelWithPrivate::PrivateUse(v)) = &cose.protected.header.alg
        && let Some(alg) = Type7CoseAlg::from_cose_id(*v)
    {
        return Some(alg);
    }
    for (label, val) in &cose.protected.header.rest {
        if *label == Label::Int(1)
            && let CborValue::Integer(i) = val
            && let Ok(v) = i64::try_from(i128::from(*i))
            && let Some(alg) = Type7CoseAlg::from_cose_id(v)
        {
            return Some(alg);
        }
    }
    None
}

fn decrypt_type7_cose_bytes(
    key: &[u8; 32],
    external_aad: &[u8],
    cose_bytes: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let cose = CoseEncrypt0::from_slice(cose_bytes)
        .or_else(|_| CoseEncrypt0::from_tagged_slice(cose_bytes))
        .map_err(|e| CryptoError::Cose(e.to_string()))?;

    let alg = extract_cose_alg(&cose).ok_or_else(|| {
        CryptoError::Cose(
            "COSE_Encrypt0 protected header missing supported Bitwarden algorithm (-70000 or -70010)"
                .to_owned(),
        )
    })?;

    let iv_bytes = if !cose.unprotected.iv.is_empty() {
        cose.unprotected.iv.as_slice()
    } else {
        cose.protected.header.iv.as_slice()
    };
    let nonce: [u8; 24] = iv_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidNonceLength {
            expected: 24,
            actual: iv_bytes.len(),
        })?;

    let ciphertext = cose
        .ciphertext
        .as_deref()
        .ok_or_else(|| CryptoError::Cose("COSE_Encrypt0 missing ciphertext".to_owned()))?;

    let aad = enc_structure_data(
        coset::EncryptionContext::CoseEncrypt0,
        cose.protected.clone(),
        external_aad,
    );
    match alg {
        Type7CoseAlg::Xaes256Gcm => xaes::decrypt(key, &nonce, &aad, ciphertext),
        Type7CoseAlg::XChaCha20Poly1305 => {
            let cipher = <XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(key.into());
            let pt = cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            Ok(SecretBytes::new(pt))
        }
    }
}

/// Decrypts a Bitwarden v2 Type 7 COSE_Encrypt0 EncString using XAES-256-GCM.
pub fn decrypt_type7_cose(
    key: &[u8; 32],
    external_aad: &[u8],
    enc_string: &str,
) -> Result<SecretBytes, CryptoError> {
    match EncString::parse(enc_string)? {
        EncString::CoseEncrypt0 { cose_bytes } => {
            decrypt_type7_cose_bytes(key, external_aad, &cose_bytes)
        }
        EncString::AesCbc256HmacSha256 { .. }
        | EncString::Rsa2048OaepSha1 { .. }
        | EncString::Rsa2048OaepSha256 { .. } => Err(CryptoError::DecryptionFailed(
            "expected Bitwarden Type 7 COSE EncString".to_owned(),
        )),
    }
}

/// Encrypts a Bitwarden v2 item `data` JSON envelope with a fresh per-item XAES-256-GCM key,
/// returning `(wrapped_item_key_enc_string, data_envelope_enc_string)`.
pub fn encrypt_v2_data_envelope(
    parent_key: &SymmetricKey,
    item_id_aad: &[u8],
    json_payload: &[u8],
) -> Result<(String, String), CryptoError> {
    let item_key = SymmetricKey::generate_v2()?;
    let item_key_bytes = item_key.to_secret_bytes();
    let wrapped_key = parent_key.encrypt(item_key_bytes.as_slice())?;
    let SymmetricKey::V2 { key } = &item_key else {
        return Err(CryptoError::EncryptionFailed(
            "expected v2 item key".to_owned(),
        ));
    };
    let data_envelope = encrypt_type7_cose(key, None, item_id_aad, json_payload)?;
    Ok((wrapped_key, data_envelope))
}

/// Decrypts a Bitwarden v2 item `data` JSON envelope by unwrapping its per-item key first.
pub fn decrypt_v2_data_envelope(
    parent_key: &SymmetricKey,
    wrapped_item_key: &str,
    item_id_aad: &[u8],
    data_envelope: &str,
) -> Result<SecretBytes, CryptoError> {
    let raw_item_key = parent_key.decrypt(wrapped_item_key)?;
    let item_key = SymmetricKey::from_bytes(raw_item_key.as_slice())?;
    match &item_key {
        SymmetricKey::V2 { key } => decrypt_type7_cose(key, item_id_aad, data_envelope),
        SymmetricKey::V1 { enc, .. } => decrypt_type7_cose(enc, item_id_aad, data_envelope),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rejects_unauthenticated_type0() {
        let res = EncString::parse("0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==");
        assert!(matches!(
            res,
            Err(CryptoError::UnauthenticatedCipherType(0))
        ));
    }

    #[test]
    fn type2_roundtrip_and_tamper_rejection() -> TestResult {
        let enc_key = random_bytes::<32>()?;
        let mac_key = random_bytes::<32>()?;
        let pt = b"cloudflare-api-token-secret";
        let enc = encrypt_type2(&enc_key, &mac_key, pt)?;
        assert!(enc.starts_with("2."));

        let dec = decrypt_type2(&enc_key, &mac_key, &enc)?;
        assert_eq!(dec.as_slice(), pt);

        // Tamper with ciphertext
        let parsed = EncString::parse(&enc)?;
        if let EncString::AesCbc256HmacSha256 { iv, mut ct, mac } = parsed {
            if let Some(first) = ct.first_mut() {
                *first ^= 0xff;
            }
            let forged = format!(
                "2.{}|{}|{}",
                STANDARD.encode(iv),
                STANDARD.encode(ct),
                STANDARD.encode(mac)
            );
            assert!(matches!(
                decrypt_type2(&enc_key, &mac_key, &forged),
                Err(CryptoError::AuthenticationFailed)
            ));
        }

        // Wrong MAC key
        let wrong_mac_key = random_bytes::<32>()?;
        assert!(matches!(
            decrypt_type2(&enc_key, &wrong_mac_key, &enc),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn rsa_type4_and_type6_wrap_unwrap() -> TestResult {
        let mut rng = OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;
        let pub_key = RsaPublicKey::from(&priv_key);
        let org_key = random_bytes::<64>()?;

        let wrapped4 = wrap_rsa_key(&pub_key, RsaCipherType::OaepSha1, &org_key)?;
        assert!(wrapped4.starts_with("4."));
        assert_eq!(unwrap_rsa_key(&priv_key, &wrapped4)?.as_slice(), &org_key);

        let wrapped6 = wrap_rsa_key(&pub_key, RsaCipherType::OaepSha256, &org_key)?;
        assert!(wrapped6.starts_with("6."));
        assert_eq!(unwrap_rsa_key(&priv_key, &wrapped6)?.as_slice(), &org_key);
        Ok(())
    }

    #[test]
    fn type7_cose_and_v2_envelope_roundtrip_and_tamper() -> TestResult {
        let vault_key = SymmetricKey::generate_v2()?;
        let aad = b"cipher-uuid-123";
        let payload = br#"{"name":"Prod DB","login":{"username":"admin","password":"pw"}}"#;

        let (wrapped_item_key, data_env) = encrypt_v2_data_envelope(&vault_key, aad, payload)?;
        assert!(wrapped_item_key.starts_with("7."));
        assert!(data_env.starts_with("7."));

        let dec = decrypt_v2_data_envelope(&vault_key, &wrapped_item_key, aad, &data_env)?;
        assert_eq!(dec.as_slice(), payload);

        // Wrong AAD must fail
        assert!(matches!(
            decrypt_v2_data_envelope(&vault_key, &wrapped_item_key, b"other-uuid", &data_env),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Wrong parent key must fail
        let other_vault_key = SymmetricKey::generate_v2()?;
        assert!(matches!(
            decrypt_v2_data_envelope(&other_vault_key, &wrapped_item_key, aad, &data_env),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn type7_cose_official_xaes_and_xchacha20_alg_ids() -> TestResult {
        assert_eq!(COSE_ALG_XCHACHA20_POLY1305, -70_000);
        assert_eq!(COSE_ALG_XAES_256_GCM, -70_010);

        let key = random_bytes::<32>()?;
        let aad = b"bitwarden-item-aad";
        let pt = b"official-bitwarden-v2-secret";

        // 1. XAES-256-GCM (-70010)
        let enc_xaes = encrypt_type7_cose_with_alg(&key, Type7CoseAlg::Xaes256Gcm, None, aad, pt)?;
        assert!(enc_xaes.starts_with("7."));
        let EncString::CoseEncrypt0 { cose_bytes } = EncString::parse(&enc_xaes)? else {
            return Err("expected Type 7".into());
        };
        let parsed = CoseEncrypt0::from_slice(&cose_bytes)?;
        assert_eq!(
            parsed.protected.header.alg,
            Some(coset::RegisteredLabelWithPrivate::PrivateUse(-70_010))
        );
        assert_eq!(decrypt_type7_cose(&key, aad, &enc_xaes)?.as_slice(), pt);
        assert!(matches!(
            decrypt_type7_cose(&key, b"wrong-aad", &enc_xaes),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 2. XChaCha20-Poly1305 (-70000)
        let enc_xchacha =
            encrypt_type7_cose_with_alg(&key, Type7CoseAlg::XChaCha20Poly1305, None, aad, pt)?;
        assert!(enc_xchacha.starts_with("7."));
        let EncString::CoseEncrypt0 {
            cose_bytes: xc_bytes,
        } = EncString::parse(&enc_xchacha)?
        else {
            return Err("expected Type 7".into());
        };
        let parsed_xc = CoseEncrypt0::from_slice(&xc_bytes)?;
        assert_eq!(
            parsed_xc.protected.header.alg,
            Some(coset::RegisteredLabelWithPrivate::PrivateUse(-70_000))
        );
        assert_eq!(decrypt_type7_cose(&key, aad, &enc_xchacha)?.as_slice(), pt);
        assert!(matches!(
            decrypt_type7_cose(&key, b"wrong-aad", &enc_xchacha),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Wrong key for XChaCha20-Poly1305 fails authentication
        let wrong_key = random_bytes::<32>()?;
        assert!(matches!(
            decrypt_type7_cose(&wrong_key, aad, &enc_xchacha),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }
}
