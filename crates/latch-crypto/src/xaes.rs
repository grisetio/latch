//! C2SP XAES-256-GCM extended-nonce (192-bit nonce) AEAD over AES-256-GCM.

use crate::CryptoError;
use crate::secret::SecretBytes;
use aes::Aes256;
use aes::cipher::{BlockEncrypt as _, KeyInit as _, generic_array::GenericArray};
use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroize as _;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

fn derive_subkey(key: &[u8; KEY_LEN], n1: &[u8; 12]) -> [u8; KEY_LEN] {
    let cipher = Aes256::new(GenericArray::from_slice(key));

    let mut l = [0u8; 16];
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut l));

    // Constant-time GF(2^128) doubling (MSB determines reduction by 0x87).
    let mut k1 = [0u8; 16];
    let msb = l[0] >> 7;
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let byte = l[i];
        k1[i] = (byte << 1) | carry;
        carry = byte >> 7;
    }
    let mask = 0u8.wrapping_sub(msb);
    k1[15] ^= 0x87 & mask;

    let mut m1 = [0u8; 16];
    m1[0] = 0x00;
    m1[1] = 0x01;
    m1[2] = b'X';
    m1[3] = 0x00;
    m1[4..16].copy_from_slice(n1);

    let mut m2 = [0u8; 16];
    m2[0] = 0x00;
    m2[1] = 0x02;
    m2[2] = b'X';
    m2[3] = 0x00;
    m2[4..16].copy_from_slice(n1);

    for i in 0..16 {
        m1[i] ^= k1[i];
        m2[i] ^= k1[i];
    }

    cipher.encrypt_block(GenericArray::from_mut_slice(&mut m1));
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut m2));

    let mut subkey = [0u8; 32];
    subkey[0..16].copy_from_slice(&m1);
    subkey[16..32].copy_from_slice(&m2);

    l.zeroize();
    k1.zeroize();
    m1.zeroize();
    m2.zeroize();

    subkey
}

/// Encrypts `plaintext` with C2SP XAES-256-GCM using a 256-bit key and 192-bit nonce.
pub fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut n1 = [0u8; 12];
    n1.copy_from_slice(&nonce[..12]);
    let mut subkey = derive_subkey(key, &n1);
    let gcm = Aes256Gcm::new(GenericArray::from_slice(&subkey));
    let gcm_nonce = Nonce::from_slice(&nonce[12..24]);
    let result = gcm
        .encrypt(
            gcm_nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed("XAES-256-GCM encrypt failed".to_owned()));
    subkey.zeroize();
    result
}

/// Decrypts `ciphertext` (ciphertext || 16-byte tag) with C2SP XAES-256-GCM.
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBytes, CryptoError> {
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut n1 = [0u8; 12];
    n1.copy_from_slice(&nonce[..12]);
    let mut subkey = derive_subkey(key, &n1);
    let gcm = Aes256Gcm::new(GenericArray::from_slice(&subkey));
    let gcm_nonce = Nonce::from_slice(&nonce[12..24]);
    let result = gcm
        .decrypt(
            gcm_nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| CryptoError::AuthenticationFailed);
    subkey.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use xaes_256_gcm::Xaes256Gcm;
    use xaes_256_gcm::aead::{Aead as RefAead, KeyInit as RefKeyInit, Payload as RefPayload};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn c2sp_test_vector_1_matches_official_and_reference() -> TestResult {
        // Official C2SP XAES-256-GCM test vector #1
        let key = [0x01u8; 32];
        let nonce = *b"ABCDEFGHIJKLMNOPQRSTUVWX";
        let plaintext = b"XAES-256-GCM";
        let aad = b"";
        let expected_hex = "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271";

        let ref_cipher = Xaes256Gcm::new((&key).into());
        let ref_ct = ref_cipher
            .encrypt(
                (&nonce).into(),
                RefPayload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| "ref encrypt failed")?;

        let our_ct = encrypt(&key, &nonce, aad, plaintext)?;
        assert_eq!(our_ct, ref_ct);
        assert_eq!(hex::encode(&our_ct), expected_hex);

        let pt = decrypt(&key, &nonce, aad, &our_ct)?;
        assert_eq!(pt.as_slice(), plaintext);
        Ok(())
    }

    #[test]
    fn c2sp_test_vector_2_with_aad_matches_reference() -> TestResult {
        // Official C2SP XAES-256-GCM test vector #2
        let key = [0x03u8; 32];
        let nonce = *b"ABCDEFGHIJKLMNOPQRSTUVWX";
        let plaintext = b"XAES-256-GCM";
        let aad = b"c2sp.org/XAES-256-GCM";
        let expected_hex = "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d";

        let ref_cipher = Xaes256Gcm::new((&key).into());
        let ref_ct = ref_cipher
            .encrypt(
                (&nonce).into(),
                RefPayload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| "ref encrypt failed")?;

        let our_ct = encrypt(&key, &nonce, aad, plaintext)?;
        assert_eq!(our_ct, ref_ct);
        assert_eq!(hex::encode(&our_ct), expected_hex);

        let pt = decrypt(&key, &nonce, aad, &our_ct)?;
        assert_eq!(pt.as_slice(), plaintext);

        // Wrong AAD must fail authentication
        assert!(matches!(
            decrypt(&key, &nonce, b"wrong-aad", &our_ct),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Flipped ciphertext byte must fail authentication
        let mut tampered = our_ct;
        if let Some(first) = tampered.first_mut() {
            *first ^= 0x01;
        }
        assert!(matches!(
            decrypt(&key, &nonce, aad, &tampered),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }
}
