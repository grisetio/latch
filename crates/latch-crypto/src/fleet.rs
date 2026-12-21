use crate::secret::SecretBytes;
use crate::store::NeutralItemMetadata;
use crate::{CryptoError, random_bytes, xaes};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use p256::elliptic_curve::group::Group as _;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::{ProjectivePoint, PublicKey, SecretKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const FLEET_SLICE_MAGIC: &[u8; 8] = b"LATCHFS1";
pub const FLEET_SLICE_VERSION: u8 = 1;
pub const FLEET_MANIFEST_VERSION: u32 = 1;
pub const MAX_FLEET_SLICE_BYTES: usize = 16 * 1024 * 1024;
const FLEET_HKDF_INFO_PREFIX: &[u8] = b"latch-fleet-slice-v1\0";
const COMPRESSED_P256_SEC1_LEN: usize = 33;

mod zeroizing_string_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

pub struct FleetReceiveKeypair {
    secret_key: SecretKey,
    pubkey_bytes: [u8; COMPRESSED_P256_SEC1_LEN],
    fingerprint: String,
}

impl FleetReceiveKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let secret_key = SecretKey::random(&mut OsRng);
        let encoded = secret_key.public_key().to_encoded_point(true);
        let pubkey_bytes: [u8; COMPRESSED_P256_SEC1_LEN] = encoded
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::EncryptionFailed("invalid P-256 public key length".into()))?;
        let fingerprint = hex::encode(Sha256::digest(pubkey_bytes));
        Ok(Self {
            secret_key,
            pubkey_bytes,
            fingerprint,
        })
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pubkey_bytes
    }

    pub fn recipient_pubkey_b64(&self) -> String {
        STANDARD.encode(self.pubkey_bytes)
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl fmt::Debug for FleetReceiveKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetReceiveKeypair")
            .field("fingerprint", &self.fingerprint)
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

pub fn parse_fleet_recipient_pubkey(
    pubkey_bytes: &[u8],
) -> Result<(PublicKey, [u8; COMPRESSED_P256_SEC1_LEN], String), CryptoError> {
    let public_key = PublicKey::from_sec1_bytes(pubkey_bytes)
        .map_err(|_| CryptoError::EncryptionFailed("invalid P-256 recipient public key".into()))?;
    let encoded = public_key.to_encoded_point(true);
    let canonical: [u8; COMPRESSED_P256_SEC1_LEN] = encoded
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::EncryptionFailed("invalid P-256 public key length".into()))?;
    let fingerprint = hex::encode(Sha256::digest(canonical));
    Ok((public_key, canonical, fingerprint))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSliceBinding {
    pub cap_id: String,
    pub vault_id: String,
    pub item_id: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSliceItem {
    pub meta: NeutralItemMetadata,
    #[serde(with = "zeroizing_string_serde")]
    pub plaintext_b64: Zeroizing<String>,
}

impl Zeroize for FleetSliceItem {
    fn zeroize(&mut self) {
        self.plaintext_b64.zeroize();
    }
}

impl Drop for FleetSliceItem {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for FleetSliceItem {}

impl fmt::Debug for FleetSliceItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetSliceItem")
            .field("meta", &self.meta)
            .field("plaintext_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSliceManifest {
    pub version: u32,
    pub source_host: String,
    pub target_host: String,
    pub receive_id: String,
    pub prune: bool,
    pub capabilities: Vec<String>,
    pub bindings: Vec<FleetSliceBinding>,
    pub items: Vec<FleetSliceItem>,
}

impl Zeroize for FleetSliceManifest {
    fn zeroize(&mut self) {
        for item in &mut self.items {
            item.zeroize();
        }
        self.items.clear();
    }
}

impl Drop for FleetSliceManifest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for FleetSliceManifest {}

impl fmt::Debug for FleetSliceManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetSliceManifest")
            .field("version", &self.version)
            .field("source_host", &self.source_host)
            .field("target_host", &self.target_host)
            .field("receive_id", &self.receive_id)
            .field("prune", &self.prune)
            .field("capabilities", &self.capabilities)
            .field("bindings", &self.bindings)
            .field("item_count", &self.items.len())
            .finish()
    }
}

fn validate_binding_token(label: &str, value: &str) -> Result<(), CryptoError> {
    if value.is_empty() || value.contains('\0') {
        return Err(CryptoError::EncryptionFailed(format!(
            "invalid fleet slice {label}"
        )));
    }
    Ok(())
}

fn p256_ecdh(
    secret_key: &SecretKey,
    peer_public_key: &PublicKey,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let scalar = secret_key.to_nonzero_scalar();
    let shared_point: ProjectivePoint = peer_public_key.to_projective() * scalar.as_ref();
    if bool::from(shared_point.is_identity()) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut encoded = Zeroizing::new(
        shared_point
            .to_affine()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    );
    let Some(x_bytes) = encoded.get(1..33) else {
        return Err(CryptoError::AuthenticationFailed);
    };
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(x_bytes);
    encoded.zeroize();
    Ok(out)
}

fn derive_fleet_key(
    shared_secret: &[u8],
    sender_pub: &[u8; COMPRESSED_P256_SEC1_LEN],
    recipient_pub: &[u8; COMPRESSED_P256_SEC1_LEN],
    receive_id: &str,
    target_host: &str,
) -> Result<Zeroizing<[u8; xaes::KEY_LEN]>, CryptoError> {
    let mut salt = [0u8; COMPRESSED_P256_SEC1_LEN * 2];
    salt[..COMPRESSED_P256_SEC1_LEN].copy_from_slice(sender_pub);
    salt[COMPRESSED_P256_SEC1_LEN..].copy_from_slice(recipient_pub);

    let mut info =
        Vec::with_capacity(FLEET_HKDF_INFO_PREFIX.len() + receive_id.len() + 1 + target_host.len());
    info.extend_from_slice(FLEET_HKDF_INFO_PREFIX);
    info.extend_from_slice(receive_id.as_bytes());
    info.push(0);
    info.extend_from_slice(target_host.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut key = Zeroizing::new([0u8; xaes::KEY_LEN]);
    hk.expand(&info, &mut *key)
        .map_err(|_| CryptoError::Kdf("HKDF expansion failed for fleet slice".into()))?;
    Ok(key)
}

pub fn seal_fleet_slice(
    recipient_pubkey_bytes: &[u8],
    receive_id: &str,
    target_host: &str,
    manifest: &FleetSliceManifest,
) -> Result<Vec<u8>, CryptoError> {
    validate_binding_token("receive_id", receive_id)?;
    validate_binding_token("target_host", target_host)?;
    if manifest.version != FLEET_MANIFEST_VERSION {
        return Err(CryptoError::EncryptionFailed(format!(
            "unsupported fleet manifest version {}",
            manifest.version
        )));
    }
    if manifest.receive_id != receive_id || manifest.target_host != target_host {
        return Err(CryptoError::EncryptionFailed(
            "fleet manifest binding does not match envelope context".into(),
        ));
    }

    let (recipient_pk, recipient_pub, _) = parse_fleet_recipient_pubkey(recipient_pubkey_bytes)?;
    let sender_sk = SecretKey::random(&mut OsRng);
    let sender_encoded = sender_sk.public_key().to_encoded_point(true);
    let sender_pub: [u8; COMPRESSED_P256_SEC1_LEN] = sender_encoded
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::EncryptionFailed("invalid sender P-256 public key".into()))?;

    let shared = p256_ecdh(&sender_sk, &recipient_pk)?;
    let key = derive_fleet_key(
        &*shared,
        &sender_pub,
        &recipient_pub,
        receive_id,
        target_host,
    )?;
    drop(shared);
    drop(sender_sk);

    let plaintext = Zeroizing::new(
        serde_json::to_vec(manifest)
            .map_err(|e| CryptoError::EncryptionFailed(format!("manifest encode failed: {e}")))?,
    );

    let nonce = random_bytes::<{ xaes::NONCE_LEN }>()?;
    let mut header = Vec::with_capacity(
        FLEET_SLICE_MAGIC.len() + 2 + COMPRESSED_P256_SEC1_LEN + xaes::NONCE_LEN,
    );
    header.extend_from_slice(FLEET_SLICE_MAGIC);
    header.push(FLEET_SLICE_VERSION);
    header.push(
        u8::try_from(sender_pub.len()).map_err(|_| {
            CryptoError::EncryptionFailed("sender public key length overflow".into())
        })?,
    );
    header.extend_from_slice(&sender_pub);
    header.extend_from_slice(&nonce);

    let ciphertext = xaes::encrypt(&key, &nonce, &header, &plaintext)?;
    drop(plaintext);
    drop(key);

    let mut out = header;
    out.extend_from_slice(&ciphertext);
    if out.len() > MAX_FLEET_SLICE_BYTES {
        return Err(CryptoError::EncryptionFailed(
            "sealed fleet slice exceeds maximum envelope size".into(),
        ));
    }
    Ok(out)
}

pub fn open_fleet_slice(
    receive_keypair: &FleetReceiveKeypair,
    receive_id: &str,
    expected_target_host: &str,
    envelope_bytes: &[u8],
) -> Result<FleetSliceManifest, CryptoError> {
    if envelope_bytes.len() > MAX_FLEET_SLICE_BYTES {
        return Err(CryptoError::DecryptionFailed(
            "fleet slice envelope exceeds maximum size".into(),
        ));
    }
    validate_binding_token("receive_id", receive_id)?;
    validate_binding_token("target_host", expected_target_host)?;

    let Some(rest) = envelope_bytes.strip_prefix(FLEET_SLICE_MAGIC) else {
        return Err(CryptoError::DecryptionFailed(
            "invalid fleet slice magic header".into(),
        ));
    };
    let Some(&version) = rest.first() else {
        return Err(CryptoError::DecryptionFailed(
            "truncated fleet slice header".into(),
        ));
    };
    if version != FLEET_SLICE_VERSION {
        return Err(CryptoError::DecryptionFailed(format!(
            "unsupported fleet slice version {version}"
        )));
    }
    let Some(&sender_pub_len_u8) = rest.get(1) else {
        return Err(CryptoError::DecryptionFailed(
            "truncated fleet slice sender public key length".into(),
        ));
    };
    let sender_pub_len = usize::from(sender_pub_len_u8);
    if sender_pub_len != COMPRESSED_P256_SEC1_LEN {
        return Err(CryptoError::DecryptionFailed(
            "invalid fleet slice sender public key length".into(),
        ));
    }
    let pub_start = FLEET_SLICE_MAGIC.len() + 2;
    let nonce_start = pub_start + sender_pub_len;
    let header_len = nonce_start + xaes::NONCE_LEN;

    let Some(header) = envelope_bytes.get(..header_len) else {
        return Err(CryptoError::DecryptionFailed(
            "truncated fleet slice header".into(),
        ));
    };
    let Some(sender_pub_slice) = envelope_bytes.get(pub_start..nonce_start) else {
        return Err(CryptoError::DecryptionFailed(
            "truncated fleet slice sender public key".into(),
        ));
    };
    let sender_pub: [u8; COMPRESSED_P256_SEC1_LEN] = sender_pub_slice
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed("invalid sender public key slice".into()))?;
    let sender_pk = PublicKey::from_sec1_bytes(&sender_pub).map_err(|_| {
        CryptoError::DecryptionFailed("invalid fleet slice sender public key".into())
    })?;
    if sender_pk.to_encoded_point(true).as_bytes() != sender_pub.as_slice() {
        return Err(CryptoError::DecryptionFailed(
            "non-canonical sender public key".into(),
        ));
    }
    let Some(nonce_slice) = envelope_bytes.get(nonce_start..header_len) else {
        return Err(CryptoError::DecryptionFailed(
            "truncated fleet slice nonce".into(),
        ));
    };
    let nonce: [u8; xaes::NONCE_LEN] =
        nonce_slice
            .try_into()
            .map_err(|_| CryptoError::InvalidNonceLength {
                expected: xaes::NONCE_LEN,
                actual: nonce_slice.len(),
            })?;
    let Some(ciphertext) = envelope_bytes.get(header_len..) else {
        return Err(CryptoError::DecryptionFailed(
            "missing fleet slice ciphertext".into(),
        ));
    };

    let shared = p256_ecdh(&receive_keypair.secret_key, &sender_pk)?;
    let key = derive_fleet_key(
        &*shared,
        &sender_pub,
        &receive_keypair.pubkey_bytes,
        receive_id,
        expected_target_host,
    )?;
    drop(shared);

    let plaintext: SecretBytes = xaes::decrypt(&key, &nonce, header, ciphertext)?;
    drop(key);

    let manifest: FleetSliceManifest = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| CryptoError::DecryptionFailed(format!("invalid fleet slice manifest: {e}")))?;
    drop(plaintext);

    if manifest.version != FLEET_MANIFEST_VERSION {
        return Err(CryptoError::DecryptionFailed(format!(
            "unsupported fleet manifest version {}",
            manifest.version
        )));
    }
    if manifest.receive_id != receive_id {
        return Err(CryptoError::AuthenticationFailed);
    }
    if manifest.target_host != expected_target_host {
        return Err(CryptoError::AuthenticationFailed);
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_manifest(receive_id: &str, target_host: &str) -> FleetSliceManifest {
        FleetSliceManifest {
            version: FLEET_MANIFEST_VERSION,
            source_host: "macbook.lan".to_owned(),
            target_host: target_host.to_owned(),
            receive_id: receive_id.to_owned(),
            prune: true,
            capabilities: vec!["github.read".to_owned()],
            bindings: vec![FleetSliceBinding {
                cap_id: "github.read".to_owned(),
                vault_id: "default".to_owned(),
                item_id: "item-1".to_owned(),
            }],
            items: vec![FleetSliceItem {
                meta: NeutralItemMetadata {
                    item_id: "item-1".to_owned(),
                    vault_id: "default".to_owned(),
                    revision_date: "2026-12-21T00:00:00Z".to_owned(),
                    kind: "login".to_owned(),
                    browser_fillable: false,
                    provider_meta_bytes: br#"{"format":"latch-neutral-v1"}"#.to_vec(),
                },
                plaintext_b64: Zeroizing::new(
                    STANDARD.encode(b"{\"secret\":\"ghp_super_secret\"}"),
                ),
            }],
        }
    }

    #[test]
    fn seal_and_open_roundtrip_and_redacts_debug() -> TestResult {
        let kp = FleetReceiveKeypair::generate()?;
        assert_eq!(kp.public_key_bytes().len(), COMPRESSED_P256_SEC1_LEN);
        assert_eq!(kp.fingerprint().len(), 64);
        assert!(format!("{kp:?}").contains("[REDACTED]"));

        let manifest = sample_manifest("rcv-123", "worker-01.lan");
        let debug_manifest = format!("{manifest:?}");
        assert!(!debug_manifest.contains("ghp_super_secret"));
        let debug_item = format!("{:?}", manifest.items.first().ok_or("missing item")?);
        assert!(debug_item.contains("[REDACTED]"));

        let envelope =
            seal_fleet_slice(kp.public_key_bytes(), "rcv-123", "worker-01.lan", &manifest)?;
        assert!(envelope.starts_with(FLEET_SLICE_MAGIC));
        assert!(
            !envelope
                .windows(b"ghp_super_secret".len())
                .any(|w| w == b"ghp_super_secret")
        );

        let opened = open_fleet_slice(&kp, "rcv-123", "worker-01.lan", &envelope)?;
        assert_eq!(opened, manifest);
        Ok(())
    }

    #[test]
    fn wrong_recipient_receive_id_target_host_and_tampering_are_rejected() -> TestResult {
        let kp = FleetReceiveKeypair::generate()?;
        let other_kp = FleetReceiveKeypair::generate()?;
        let manifest = sample_manifest("rcv-abc", "worker-01.lan");
        let envelope =
            seal_fleet_slice(kp.public_key_bytes(), "rcv-abc", "worker-01.lan", &manifest)?;

        assert!(matches!(
            open_fleet_slice(&other_kp, "rcv-abc", "worker-01.lan", &envelope),
            Err(CryptoError::AuthenticationFailed)
        ));
        assert!(matches!(
            open_fleet_slice(&kp, "rcv-wrong", "worker-01.lan", &envelope),
            Err(CryptoError::AuthenticationFailed)
        ));
        assert!(matches!(
            open_fleet_slice(&kp, "rcv-abc", "worker-02.lan", &envelope),
            Err(CryptoError::AuthenticationFailed)
        ));

        let mut bad_magic = envelope.clone();
        bad_magic[0] ^= 0xff;
        assert!(open_fleet_slice(&kp, "rcv-abc", "worker-01.lan", &bad_magic).is_err());

        let mut bad_nonce = envelope.clone();
        let nonce_pos = FLEET_SLICE_MAGIC.len() + 2 + COMPRESSED_P256_SEC1_LEN;
        bad_nonce[nonce_pos] ^= 0x01;
        assert!(matches!(
            open_fleet_slice(&kp, "rcv-abc", "worker-01.lan", &bad_nonce),
            Err(CryptoError::AuthenticationFailed)
        ));

        let mut bad_ct = envelope.clone();
        if let Some(last) = bad_ct.last_mut() {
            *last ^= 0x01;
        }
        assert!(matches!(
            open_fleet_slice(&kp, "rcv-abc", "worker-01.lan", &bad_ct),
            Err(CryptoError::AuthenticationFailed)
        ));

        assert!(
            seal_fleet_slice(
                kp.public_key_bytes(),
                "rcv-mismatch",
                "worker-01.lan",
                &manifest,
            )
            .is_err()
        );
        assert!(
            seal_fleet_slice(b"not-a-p256-key", "rcv-abc", "worker-01.lan", &manifest).is_err()
        );
        Ok(())
    }
}
