//! ES256 passkey assertions. The broker owns RP, frame, and approval policy.

use crate::CryptoError;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use p256::pkcs8::DecodePrivateKey as _;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

/// Borrow key material from the unlocked vault. This type must never be serialized or logged.
pub struct PasskeyAssertionInput<'a> {
    pub origin: &'a str,
    pub rp_id: &'a str,
    pub challenge_b64url: &'a str,
    pub credential_id_raw: &'a str,
    pub user_handle_raw: Option<&'a str>,
    pub private_key_pkcs8_b64: &'a str,
    pub sign_count: u32,
    pub user_verified: bool,
    pub synced: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PasskeyAssertionOutput {
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_der_b64url: String,
    pub user_handle_b64url: String,
    pub sign_count: u32,
}

/// UUIDs use network byte order. A Bitwarden b64. prefix always identifies encoded bytes.
pub fn normalize_credential_id_bytes(raw: &str) -> Result<Vec<u8>, CryptoError> {
    if raw.len() == 36
        && raw.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return hex::decode(raw.replace('-', ""))
            .map_err(|_| CryptoError::WebAuthn("invalid credential UUID"));
    }
    let encoded = raw.strip_prefix("b64.").unwrap_or(raw);
    if encoded.is_empty() {
        return Err(CryptoError::WebAuthn("empty credential ID"));
    }
    URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| STANDARD.decode(encoded))
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map_err(|_| CryptoError::InvalidBase64)
}

pub fn decode_pkcs8_p256_signing_key(encoded: &str) -> Result<SigningKey, CryptoError> {
    let encoded = encoded.trim();
    let mut body;
    let data = if let Some(pem) = encoded.strip_prefix("-----BEGIN PRIVATE KEY-----") {
        let pem = pem
            .strip_suffix("-----END PRIVATE KEY-----")
            .ok_or(CryptoError::WebAuthn("invalid PKCS#8 PEM"))?;
        body = Zeroizing::new(String::with_capacity(pem.len()));
        body.extend(pem.split_ascii_whitespace());
        body.as_str()
    } else {
        encoded
    };
    // Decode directly into a scrubbed buffer, including on partial or failed decodes.
    let mut der = Zeroizing::new(vec![0; base64::decoded_len_estimate(data.len())]);
    let len = URL_SAFE_NO_PAD
        .decode_slice(data, &mut der)
        .or_else(|_| STANDARD.decode_slice(data, &mut der))
        .or_else(|_| STANDARD_NO_PAD.decode_slice(data, &mut der))
        .or_else(|_| URL_SAFE.decode_slice(data, &mut der))
        .map_err(|_| CryptoError::InvalidBase64)?;
    der.truncate(len);
    SigningKey::from_pkcs8_der(&der)
        .map_err(|_| CryptoError::WebAuthn("expected a P-256 PKCS#8 key"))
}

pub fn build_client_data_json(
    origin: &str,
    challenge_b64url: &str,
) -> Result<Vec<u8>, CryptoError> {
    // Limit allocation before decoding. The decoder also rejects padding and nonzero tail bits.
    let mut challenge = [0; 1024];
    if challenge_b64url.is_empty()
        || URL_SAFE_NO_PAD
            .decode_slice(challenge_b64url, &mut challenge)
            .is_err()
    {
        return Err(CryptoError::WebAuthn("invalid challenge"));
    }
    let url = Url::parse(origin).map_err(|_| CryptoError::WebAuthn("invalid origin"))?;
    if !(url.scheme() == "https" || (url.scheme() == "http" && url.host_str() == Some("localhost")))
        || url.origin().ascii_serialization() != origin
    {
        return Err(CryptoError::WebAuthn(
            "expected an HTTPS origin or HTTP localhost",
        ));
    }

    // Struct field order fixes the exact byte string covered by the assertion.
    #[derive(Serialize)]
    struct ClientData<'a> {
        r#type: &'static str,
        challenge: &'a str,
        origin: &'a str,
        #[serde(rename = "crossOrigin")]
        cross_origin: bool,
    }
    serde_json::to_vec(&ClientData {
        r#type: "webauthn.get",
        challenge: challenge_b64url,
        origin,
        cross_origin: false,
    })
    .map_err(|_| CryptoError::WebAuthn("cannot encode client data"))
}

/// Call only after the broker has checked the RP against the origin and authorized this credential.
pub fn sign_webauthn_assertion(
    input: &PasskeyAssertionInput<'_>,
) -> Result<PasskeyAssertionOutput, CryptoError> {
    if input.rp_id.is_empty() {
        return Err(CryptoError::WebAuthn("empty RP ID"));
    }
    let client_data = build_client_data_json(input.origin, input.challenge_b64url)?;
    let credential_id = normalize_credential_id_bytes(input.credential_id_raw)?;
    let user_handle_b64url = match input.user_handle_raw {
        Some("") | None => String::new(),
        Some(raw) => URL_SAFE_NO_PAD.encode(normalize_credential_id_bytes(raw)?),
    };

    let mut flags = 0x01; // UP
    if input.user_verified {
        flags |= 0x04; // UV
    }
    if input.synced {
        flags |= 0x08 | 0x10; // BE and BS
    }
    let mut signed_data = Vec::with_capacity(37 + 32);
    signed_data.extend_from_slice(&Sha256::digest(input.rp_id.as_bytes()));
    signed_data.push(flags);
    signed_data.extend_from_slice(&input.sign_count.to_be_bytes());
    let authenticator_data_b64url = URL_SAFE_NO_PAD.encode(&signed_data);
    signed_data.extend_from_slice(&Sha256::digest(&client_data));

    let key = decode_pkcs8_p256_signing_key(input.private_key_pkcs8_b64)?;
    let signature: Signature = key
        .try_sign(&signed_data)
        .map_err(|_| CryptoError::WebAuthn("ES256 signing failed"))?;
    Ok(PasskeyAssertionOutput {
        credential_id_b64url: URL_SAFE_NO_PAD.encode(credential_id),
        rp_id: input.rp_id.to_owned(),
        client_data_json_b64url: URL_SAFE_NO_PAD.encode(client_data),
        authenticator_data_b64url,
        signature_der_b64url: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        user_handle_b64url,
        sign_count: input.sign_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::SecretKey;
    use p256::ecdsa::{VerifyingKey, signature::Verifier as _};
    use p256::pkcs8::{EncodePrivateKey as _, LineEnding};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn normalizes_uuid_bitwarden_and_plain_base64_ids() -> TestResult {
        let bytes = hex::decode("00112233445566778899aabbccddeeff")?;
        assert_eq!(
            normalize_credential_id_bytes("00112233-4455-6677-8899-AABBCCDDEEFF")?,
            bytes
        );
        for id in ["b64.-_8", "-_8", "-_8=", "+/8", "+/8="] {
            assert_eq!(normalize_credential_id_bytes(id)?, [0xfb, 0xff]);
        }
        for bad in ["", "b64.", "b64.!", "Z", "%%%"] {
            assert!(normalize_credential_id_bytes(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn accepts_pkcs8_encodings_and_rejects_other_algorithms() -> TestResult {
        let key = SecretKey::from_slice(&[42; 32])?;
        let der = key.to_pkcs8_der()?;
        for encoded in [
            URL_SAFE_NO_PAD.encode(der.as_bytes()),
            STANDARD.encode(der.as_bytes()),
            STANDARD_NO_PAD.encode(der.as_bytes()),
            key.to_pkcs8_pem(LineEnding::CRLF)?.to_string(),
        ] {
            let decoded = decode_pkcs8_p256_signing_key(&encoded)?;
            assert_eq!(
                decoded.verifying_key(),
                &VerifyingKey::from(key.public_key())
            );
        }
        // RFC 8410 Ed25519 PrivateKeyInfo containing a 32-byte seed.
        let mut ed25519 = hex::decode("302e020100300506032b657004220420")?;
        ed25519.extend([7; 32]);
        assert!(decode_pkcs8_p256_signing_key(&STANDARD.encode(ed25519)).is_err());
        for malformed in ["bogus!", "AQID", "-----BEGIN PRIVATE KEY-----\nAQID"] {
            assert!(decode_pkcs8_p256_signing_key(malformed).is_err());
        }
        Ok(())
    }

    #[test]
    fn client_data_is_exact_and_rejects_invalid_origins_and_challenges() -> TestResult {
        assert_eq!(build_client_data_json("https://example.com", "AQID")?,
            br#"{"type":"webauthn.get","challenge":"AQID","origin":"https://example.com","crossOrigin":false}"#);
        for origin in [
            "http://localhost",
            "http://localhost:3000",
            "https://example.com:8443",
        ] {
            build_client_data_json(origin, &URL_SAFE_NO_PAD.encode([0xff; 1024]))?;
        }
        for origin in [
            "",
            "https://",
            "ftp://example.com",
            "http://example.com",
            "http://localhost.example",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com?next=1",
            "https://example.com#fragment",
            " https://example.com",
        ] {
            assert!(build_client_data_json(origin, "YQ").is_err(), "{origin}");
        }
        for challenge in [
            "",
            "AQ==",
            "Y",
            "YR",
            "+/8",
            "AA ",
            &URL_SAFE_NO_PAD.encode([0; 1025]),
        ] {
            assert!(build_client_data_json("https://example.com", challenge).is_err());
        }
        Ok(())
    }

    #[test]
    fn verifies_der_assertion_and_binds_flags_counter_rp_and_client_data() -> TestResult {
        let key = SecretKey::from_slice(&[13; 32])?;
        let verifying_key = VerifyingKey::from(key.public_key());
        let pkcs8 = URL_SAFE_NO_PAD.encode(key.to_pkcs8_der()?.as_bytes());
        for (verified, synced, flags) in [
            (false, false, 0x01),
            (true, false, 0x05),
            (false, true, 0x19),
            (true, true, 0x1d),
        ] {
            let input = PasskeyAssertionInput {
                origin: "https://login.example.com",
                rp_id: "example.com",
                challenge_b64url: "AQID",
                credential_id_raw: "b64.-_8",
                user_handle_raw: synced.then_some("+/8="),
                private_key_pkcs8_b64: &pkcs8,
                sign_count: 0x1234_5678,
                user_verified: verified,
                synced,
            };
            let output = sign_webauthn_assertion(&input)?;
            assert_eq!(output.credential_id_b64url, "-_8");
            assert_eq!(output.rp_id, input.rp_id);
            assert_eq!(output.user_handle_b64url, if synced { "-_8" } else { "" });
            assert_eq!(output.sign_count, input.sign_count);
            let mut auth = URL_SAFE_NO_PAD.decode(output.authenticator_data_b64url)?;
            assert_eq!(auth.len(), 37);
            assert_eq!(
                auth.get(..32),
                Some(Sha256::digest(b"example.com").as_slice())
            );
            assert_eq!(
                auth.get(32..),
                Some([flags, 0x12, 0x34, 0x56, 0x78].as_slice())
            );
            let client = URL_SAFE_NO_PAD.decode(output.client_data_json_b64url)?;
            assert_eq!(client, build_client_data_json(input.origin, "AQID")?);
            auth.extend_from_slice(&Sha256::digest(client));
            let sig = Signature::from_der(&URL_SAFE_NO_PAD.decode(output.signature_der_b64url)?)?;
            verifying_key.verify(&auth, &sig)?;
            auth.pop();
            assert!(verifying_key.verify(&auth, &sig).is_err());
        }
        Ok(())
    }
}
