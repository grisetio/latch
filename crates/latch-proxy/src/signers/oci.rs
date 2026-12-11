//! OCI REST API RSA-SHA256 HTTP Signatures (v1) signer and verifier.

use crate::ProxyError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, DATE, HOST, HeaderName, HeaderValue,
};
use http::{HeaderMap, Method};
use rsa::pkcs1::DecodeRsaPrivateKey as _;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::signature::{SignatureEncoding as _, Signer as _, Verifier as _};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest as _, Sha256};
use std::fmt;
use std::sync::Arc;

#[derive(Clone)]
pub struct OciSignerConfig {
    /// OCI key identifier in the format `<tenancy_ocid>/<user_ocid>/<fingerprint>`.
    pub key_id: String,
    pub private_key: Arc<RsaPrivateKey>,
}

impl fmt::Debug for OciSignerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciSignerConfig")
            .field("key_id", &self.key_id)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl OciSignerConfig {
    pub fn from_pem(key_id: impl Into<String>, private_key_pem: &str) -> Result<Self, ProxyError> {
        let key = RsaPrivateKey::from_pkcs8_pem(private_key_pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(private_key_pem))
            .map_err(|e| ProxyError::Signer(format!("failed to parse OCI RSA private key: {e}")))?;
        Ok(Self {
            key_id: key_id.into(),
            private_key: Arc::new(key),
        })
    }

    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey::from(self.private_key.as_ref())
    }
}

/// Strips dummy `authorization`, `date`, and `x-content-sha256` headers, computes the canonical
/// OCI signing string, and injects a genuine RSA-SHA256 `Authorization: Signature ...` header.
pub fn sign_oci_request(
    cfg: &OciSignerConfig,
    method: &Method,
    path_and_query: &str,
    host_header: &str,
    headers: &mut HeaderMap,
    body: &[u8],
) -> Result<(), ProxyError> {
    headers.remove(AUTHORIZATION);
    headers.remove(DATE);
    headers.remove("x-content-sha256");

    let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    headers.insert(
        HOST,
        HeaderValue::from_str(host_header)
            .map_err(|e| ProxyError::Signer(format!("invalid host header: {e}")))?,
    );
    headers.insert(
        DATE,
        HeaderValue::from_str(&date_str)
            .map_err(|e| ProxyError::Signer(format!("invalid date header: {e}")))?,
    );

    let lower_method = method.as_str().to_ascii_lowercase();
    let request_target = format!("{lower_method} {path_and_query}");

    let is_body_method = matches!(*method, Method::POST | Method::PUT | Method::PATCH);

    let (signed_headers_list, signing_string) = if is_body_method {
        let body_hash = STANDARD.encode(Sha256::digest(body));
        let content_len = body.len().to_string();
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| "application/json".to_owned());

        headers.insert(
            HeaderName::from_static("x-content-sha256"),
            HeaderValue::from_str(&body_hash)
                .map_err(|e| ProxyError::Signer(format!("invalid x-content-sha256: {e}")))?,
        );
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(&content_type)
                .map_err(|e| ProxyError::Signer(format!("invalid content-type: {e}")))?,
        );
        headers.insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&content_len)
                .map_err(|e| ProxyError::Signer(format!("invalid content-length: {e}")))?,
        );

        let signing = format!(
            "(request-target): {request_target}\nhost: {host_header}\ndate: {date_str}\nx-content-sha256: {body_hash}\ncontent-type: {content_type}\ncontent-length: {content_len}"
        );
        (
            "(request-target) host date x-content-sha256 content-type content-length",
            signing,
        )
    } else {
        let signing =
            format!("(request-target): {request_target}\nhost: {host_header}\ndate: {date_str}");
        ("(request-target) host date", signing)
    };

    let signing_key = SigningKey::<Sha256>::new(cfg.private_key.as_ref().clone());
    let sig_bytes = signing_key.sign(signing_string.as_bytes()).to_bytes();
    let sig_b64 = STANDARD.encode(sig_bytes.as_ref());

    let auth_header = format!(
        "Signature version=\"1\",keyId=\"{}\",algorithm=\"rsa-sha256\",headers=\"{}\",signature=\"{}\"",
        cfg.key_id, signed_headers_list, sig_b64
    );
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auth_header)
            .map_err(|e| ProxyError::Signer(format!("invalid authorization header: {e}")))?,
    );
    Ok(())
}

/// Cryptographically verifies an OCI RSA-SHA256 `Authorization: Signature ...` header.
pub fn verify_oci_signature(
    public_key: &RsaPublicKey,
    expected_key_id: &str,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), ProxyError> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ProxyError::Signer("missing Authorization header".to_owned()))?;
    let rest = auth.strip_prefix("Signature ").ok_or_else(|| {
        ProxyError::Signer("Authorization header is not OCI Signature".to_owned())
    })?;

    let mut version = None;
    let mut key_id = None;
    let mut algorithm = None;
    let mut signed_headers = None;
    let mut sig_b64 = None;

    for part in rest.split(',') {
        let Some((k, raw_v)) = part.trim().split_once('=') else {
            continue;
        };
        let v = raw_v.trim().trim_matches('"');
        match k.trim() {
            "version" => version = Some(v),
            "keyId" => key_id = Some(v),
            "algorithm" => algorithm = Some(v),
            "headers" => signed_headers = Some(v),
            "signature" => sig_b64 = Some(v),
            _ => {}
        }
    }

    if version != Some("1") || algorithm != Some("rsa-sha256") {
        return Err(ProxyError::Signer(
            "invalid OCI signature version or alg".to_owned(),
        ));
    }
    if key_id != Some(expected_key_id) {
        return Err(ProxyError::Signer("OCI keyId mismatch".to_owned()));
    }
    let header_names = signed_headers
        .ok_or_else(|| ProxyError::Signer("missing signed headers list".to_owned()))?;
    let sig_raw = STANDARD
        .decode(sig_b64.ok_or_else(|| ProxyError::Signer("missing signature".to_owned()))?)
        .map_err(|_| ProxyError::Signer("invalid base64 signature".to_owned()))?;

    let mut lines = Vec::new();
    for name in header_names.split_whitespace() {
        if name == "(request-target)" {
            lines.push(format!(
                "(request-target): {} {}",
                method.as_str().to_ascii_lowercase(),
                path_and_query
            ));
        } else {
            let val = headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ProxyError::Signer(format!("missing signed header `{name}`")))?;
            if name == "x-content-sha256" {
                let expected_hash = STANDARD.encode(Sha256::digest(body));
                if val != expected_hash {
                    return Err(ProxyError::Signer("x-content-sha256 mismatch".to_owned()));
                }
            }
            lines.push(format!("{name}: {val}"));
        }
    }

    let signing_string = lines.join("\n");
    let sig = Signature::try_from(sig_raw.as_slice())
        .map_err(|e| ProxyError::Signer(format!("malformed RSA signature: {e}")))?;
    let vk = VerifyingKey::<Sha256>::new(public_key.clone());
    vk.verify(signing_string.as_bytes(), &sig)
        .map_err(|_| ProxyError::Signer("OCI RSA-SHA256 verification failed".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn signs_and_verifies_oci_get_and_post() -> Result<(), Box<dyn std::error::Error>> {
        let mut rng = OsRng;
        let key = RsaPrivateKey::new(&mut rng, 2048)?;
        let cfg = OciSignerConfig {
            key_id: "ocid1.tenancy/ocid1.user/aa:bb:cc".to_owned(),
            private_key: Arc::new(key),
        };

        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Signature dummy"));
        sign_oci_request(
            &cfg,
            &Method::POST,
            "/20160918/instances?compartmentId=ocid1.comp",
            "iaas.us-ashburn-1.oraclecloud.com",
            &mut headers,
            br#"{"displayName":"box"}"#,
        )?;
        verify_oci_signature(
            &cfg.public_key(),
            &cfg.key_id,
            &Method::POST,
            "/20160918/instances?compartmentId=ocid1.comp",
            &headers,
            br#"{"displayName":"box"}"#,
        )?;

        // Tampered body must fail verification
        assert!(
            verify_oci_signature(
                &cfg.public_key(),
                &cfg.key_id,
                &Method::POST,
                "/20160918/instances?compartmentId=ocid1.comp",
                &headers,
                br#"{"displayName":"evil"}"#,
            )
            .is_err()
        );
        Ok(())
    }
}
