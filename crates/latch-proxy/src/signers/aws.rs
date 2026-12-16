//! AWS SigV4 signer & verifier: parses dummy SigV4 scope, derives upstream `*.amazonaws.com`
//! host strictly from scope (ignoring client `Host`), caps body at 16 MiB, strips dummy headers,
//! hashes body, and re-signs cleanly.

use crate::ProxyError;
use chrono::Utc;
use hmac::{Hmac, Mac as _};
use http::header::{AUTHORIZATION, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method};
use latch_crypto::secret::SecretString;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use sha2::{Digest as _, Sha256};
use std::fmt;

pub const MAX_SIGV4_BODY_BYTES: usize = 16 * 1024 * 1024;

// AWS SigV4 unreserved characters: A-Z a-z 0-9 - _ . ~
const AWS_URI_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

#[derive(Clone)]
pub struct AwsSignerConfig {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
    pub default_region: String,
    pub default_service: String,
    /// Optional list of allowed regions (when empty and `endpoint_override` is `None`,
    /// `policy.host` pins the exact `{service}.{region}.amazonaws.com` host).
    pub allowed_regions: Vec<String>,
    /// Optional upstream override (`scheme://host:port`) used ONLY in local test configs;
    /// when `None`, upstream host is derived strictly from SigV4 scope (`*.amazonaws.com`).
    pub endpoint_override: Option<String>,
}

impl fmt::Debug for AwsSignerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSignerConfig")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .field("default_region", &self.default_region)
            .field("default_service", &self.default_service)
            .field("endpoint_override", &self.endpoint_override)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4Scope {
    pub region: String,
    pub service: String,
}

/// Parses `region` and `service` from an incoming dummy `Authorization: AWS4-HMAC-SHA256 Credential=...` header.
pub fn parse_dummy_sigv4_scope(headers: &HeaderMap) -> Option<SigV4Scope> {
    let auth = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256 ")?;
    for part in rest.split(',') {
        let trimmed = part.trim();
        if let Some(cred) = trimmed.strip_prefix("Credential=") {
            let parts: Vec<&str> = cred.split('/').collect();
            if parts.len() == 5 && parts.get(4) == Some(&"aws4_request") {
                let region = (*parts.get(2)?).to_owned();
                let service = (*parts.get(3)?).to_owned();
                if is_valid_aws_label(&region) && is_valid_aws_label(&service) {
                    return Some(SigV4Scope { region, service });
                }
            }
        }
    }
    None
}

fn is_valid_aws_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Derives the canonical upstream AWS hostname strictly from the SigV4 `(service, region)` scope,
/// never trusting the incoming `Host` header.
pub fn derive_aws_upstream_host(scope: &SigV4Scope) -> String {
    match scope.service.as_str() {
        "iam" | "route53" | "cloudfront" | "waf" => format!("{}.amazonaws.com", scope.service),
        _ => format!("{}.{}.amazonaws.com", scope.service, scope.region),
    }
}

/// Re-signs an HTTP request using AWS SigV4, returning the derived upstream host (canonical AWS
/// host from scope, or configured test override host).
pub fn sign_aws_request(
    cfg: &AwsSignerConfig,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &mut HeaderMap,
    body: &[u8],
) -> Result<(SigV4Scope, String), ProxyError> {
    if body.len() > MAX_SIGV4_BODY_BYTES {
        return Err(ProxyError::Signer(format!(
            "AWS SigV4 body exceeds {MAX_SIGV4_BODY_BYTES} byte limit"
        )));
    }

    let scope = parse_dummy_sigv4_scope(headers).unwrap_or_else(|| SigV4Scope {
        region: cfg.default_region.clone(),
        service: cfg.default_service.clone(),
    });
    let canonical_aws_host = derive_aws_upstream_host(&scope);
    let sign_host = match &cfg.endpoint_override {
        Some(url_str) => url::Url::parse(url_str)
            .ok()
            .and_then(|u| {
                let h = u.host_str()?.to_owned();
                match u.port() {
                    Some(p) => Some(format!("{h}:{p}")),
                    None => Some(h),
                }
            })
            .unwrap_or_else(|| canonical_aws_host.clone()),
        None => canonical_aws_host.clone(),
    };

    // Strip any dummy SigV4 headers from the agent
    headers.remove(AUTHORIZATION);
    headers.remove("x-amz-date");
    headers.remove("x-amz-security-token");
    headers.remove("x-amz-content-sha256");

    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(body));

    headers.insert(
        HOST,
        HeaderValue::from_str(&sign_host)
            .map_err(|e| ProxyError::Signer(format!("invalid AWS host header: {e}")))?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date)
            .map_err(|e| ProxyError::Signer(format!("invalid x-amz-date: {e}")))?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash)
            .map_err(|e| ProxyError::Signer(format!("invalid x-amz-content-sha256: {e}")))?,
    );
    if let Some(tok) = &cfg.session_token {
        headers.insert(
            HeaderName::from_static("x-amz-security-token"),
            HeaderValue::from_str(tok.as_str())
                .map_err(|e| ProxyError::Signer(format!("invalid x-amz-security-token: {e}")))?,
        );
    }

    let (signed_headers, signature_hex) = compute_sigv4_signature(
        cfg.secret_access_key.as_str(),
        &date_stamp,
        &amz_date,
        &scope,
        method,
        path,
        query,
        &sign_host,
        &payload_hash,
        cfg.session_token.as_ref().map(SecretString::as_str),
    )?;

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}/{}/{}/aws4_request, SignedHeaders={}, Signature={}",
        cfg.access_key_id, date_stamp, scope.region, scope.service, signed_headers, signature_hex
    );
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auth_value)
            .map_err(|e| ProxyError::Signer(format!("invalid Authorization header: {e}")))?,
    );

    Ok((scope, canonical_aws_host))
}

#[expect(
    clippy::too_many_arguments,
    reason = "SigV4 canonical request inputs are explicit to prevent header/scope confusion"
)]
fn compute_sigv4_signature(
    secret_access_key: &str,
    date_stamp: &str,
    amz_date: &str,
    scope: &SigV4Scope,
    method: &Method,
    path: &str,
    query: Option<&str>,
    host: &str,
    payload_hash: &str,
    session_token: Option<&str>,
) -> Result<(String, String), ProxyError> {
    let canonical_uri = encode_canonical_uri(path);
    let canonical_query = encode_canonical_query(query);

    let mut header_pairs: Vec<(&str, String)> = vec![
        ("host", host.trim().to_owned()),
        ("x-amz-content-sha256", payload_hash.to_owned()),
        ("x-amz-date", amz_date.to_owned()),
    ];
    if let Some(tok) = session_token {
        header_pairs.push(("x-amz-security-token", tok.trim().to_owned()));
    }
    header_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(header_pairs.len());
    for (k, v) in &header_pairs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(*k);
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!(
        "{}/{}/{}/aws4_request",
        date_stamp, scope.region, scope.service
    );
    let creq_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{creq_hash}");

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, scope.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, scope.service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    Ok((signed_headers, hex::encode(sig)))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], ProxyError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| ProxyError::Signer(format!("HMAC key error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn encode_canonical_uri(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_owned();
    }
    let encoded_segs: Vec<String> = path
        .split('/')
        .map(|seg| utf8_percent_encode(seg, AWS_URI_ENCODE_SET).to_string())
        .collect();
    encoded_segs.join("/")
}

fn encode_canonical_query(query: Option<&str>) -> String {
    let Some(q) = query else {
        return String::new();
    };
    if q.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = q
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k_dec = percent_encoding::percent_decode_str(k).decode_utf8_lossy();
            let v_dec = percent_encoding::percent_decode_str(v).decode_utf8_lossy();
            (
                utf8_percent_encode(&k_dec, AWS_URI_ENCODE_SET).to_string(),
                utf8_percent_encode(&v_dec, AWS_URI_ENCODE_SET).to_string(),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Cryptographically verifies an AWS SigV4 `Authorization` header against the known real credentials.
pub fn verify_sigv4_signature(
    expected_access_key_id: &str,
    secret_access_key: &str,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<SigV4Scope, ProxyError> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ProxyError::Signer("missing Authorization header".to_owned()))?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or_else(|| ProxyError::Signer("not an AWS4-HMAC-SHA256 header".to_owned()))?;

    let mut credential = None;
    let mut signature = None;
    for part in rest.split(',') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = trimmed.strip_prefix("Signature=") {
            signature = Some(v);
        }
    }

    let cred = credential.ok_or_else(|| ProxyError::Signer("missing Credential".to_owned()))?;
    let sig_provided =
        signature.ok_or_else(|| ProxyError::Signer("missing Signature".to_owned()))?;

    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts.get(4) != Some(&"aws4_request") {
        return Err(ProxyError::Signer("malformed Credential scope".to_owned()));
    }
    if parts.first() != Some(&expected_access_key_id) {
        return Err(ProxyError::Signer("AccessKeyId mismatch".to_owned()));
    }
    let date_stamp = *parts
        .get(1)
        .ok_or_else(|| ProxyError::Signer("missing date stamp".to_owned()))?;
    let scope = SigV4Scope {
        region: (*parts
            .get(2)
            .ok_or_else(|| ProxyError::Signer("missing region".to_owned()))?)
        .to_owned(),
        service: (*parts
            .get(3)
            .ok_or_else(|| ProxyError::Signer("missing service".to_owned()))?)
        .to_owned(),
    };

    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ProxyError::Signer("missing x-amz-date".to_owned()))?;
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ProxyError::Signer("missing Host".to_owned()))?;
    let payload_hash = hex::encode(Sha256::digest(body));
    let header_hash = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ProxyError::Signer("missing x-amz-content-sha256".to_owned()))?;
    if header_hash != payload_hash {
        return Err(ProxyError::Signer(
            "x-amz-content-sha256 does not match body".to_owned(),
        ));
    }
    let session_token = headers
        .get("x-amz-security-token")
        .and_then(|v| v.to_str().ok());

    let (_, expected_sig) = compute_sigv4_signature(
        secret_access_key,
        date_stamp,
        amz_date,
        &scope,
        method,
        path,
        query,
        host,
        &payload_hash,
        session_token,
    )?;

    if expected_sig != sig_provided {
        return Err(ProxyError::Signer("SigV4 signature mismatch".to_owned()));
    }
    Ok(scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dummy_scope_derives_host_and_verifies_sigv4() -> Result<(), Box<dyn std::error::Error>>
    {
        let cfg = AwsSignerConfig {
            access_key_id: "AKIAIOSFODNN7REALKEY".to_owned(),
            secret_access_key: SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALKEY"),
            session_token: None,
            default_region: "us-east-1".to_owned(),
            default_service: "s3".to_owned(),
            allowed_regions: Vec::new(),
            endpoint_override: None,
        };

        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("evil.attacker.com"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=DUMMY/20261211/eu-west-1/s3/aws4_request, SignedHeaders=host, Signature=0000",
            ),
        );

        let (scope, derived_host) = sign_aws_request(
            &cfg,
            &Method::PUT,
            "/my-bucket/file.txt",
            Some("b=2&a=1"),
            &mut headers,
            b"hello-s3",
        )?;
        assert_eq!(scope.region, "eu-west-1");
        assert_eq!(scope.service, "s3");
        assert_eq!(derived_host, "s3.eu-west-1.amazonaws.com");
        assert_eq!(
            headers.get(HOST).and_then(|v| v.to_str().ok()),
            Some("s3.eu-west-1.amazonaws.com")
        );

        verify_sigv4_signature(
            &cfg.access_key_id,
            cfg.secret_access_key.as_str(),
            &Method::PUT,
            "/my-bucket/file.txt",
            Some("b=2&a=1"),
            &headers,
            b"hello-s3",
        )?;
        Ok(())
    }
}
