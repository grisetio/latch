//! `latch-capability` v1 hardware signature verification and `latch-approval-v1` transport lines.
//!
//! Signature envelope (see `docs/STANDARD.md`):
//! - Context prefix: `latch-capability-v1\0` (callers may verify other domains through
//!   [`verify_with_context`]; Latch itself only signs and verifies the capability context).
//! - `keyId = base64url_nopad(SHA-256(SPKI_DER)[0..16])` (22 chars).
//! - Verification error order: `unsupported_alg` -> `unknown_key` -> `expired` -> `bad_signature`.
//! - Supports `es256-der` and `webauthn-es256` (requiring UP+UV, exact origin, rpIdHash,
//!   challenge, and rejecting BE unless `allow_synced_passkeys == true`, which defaults to `false`).

use crate::b64;
use crate::capability::CapId;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::path::Path;
use thiserror::Error;

pub const LATCH_CAPABILITY_CONTEXT: &[u8; 20] = b"latch-capability-v1\0";
pub const MAX_APPROVAL_PAYLOAD_BYTES: usize = 16_384;
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;

#[derive(Debug, Error)]
pub enum KeyLoadError {
    #[error("key directory is missing or unreadable: {0}")]
    Io(#[from] std::io::Error),
    #[error("key file exceeds {MAX_KEY_FILE_BYTES} bytes: {0}")]
    FileTooLarge(String),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PayloadError {
    #[error("approval payload exceeds maximum size of {MAX_APPROVAL_PAYLOAD_BYTES} bytes")]
    TooLarge,
    #[error("approval payload JSON is invalid: {0}")]
    Json(String),
    #[error("unsupported approval payload version: {0}")]
    UnsupportedVersion(u32),
    #[error("unexpected approval payload kind: expected \"capability\", got \"{0}\"")]
    WrongKind(String),
    #[error("approval payload field `{0}` is invalid")]
    InvalidField(&'static str),
    #[error("approval payload is not canonical compact JSON")]
    NonCanonical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("unsupported signature algorithm")]
    UnsupportedAlg,
    #[error("unknown or malformed key id")]
    UnknownKey,
    #[error("approval payload has expired")]
    Expired,
    #[error("signature verification failed")]
    BadSignature,
}

impl VerifyError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedAlg => "unsupported_alg",
            Self::UnknownKey => "unknown_key",
            Self::Expired => "expired",
            Self::BadSignature => "bad_signature",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum WebauthnFailure {
    #[error("malformed WebAuthn encoding")]
    Encoding,
    #[error("clientDataJSON.type must be webauthn.get")]
    Type,
    #[error("clientDataJSON.challenge mismatch")]
    Challenge,
    #[error("clientDataJSON.origin mismatch")]
    Origin,
    #[error("clientDataJSON.crossOrigin must be absent or false")]
    CrossOrigin,
    #[error("authenticatorData rpIdHash mismatch")]
    RpId,
    #[error("user presence (UP) flag missing")]
    UserPresence,
    #[error("user verification (UV) flag missing")]
    UserVerification,
    #[error("synced passkey (BE flag) rejected by policy")]
    BackupEligible,
    #[error("WebAuthn ECDSA signature invalid")]
    Signature,
}

impl WebauthnFailure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Type => "type",
            Self::Challenge => "challenge",
            Self::Origin => "origin",
            Self::CrossOrigin => "cross_origin",
            Self::RpId => "rp_id",
            Self::UserPresence => "user_presence",
            Self::UserVerification => "user_verification",
            Self::BackupEligible => "backup_eligible",
            Self::Signature => "signature",
        }
    }
}

pub fn is_key_id(text: &str) -> bool {
    text.len() == 22
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn key_id(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let prefix = digest.get(..16).unwrap_or(&[]);
    b64::encode(prefix)
}

/// Crockford base32 of the first 50 bits of SHA-256(SPKI DER), formatted `XXXXX-XXXXX`.
pub fn comparison_code(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let mut bits: u64 = 0;
    for byte in digest.iter().take(7) {
        bits = (bits << 8) | u64::from(*byte);
    }
    bits >>= 6;
    let mut code = String::with_capacity(11);
    for index in (0..10).rev() {
        let idx = ((bits >> (index * 5)) & 31) as usize;
        if let Some(ch) = CROCKFORD.get(idx) {
            code.push(*ch as char);
        }
        if index == 5 {
            code.push('-');
        }
    }
    code
}

pub fn parse_p256_spki(spki_der: &[u8]) -> Option<VerifyingKey> {
    VerifyingKey::from_public_key_der(spki_der).ok()
}

fn is_webauthn_host(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !text
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebauthnSite {
    pub rp_id: String,
    pub origin: String,
}

/// Validates a WebAuthn `(rpId, origin)` pair: an `https` origin (or `http://localhost`) whose
/// host equals `rp_id` or is a subdomain of it, without a redundant default port.
pub fn webauthn_site(rp_id: &str, origin: &str) -> Option<WebauthnSite> {
    let (scheme, authority) = origin.split_once("://")?;
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let default_port = match (scheme, host) {
        ("https", _) => "443",
        ("http", "localhost") => "80",
        _ => return None,
    };
    if let Some(port) = port {
        let valid = !port.is_empty()
            && !port.starts_with('0')
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
            && port != default_port;
        if !valid {
            return None;
        }
    }
    if !is_webauthn_host(host) || !is_webauthn_host(rp_id) {
        return None;
    }
    let covers = host == rp_id
        || host
            .strip_suffix(rp_id)
            .is_some_and(|prefix| prefix.ends_with('.'));
    covers.then(|| WebauthnSite {
        rp_id: rp_id.to_owned(),
        origin: origin.to_owned(),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttestationSummary {
    pub package_name: String,
    pub signing_cert_digest: String,
    pub dev_attestation: bool,
    #[serde(default)]
    pub test_attestation: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebauthnBinding {
    pub rp_id: String,
    pub origin: String,
    pub credential_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyFile {
    pub version: u32,
    pub key_id: String,
    pub alg: String,
    pub public_key: String,
    pub label: String,
    pub security_level: String,
    pub enrolled_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_summary: Option<AttestationSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebauthnBinding>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EnrolledKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    pub file: KeyFile,
}

/// Parses one enrolled key file (`<keyId>.json`), verifying filename, keyId,
/// algorithm consistency, and P-256 SPKI DER validity.
pub fn parse_key_file(file_name: &str, bytes: &[u8]) -> Option<EnrolledKey> {
    let name_id = file_name.strip_suffix(".json")?;
    let file: KeyFile = serde_json::from_slice(bytes).ok()?;
    if file.version != 1 || !is_key_id(name_id) || file.key_id != name_id {
        return None;
    }
    let kind_ok = match (file.alg.as_str(), &file.webauthn) {
        ("es256", None) => !file.synced && file.aaguid.is_none(),
        ("webauthn-es256", Some(binding)) => {
            file.attestation_summary.is_none()
                && webauthn_site(&binding.rp_id, &binding.origin).is_some()
        }
        _ => false,
    };
    if !kind_ok {
        return None;
    }
    let spki = b64::decode(&file.public_key)?;
    if key_id(&spki) != file.key_id {
        return None;
    }
    let verifying_key = parse_p256_spki(&spki)?;
    Some(EnrolledKey {
        key_id: file.key_id.clone(),
        verifying_key,
        file,
    })
}

/// Loads all valid enrolled keys from a directory (for example `/etc/latch/keys/<user>/`).
/// Files that do not parse or disagree with their filename are skipped; returns sorted by `key_id`.
pub fn load_keys_dir(dir: &Path) -> Result<Vec<EnrolledKey>, KeyLoadError> {
    let mut keys = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.ends_with(".json") || name.starts_with('.') {
            continue;
        }
        let metadata = entry.metadata()?;
        if metadata.len() > MAX_KEY_FILE_BYTES {
            return Err(KeyLoadError::FileTooLarge(name.to_owned()));
        }
        let bytes = std::fs::read(entry.path())?;
        if let Some(key) = parse_key_file(name, &bytes) {
            keys.push(key);
        }
    }
    keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    Ok(keys)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnAssertion {
    pub authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalResponse {
    pub key_id: String,
    pub alg: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebauthnAssertion>,
}

/// `latch-approval-v1` request line sent from `latchd` to an approver
/// (`{"type":"request","payload":"<b64url>"}`), carrying the canonical payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverTransportRequest {
    pub r#type: String,
    pub payload: String,
}

impl ApproverTransportRequest {
    pub const TYPE: &'static str = "request";

    pub fn new(payload_b64url: String) -> Self {
        Self {
            r#type: Self::TYPE.to_owned(),
            payload: payload_b64url,
        }
    }

    /// Whether the line's `type` is `request`; approvers must reject any other type.
    pub fn is_request(&self) -> bool {
        self.r#type == Self::TYPE
    }
}

/// `latch-approval-v1` reply line sent from an approver to `latchd`. Unknown fields are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApproverTransportMessage {
    Response {
        decision: String,
        #[serde(rename = "keyId", default, skip_serializing_if = "Option::is_none")]
        key_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        webauthn: Option<WebauthnAssertion>,
    },
    Cancel {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// `latch-approval-v1` verification outcome line sent from `latchd` back to the approver
/// (`{"type":"result","outcome":"approved"}`). `outcome` is one of `approved`, `denied`,
/// `expired`, `bad_signature`, `too_large`, or `invalid_encoding`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverTransportResult {
    pub r#type: String,
    pub outcome: String,
}

impl ApproverTransportResult {
    pub const TYPE: &'static str = "result";

    pub fn new(outcome: &str) -> Self {
        Self {
            r#type: Self::TYPE.to_owned(),
            outcome: outcome.to_owned(),
        }
    }

    pub fn is_result(&self) -> bool {
        self.r#type == Self::TYPE
    }
}

pub fn signed_message(context: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(context.len().saturating_add(payload.len()));
    message.extend_from_slice(context);
    message.extend_from_slice(payload);
    message
}

pub fn webauthn_challenge(context: &[u8], payload: &[u8]) -> [u8; 32] {
    Sha256::digest(signed_message(context, payload)).into()
}

pub fn verify_es256_with_context(
    context: &[u8],
    key: &VerifyingKey,
    payload: &[u8],
    signature_der: &[u8],
) -> bool {
    let Ok(signature) = Signature::from_der(signature_der) else {
        return false;
    };
    key.verify(&signed_message(context, payload), &signature)
        .is_ok()
}

/// WebAuthn L3 §7.2 verification for one enrolled credential under a given context.
pub fn check_webauthn_with_context(
    context: &[u8],
    key: &VerifyingKey,
    binding: &WebauthnBinding,
    payload: &[u8],
    assertion: &WebauthnAssertion,
    signature_der: &[u8],
    allow_synced_passkeys: bool,
) -> Result<(), WebauthnFailure> {
    use WebauthnFailure as F;

    let authenticator_data = b64::decode(&assertion.authenticator_data)
        .filter(|bytes| bytes.len() >= 37)
        .ok_or(F::Encoding)?;
    let client_data_json = b64::decode(&assertion.client_data_json).ok_or(F::Encoding)?;
    let client_data: Value = std::str::from_utf8(&client_data_json)
        .ok()
        .and_then(|text| serde_json::from_str(text).ok())
        .filter(Value::is_object)
        .ok_or(F::Encoding)?;
    let field = |name: &str| client_data.get(name).and_then(Value::as_str);

    if field("type") != Some("webauthn.get") {
        return Err(F::Type);
    }
    let expected_challenge = b64::encode(&webauthn_challenge(context, payload));
    if field("challenge") != Some(expected_challenge.as_str()) {
        return Err(F::Challenge);
    }
    if field("origin") != Some(binding.origin.as_str()) {
        return Err(F::Origin);
    }
    if !matches!(
        client_data.get("crossOrigin"),
        None | Some(Value::Bool(false))
    ) {
        return Err(F::CrossOrigin);
    }
    let Some(rp_hash_slice) = authenticator_data.get(..32) else {
        return Err(F::Encoding);
    };
    let expected_rp_hash = Sha256::digest(binding.rp_id.as_bytes());
    if rp_hash_slice != expected_rp_hash.as_slice() {
        return Err(F::RpId);
    }
    let Some(&flags) = authenticator_data.get(32) else {
        return Err(F::Encoding);
    };
    if flags & FLAG_UP == 0 {
        return Err(F::UserPresence);
    }
    if flags & FLAG_UV == 0 {
        return Err(F::UserVerification);
    }
    if flags & FLAG_BE != 0 && !allow_synced_passkeys {
        return Err(F::BackupEligible);
    }
    let Ok(signature) = Signature::from_der(signature_der) else {
        return Err(F::Signature);
    };
    let mut signed = authenticator_data;
    signed.extend_from_slice(&Sha256::digest(&client_data_json));
    key.verify(&signed, &signature).map_err(|_| F::Signature)
}

/// Verifies an approval signature in the exact contract error order:
/// `unsupported_alg` -> `unknown_key` -> `expired` -> `bad_signature`.
pub fn verify_with_context(
    context: &[u8],
    payload: &[u8],
    expires_at: i64,
    response: &ApprovalResponse,
    keys: &[EnrolledKey],
    now: i64,
    allow_synced_passkeys: bool,
) -> Result<String, VerifyError> {
    if !matches!(response.alg.as_str(), "es256-der" | "webauthn-es256") {
        return Err(VerifyError::UnsupportedAlg);
    }
    if !is_key_id(&response.key_id) {
        return Err(VerifyError::UnknownKey);
    }
    let Some(key) = keys.iter().find(|k| k.key_id == response.key_id) else {
        return Err(VerifyError::UnknownKey);
    };
    if now >= expires_at {
        return Err(VerifyError::Expired);
    }
    let Some(signature) = b64::decode(&response.signature) else {
        return Err(VerifyError::BadSignature);
    };
    let verified = match (
        response.alg.as_str(),
        &key.file.webauthn,
        &response.webauthn,
    ) {
        ("es256-der", None, None) => {
            verify_es256_with_context(context, &key.verifying_key, payload, &signature)
        }
        ("webauthn-es256", Some(binding), Some(assertion)) => check_webauthn_with_context(
            context,
            &key.verifying_key,
            binding,
            payload,
            assertion,
            &signature,
            allow_synced_passkeys,
        )
        .is_ok(),
        _ => false,
    };
    if !verified {
        return Err(VerifyError::BadSignature);
    }
    Ok(key.key_id.clone())
}

/// Convenience wrapper for `latch-capability-v1\0` payloads.
pub fn verify_capability(
    payload: &[u8],
    expires_at: i64,
    response: &ApprovalResponse,
    keys: &[EnrolledKey],
    now: i64,
    allow_synced_passkeys: bool,
) -> Result<String, VerifyError> {
    verify_with_context(
        LATCH_CAPABILITY_CONTEXT,
        payload,
        expires_at,
        response,
        keys,
        now,
        allow_synced_passkeys,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostInfo {
    pub name: String,
    pub machine_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityApprovalSpec {
    pub id: CapId,
    pub verb: String,
    pub target: String,
    pub methods: Vec<String>,
    pub lease_ttl_secs: u64,
    pub max_uses: u32,
}

/// Canonical `kind: "capability"` approval payload (`docs/STANDARD.md`, approval plane).
///
/// Field declaration order defines the canonical JSON key order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityApprovalPayload {
    pub v: u32,
    pub kind: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub host: HostInfo,
    pub broker_key_id: String,
    pub user: String,
    pub caller_uid: u32,
    pub session_id: String,
    pub capability: CapabilityApprovalSpec,
    pub key_ids: Vec<String>,
}

impl CapabilityApprovalPayload {
    /// Validates invariants and serializes into canonical compact UTF-8 JSON (max 16384 bytes).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, PayloadError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|e| PayloadError::Json(e.to_string()))?;
        if bytes.len() > MAX_APPROVAL_PAYLOAD_BYTES {
            return Err(PayloadError::TooLarge);
        }
        Ok(bytes)
    }

    /// Decodes a canonical `kind: "capability"` payload, enforcing byte-for-byte canonical form.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, PayloadError> {
        if bytes.len() > MAX_APPROVAL_PAYLOAD_BYTES {
            return Err(PayloadError::TooLarge);
        }
        if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
            return Err(PayloadError::Json("UTF-8 BOM is not allowed".to_owned()));
        }
        let parsed: Self =
            serde_json::from_slice(bytes).map_err(|e| PayloadError::Json(e.to_string()))?;
        parsed.validate()?;
        let reserialized =
            serde_json::to_vec(&parsed).map_err(|e| PayloadError::Json(e.to_string()))?;
        if reserialized != bytes {
            return Err(PayloadError::NonCanonical);
        }
        Ok(parsed)
    }

    fn validate(&self) -> Result<(), PayloadError> {
        if self.v != 1 {
            return Err(PayloadError::UnsupportedVersion(self.v));
        }
        if self.kind != "capability" {
            return Err(PayloadError::WrongKind(self.kind.clone()));
        }
        let Some(nonce_bytes) = b64::decode(&self.nonce) else {
            return Err(PayloadError::InvalidField("nonce"));
        };
        if nonce_bytes.len() != 32 {
            return Err(PayloadError::InvalidField("nonce"));
        }
        if self.issued_at < 0
            || self.expires_at <= self.issued_at
            || self.expires_at.saturating_sub(self.issued_at) > 300
        {
            return Err(PayloadError::InvalidField("expiresAt"));
        }
        let Some(machine_id_bytes) = b64::decode(&self.host.machine_id) else {
            return Err(PayloadError::InvalidField("host"));
        };
        if self.host.name.is_empty() || machine_id_bytes.len() != 32 {
            return Err(PayloadError::InvalidField("host"));
        }
        if !is_key_id(&self.broker_key_id) {
            return Err(PayloadError::InvalidField("brokerKeyId"));
        }
        if self.user.is_empty() {
            return Err(PayloadError::InvalidField("user"));
        }
        if self.capability.verb.is_empty()
            || self.capability.target.is_empty()
            || self.capability.methods.iter().any(String::is_empty)
            || self.capability.lease_ttl_secs == 0
            || self.capability.max_uses == 0
        {
            return Err(PayloadError::InvalidField("capability"));
        }
        if self.key_ids.is_empty() {
            return Err(PayloadError::InvalidField("keyIds"));
        }
        for pair in self.key_ids.windows(2) {
            if let [a, b] = pair
                && a >= b
            {
                return Err(PayloadError::InvalidField("keyIds"));
            }
        }
        if !self.key_ids.iter().all(|id| is_key_id(id)) {
            return Err(PayloadError::InvalidField("keyIds"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{decode_ndjson_line, encode_ndjson_line};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn assert_exact<T>(value: &T, line: &str) -> TestResult
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert_eq!(encode_ndjson_line(value)?, format!("{line}\n"));
        assert_eq!(&decode_ndjson_line::<T>(line)?, value);
        Ok(())
    }

    #[test]
    fn approver_transport_request_and_result_are_byte_exact() -> TestResult {
        let request = ApproverTransportRequest::new("eyJ2IjoxfQ".to_owned());
        assert!(request.is_request());
        assert_exact(&request, r#"{"type":"request","payload":"eyJ2IjoxfQ"}"#)?;
        let other: ApproverTransportRequest =
            decode_ndjson_line(r#"{"type":"result","payload":"x","extra":1}"#)?;
        assert!(!other.is_request());
        assert!(decode_ndjson_line::<ApproverTransportRequest>(r#"{"type":"request"}"#).is_err());

        for outcome in [
            "approved",
            "denied",
            "expired",
            "bad_signature",
            "too_large",
            "invalid_encoding",
        ] {
            let result = ApproverTransportResult::new(outcome);
            assert!(result.is_result());
            assert_exact(
                &result,
                &format!(r#"{{"type":"result","outcome":"{outcome}"}}"#),
            )?;
        }
        Ok(())
    }

    #[test]
    fn approver_transport_messages_are_byte_exact() -> TestResult {
        let signed = ApproverTransportMessage::Response {
            decision: "approve".to_owned(),
            key_id: Some("AAAAAAAAAAAAAAAAAAAAAA".to_owned()),
            alg: Some("webauthn-es256".to_owned()),
            signature: Some("MEUC".to_owned()),
            webauthn: Some(WebauthnAssertion {
                authenticator_data: "AQID".to_owned(),
                client_data_json: "eyJ9".to_owned(),
            }),
        };
        assert_exact(
            &signed,
            r#"{"type":"response","decision":"approve","keyId":"AAAAAAAAAAAAAAAAAAAAAA","alg":"webauthn-es256","signature":"MEUC","webauthn":{"authenticatorData":"AQID","clientDataJSON":"eyJ9"}}"#,
        )?;

        let deny = ApproverTransportMessage::Response {
            decision: "deny".to_owned(),
            key_id: None,
            alg: None,
            signature: None,
            webauthn: None,
        };
        assert_exact(&deny, r#"{"type":"response","decision":"deny"}"#)?;

        let cancel = ApproverTransportMessage::Cancel {
            reason: Some("no authenticator".to_owned()),
        };
        assert_exact(&cancel, r#"{"type":"cancel","reason":"no authenticator"}"#)?;
        assert_exact(
            &ApproverTransportMessage::Cancel { reason: None },
            r#"{"type":"cancel"}"#,
        )?;

        // Unknown fields are ignored; unknown types and missing decisions are rejected.
        let lenient: ApproverTransportMessage =
            decode_ndjson_line(r#"{"type":"response","decision":"deny","note":"x"}"#)?;
        assert_eq!(lenient, deny);
        assert!(decode_ndjson_line::<ApproverTransportMessage>(r#"{"type":"result"}"#).is_err());
        assert!(decode_ndjson_line::<ApproverTransportMessage>(r#"{"type":"response"}"#).is_err());
        Ok(())
    }
}
