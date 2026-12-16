//! `latch-browser-v1` messages exchanged over `browser.sock`.
//!
//! Pull mode (agent-driven browsers such as Playwright or CDP/BiDi drivers) sends a
//! [`BrowserRequest`] per line and reads one response. Push mode (registered browser hosts)
//! sends `host.hello` once and then receives [`BrowserServerMessage`] frames from `latchd`.
//!
//! Every response that carries a boolean `ok` field is decoded by inspecting `ok` first
//! ([`deserialize_ok_response`]), so a failure frame can never be mistaken for a success.

use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListForOriginRequest {
    pub v: u32,
    pub id: String,
    pub origin: String,
    pub frame_origin: String,
    pub session_id: String,
    /// Optional field filter (`username`, `password`, `totp`, ...). Empty means no filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Optional exact WebAuthn relying-party ID. When set, `latchd` lists only items holding a
    /// passkey for this `rp_id` before ranking. Omitted from the wire when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
}

/// Public, value-free summary of one WebAuthn credential stored on a vault item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginPasskeySummary {
    /// Public WebAuthn credential ID (unpadded base64url).
    pub credential_id: String,
    /// Relying-party ID the credential is bound to.
    pub rp_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginItemSummary {
    pub item_id: String,
    pub name: String,
    pub origin: String,
    pub fields: Vec<String>,
    pub has_passkey: bool,
    pub requires_approval: bool,
    /// How the saved URI matched the requested origin: `exact`, `parent`, or `sibling`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_kind: Option<String>,
    /// Canonical host of the saved URI only; never a path, query, or userinfo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_host: Option<String>,
    /// Where the item came from: `static` or `dynamic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Vault revision timestamp of the item, as reported by the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
    /// Public WebAuthn credential IDs (unpadded base64url) stored on this item for the origin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkey_credential_ids: Vec<String>,
    /// Vault (account or profile) that owns `item_id`, so callers can address the item
    /// unambiguously when several vaults hold the same ID. Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// Passkeys stored on this item, each tagged with its relying-party ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<OriginPasskeySummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListForOriginResponse {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub items: Vec<OriginItemSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveFillRequest {
    pub v: u32,
    pub id: String,
    pub origin: String,
    pub frame_origin: String,
    pub form_action_origin: String,
    pub item_id: String,
    pub fields: Vec<String>,
    pub purpose: String,
    pub session_id: String,
    pub tab_id: String,
    pub nonce: String,
    /// Wait inline up to this many seconds for a pending approval before answering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_timeout_secs: Option<u64>,
    /// Vault that owns `item_id`. Omitted from the wire when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

/// Sensitive blind-fill credential values transferred exclusively over `browser.sock`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedFillValues {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, String>,
}

impl Zeroize for ResolvedFillValues {
    fn zeroize(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.totp.zeroize();
        for value in self.custom.values_mut() {
            value.zeroize();
        }
        self.custom.clear();
    }
}

impl Drop for ResolvedFillValues {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ResolvedFillValues {}

impl fmt::Debug for ResolvedFillValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedFillValues")
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp", &self.totp.as_ref().map(|_| "[REDACTED]"))
            .field("custom_count", &self.custom.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ResolveFillSuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub item_id: String,
    pub origin: String,
    pub values: ResolvedFillValues,
    pub scrub_values: Vec<String>,
}

impl fmt::Debug for ResolveFillSuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolveFillSuccess")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("ok", &self.ok)
            .field("item_id", &self.item_id)
            .field("origin", &self.origin)
            .field("values", &self.values)
            .field("scrub_values_count", &self.scrub_values.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FillFailureCode {
    OriginMismatch,
    NotFound,
    Locked,
    NeedsApproval,
    Denied,
    Forbidden,
    NoTotp,
    BrokerError,
}

impl FillFailureCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginMismatch => "origin_mismatch",
            Self::NotFound => "not_found",
            Self::Locked => "locked",
            Self::NeedsApproval => "needs_approval",
            Self::Denied => "denied",
            Self::Forbidden => "forbidden",
            Self::NoTotp => "no_totp",
            Self::BrokerError => "broker_error",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCandidate {
    pub item_id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillFailureResponse {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub code: FillFailureCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<ItemCandidate>,
}

/// Decodes a `browser.sock` response by its boolean `ok` field before looking at anything else.
///
/// `ok: true` must parse as `T` and `ok: false` must parse as `E`; a frame that is missing `ok`,
/// or carries a non-boolean `ok`, is rejected. Success-shaped fields on an `ok: false` frame
/// therefore never produce a success value, unlike `#[serde(untagged)]`, which tries each shape
/// in order and accepts the first that fits.
pub fn deserialize_ok_response<'de, D, T, E>(deserializer: D) -> Result<Result<T, E>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
    E: DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    let ok = match value.get("ok") {
        Some(serde_json::Value::Bool(ok)) => *ok,
        Some(_) => return Err(D::Error::custom("response field `ok` must be a boolean")),
        None => return Err(D::Error::missing_field("ok")),
    };
    if ok {
        serde_json::from_value(value)
            .map(Ok)
            .map_err(D::Error::custom)
    } else {
        serde_json::from_value(value)
            .map(Err)
            .map_err(D::Error::custom)
    }
}

/// Implements `Serialize` (delegating to the inner struct unchanged) and an `ok`-discriminated
/// `Deserialize` for a two-variant `Ok(T)` / `Err(E)` response enum.
macro_rules! ok_discriminated_response {
    ($name:ident, $success:ty, $failure:ty) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                match self {
                    Self::Ok(success) => success.serialize(serializer),
                    Self::Err(failure) => failure.serialize(serializer),
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Ok(
                    match deserialize_ok_response::<D, $success, $failure>(deserializer)? {
                        Ok(success) => Self::Ok(success),
                        Err(failure) => Self::Err(failure),
                    },
                )
            }
        }
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveFillResponse {
    Ok(ResolveFillSuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(ResolveFillResponse, ResolveFillSuccess, FillFailureResponse);

fn default_user_verification() -> String {
    "preferred".to_owned()
}

/// `passkey.sign`: ask `latchd` to sign a WebAuthn assertion with a vault passkey.
///
/// `latchd` validates `origin == frame_origin`, checks that `rp_id` is a registrable suffix of
/// `origin`, refuses any `rp_id` bound to an enrolled Latch approver key, builds
/// `clientDataJSON` itself, and signs inside the broker. The passkey private key never crosses
/// `browser.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignPasskeyRequest {
    pub v: u32,
    pub id: String,
    pub origin: String,
    pub frame_origin: String,
    pub rp_id: String,
    pub item_id: String,
    /// `allowCredentials` from the relying party, base64url without padding. Empty means any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_credential_ids_b64url: Vec<String>,
    pub challenge_b64url: String,
    /// WebAuthn `userVerification`: `required`, `preferred`, or `discouraged`.
    #[serde(default = "default_user_verification")]
    pub user_verification: String,
    pub purpose: String,
    pub session_id: String,
    pub nonce: String,
    /// Wait inline up to this many seconds for a pending approval before answering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_timeout_secs: Option<u64>,
    /// Vault that owns `item_id`. Omitted from the wire when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

/// A WebAuthn assertion signed inside `latchd`. Carries no private key material.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SignPasskeySuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_der_b64url: String,
    pub user_handle_b64url: String,
    pub sign_count: u32,
}

impl fmt::Debug for SignPasskeySuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignPasskeySuccess")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("ok", &self.ok)
            .field("credential_id_b64url", &self.credential_id_b64url)
            .field("rp_id", &self.rp_id)
            .field("client_data_json_b64url", &self.client_data_json_b64url)
            .field("authenticator_data_b64url", &self.authenticator_data_b64url)
            .field("signature_der_b64url", &self.signature_der_b64url)
            .field("user_handle_b64url", &"[REDACTED]")
            .field("sign_count", &self.sign_count)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignPasskeyResponse {
    Ok(SignPasskeySuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(SignPasskeyResponse, SignPasskeySuccess, FillFailureResponse);

/// `session.read_cookies`: read allowlisted cookies for `domain` from a browser host that
/// advertised the `browser_session` capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieReadRequest {
    pub v: u32,
    pub id: String,
    pub domain: String,
    pub allowed_cookie_names: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DomainCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl fmt::Debug for DomainCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainCookie")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CookieReadSuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub domain: String,
    pub cookies: Vec<DomainCookie>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_expires_at: Option<i64>,
}

impl fmt::Debug for CookieReadSuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieReadSuccess")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("ok", &self.ok)
            .field("domain", &self.domain)
            .field("cookie_count", &self.cookies.len())
            .field("earliest_expires_at", &self.earliest_expires_at)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CookieReadResponse {
    Ok(CookieReadSuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(CookieReadResponse, CookieReadSuccess, FillFailureResponse);

/// Value-free preflight: may this page capture a secret, and under which limits?
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCheckRequest {
    pub v: u32,
    pub id: String,
    pub origin: String,
    pub frame_origin: String,
    pub session_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCheckSuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub max_bytes: usize,
    pub min_bytes: usize,
    pub ttl_secs: u64,
    pub available_slots: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureCheckResponse {
    Ok(CaptureCheckSuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(
    CaptureCheckResponse,
    CaptureCheckSuccess,
    FillFailureResponse
);

/// Blind capture of a user-typed secret, transferred exclusively over `browser.sock`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CaptureSecretRequest {
    pub v: u32,
    pub id: String,
    pub origin: String,
    pub frame_origin: String,
    pub session_id: String,
    pub tab_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub value: String,
}

impl fmt::Debug for CaptureSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureSecretRequest")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("frame_origin", &self.frame_origin)
            .field("session_id", &self.session_id)
            .field("tab_id", &self.tab_id)
            .field("label", &self.label)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Value-free acknowledgement of a blind capture; only metadata leaves the broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSecretSuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub capture_id: String,
    pub origin: String,
    pub byte_len: usize,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureSecretResponse {
    Ok(CaptureSecretSuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(
    CaptureSecretResponse,
    CaptureSecretSuccess,
    FillFailureResponse
);

/// `host.hello`: a push-mode browser host registers and advertises what it can do
/// (for example `browser_fill` or `browser_session`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserHostHelloRequest {
    pub v: u32,
    pub id: String,
    pub host_name: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserHostHelloSuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub host_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserHostHelloResponse {
    Ok(BrowserHostHelloSuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(
    BrowserHostHelloResponse,
    BrowserHostHelloSuccess,
    FillFailureResponse
);

/// Value-free state of a push-mode `browser fill` ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BrowserFillState {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "filled")]
    Filled,
    #[serde(rename = "submitted")]
    Submitted,
    #[serde(rename = "signed_in")]
    SignedIn,
    #[serde(rename = "needs_2fa")]
    Needs2fa,
    #[serde(rename = "captcha")]
    Captcha,
    #[serde(rename = "refused")]
    Refused,
}

impl BrowserFillState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Filled => "filled",
            Self::Submitted => "submitted",
            Self::SignedIn => "signed_in",
            Self::Needs2fa => "needs_2fa",
            Self::Captcha => "captcha",
            Self::Refused => "refused",
        }
    }

    /// Whether the ceremony is over and no further `login.report` can change the outcome.
    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Pending | Self::Filled | Self::Submitted => false,
            Self::SignedIn | Self::Needs2fa | Self::Captcha | Self::Refused => true,
        }
    }
}

impl fmt::Display for BrowserFillState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Value-free tab readiness reported by a browser host (`ready`, `hidden`, `signed_in`,
/// `no_sign_in`). Never carries titles, usernames, or page content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserTabCandidate {
    pub tab_id: String,
    pub status: String,
    pub origin: String,
}

/// `login.report`: a browser host reports preflight candidates or ceremony progress for
/// `request_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserLoginReportRequest {
    pub v: u32,
    pub id: String,
    pub request_id: String,
    pub state: BrowserFillState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<BrowserTabCandidate>,
}

/// Generic value-free acknowledgement (for example of a `login.report`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserAckSuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserAckResponse {
    Ok(BrowserAckSuccess),
    Err(FillFailureResponse),
}

ok_discriminated_response!(BrowserAckResponse, BrowserAckSuccess, FillFailureResponse);

/// Tagged envelope for every request a browser client sends on `browser.sock`.
///
/// Every `op` name is dotted; the retired undotted names (`list_for_origin`, `resolve_fill`,
/// `read_domain_cookies`, `capture_check`, `capture_secret`) are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum BrowserRequest {
    #[serde(rename = "origin.list")]
    ListForOrigin(ListForOriginRequest),
    #[serde(rename = "fill.resolve")]
    ResolveFill(ResolveFillRequest),
    #[serde(rename = "passkey.sign")]
    SignPasskey(SignPasskeyRequest),
    #[serde(rename = "session.read_cookies")]
    ReadDomainCookies(CookieReadRequest),
    #[serde(rename = "capture.check")]
    CaptureCheck(CaptureCheckRequest),
    #[serde(rename = "capture.submit")]
    CaptureSecret(CaptureSecretRequest),
    #[serde(rename = "host.hello")]
    HostHello(BrowserHostHelloRequest),
    #[serde(rename = "login.report")]
    LoginReport(BrowserLoginReportRequest),
}

impl BrowserRequest {
    /// Canonical wire `op` name of this request.
    pub const fn op(&self) -> &'static str {
        match self {
            Self::ListForOrigin(_) => "origin.list",
            Self::ResolveFill(_) => "fill.resolve",
            Self::SignPasskey(_) => "passkey.sign",
            Self::ReadDomainCookies(_) => "session.read_cookies",
            Self::CaptureCheck(_) => "capture.check",
            Self::CaptureSecret(_) => "capture.submit",
            Self::HostHello(_) => "host.hello",
            Self::LoginReport(_) => "login.report",
        }
    }
}

/// Frames `latchd` pushes to a registered browser host after `host.hello`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum BrowserServerMessage {
    /// Ask the host for value-free tab readiness on `origin`.
    #[serde(rename = "browser.preflight")]
    Preflight {
        v: u32,
        id: String,
        request_id: String,
        origin: String,
    },
    /// Fill `values` into tab `tab_id`. The only frame that carries secret values.
    #[serde(rename = "browser.go")]
    Go {
        v: u32,
        id: String,
        request_id: String,
        origin: String,
        tab_id: String,
        item_id: String,
        values: ResolvedFillValues,
        scrub_values: Vec<String>,
    },
    #[serde(rename = "browser.cancel")]
    Cancel {
        v: u32,
        id: String,
        request_id: String,
        reason: String,
    },
    #[serde(rename = "session.read_cookies")]
    ReadDomainCookies(CookieReadRequest),
}

impl BrowserServerMessage {
    /// Canonical wire `op` name of this frame.
    pub const fn op(&self) -> &'static str {
        match self {
            Self::Preflight { .. } => "browser.preflight",
            Self::Go { .. } => "browser.go",
            Self::Cancel { .. } => "browser.cancel",
            Self::ReadDomainCookies(_) => "session.read_cookies",
        }
    }
}

impl Drop for BrowserServerMessage {
    fn drop(&mut self) {
        match self {
            Self::Go { scrub_values, .. } => {
                for value in scrub_values.iter_mut() {
                    value.zeroize();
                }
                scrub_values.clear();
            }
            Self::Preflight { .. } | Self::Cancel { .. } | Self::ReadDomainCookies(_) => {}
        }
    }
}

impl fmt::Debug for BrowserServerMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Preflight {
                v,
                id,
                request_id,
                origin,
            } => f
                .debug_struct("Preflight")
                .field("v", v)
                .field("id", id)
                .field("request_id", request_id)
                .field("origin", origin)
                .finish(),
            Self::Go {
                v,
                id,
                request_id,
                origin,
                tab_id,
                item_id,
                values,
                scrub_values,
            } => f
                .debug_struct("Go")
                .field("v", v)
                .field("id", id)
                .field("request_id", request_id)
                .field("origin", origin)
                .field("tab_id", tab_id)
                .field("item_id", item_id)
                .field("values", values)
                .field("scrub_values_count", &scrub_values.len())
                .finish(),
            Self::Cancel {
                v,
                id,
                request_id,
                reason,
            } => f
                .debug_struct("Cancel")
                .field("v", v)
                .field("id", id)
                .field("request_id", request_id)
                .field("reason", reason)
                .finish(),
            Self::ReadDomainCookies(request) => {
                f.debug_tuple("ReadDomainCookies").field(request).finish()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{decode_ndjson_line, encode_ndjson_line};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn failure() -> FillFailureResponse {
        FillFailureResponse {
            v: 1,
            id: "r-1".to_owned(),
            ok: false,
            code: FillFailureCode::Denied,
            request_id: None,
            message: "denied".to_owned(),
            candidates: Vec::new(),
        }
    }

    #[test]
    fn ok_false_with_success_fields_never_parses_as_success() -> TestResult {
        // Every success field present, but `ok` is false and failure fields are present.
        let spoof = r#"{"v":1,"id":"r-1","ok":false,"code":"denied","message":"no","item_id":"i","origin":"https://e.com","values":{"password":"p"},"scrub_values":["p"]}"#;
        let parsed: ResolveFillResponse = decode_ndjson_line(spoof)?;
        assert!(matches!(parsed, ResolveFillResponse::Err(_)));

        // Success fields only with `ok: false` cannot fall back to the success shape.
        let success_shape_false = r#"{"v":1,"id":"r-1","ok":false,"item_id":"i","origin":"https://e.com","values":{},"scrub_values":[]}"#;
        assert!(decode_ndjson_line::<ResolveFillResponse>(success_shape_false).is_err());

        let pk_false = r#"{"v":1,"id":"r-1","ok":false,"credential_id_b64url":"AA","rp_id":"e.com","client_data_json_b64url":"AA","authenticator_data_b64url":"AA","signature_der_b64url":"AA","user_handle_b64url":"AA","sign_count":0}"#;
        assert!(decode_ndjson_line::<SignPasskeyResponse>(pk_false).is_err());

        let cookie_false = r#"{"v":1,"id":"r-1","ok":false,"domain":"e.com","cookies":[]}"#;
        assert!(decode_ndjson_line::<CookieReadResponse>(cookie_false).is_err());

        let check_false = r#"{"v":1,"id":"r-1","ok":false,"max_bytes":1,"min_bytes":1,"ttl_secs":1,"available_slots":1}"#;
        assert!(decode_ndjson_line::<CaptureCheckResponse>(check_false).is_err());

        let secret_false = r#"{"v":1,"id":"r-1","ok":false,"capture_id":"c","origin":"https://e.com","byte_len":1,"expires_at":1}"#;
        assert!(decode_ndjson_line::<CaptureSecretResponse>(secret_false).is_err());

        let hello_false = r#"{"v":1,"id":"r-1","ok":false,"host_id":"h"}"#;
        assert!(decode_ndjson_line::<BrowserHostHelloResponse>(hello_false).is_err());
        Ok(())
    }

    #[test]
    fn ok_true_with_failure_fields_never_parses_as_failure() -> TestResult {
        let ack = r#"{"v":1,"id":"r-1","ok":true,"code":"denied","message":"no"}"#;
        assert!(matches!(
            decode_ndjson_line::<BrowserAckResponse>(ack)?,
            BrowserAckResponse::Ok(_)
        ));
        // A failure-only frame claiming success does not satisfy the success shape.
        assert!(decode_ndjson_line::<CaptureCheckResponse>(ack).is_err());
        Ok(())
    }

    #[test]
    fn missing_or_non_boolean_ok_is_rejected() -> TestResult {
        let missing = r#"{"v":1,"id":"r-1","code":"denied","message":"no"}"#;
        let err = decode_ndjson_line::<ResolveFillResponse>(missing)
            .err()
            .ok_or("missing ok must fail")?;
        assert!(err.to_string().contains("ok"), "{err}");
        for bad in [r#""true""#, "1", "null", "{}"] {
            let line = format!(r#"{{"v":1,"id":"r-1","ok":{bad},"code":"denied","message":"no"}}"#);
            assert!(
                decode_ndjson_line::<ResolveFillResponse>(&line).is_err(),
                "ok={bad} must be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn responses_serialize_as_inner_struct() -> TestResult {
        let err = ResolveFillResponse::Err(failure());
        assert_eq!(
            encode_ndjson_line(&err)?,
            "{\"v\":1,\"id\":\"r-1\",\"ok\":false,\"code\":\"denied\",\"message\":\"denied\"}\n"
        );
        let ack = BrowserAckResponse::Ok(BrowserAckSuccess {
            v: 1,
            id: "r-2".to_owned(),
            ok: true,
        });
        let line = encode_ndjson_line(&ack)?;
        assert_eq!(line, "{\"v\":1,\"id\":\"r-2\",\"ok\":true}\n");
        assert_eq!(decode_ndjson_line::<BrowserAckResponse>(&line)?, ack);
        Ok(())
    }

    #[test]
    fn sign_passkey_request_defaults_and_roundtrip() -> TestResult {
        let json = r#"{"op":"passkey.sign","v":1,"id":"p-1","origin":"https://example.com","frame_origin":"https://example.com","rp_id":"example.com","item_id":"item-1","challenge_b64url":"Y2hhbGxlbmdl","purpose":"sign in","session_id":"s","nonce":"n"}"#;
        let parsed: BrowserRequest = decode_ndjson_line(json)?;
        let BrowserRequest::SignPasskey(req) = &parsed else {
            return Err("expected passkey.sign".into());
        };
        assert_eq!(req.user_verification, "preferred");
        assert!(req.allow_credential_ids_b64url.is_empty());
        assert_eq!(req.wait_timeout_secs, None);
        assert_eq!(parsed.op(), "passkey.sign");

        let full = BrowserRequest::SignPasskey(SignPasskeyRequest {
            allow_credential_ids_b64url: vec!["AAEC".to_owned()],
            user_verification: "required".to_owned(),
            wait_timeout_secs: Some(30),
            ..req.clone()
        });
        let line = encode_ndjson_line(&full)?;
        assert!(line.contains(r#""allow_credential_ids_b64url":["AAEC"]"#));
        assert!(line.contains(r#""user_verification":"required""#));
        assert_eq!(decode_ndjson_line::<BrowserRequest>(&line)?, full);

        // The removed PKCS#8-exporting op is no longer accepted.
        let legacy = r#"{"op":"resolve_passkey","v":1,"id":"p-1","origin":"https://example.com","rp_id":"example.com","item_id":"item-1","purpose":"sign in","session_id":"s","nonce":"n"}"#;
        assert!(decode_ndjson_line::<BrowserRequest>(legacy).is_err());
        Ok(())
    }

    #[test]
    fn sign_passkey_success_is_redacted_and_value_free() -> TestResult {
        let json = r#"{"v":1,"id":"p-1","ok":true,"credential_id_b64url":"AAEC","rp_id":"example.com","client_data_json_b64url":"eyJ9","authenticator_data_b64url":"AQID","signature_der_b64url":"MEUC","user_handle_b64url":"dXNlci1oYW5kbGU","sign_count":7}"#;
        let parsed: SignPasskeyResponse = decode_ndjson_line(json)?;
        let SignPasskeyResponse::Ok(success) = &parsed else {
            return Err("expected success".into());
        };
        assert_eq!(success.sign_count, 7);
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("dXNlci1oYW5kbGU"), "{debug}");
        assert!(!debug.contains("private_key"), "{debug}");
        let value: serde_json::Value = serde_json::from_str(&encode_ndjson_line(&parsed)?)?;
        assert!(value.get("private_key_pkcs8_b64url").is_none());
        assert_eq!(value, serde_json::from_str::<serde_json::Value>(json)?);

        // A legacy PKCS#8 export frame is not a valid success.
        let legacy = r#"{"v":1,"id":"p-1","ok":true,"credential_id_b64url":"AAEC","rp_id":"example.com","user_handle_b64url":"AQID","private_key_pkcs8_b64url":"BAUG","sign_count":0}"#;
        assert!(decode_ndjson_line::<SignPasskeyResponse>(legacy).is_err());
        Ok(())
    }

    #[test]
    fn canonical_dotted_ops_roundtrip_and_legacy_ops_are_rejected() -> TestResult {
        // (op, fields) for every request kind; the same fields are tried with the retired name.
        let cases = [
            (
                "origin.list",
                Some("list_for_origin"),
                r#""v":1,"id":"a","origin":"https://e.com","frame_origin":"https://e.com","session_id":"s""#,
            ),
            (
                "fill.resolve",
                Some("resolve_fill"),
                r#""v":1,"id":"a","origin":"https://e.com","frame_origin":"https://e.com","form_action_origin":"https://e.com","item_id":"i","fields":["password"],"purpose":"p","session_id":"s","tab_id":"t","nonce":"n""#,
            ),
            (
                "passkey.sign",
                None,
                r#""v":1,"id":"a","origin":"https://e.com","frame_origin":"https://e.com","rp_id":"e.com","item_id":"i","challenge_b64url":"AAEC","user_verification":"preferred","purpose":"p","session_id":"s","nonce":"n""#,
            ),
            (
                "session.read_cookies",
                Some("read_domain_cookies"),
                r#""v":1,"id":"a","domain":"e.com","allowed_cookie_names":["sid"]"#,
            ),
            (
                "capture.check",
                Some("capture_check"),
                r#""v":1,"id":"a","origin":"https://e.com","frame_origin":"https://e.com","session_id":"s""#,
            ),
            (
                "capture.submit",
                Some("capture_secret"),
                r#""v":1,"id":"a","origin":"https://e.com","frame_origin":"https://e.com","session_id":"s","tab_id":"t","value":"v""#,
            ),
            (
                "host.hello",
                None,
                r#""v":1,"id":"a","host_name":"h","capabilities":["browser_fill"]"#,
            ),
            (
                "login.report",
                None,
                r#""v":1,"id":"a","request_id":"bf-1","state":"pending""#,
            ),
        ];
        for (canonical, legacy, fields) in cases {
            let line = format!(r#"{{"op":"{canonical}",{fields}}}"#);
            let parsed: BrowserRequest = decode_ndjson_line(&line)?;
            assert_eq!(parsed.op(), canonical);
            let encoded = encode_ndjson_line(&parsed)?;
            let value: serde_json::Value = serde_json::from_str(&encoded)?;
            assert_eq!(value["op"], canonical);
            assert_eq!(decode_ndjson_line::<BrowserRequest>(&encoded)?, parsed);
            if let Some(legacy) = legacy {
                let legacy_line = format!(r#"{{"op":"{legacy}",{fields}}}"#);
                assert!(
                    decode_ndjson_line::<BrowserRequest>(&legacy_line).is_err(),
                    "legacy op `{legacy}` must be rejected"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn push_mode_host_messages_roundtrip() -> TestResult {
        let hello_json = r#"{"op":"host.hello","v":1,"id":"h-1","host_name":"chrome-profile-1","capabilities":["browser_fill","browser_session"]}"#;
        let hello: BrowserRequest = decode_ndjson_line(hello_json)?;
        assert_eq!(
            hello,
            BrowserRequest::HostHello(BrowserHostHelloRequest {
                v: 1,
                id: "h-1".to_owned(),
                host_name: "chrome-profile-1".to_owned(),
                capabilities: vec!["browser_fill".to_owned(), "browser_session".to_owned()],
            })
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&encode_ndjson_line(&hello)?)?,
            serde_json::from_str::<serde_json::Value>(hello_json)?
        );

        let hello_ok: BrowserHostHelloResponse =
            decode_ndjson_line(r#"{"v":1,"id":"h-1","ok":true,"host_id":"host-7"}"#)?;
        assert!(matches!(
            &hello_ok,
            BrowserHostHelloResponse::Ok(BrowserHostHelloSuccess { host_id, .. }) if host_id == "host-7"
        ));

        let report_json = r#"{"op":"login.report","v":1,"id":"l-1","request_id":"bf-1","state":"needs_2fa","reason":"delivered_code","candidates":[{"tab_id":"t-1","status":"ready","origin":"https://app.example.com"}]}"#;
        let report: BrowserRequest = decode_ndjson_line(report_json)?;
        let BrowserRequest::LoginReport(inner) = &report else {
            return Err("expected login.report".into());
        };
        assert_eq!(inner.state, BrowserFillState::Needs2fa);
        assert_eq!(inner.reason.as_deref(), Some("delivered_code"));
        assert_eq!(inner.candidates.len(), 1);
        assert_eq!(
            decode_ndjson_line::<BrowserRequest>(&encode_ndjson_line(&report)?)?,
            report
        );

        let minimal =
            r#"{"op":"login.report","v":1,"id":"l-2","request_id":"bf-1","state":"pending"}"#;
        let minimal: BrowserRequest = decode_ndjson_line(minimal)?;
        let line = encode_ndjson_line(&minimal)?;
        assert!(!line.contains("candidates"));
        assert!(!line.contains("reason"));
        Ok(())
    }

    #[test]
    fn browser_fill_state_wire_names() -> TestResult {
        let all = [
            (BrowserFillState::Pending, "pending", false),
            (BrowserFillState::Filled, "filled", false),
            (BrowserFillState::Submitted, "submitted", false),
            (BrowserFillState::SignedIn, "signed_in", true),
            (BrowserFillState::Needs2fa, "needs_2fa", true),
            (BrowserFillState::Captcha, "captcha", true),
            (BrowserFillState::Refused, "refused", true),
        ];
        for (state, name, terminal) in all {
            assert_eq!(state.as_str(), name);
            assert_eq!(state.to_string(), name);
            assert_eq!(state.is_terminal(), terminal);
            assert_eq!(serde_json::to_string(&state)?, format!("\"{name}\""));
            assert_eq!(
                serde_json::from_str::<BrowserFillState>(&format!("\"{name}\""))?,
                state
            );
        }
        assert!(serde_json::from_str::<BrowserFillState>("\"needs2fa\"").is_err());
        Ok(())
    }

    #[test]
    fn server_messages_roundtrip_and_redact() -> TestResult {
        let go = BrowserServerMessage::Go {
            v: 1,
            id: "g-1".to_owned(),
            request_id: "bf-1".to_owned(),
            origin: "https://app.example.com".to_owned(),
            tab_id: "t-1".to_owned(),
            item_id: "item-1".to_owned(),
            values: ResolvedFillValues {
                username: Some("alice@example.com".to_owned()),
                password: Some("go-secret-password".to_owned()),
                totp: None,
                custom: BTreeMap::new(),
            },
            scrub_values: vec!["go-secret-password".to_owned()],
        };
        let debug = format!("{go:?}");
        assert!(!debug.contains("go-secret-password"), "{debug}");
        assert!(!debug.contains("alice@example.com"), "{debug}");
        assert!(debug.contains("scrub_values_count: 1"));
        let line = encode_ndjson_line(&go)?;
        assert!(line.starts_with(r#"{"op":"browser.go","#));
        assert_eq!(decode_ndjson_line::<BrowserServerMessage>(&line)?, go);
        assert_eq!(go.op(), "browser.go");

        let frames = [
            BrowserServerMessage::Preflight {
                v: 1,
                id: "p-1".to_owned(),
                request_id: "bf-1".to_owned(),
                origin: "https://app.example.com".to_owned(),
            },
            BrowserServerMessage::Cancel {
                v: 1,
                id: "c-1".to_owned(),
                request_id: "bf-1".to_owned(),
                reason: "expired".to_owned(),
            },
            BrowserServerMessage::ReadDomainCookies(CookieReadRequest {
                v: 1,
                id: "k-1".to_owned(),
                domain: "example.com".to_owned(),
                allowed_cookie_names: vec!["sid".to_owned()],
            }),
        ];
        for frame in frames {
            let line = encode_ndjson_line(&frame)?;
            let value: serde_json::Value = serde_json::from_str(&line)?;
            assert_eq!(value["op"], frame.op());
            assert_eq!(decode_ndjson_line::<BrowserServerMessage>(&line)?, frame);
        }
        Ok(())
    }
}
