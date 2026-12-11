//! `betake.sock` blind-fill, passkey, and domain-cookie protocol messages.

use serde::{Deserialize, Serialize};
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginItemSummary {
    pub item_id: String,
    pub name: String,
    pub origin: String,
    pub fields: Vec<String>,
    pub has_passkey: bool,
    pub requires_approval: bool,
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
}

/// Sensitive blind-fill credential values transferred exclusively over `betake.sock`.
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResolveFillResponse {
    Ok(ResolveFillSuccess),
    Err(FillFailureResponse),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvePasskeyRequest {
    pub v: u32,
    pub id: String,
    pub origin: String,
    pub rp_id: String,
    pub item_id: String,
    pub purpose: String,
    pub session_id: String,
    pub nonce: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ResolvePasskeySuccess {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub user_handle_b64url: String,
    pub private_key_pkcs8_b64url: String,
    pub sign_count: u32,
}

impl fmt::Debug for ResolvePasskeySuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvePasskeySuccess")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("ok", &self.ok)
            .field("credential_id_b64url", &self.credential_id_b64url)
            .field("rp_id", &self.rp_id)
            .field("user_handle_b64url", &"[REDACTED]")
            .field("private_key_pkcs8_b64url", &"[REDACTED]")
            .field("sign_count", &self.sign_count)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResolvePasskeyResponse {
    Ok(ResolvePasskeySuccess),
    Err(FillFailureResponse),
}

/// Value-free agent-facing blind-fill status enum (`betake login` / `betake fill`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlindFillStatus {
    #[serde(rename = "signed_in")]
    SignedIn,
    #[serde(rename = "filled")]
    Filled,
    #[serde(rename = "needs_2fa/delivered_code")]
    Needs2faDeliveredCode,
    #[serde(rename = "needs_2fa/app_push")]
    Needs2faAppPush,
    #[serde(rename = "needs_2fa/totp_missing")]
    Needs2faTotpMissing,
    #[serde(rename = "needs_approval")]
    NeedsApproval,
    #[serde(rename = "denied")]
    Denied,
    #[serde(rename = "origin_mismatch")]
    OriginMismatch,
    #[serde(rename = "not_sign_in")]
    NotSignIn,
    #[serde(rename = "ambiguous_item")]
    AmbiguousItem,
    #[serde(rename = "autosubmit_failed")]
    AutosubmitFailed,
    #[serde(rename = "vault_locked")]
    VaultLocked,
    #[serde(rename = "vault_unavailable")]
    VaultUnavailable,
}

impl BlindFillStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignedIn => "signed_in",
            Self::Filled => "filled",
            Self::Needs2faDeliveredCode => "needs_2fa/delivered_code",
            Self::Needs2faAppPush => "needs_2fa/app_push",
            Self::Needs2faTotpMissing => "needs_2fa/totp_missing",
            Self::NeedsApproval => "needs_approval",
            Self::Denied => "denied",
            Self::OriginMismatch => "origin_mismatch",
            Self::NotSignIn => "not_sign_in",
            Self::AmbiguousItem => "ambiguous_item",
            Self::AutosubmitFailed => "autosubmit_failed",
            Self::VaultLocked => "vault_locked",
            Self::VaultUnavailable => "vault_unavailable",
        }
    }
}

/// Privileged `read_domain_cookies` request on the vault-authenticated socket.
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CookieReadResponse {
    Ok(CookieReadSuccess),
    Err(FillFailureResponse),
}

/// Tagged envelope for all requests arriving on `betake.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BetakeRequest {
    ListForOrigin(ListForOriginRequest),
    ResolveFill(ResolveFillRequest),
    ResolvePasskey(ResolvePasskeyRequest),
    ReadDomainCookies(CookieReadRequest),
}
