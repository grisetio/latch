//! Value-free capability identifiers, verbs, catalog metadata, and lease summaries.

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CapIdError {
    #[error("capability id must not be empty")]
    Empty,
    #[error("capability id exceeds maximum length of 128 characters")]
    TooLong,
    #[error("capability id contains invalid character or empty segment: {0}")]
    InvalidFormat(String),
}

/// Hierarchical capability identifier, e.g. `cloudflare.dns.write`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CapId(String);

impl CapId {
    pub const MAX_LEN: usize = 128;

    pub fn new(raw: impl Into<String>) -> Result<Self, CapIdError> {
        let value = raw.into();
        if value.is_empty() {
            return Err(CapIdError::Empty);
        }
        if value.len() > Self::MAX_LEN {
            return Err(CapIdError::TooLong);
        }
        let valid = value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
        if !valid {
            return Err(CapIdError::InvalidFormat(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CapId {
    type Error = CapIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<CapId> for String {
    fn from(value: CapId) -> Self {
        value.0
    }
}

impl fmt::Display for CapId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Non-implying capability verbs. Holding one verb never grants another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapVerb {
    Meta,
    HttpProxy,
    SignOci,
    SignAws,
    #[serde(rename = "github_app")]
    GitHubApp,
    #[serde(rename = "tailscale_oauth")]
    TailscaleOAuth,
    SshSign,
    BrowserFill,
    CookieRead,
    ExecInject,
    Reveal,
}

impl CapVerb {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Meta => "meta",
            Self::HttpProxy => "http_proxy",
            Self::SignOci => "sign_oci",
            Self::SignAws => "sign_aws",
            Self::GitHubApp => "github_app",
            Self::TailscaleOAuth => "tailscale_oauth",
            Self::SshSign => "ssh_sign",
            Self::BrowserFill => "browser_fill",
            Self::CookieRead => "cookie_read",
            Self::ExecInject => "exec_inject",
            Self::Reveal => "reveal",
        }
    }
}

impl fmt::Display for CapVerb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalTier {
    Auto,
    SignedApproval,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingState {
    Active,
    PendingOnboarding,
}

/// Value-free capability catalog entry exposed to agents via `agent.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CatalogEntry {
    pub id: CapId,
    pub verb: CapVerb,
    pub description: String,
    pub target: Option<String>,
    pub methods: Vec<String>,
    pub approval_tier: ApprovalTier,
    pub state: PendingState,
    pub default_ttl_secs: u64,
    pub default_max_uses: Option<u32>,
}

/// Value-free active lease status summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LeaseSummary {
    pub lease_id: String,
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub thread_id: String,
    pub remaining_ttl_secs: u64,
    pub remaining_uses: Option<u32>,
    pub approved_by_key_id: Option<String>,
}
