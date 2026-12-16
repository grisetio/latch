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

/// Protocol-neutral, non-implying capability verbs. Holding one verb never grants another.
///
/// Vendor and protocol-specific HTTP mechanisms live in [`AuthScheme`], not here. Only the
/// canonical snake_case names are accepted on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapVerb {
    Discover,
    Http,
    Exec,
    Ssh,
    BrowserFill,
    BrowserPasskey,
    BrowserCapture,
    BrowserSession,
    Generate,
    Reveal,
}

impl CapVerb {
    pub const ALL: [Self; 10] = [
        Self::Discover,
        Self::Http,
        Self::Exec,
        Self::Ssh,
        Self::BrowserFill,
        Self::BrowserPasskey,
        Self::BrowserCapture,
        Self::BrowserSession,
        Self::Generate,
        Self::Reveal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discover => "discover",
            Self::Http => "http",
            Self::Exec => "exec",
            Self::Ssh => "ssh",
            Self::BrowserFill => "browser_fill",
            Self::BrowserPasskey => "browser_passkey",
            Self::BrowserCapture => "browser_capture",
            Self::BrowserSession => "browser_session",
            Self::Generate => "generate",
            Self::Reveal => "reveal",
        }
    }
}

impl fmt::Display for CapVerb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthSchemeError {
    #[error("auth scheme must not be empty")]
    Empty,
    #[error("auth scheme exceeds maximum length of 64 characters")]
    TooLong,
    #[error(
        "auth scheme `{0}` must be lowercase ASCII letters, digits, `_` or `-` in non-empty `.`-separated segments"
    )]
    InvalidFormat(String),
    #[error("custom auth scheme `{0}` collides with a built-in scheme")]
    ReservedName(String),
}

/// How an `http` capability authenticates outbound requests.
///
/// Built-in schemes have fixed canonical names. Any other well-formed name parses as
/// [`AuthScheme::Custom`], so adding a signer or OAuth flow never changes [`CapVerb`] or breaks
/// wire compatibility.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AuthScheme {
    None,
    Bearer,
    Header,
    Basic,
    PlaceholderSwap,
    AwsSigV4,
    OciRsaSha256,
    GitHubApp,
    OAuth2ClientCredentials,
    OAuth2AuthorizationCode,
    TailscaleOAuth,
    Mtls,
    Custom(String),
}

impl AuthScheme {
    pub const MAX_LEN: usize = 64;

    pub const BUILT_IN: [Self; 12] = [
        Self::None,
        Self::Bearer,
        Self::Header,
        Self::Basic,
        Self::PlaceholderSwap,
        Self::AwsSigV4,
        Self::OciRsaSha256,
        Self::GitHubApp,
        Self::OAuth2ClientCredentials,
        Self::OAuth2AuthorizationCode,
        Self::TailscaleOAuth,
        Self::Mtls,
    ];

    /// Parses a canonical built-in name; other well-formed names become `Custom`.
    pub fn parse(raw: &str) -> Result<Self, AuthSchemeError> {
        if let Some(builtin) = Self::builtin_from_name(raw) {
            return Ok(builtin);
        }
        validate_scheme_name(raw)?;
        Ok(Self::Custom(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Bearer => "bearer",
            Self::Header => "header",
            Self::Basic => "basic",
            Self::PlaceholderSwap => "placeholder_swap",
            Self::AwsSigV4 => "aws.sigv4",
            Self::OciRsaSha256 => "oci.rsa_sha256",
            Self::GitHubApp => "github.app",
            Self::OAuth2ClientCredentials => "oauth2.client_credentials",
            Self::OAuth2AuthorizationCode => "oauth2.authorization_code",
            Self::TailscaleOAuth => "tailscale.oauth",
            Self::Mtls => "mtls",
            Self::Custom(name) => name,
        }
    }

    pub const fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
    }

    /// Checks that a directly constructed value is canonical: a `Custom` name must be well formed
    /// and must not shadow a built-in scheme.
    pub fn validate(&self) -> Result<(), AuthSchemeError> {
        match self {
            Self::Custom(name) => {
                if Self::builtin_from_name(name).is_some() {
                    return Err(AuthSchemeError::ReservedName(name.clone()));
                }
                validate_scheme_name(name)
            }
            Self::None
            | Self::Bearer
            | Self::Header
            | Self::Basic
            | Self::PlaceholderSwap
            | Self::AwsSigV4
            | Self::OciRsaSha256
            | Self::GitHubApp
            | Self::OAuth2ClientCredentials
            | Self::OAuth2AuthorizationCode
            | Self::TailscaleOAuth
            | Self::Mtls => Ok(()),
        }
    }

    fn builtin_from_name(raw: &str) -> Option<Self> {
        let scheme = match raw {
            "none" => Self::None,
            "bearer" => Self::Bearer,
            "header" => Self::Header,
            "basic" => Self::Basic,
            "placeholder_swap" => Self::PlaceholderSwap,
            "aws.sigv4" => Self::AwsSigV4,
            "oci.rsa_sha256" => Self::OciRsaSha256,
            "github.app" => Self::GitHubApp,
            "oauth2.client_credentials" => Self::OAuth2ClientCredentials,
            "oauth2.authorization_code" => Self::OAuth2AuthorizationCode,
            "tailscale.oauth" => Self::TailscaleOAuth,
            "mtls" => Self::Mtls,
            _ => return None,
        };
        Some(scheme)
    }
}

fn validate_scheme_name(raw: &str) -> Result<(), AuthSchemeError> {
    if raw.is_empty() {
        return Err(AuthSchemeError::Empty);
    }
    if raw.len() > AuthScheme::MAX_LEN {
        return Err(AuthSchemeError::TooLong);
    }
    let valid = raw.split('.').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    });
    if !valid {
        return Err(AuthSchemeError::InvalidFormat(raw.to_owned()));
    }
    Ok(())
}

impl std::str::FromStr for AuthScheme {
    type Err = AuthSchemeError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for AuthScheme {
    type Error = AuthSchemeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<AuthScheme> for String {
    fn from(value: AuthScheme) -> Self {
        match value {
            AuthScheme::Custom(name) => name,
            AuthScheme::None
            | AuthScheme::Bearer
            | AuthScheme::Header
            | AuthScheme::Basic
            | AuthScheme::PlaceholderSwap
            | AuthScheme::AwsSigV4
            | AuthScheme::OciRsaSha256
            | AuthScheme::GitHubApp
            | AuthScheme::OAuth2ClientCredentials
            | AuthScheme::OAuth2AuthorizationCode
            | AuthScheme::TailscaleOAuth
            | AuthScheme::Mtls => value.as_str().to_owned(),
        }
    }
}

impl fmt::Display for AuthScheme {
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
    /// How an `http` capability authenticates upstream; absent for other verbs and older peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<AuthScheme>,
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

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn cap_verbs_serialize_canonically_and_roundtrip() -> TestResult {
        for verb in CapVerb::ALL {
            let json = serde_json::to_string(&verb)?;
            assert_eq!(json, format!("\"{}\"", verb.as_str()));
            assert_eq!(verb.to_string(), verb.as_str());
            assert_eq!(serde_json::from_str::<CapVerb>(&json)?, verb);
        }
        Ok(())
    }

    #[test]
    fn legacy_cap_verbs_are_rejected() {
        for legacy in [
            "meta",
            "http_proxy",
            "sign_oci",
            "sign_aws",
            "github_app",
            "tailscale_oauth",
            "exec_inject",
            "ssh_sign",
            "cookie_read",
            "HttpProxy",
            "admin",
        ] {
            assert!(
                serde_json::from_str::<CapVerb>(&format!("\"{legacy}\"")).is_err(),
                "legacy verb `{legacy}` must be rejected"
            );
        }
    }

    #[test]
    fn auth_scheme_builtins_roundtrip_and_validate() -> TestResult {
        for scheme in AuthScheme::BUILT_IN {
            assert!(!scheme.is_custom());
            scheme.validate()?;
            let json = serde_json::to_string(&scheme)?;
            assert_eq!(json, format!("\"{}\"", scheme.as_str()));
            assert_eq!(serde_json::from_str::<AuthScheme>(&json)?, scheme);
            assert_eq!(scheme.as_str().parse::<AuthScheme>()?, scheme);
        }
        let names: Vec<&str> = AuthScheme::BUILT_IN
            .iter()
            .map(AuthScheme::as_str)
            .collect();
        assert_eq!(
            names,
            [
                "none",
                "bearer",
                "header",
                "basic",
                "placeholder_swap",
                "aws.sigv4",
                "oci.rsa_sha256",
                "github.app",
                "oauth2.client_credentials",
                "oauth2.authorization_code",
                "tailscale.oauth",
                "mtls",
            ]
        );
        Ok(())
    }

    #[test]
    fn former_auth_scheme_aliases_are_not_builtins() -> TestResult {
        // Retired signer aliases are ordinary well-formed custom names, never built-ins.
        for former in [
            "inject_header",
            "oci",
            "aws",
            "github_app",
            "tailscale_oauth",
        ] {
            let parsed: AuthScheme = serde_json::from_str(&format!("\"{former}\""))?;
            assert_eq!(parsed, AuthScheme::Custom(former.to_owned()), "{former}");
            assert!(parsed.is_custom());
            parsed.validate()?;
            assert_eq!(serde_json::to_string(&parsed)?, format!("\"{former}\""));
        }
        assert_ne!(AuthScheme::parse("oci")?, AuthScheme::OciRsaSha256);
        Ok(())
    }

    #[test]
    fn auth_scheme_custom_names_are_validated() -> TestResult {
        let custom: AuthScheme = serde_json::from_str("\"acme.hmac-v2\"")?;
        assert_eq!(custom, AuthScheme::Custom("acme.hmac-v2".to_owned()));
        assert!(custom.is_custom());
        custom.validate()?;
        assert_eq!(serde_json::to_string(&custom)?, "\"acme.hmac-v2\"");

        for bad in ["", "Bearer", "acme..x", ".acme", "acme.", "ac me", "acme/x"] {
            assert!(AuthScheme::parse(bad).is_err(), "{bad:?} must be rejected");
            assert!(
                serde_json::from_str::<AuthScheme>(&serde_json::to_string(bad)?).is_err(),
                "{bad:?} must not deserialize"
            );
        }
        assert_eq!(
            AuthScheme::parse(&"a".repeat(65)),
            Err(AuthSchemeError::TooLong)
        );
        assert_eq!(
            AuthScheme::Custom("bearer".to_owned()).validate(),
            Err(AuthSchemeError::ReservedName("bearer".to_owned()))
        );
        assert_eq!(
            AuthScheme::Custom("oci.rsa_sha256".to_owned()).validate(),
            Err(AuthSchemeError::ReservedName("oci.rsa_sha256".to_owned()))
        );
        assert_eq!(
            AuthSchemeError::ReservedName("bearer".to_owned()).to_string(),
            "custom auth scheme `bearer` collides with a built-in scheme"
        );
        AuthScheme::Custom("oci".to_owned()).validate()?;
        assert!(AuthScheme::Custom("Bad".to_owned()).validate().is_err());
        Ok(())
    }

    #[test]
    fn catalog_entry_auth_scheme_is_optional_on_the_wire() -> TestResult {
        let without_scheme = r#"{"id":"cloudflare.dns.write","verb":"http","description":"d","target":null,"methods":[],"approval_tier":"auto","state":"active","default_ttl_secs":60,"default_max_uses":null}"#;
        let entry: CatalogEntry = serde_json::from_str(without_scheme)?;
        assert_eq!(entry.verb, CapVerb::Http);
        assert_eq!(entry.auth_scheme, None);
        let line = serde_json::to_string(&entry)?;
        assert!(!line.contains("auth_scheme"));
        assert!(line.contains(r#""verb":"http""#));

        let with_scheme = CatalogEntry {
            auth_scheme: Some(AuthScheme::AwsSigV4),
            ..entry
        };
        let line = serde_json::to_string(&with_scheme)?;
        assert!(line.contains(r#""auth_scheme":"aws.sigv4""#));
        assert_eq!(serde_json::from_str::<CatalogEntry>(&line)?, with_scheme);
        Ok(())
    }
}
