//! Dual reverse HTTP proxy and forward HTTPS MITM proxy with dial-time SSRF checks,
//! outbound leak scanning, chunk-safe streaming response redaction, and protocol-native signers.

pub mod ca;
pub mod error;
pub mod redactor;
pub mod server;
pub mod signers;
pub mod ssrf;

pub use ca::{SessionCa, build_upstream_tls_config};
pub use error::ProxyError;
pub use redactor::{SecretRegistry, StreamingRedactor, scan_outbound_for_leaks};
pub use server::{
    AllowAllAuthorizer, AuthContext, AuthDecision, CapturedOAuthEntry, CredentialInjection,
    DEFAULT_MAX_REQUEST_BODY_BYTES, ForwardProxyServer, ForwardRoute,
    MAX_CONFIGURABLE_REQUEST_BODY_BYTES, OAuthCaptureAction, OAuthCaptureCallback, OAuthTokenMap,
    ProxyAuthorizer, ProxyRoutingTable, ProxySharedState, ReverseProxyServer, ReverseRoute,
};
pub use signers::aws::{AwsSignerConfig, verify_sigv4_signature};
pub use signers::github_app::GitHubAppMinter;
pub use signers::oauth_capture::{CapturedOAuthTokens, OAuthCaptureResult, inspect_and_capture};
pub use signers::oci::{OciSignerConfig, verify_oci_signature};
pub use signers::tailscale::TailscaleOAuthExchanger;
pub use ssrf::{SsrfPolicy, check_ip_allowed, resolve_and_connect};
