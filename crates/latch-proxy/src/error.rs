//! Error types for `latch-proxy`.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("TLS/CA error: {0}")]
    Tls(String),
    #[error("SSRF blocked target IP {ip}: {reason}")]
    SsrfBlocked { ip: String, reason: &'static str },
    #[error("DNS resolution failed for `{host}`: {reason}")]
    DnsResolution { host: String, reason: String },
    #[error("outbound secret exfiltration blocked: {0}")]
    SecretLeakBlocked(String),
    #[error("policy check denied: {0}")]
    PolicyDenied(String),
    #[error("SNI / Host mismatch: {0}")]
    SniHostMismatch(String),
    #[error("signer error: {0}")]
    Signer(String),
    #[error("upstream response rejected (502): {0}")]
    BadGateway(String),
    #[error("token exchange failed: {0}")]
    TokenExchange(String),
}
