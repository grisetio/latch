mod alias_providers;
mod browser;
pub mod config;
pub mod daemon;
pub mod elevation;
pub mod scope;
pub mod sockets;
pub mod state;

pub use config::{
    AliasProviderConfig, AliasProviderKind, ApproverConfig, BackupConfig, BackupKeyMode,
    BackupTargetConfig, BitwardenConfig, CapabilityConfig, DaemonConfig, DaemonSection,
    FleetTargetConfig, ScopedListenerConfig, StarterApprover, StarterSpec, StarterUnseal,
    StarterVault, UnsealMode, VaultBackend, VaultConfig, VaultProviderConfig,
    canonicalize_handover_output_path, default_runtime_dir, format_handover_export_target,
    validate_age_recipient, validate_pq_age_recipient, validate_profile_name,
    validate_ssh_destination, verify_age_pq_only_header,
};
pub use daemon::{DaemonHandle, LatchDaemon};
pub use elevation::{ElevationSocketMessage, ElevationSocketRequest, ElevationSocketResult};
pub use latch_protocol::AuthScheme;
pub use scope::{ListenerScope, ScopedSshBackend};
pub use state::DaemonState;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("platform error: {0}")]
    Platform(#[from] latch_platform::PlatformError),
    #[error("crypto error: {0}")]
    Crypto(#[from] latch_crypto::CryptoError),
    #[error("bitwarden error: {0}")]
    Bitwarden(#[from] latch_bitwarden::BitwardenError),
    #[error("vault error: {0}")]
    Vault(#[from] latch_vault::VaultError),
    #[error("policy error: {0}")]
    Policy(#[from] latch_policy::PolicyError),
    #[error("audit error: {0}")]
    Audit(#[from] latch_policy::AuditVerifyError),
    #[error("proxy error: {0}")]
    Proxy(#[from] latch_proxy::ProxyError),
    #[error("SSH agent error: {0}")]
    Ssh(#[from] latch_ssh::SshAgentError),
    #[error("protocol error: {0}")]
    Protocol(#[from] latch_protocol::ProtocolError),
    #[error("approval verification failed: {0}")]
    Approval(String),
}
