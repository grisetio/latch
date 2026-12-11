//! OS-specific security primitives for `latchd`: process hardening, Unix peer credentials,
//! root-owned key directory verification, and vault master key unsealers.

pub mod fs_guard;
pub mod hardening;
pub mod peer_cred;
pub mod unsealer;

pub use fs_guard::verify_root_owned_dir;
pub use hardening::{HardeningOptions, HardeningReport, SENSITIVE_ENV_VARS, harden_process};
pub use peer_cred::{
    PeerIdentity, bind_unix_socket_secure, chown_socket_group, current_gid, current_uid,
    ensure_socket_dir, peer_identity, read_secret_line, resolve_group_gid, set_socket_permissions,
    verify_socket_owner,
};
pub use unsealer::{
    AgeSeUnsealer, KeyUnsealer, MemoryUnsealer, PassphraseUnsealer, seal_master_key_with_passphrase,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("OS call `{op}` failed: {source}")]
    OsCall {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("insecure key directory or file at `{path}`: {reason}")]
    InsecurePath { path: String, reason: String },
    #[error("key unseal failed: {0}")]
    Unseal(String),
    #[error("crypto error during key unseal: {0}")]
    Crypto(#[from] latch_crypto::CryptoError),
}
