//! Shared profile paths, process hardening, Unix peer credentials, root-owned key
//! directory verification, and vault master key unsealers.

pub mod fs_guard;
pub mod hardening;
pub mod paths;
pub mod peer_cred;
pub mod process_tree;
pub mod unsealer;

pub use fs_guard::verify_root_owned_dir;
pub use hardening::{HardeningOptions, HardeningReport, SENSITIVE_ENV_VARS, harden_process};
pub use paths::{
    PERSONAL_PROFILE_NAME, ProfilePaths, default_config_dir, default_data_dir,
    default_keys_dir_for_current_user, default_runtime_dir, resolve_client_socket,
    validate_profile_name,
};
pub use peer_cred::{
    PeerIdentity, bind_unix_socket_secure, chown_socket_group, current_gid, current_uid,
    ensure_socket_dir, peer_identity, read_secret_line, resolve_group_gid, set_socket_permissions,
    verify_socket_owner,
};
pub use process_tree::{
    MAX_ANCESTRY_HOPS, ProcessIdentity, ProcessInfo, TaintDecision, TaintTable,
    enable_child_subreaper, process_info,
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

/// Run a test that changes process-wide kernel state in a fresh copy of the test binary.
#[cfg(all(test, target_os = "linux"))]
fn in_subprocess(
    check: fn() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    const CHILD: &str = "LATCH_PLATFORM_TEST_CHILD";
    let thread = std::thread::current();
    let name = thread.name().ok_or("missing test thread name")?;
    let marker = format!("completed {name}");
    if std::env::var(CHILD).as_deref() == Ok(name) {
        check()?;
        println!("{marker}");
        return Ok(());
    }

    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .output()?;
    // libtest also exits successfully when a filter matches no tests.
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains(&marker),
        "subprocess did not complete {name}: {output:?}"
    );
    Ok(())
}
