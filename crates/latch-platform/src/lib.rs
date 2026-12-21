pub mod fs_guard;
pub mod hardening;
pub mod paths;
pub mod peer_cred;
pub mod process_tree;
pub mod unsealer;

pub const O_NOFOLLOW_FLAG: i32 = libc::O_NOFOLLOW;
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
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains(&marker),
        "subprocess did not complete {name}: {output:?}"
    );
    Ok(())
}

#[cfg(test)]
mod manifest_lint_parity_tests {
    const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");
    const PLATFORM_MANIFEST: &str = include_str!("../Cargo.toml");
    const WORKSPACE_UNSAFE_CODE: &str = r#"unsafe_code = "forbid""#;
    const PLATFORM_UNSAFE_CODE: &str = r#"unsafe_code = "deny""#;

    fn table_entries<'a>(manifest: &'a str, header: &str) -> Vec<&'a str> {
        manifest
            .lines()
            .map(str::trim)
            .skip_while(|line| *line != header)
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    }

    #[test]
    fn platform_lints_match_workspace_except_unsafe_code_is_deny() {
        for section in ["rust", "rustdoc", "clippy"] {
            let workspace =
                table_entries(WORKSPACE_MANIFEST, &format!("[workspace.lints.{section}]"));
            let platform = table_entries(PLATFORM_MANIFEST, &format!("[lints.{section}]"));
            assert!(
                !workspace.is_empty(),
                "workspace [lints.{section}] is empty"
            );
            let expected: Vec<&str> = workspace
                .iter()
                .map(|line| {
                    if *line == WORKSPACE_UNSAFE_CODE {
                        PLATFORM_UNSAFE_CODE
                    } else {
                        line
                    }
                })
                .collect();
            assert_eq!(
                platform, expected,
                "[lints.{section}] diverged from workspace"
            );
        }
        assert!(
            table_entries(WORKSPACE_MANIFEST, "[workspace.lints.rust]")
                .contains(&WORKSPACE_UNSAFE_CODE)
        );
    }
}
