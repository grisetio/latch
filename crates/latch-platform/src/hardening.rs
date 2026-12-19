use crate::PlatformError;

pub const SENSITIVE_ENV_VARS: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_API_KEY",
    "BW_SESSION",
    "BW_PASSWORD",
    "BW_CLIENTSECRET",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "STRIPE_API_KEY",
    "TS_API_KEY",
    "TS_OAUTH_SECRET",
    "OCI_CLI_KEY_CONTENT",
    "SSH_AUTH_SOCK",
];

#[derive(Clone, Debug, Default)]
pub struct HardeningOptions {
    pub allow_debugger_attach: bool,
    pub skip_env_scrub: bool,
    pub extra_env_vars_to_scrub: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardeningReport {
    pub rlimit_core_zeroed: bool,
    pub debugger_attach_blocked: bool,
    pub env_vars_scrubbed: usize,
}

pub fn harden_process(opts: &HardeningOptions) -> Result<HardeningReport, PlatformError> {
    disable_core_dumps()?;
    let debugger_attach_blocked = if opts.allow_debugger_attach {
        false
    } else {
        block_debugger_attach()?;
        true
    };
    let env_vars_scrubbed = if opts.skip_env_scrub {
        0
    } else {
        scrub_sensitive_env(&opts.extra_env_vars_to_scrub)
    };

    Ok(HardeningReport {
        rlimit_core_zeroed: true,
        debugger_attach_blocked,
        env_vars_scrubbed,
    })
}

fn disable_core_dumps() -> Result<(), PlatformError> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    #[expect(
        unsafe_code,
        reason = "setrlimit(RLIMIT_CORE, 0) is a standard POSIX syscall with valid stack pointer"
    )]
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc != 0 {
        return Err(PlatformError::OsCall {
            op: "setrlimit(RLIMIT_CORE)",
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn block_debugger_attach() -> Result<(), PlatformError> {
    #[expect(
        unsafe_code,
        reason = "ptrace(PT_DENY_ATTACH) is the documented macOS syscall to prevent debugger attachment"
    )]
    let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc != 0 {
        return Err(PlatformError::OsCall {
            op: "ptrace(PT_DENY_ATTACH)",
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn block_debugger_attach() -> Result<(), PlatformError> {
    #[expect(
        unsafe_code,
        reason = "prctl(PR_SET_DUMPABLE, 0) is the documented Linux syscall to disable ptrace/core dumps"
    )]
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(PlatformError::OsCall {
            op: "prctl(PR_SET_DUMPABLE)",
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn block_debugger_attach() -> Result<(), PlatformError> {
    Ok(())
}

fn scrub_sensitive_env(extra: &[String]) -> usize {
    let mut removed = 0usize;
    for &key in SENSITIVE_ENV_VARS {
        if std::env::var_os(key).is_some() {
            #[expect(
                unsafe_code,
                reason = "remove_var is called single-threaded during daemon startup before spawning threads"
            )]
            unsafe {
                std::env::remove_var(key);
            }
            removed += 1;
        }
    }
    for key in extra {
        if std::env::var_os(key).is_some() {
            #[expect(
                unsafe_code,
                reason = "remove_var is called single-threaded during daemon startup before spawning threads"
            )]
            unsafe {
                std::env::remove_var(key);
            }
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_clears_linux_dumpability() -> Result<(), Box<dyn std::error::Error>> {
        use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

        crate::in_subprocess(|| {
            set_dumpable_behavior(DumpableBehavior::Dumpable)?;
            assert_eq!(dumpable_behavior()?, DumpableBehavior::Dumpable);
            let report = harden_process(&HardeningOptions {
                skip_env_scrub: true,
                ..HardeningOptions::default()
            })?;
            assert!(report.debugger_attach_blocked);
            assert_eq!(
                dumpable_behavior()?,
                DumpableBehavior::NotDumpable,
                "rustix reads PR_GET_DUMPABLE directly from the kernel"
            );
            Ok(())
        })
    }

    #[test]
    fn disables_core_dumps_without_breaking_test_runner() -> Result<(), PlatformError> {
        let report = harden_process(&HardeningOptions {
            allow_debugger_attach: true,
            skip_env_scrub: true,
            extra_env_vars_to_scrub: Vec::new(),
        })?;
        assert!(report.rlimit_core_zeroed);
        assert!(!report.debugger_attach_blocked);

        let mut current = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        #[expect(
            unsafe_code,
            reason = "getrlimit(RLIMIT_CORE) verifies RLIMIT_CORE=0 in unit test"
        )]
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut current) };
        assert_eq!(rc, 0);
        assert_eq!(current.rlim_cur, 0);
        Ok(())
    }
}
