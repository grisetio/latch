//! Profile names, default directories and client socket selection shared by Latch programs.

use crate::current_uid;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The only profile whose files live directly under the Latch roots.
pub const PERSONAL_PROFILE_NAME: &str = "personal";

/// Accept a single ASCII path component matching `^[a-z0-9][a-z0-9_-]{0,31}$`.
pub fn validate_profile_name(name: &str) -> Result<(), String> {
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return Err("profile name must not be empty".to_owned());
    };
    if name.len() > 32 {
        return Err("profile name exceeds maximum length of 32 characters".to_owned());
    }
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !alphanumeric(first)
        || !rest
            .iter()
            .all(|&b| alphanumeric(b) || matches!(b, b'_' | b'-'))
    {
        return Err("profile name must match ^[a-z0-9][a-z0-9_-]{0,31}$".to_owned());
    }
    Ok(())
}

fn env_dir(value: Option<impl Into<PathBuf>>) -> Option<PathBuf> {
    value.map(Into::into).filter(|p| !p.as_os_str().is_empty())
}

/// Resolve the runtime root from the process environment.
pub fn default_runtime_dir() -> PathBuf {
    default_runtime_dir_with(|key| std::env::var_os(key), current_uid())
}

/// Resolve the runtime root with a supplied environment and effective UID.
pub fn default_runtime_dir_with<S: Into<PathBuf>>(
    env: impl Fn(&str) -> Option<S>,
    uid: u32,
) -> PathBuf {
    if let Some(xdg) = env_dir(env("XDG_RUNTIME_DIR")) {
        return xdg.join("latch");
    }
    if let Some(home) = env_dir(env("HOME")) {
        return home.join(if cfg!(target_os = "macos") {
            "Library/Caches/latch"
        } else {
            ".cache/latch"
        });
    }
    PathBuf::from(format!("/tmp/latch-{uid}"))
}

fn user_dir<S: Into<PathBuf>>(
    env: impl Fn(&str) -> Option<S>,
    uid: u32,
    xdg_var: &str,
    home_suffix: &str,
) -> PathBuf {
    let base = env_dir(env(xdg_var)).unwrap_or_else(|| {
        env_dir(env("HOME"))
            .unwrap_or_else(|| PathBuf::from(format!("/tmp/latch-home-{uid}")))
            .join(home_suffix)
    });
    base.join("latch")
}

/// Resolve the configuration root under `XDG_CONFIG_HOME` or `~/.config`.
pub fn default_config_dir() -> PathBuf {
    default_config_dir_with(|key| std::env::var_os(key), current_uid())
}

/// Resolve the configuration root with a supplied environment and effective UID.
pub fn default_config_dir_with<S: Into<PathBuf>>(
    env: impl Fn(&str) -> Option<S>,
    uid: u32,
) -> PathBuf {
    user_dir(env, uid, "XDG_CONFIG_HOME", ".config")
}

/// Resolve the data root under `XDG_DATA_HOME` or `~/.local/share`.
pub fn default_data_dir() -> PathBuf {
    default_data_dir_with(|key| std::env::var_os(key), current_uid())
}

/// Resolve the data root with a supplied environment and effective UID.
pub fn default_data_dir_with<S: Into<PathBuf>>(
    env: impl Fn(&str) -> Option<S>,
    uid: u32,
) -> PathBuf {
    user_dir(env, uid, "XDG_DATA_HOME", ".local/share")
}

/// Default paths for one validated profile. Construction does no filesystem I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilePaths {
    pub profile: String,
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub agent_socket: PathBuf,
    pub admin_socket: PathBuf,
    pub browser_socket: PathBuf,
    pub ssh_agent_socket: PathBuf,
    pub vault_db: PathBuf,
    pub audit_log: PathBuf,
    pub audit_anchor: PathBuf,
    pub sealed_master_key: PathBuf,
    pub se_identity_file: PathBuf,
    pub pending_keys_dir: PathBuf,
}

impl ProfilePaths {
    /// Resolve a profile using the current user's default directories.
    pub fn for_profile(profile: &str) -> Result<Self, String> {
        Self::for_profile_with_base(
            profile,
            &default_config_dir(),
            &default_data_dir(),
            &default_runtime_dir(),
        )
    }

    /// Each root is already Latch-specific. Only named profiles add `profiles/<name>`.
    pub fn for_profile_with_base(
        profile: &str,
        config_root: &Path,
        data_root: &Path,
        runtime_root: &Path,
    ) -> Result<Self, String> {
        validate_profile_name(profile)?;
        let directory = |root: &Path| {
            if profile == PERSONAL_PROFILE_NAME {
                root.to_path_buf()
            } else {
                root.join("profiles").join(profile)
            }
        };
        let data_dir = directory(data_root);
        let runtime_dir = directory(runtime_root);
        Ok(Self {
            profile: profile.to_owned(),
            config_file: directory(config_root).join("latch.toml"),
            agent_socket: runtime_dir.join("agent.sock"),
            admin_socket: runtime_dir.join("admin.sock"),
            browser_socket: runtime_dir.join("browser.sock"),
            ssh_agent_socket: runtime_dir.join("ssh-agent.sock"),
            vault_db: data_dir.join("vault.sqlite"),
            audit_log: data_dir.join("audit.jsonl"),
            audit_anchor: data_dir.join("audit.head"),
            sealed_master_key: data_dir.join("master-key.age"),
            se_identity_file: data_dir.join("se-identity.txt"),
            pending_keys_dir: data_dir.join("pending-keys"),
            data_dir,
            runtime_dir,
        })
    }
}

fn username_segment(value: &str) -> Option<&str> {
    let name = value.trim();
    if matches!(name, "" | "." | "..")
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return None;
    }
    Some(name)
}

/// Resolve a single directory name using `USER`, `LOGNAME`, `id -un`, then the effective UID.
pub fn current_username() -> String {
    for key in ["USER", "LOGNAME"] {
        if let Ok(value) = std::env::var(key)
            && let Some(name) = username_segment(&value)
        {
            return name.to_owned();
        }
    }
    if let Ok(output) = Command::new("id").arg("-un").stdin(Stdio::null()).output()
        && output.status.success()
        && let Ok(value) = std::str::from_utf8(&output.stdout)
        && let Some(name) = username_segment(value)
    {
        return name.to_owned();
    }
    format!("uid-{}", current_uid())
}

/// The current user's directory of enrolled approval keys.
pub fn default_keys_dir_for_current_user() -> PathBuf {
    Path::new("/etc/latch/keys").join(current_username())
}

/// Choose a client socket for a validated profile. Pass the explicit flag separately
/// from the ambient socket variable, even when the argument parser combines them.
/// Only `personal` uses that variable. All profiles consult their own configuration
/// before falling back to the corresponding socket from [`ProfilePaths`].
pub fn resolve_client_socket(
    profile: &str,
    explicit: Option<&Path>,
    personal_env: Option<&Path>,
    configured: Option<&Path>,
    runtime_default: &Path,
) -> PathBuf {
    let ambient = personal_env
        .filter(|_| profile == PERSONAL_PROFILE_NAME)
        .map(|path| path.to_str().map_or(path, |s| Path::new(s.trim())))
        .filter(|path| !path.as_os_str().is_empty());
    explicit
        .or(ambient)
        .or(configured.filter(|path| !path.as_os_str().is_empty()))
        .unwrap_or(runtime_default)
        .to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(profile: &str) -> Result<ProfilePaths, String> {
        ProfilePaths::for_profile_with_base(
            profile,
            Path::new("/settings"),
            Path::new("/state/latch"),
            Path::new("/run/custom"),
        )
    }

    #[test]
    fn personal_uses_the_supplied_roots_directly() -> Result<(), String> {
        let personal = paths("personal")?;
        assert_eq!(personal.profile, PERSONAL_PROFILE_NAME);
        assert_eq!(personal.config_file, Path::new("/settings/latch.toml"));
        assert_eq!(personal.data_dir, Path::new("/state/latch"));
        assert_eq!(personal.runtime_dir, Path::new("/run/custom"));
        assert_eq!(personal.agent_socket, Path::new("/run/custom/agent.sock"));
        assert_eq!(personal.vault_db, Path::new("/state/latch/vault.sqlite"));
        Ok(())
    }

    #[test]
    fn named_profiles_scope_every_file_and_socket() -> Result<(), String> {
        let work = paths("client-acme_01")?;
        let data = Path::new("/state/latch/profiles/client-acme_01");
        let runtime = Path::new("/run/custom/profiles/client-acme_01");
        assert_eq!(work.profile, "client-acme_01");
        assert_eq!(
            work.config_file,
            Path::new("/settings/profiles/client-acme_01/latch.toml")
        );
        assert_eq!(work.data_dir, data);
        assert_eq!(work.runtime_dir, runtime);
        assert_eq!(work.agent_socket, runtime.join("agent.sock"));
        assert_eq!(work.admin_socket, runtime.join("admin.sock"));
        assert_eq!(work.browser_socket, runtime.join("browser.sock"));
        assert_eq!(work.ssh_agent_socket, runtime.join("ssh-agent.sock"));
        assert_eq!(work.vault_db, data.join("vault.sqlite"));
        assert_eq!(work.audit_log, data.join("audit.jsonl"));
        assert_eq!(work.audit_anchor, data.join("audit.head"));
        assert_eq!(work.sealed_master_key, data.join("master-key.age"));
        assert_eq!(work.se_identity_file, data.join("se-identity.txt"));
        assert_eq!(work.pending_keys_dir, data.join("pending-keys"));
        Ok(())
    }

    #[test]
    fn default_is_a_named_profile_in_the_current_environment() -> Result<(), String> {
        let paths = ProfilePaths::for_profile("default")?;
        assert_eq!(
            paths.config_file,
            default_config_dir().join("profiles/default/latch.toml")
        );
        assert_eq!(paths.data_dir, default_data_dir().join("profiles/default"));
        assert_eq!(
            paths.runtime_dir,
            default_runtime_dir().join("profiles/default")
        );
        Ok(())
    }

    #[test]
    fn both_constructors_enforce_the_daemon_profile_grammar() {
        for valid in ["0", "a", "1_a-b", "personal", &"z".repeat(32)] {
            assert!(validate_profile_name(valid).is_ok(), "{valid:?}");
            assert!(paths(valid).is_ok(), "{valid:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "/",
            "/tmp",
            "../work",
            "a/b",
            "a\\b",
            "a.b",
            "_a",
            "-a",
            "Work",
            "aB",
            "á",
            "work ",
            " a",
            "a b",
            "a\0b",
            "a\nb",
            "a\t",
            "a\u{7f}",
            &"a".repeat(33),
        ] {
            assert!(validate_profile_name(bad).is_err(), "{bad:?}");
            assert!(ProfilePaths::for_profile(bad).is_err(), "{bad:?}");
            assert!(paths(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn runtime_prefers_xdg_then_home_then_a_per_uid_directory() {
        let resolve = |xdg, home| {
            default_runtime_dir_with(
                |key| match key {
                    "XDG_RUNTIME_DIR" => xdg,
                    "HOME" => home,
                    _ => None,
                },
                501,
            )
        };
        assert_eq!(
            resolve(Some("/runtime"), Some("/home/a")),
            Path::new("/runtime/latch")
        );
        let cache = if cfg!(target_os = "macos") {
            "/home/a/Library/Caches/latch"
        } else {
            "/home/a/.cache/latch"
        };
        assert_eq!(resolve(Some(""), Some("/home/a")), Path::new(cache));
        assert_eq!(resolve(None, Some("/home/a")), Path::new(cache));
        assert_eq!(resolve(None, None), Path::new("/tmp/latch-501"));
        assert_eq!(resolve(Some(""), Some("")), Path::new("/tmp/latch-501"));
    }

    #[test]
    fn config_and_data_respect_xdg_and_fall_back_to_home() {
        let xdg = |key: &str| match key {
            "XDG_CONFIG_HOME" => Some("/cfg"),
            "XDG_DATA_HOME" => Some("/data"),
            "HOME" => Some("/home/a"),
            _ => None,
        };
        assert_eq!(default_config_dir_with(xdg, 42), Path::new("/cfg/latch"));
        assert_eq!(default_data_dir_with(xdg, 42), Path::new("/data/latch"));
        let home = |key: &str| Some(if key == "HOME" { "/home/a" } else { "" });
        assert_eq!(
            default_config_dir_with(home, 42),
            Path::new("/home/a/.config/latch")
        );
        assert_eq!(
            default_data_dir_with(home, 42),
            Path::new("/home/a/.local/share/latch")
        );
        assert_eq!(
            default_config_dir_with(|_| None::<String>, 42),
            Path::new("/tmp/latch-home-42/.config/latch")
        );
        assert_eq!(
            default_data_dir_with(|_| Some(""), 42),
            Path::new("/tmp/latch-home-42/.local/share/latch")
        );
    }

    #[test]
    fn key_directory_stays_under_the_enrollment_root() {
        assert_eq!(username_segment(" alice.smith-1\n"), Some("alice.smith-1"));
        for bad in ["", " ", ".", "..", "/tmp", "../bob", "a\\b", "a\0b", "a\nb"] {
            assert!(username_segment(bad).is_none(), "{bad:?}");
        }
        let keys = default_keys_dir_for_current_user();
        assert_eq!(keys.parent(), Some(Path::new("/etc/latch/keys")));
    }

    #[test]
    fn only_personal_uses_ambient_sockets_between_flag_and_config() -> Result<(), String> {
        let flag = Path::new("/explicit.sock");
        let env = Path::new("/personal.sock");
        let cfg = Path::new("/configured.sock");
        for profile in ["personal", "work", "default"] {
            let paths = paths(profile)?;
            let fallback = &paths.agent_socket;
            let resolve = |flag, env, cfg| resolve_client_socket(profile, flag, env, cfg, fallback);
            assert_eq!(resolve(Some(flag), Some(env), Some(cfg)), flag);
            assert_eq!(resolve(None, None, Some(cfg)), cfg);
            assert_eq!(resolve(None, None, None), *fallback);
            assert_eq!(
                resolve(None, Some(Path::new(" ")), Some(Path::new(""))),
                *fallback
            );
            if profile == "personal" {
                assert_eq!(resolve(None, Some(env), Some(cfg)), env);
                assert_eq!(
                    resolve(None, Some(Path::new(" /personal.sock ")), None),
                    env
                );
            } else {
                assert_eq!(resolve(None, Some(env), Some(cfg)), cfg);
                assert_eq!(resolve(None, Some(env), None), *fallback);
            }
        }
        Ok(())
    }
}
