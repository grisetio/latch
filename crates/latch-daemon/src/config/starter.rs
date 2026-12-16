//! Configuration shared by profile creation and first-time setup.

use super::*;
use latch_platform::paths::ProfilePaths;
use sha2::{Digest as _, Sha256};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

#[derive(Clone, Debug)]
pub enum StarterVault {
    Local,
    /// Mirror personal Login items only. No organization or folder is selected.
    Bitwarden {
        base_url: String,
        email: Option<String>,
        device_identifier: String,
    },
    Deadbolt {
        socket_path: Option<PathBuf>,
    },
}

#[derive(Clone, Debug)]
pub enum StarterApprover {
    None,
    SecureEnclave {
        binary: Option<PathBuf>,
        key_file: PathBuf,
    },
    Fido2 {
        device: Option<String>,
    },
    Relay {
        name: String,
        socket_path: PathBuf,
    },
}

impl StarterApprover {
    fn into_config(self) -> Option<ApproverConfig> {
        Some(match self {
            Self::None => return None,
            Self::SecureEnclave { binary, key_file } => ApproverConfig::LocalSecureEnclave {
                name: "secure-enclave".into(),
                binary: binary.unwrap_or_else(|| "latch-se-approver".into()),
                key_file,
            },
            Self::Fido2 { device } => ApproverConfig::LocalFido2 {
                name: "fido2".into(),
                device: device.map(PathBuf::from),
            },
            Self::Relay { name, socket_path } => ApproverConfig::RelaySocket {
                name,
                socket: socket_path,
            },
        })
    }
}

#[derive(Clone, Debug)]
pub enum StarterUnseal {
    /// Leave the unseal choice unspecified for later profile setup.
    None,
    Passphrase,
    AgeSe {
        age_identity_file: PathBuf,
        sealed_master_key_file: PathBuf,
        age_bin: Option<PathBuf>,
    },
}

#[derive(Clone, Debug)]
pub struct StarterSpec {
    pub paths: ProfilePaths,
    pub vault: StarterVault,
    pub approvers: Vec<StarterApprover>,
    pub keys_dirs: Vec<PathBuf>,
    /// Loopback ports in (reverse, forward) order. None disables both proxies.
    pub proxy_ports: Option<(u16, u16)>,
    pub allow_vault_browser_fill: bool,
    pub enable_browser_socket: bool,
    pub unseal: StarterUnseal,
    pub backup: Option<BackupConfig>,
}

impl DaemonConfig {
    /// Build and validate a profile without creating files or provisioning keys.
    pub fn starter(spec: StarterSpec) -> Result<Self, DaemonError> {
        let paths = spec.paths;
        let hostname = current_hostname();
        let machine_id = latch_protocol::b64::encode(&Sha256::digest(
            format!("{hostname}:{}", paths.profile).as_bytes(),
        ));
        let loopback = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (unseal_mode, age_se_identity_path, sealed_master_key_path, age_bin) = match spec.unseal
        {
            StarterUnseal::None => (None, None, None, None),
            StarterUnseal::Passphrase => (Some(UnsealMode::Passphrase), None, None, None),
            StarterUnseal::AgeSe {
                age_identity_file,
                sealed_master_key_file,
                age_bin,
            } => (
                Some(UnsealMode::AgeSe),
                Some(age_identity_file),
                Some(sealed_master_key_file),
                age_bin,
            ),
        };
        let daemon = DaemonSection {
            agent_socket: paths.agent_socket,
            browser_socket: spec.enable_browser_socket.then_some(paths.browser_socket),
            admin_socket: paths.admin_socket,
            ssh_agent_socket: Some(paths.ssh_agent_socket),
            reverse_proxy_addr: spec.proxy_ports.map(|(port, _)| loopback(port)),
            forward_proxy_addr: spec.proxy_ports.map(|(_, port)| loopback(port)),
            vault_db_path: paths.vault_db,
            audit_log_path: paths.audit_log,
            audit_head_path: paths.audit_anchor,
            keys_dirs: spec.keys_dirs,
            blocked_env_prefixes: default_blocked_env_prefixes(),
            default_adhoc_route_tier: signed_approval(),
            default_inject_file_tier: signed_approval(),
            default_credential_helper_tier: signed_approval(),
            backup_dir: None,
            user: default_user(),
            hostname,
            machine_id,
            browser_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            allow_non_root_keys_dir: false,
            allow_debugger_attach: false,
            allow_loopback_proxy_targets: false,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            browser_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            unseal_mode,
            age_se_identity_path,
            sealed_master_key_path,
            age_bin,
            profile: Some(paths.profile),
            allow_vault_browser_fill: spec.allow_vault_browser_fill,
            default_browser_fill_tier: default_browser_fill_tier(),
            default_vault_exec_tier: default_vault_exec_tier(),
            capture_exec_approval_tier: default_capture_exec_approval_tier(),
            capture_save_approval_tier: default_capture_save_approval_tier(),
            generate_login_approval_tier: default_generate_login_approval_tier(),
            generate_alias_approval_tier: default_generate_alias_approval_tier(),
            auto_sync_interval_secs: None,
        };
        let mut vaults = Vec::new();
        let mut bitwarden = None;
        let backend = match spec.vault {
            StarterVault::Local => VaultBackend::Local,
            StarterVault::Bitwarden {
                base_url,
                email,
                device_identifier,
            } => {
                if !url::Url::parse(&base_url).is_ok_and(|url| {
                    matches!(url.scheme(), "http" | "https")
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                }) {
                    return Err(DaemonError::Config(
                        "bitwarden.base_url must be an HTTP(S) base URL without credentials, query or fragment".into(),
                    ));
                }
                bitwarden = Some(BitwardenConfig {
                    base_url,
                    device_identifier,
                    allowed_collection_ids: Vec::new(),
                    allowed_folder_ids: Vec::new(),
                    capture_folder_id: None,
                    login_folder_id: None,
                    include_personal_logins: true,
                    email: email
                        .map(|email| email.trim().to_owned())
                        .filter(|email| !email.is_empty()),
                    api_client_id: None,
                    test_kdf_policy: false,
                });
                VaultBackend::Bitwarden
            }
            StarterVault::Deadbolt { socket_path } => {
                vaults.push(VaultProviderConfig::Deadbolt {
                    id: "deadbolt".into(),
                    default: true,
                    socket_path,
                });
                VaultBackend::Local
            }
        };
        let cfg = Self {
            config_version: default_config_version(),
            approvers: spec
                .approvers
                .into_iter()
                .filter_map(StarterApprover::into_config)
                .collect(),
            vaults,
            daemon,
            vault: Some(VaultConfig { backend }),
            bitwarden,
            backup: spec.backup,
            capabilities: Vec::new(),
            alias_providers: Vec::new(),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn current_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let output = Command::new("hostname")
                .stdin(Stdio::null())
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            String::from_utf8(output.stdout).ok()
        })
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(default_hostname)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn spec() -> TestResult<StarterSpec> {
        Ok(StarterSpec {
            paths: ProfilePaths::for_profile_with_base(
                "team",
                Path::new("/config"),
                Path::new("/data"),
                Path::new("/runtime"),
            )?,
            vault: StarterVault::Local,
            approvers: Vec::new(),
            keys_dirs: vec!["/etc/latch/keys/alice".into()],
            proxy_ports: None,
            allow_vault_browser_fill: false,
            enable_browser_socket: false,
            unseal: StarterUnseal::None,
            backup: None,
        })
    }

    fn roundtrip(spec: StarterSpec) -> TestResult<DaemonConfig> {
        let cfg = DaemonConfig::starter(spec)?;
        let text = toml::to_string_pretty(&cfg)?;
        assert!(!text.contains("allow_non_root_keys_dir"));
        let parsed = DaemonConfig::load_from_str(&text)?;
        assert_eq!(parsed.config_version, 2);
        assert!(!parsed.daemon.allow_non_root_keys_dir);
        assert_eq!(toml::to_string_pretty(&parsed)?, text);
        Ok(parsed)
    }

    #[test]
    fn every_vault_and_approver_pair_roundtrips() -> TestResult {
        for vault in [
            StarterVault::Local,
            StarterVault::Bitwarden {
                base_url: "https://vault.example".into(),
                email: None,
                device_identifier: "device".into(),
            },
            StarterVault::Deadbolt {
                socket_path: Some("/run/deadbolt.sock".into()),
            },
        ] {
            for approver in [
                StarterApprover::None,
                StarterApprover::SecureEnclave {
                    binary: None,
                    key_file: "/keys/key".into(),
                },
                StarterApprover::Fido2 {
                    device: Some("/dev/hidraw1".into()),
                },
                StarterApprover::Relay {
                    name: "test".into(),
                    socket_path: "/run/relay".into(),
                },
            ] {
                let input = StarterSpec {
                    vault: vault.clone(),
                    approvers: vec![approver.clone()],
                    ..spec()?
                };
                let paths = input.paths.clone();
                let cfg = roundtrip(input)?;
                assert_eq!(cfg.effective_profile(), "team");
                assert_eq!(cfg.daemon.agent_socket, paths.agent_socket);
                assert_eq!(cfg.daemon.admin_socket, paths.admin_socket);
                assert_eq!(cfg.daemon.ssh_agent_socket, Some(paths.ssh_agent_socket));
                assert_eq!(cfg.daemon.vault_db_path, paths.vault_db);
                assert_eq!(cfg.daemon.audit_log_path, paths.audit_log);
                assert_eq!(cfg.daemon.audit_head_path, paths.audit_anchor);
                assert!(cfg.daemon.browser_socket.is_none());
                assert!(cfg.daemon.reverse_proxy_addr.is_none());
                assert!(cfg.daemon.forward_proxy_addr.is_none());
                assert_eq!(cfg.daemon.unseal_mode, None);
                assert!(cfg.daemon.sealed_master_key_path.is_none());
                match &vault {
                    StarterVault::Local => {
                        assert_eq!(cfg.effective_vault_backend(), VaultBackend::Local);
                        assert!(cfg.vaults.is_empty() && cfg.bitwarden.is_none());
                    }
                    StarterVault::Bitwarden {
                        base_url,
                        email,
                        device_identifier,
                    } => {
                        assert_eq!(cfg.effective_vault_backend(), VaultBackend::Bitwarden);
                        let bw = cfg.bitwarden.as_ref().ok_or("missing account")?;
                        assert_eq!(&bw.base_url, base_url);
                        assert_eq!(&bw.email, email);
                        assert_eq!(&bw.device_identifier, device_identifier);
                        assert!(!bw.test_kdf_policy);
                    }
                    StarterVault::Deadbolt { socket_path } => {
                        assert_eq!(crate::state::default_vault_id(&cfg), "deadbolt");
                        assert!(matches!(cfg.default_provider(),
                            Some(VaultProviderConfig::Deadbolt { socket_path: socket, .. }) if socket == socket_path));
                    }
                }
                let configured = cfg.effective_approvers();
                match approver {
                    StarterApprover::None => assert!(configured.is_empty()),
                    StarterApprover::SecureEnclave { key_file, .. } => assert!(matches!(
                        configured.as_slice(), [ApproverConfig::LocalSecureEnclave { binary, key_file: key, .. }]
                            if binary == Path::new("latch-se-approver") && key == &key_file
                    )),
                    StarterApprover::Fido2 { .. } => assert!(matches!(
                        configured.as_slice(), [ApproverConfig::LocalFido2 { device: Some(path), .. }]
                            if path == Path::new("/dev/hidraw1")
                    )),
                    StarterApprover::Relay { name, socket_path } => assert!(matches!(
                        configured.as_slice(), [ApproverConfig::RelaySocket { name: n, socket }]
                            if n == &name && socket == &socket_path
                    )),
                }
            }
        }
        Ok(())
    }

    #[test]
    fn bitwarden_starter_trims_email_and_omits_blank_values() -> TestResult {
        for (email, expected) in [
            (Some("alice@example.com".into()), Some("alice@example.com")),
            (
                Some(" alice@example.com\t".into()),
                Some("alice@example.com"),
            ),
            (Some(String::new()), None),
            (Some(" \t".into()), None),
        ] {
            let cfg = roundtrip(StarterSpec {
                vault: StarterVault::Bitwarden {
                    base_url: "https://vault.example".into(),
                    email,
                    device_identifier: "device".into(),
                },
                ..spec()?
            })?;
            let bw = cfg.bitwarden.ok_or("missing account")?;
            assert_eq!(bw.email.as_deref(), expected);
        }
        Ok(())
    }

    #[test]
    fn bitwarden_starter_rejects_embedded_credentials_without_echoing_them() -> TestResult {
        for base_url in [
            "https://alice:private-value@vault.example",
            "https://vault.example?token=private-value",
            "https://vault.example#private-value",
        ] {
            let input = StarterSpec {
                vault: StarterVault::Bitwarden {
                    base_url: base_url.into(),
                    email: None,
                    device_identifier: "device".into(),
                },
                ..spec()?
            };
            let error = DaemonConfig::starter(input)
                .err()
                .ok_or("accepted credentials")?;
            assert!(!error.to_string().contains("private-value"));
        }
        Ok(())
    }

    #[test]
    fn passphrase_is_distinct_from_an_unspecified_unseal_mode() -> TestResult {
        let legacy = roundtrip(spec()?)?;
        assert!(!toml::to_string(&legacy)?.contains("unseal_mode"));
        let cfg = roundtrip(StarterSpec {
            unseal: StarterUnseal::Passphrase,
            ..spec()?
        })?;
        assert!(toml::to_string(&cfg)?.contains(r#"unseal_mode = "passphrase""#));
        assert_eq!(cfg.daemon.unseal_mode, Some(UnsealMode::Passphrase));
        assert!(cfg.daemon.age_se_identity_path.is_none());
        assert!(cfg.daemon.sealed_master_key_path.is_none());
        assert!(cfg.daemon.age_bin.is_none());
        Ok(())
    }

    #[test]
    fn passphrase_rejects_either_secure_enclave_path() -> TestResult {
        let cfg = DaemonConfig::starter(StarterSpec {
            unseal: StarterUnseal::Passphrase,
            ..spec()?
        })?;
        let text = toml::to_string(&cfg)?;
        for field in ["age_se_identity_path", "sealed_master_key_path"] {
            let raw = text.replace("[daemon]", &format!("[daemon]\n{field} = '/keys/se'"));
            assert!(matches!(
                DaemonConfig::load_from_str(&raw),
                Err(DaemonError::Config(message))
                    if message.contains("passphrase") && message.contains(field)
            ));
        }
        Ok(())
    }

    #[test]
    fn age_se_unseal_mode_requires_both_secure_enclave_paths() -> TestResult {
        let base = DaemonConfig::starter(spec()?)?;
        let text = toml::to_string(&base)?;
        let cases = [
            "[daemon]\nunseal_mode = \"age_se\"",
            "[daemon]\nunseal_mode = \"age_se\"\nage_se_identity_path = '/keys/id'",
            "[daemon]\nunseal_mode = \"age_se\"\nsealed_master_key_path = '/keys/sealed'",
        ];
        for header in cases {
            let raw = text.replace("[daemon]", header);
            assert!(matches!(
                DaemonConfig::load_from_str(&raw),
                Err(DaemonError::Config(message))
                    if message.contains("age_se")
                        && message.contains("age_se_identity_path")
                        && message.contains("sealed_master_key_path")
            ));
        }
        Ok(())
    }

    #[test]
    fn optional_setup_and_multiple_approvers_roundtrip() -> TestResult {
        let mut input = spec()?;
        let paths = input.paths.clone();
        input.proxy_ports = Some((8080, 8081));
        input.allow_vault_browser_fill = true;
        input.enable_browser_socket = true;
        input.unseal = StarterUnseal::AgeSe {
            age_identity_file: paths.se_identity_file.clone(),
            sealed_master_key_file: paths.sealed_master_key.clone(),
            age_bin: Some("/bin/age".into()),
        };
        input.approvers = vec![
            StarterApprover::Fido2 { device: None },
            StarterApprover::Relay {
                name: "relay".into(),
                socket_path: "/run/relay".into(),
            },
        ];
        input.backup = Some(BackupConfig {
            recipient: "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqq".into(),
            min_items: Some(1),
            key_mode: BackupKeyMode::Personal,
            local_key_path: None,
            targets: Vec::new(),
        });
        let cfg = roundtrip(input.clone())?;
        assert!(toml::to_string(&cfg)?.contains(r#"unseal_mode = "age_se""#));
        assert_eq!(cfg.approvers.len(), 2);
        assert_eq!(cfg.backup, input.backup);
        let daemon = cfg.daemon;
        assert_eq!(daemon.keys_dirs, input.keys_dirs);
        assert!(daemon.allow_vault_browser_fill);
        assert_eq!(daemon.browser_socket, Some(paths.browser_socket));
        assert_eq!(daemon.reverse_proxy_addr, Some("127.0.0.1:8080".parse()?));
        assert_eq!(daemon.forward_proxy_addr, Some("127.0.0.1:8081".parse()?));
        assert_eq!(daemon.unseal_mode, Some(UnsealMode::AgeSe));
        assert_eq!(daemon.age_se_identity_path, Some(paths.se_identity_file));
        assert_eq!(daemon.sealed_master_key_path, Some(paths.sealed_master_key));
        assert_eq!(daemon.age_bin, Some("/bin/age".into()));

        input.paths.profile = "../invalid".into();
        assert!(DaemonConfig::starter(input).is_err());
        Ok(())
    }
}
