//! Declarative `latch.toml` configuration model and live-reload loader.

use crate::DaemonError;
use latch_crypto::kdf::KdfPolicy;
use latch_policy::{CatalogRule, HttpPolicyRule, InjectionSlot};
use latch_protocol::{ApprovalTier, CapId, CapVerb, PendingState};
use latch_proxy::MAX_CONFIGURABLE_REQUEST_BODY_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub fn default_runtime_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("latch");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home).join("Library/Caches/latch");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".cache/latch");
        }
    }
    PathBuf::from(format!("/tmp/latch-{}", latch_platform::current_uid()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub daemon: DaemonSection,
    #[serde(default)]
    pub bitwarden: Option<BitwardenConfig>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonSection {
    pub agent_socket: PathBuf,
    pub betake_socket: PathBuf,
    pub admin_socket: PathBuf,
    pub ssh_agent_socket: PathBuf,
    pub reverse_proxy_addr: SocketAddr,
    pub forward_proxy_addr: SocketAddr,
    pub vault_db_path: PathBuf,
    pub audit_log_path: PathBuf,
    pub audit_head_path: PathBuf,
    pub keys_dir: PathBuf,
    #[serde(default)]
    pub backup_dir: Option<PathBuf>,
    #[serde(default = "default_user")]
    pub user: String,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_machine_id")]
    pub machine_id: String,
    #[serde(default)]
    pub t3_elevation_socket: Option<PathBuf>,
    #[serde(default)]
    pub betake_cookie_socket: Option<PathBuf>,
    #[serde(default)]
    pub allow_synced_passkeys: bool,
    #[serde(default)]
    pub allow_loopback_http: bool,
    /// Explicit test-mode bypass for root ownership check on `keys_dir`.
    #[serde(default)]
    pub allow_non_root_keys_dir: bool,
    #[serde(default)]
    pub allow_debugger_attach: bool,
    #[serde(default)]
    pub allow_loopback_proxy_targets: bool,
    #[serde(default = "default_true")]
    pub strict_forward_proxy: bool,
    #[serde(default)]
    pub global_oauth_capture_guard: bool,
    #[serde(default)]
    pub allowlisted_tunnel_hosts: Vec<String>,
    /// Allowed peer UIDs on `agent.sock`. When empty, allows daemon's own UID.
    #[serde(default)]
    pub agent_allowed_uids: Vec<u32>,
    /// Allowed peer UIDs on `ssh.sock`. When empty, allows daemon's own UID only.
    #[serde(default)]
    pub ssh_allowed_uids: Vec<u32>,
    /// Allowed peer UIDs on `betake.sock`. When empty, allows daemon's own UID only.
    #[serde(default)]
    pub betake_allowed_uids: Vec<u32>,
    /// Allowed peer UIDs on `admin.sock`. When empty, allows daemon's own UID only.
    #[serde(default)]
    pub admin_allowed_uids: Vec<u32>,
    /// Optional POSIX group name or numeric GID to chown `agent.sock` and `ssh.sock`.
    #[serde(default)]
    pub agent_socket_group: Option<String>,
    /// Optional octal mode for `agent.sock` (defaults to `0o660` when group is set, else `0o600`).
    #[serde(default)]
    pub agent_socket_mode: Option<u32>,
    /// Optional octal mode for `ssh.sock` (defaults to `0o660` when group is set, else `0o600`).
    #[serde(default)]
    pub ssh_socket_mode: Option<u32>,
    /// Optional `age-plugin-se` identity path (macOS Secure Enclave).
    #[serde(default)]
    pub age_se_identity_path: Option<PathBuf>,
    /// Optional `age`-sealed vault master key path.
    #[serde(default)]
    pub sealed_master_key_path: Option<PathBuf>,
}

fn default_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| "kgriset".to_owned())
}

fn default_hostname() -> String {
    "localhost".to_owned()
}

fn default_machine_id() -> String {
    latch_protocol::b64::encode(&[0x01u8; 32])
}

const fn default_true() -> bool {
    true
}

/// Declarative Bitwarden server coordinates (S16: NEVER stores plaintext passwords or API secrets).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitwardenConfig {
    pub base_url: String,
    pub device_identifier: String,
    pub allowed_collection_ids: Vec<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub api_client_id: Option<String>,
    /// Enable fast test KDF floors ONLY in integration tests.
    #[serde(default)]
    pub test_kdf_policy: bool,
}

impl BitwardenConfig {
    pub fn kdf_policy(&self) -> KdfPolicy {
        if self.test_kdf_policy {
            KdfPolicy::custom_for_tests(1_000, 1024, 1)
        } else {
            KdfPolicy::live()
        }
    }

    pub fn collection_set(&self) -> HashSet<String> {
        self.allowed_collection_ids.iter().cloned().collect()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerKind {
    #[default]
    None,
    PlaceholderSwap,
    InjectHeader,
    Oci,
    Aws,
    GitHubApp,
    TailscaleOAuth,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityConfig {
    pub id: String,
    pub verb: CapVerb,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    pub approval_tier: ApprovalTier,
    #[serde(default = "default_active_state")]
    pub state: PendingState,
    #[serde(default = "default_ttl")]
    pub default_ttl_secs: u64,
    #[serde(default)]
    pub default_max_uses: Option<u32>,
    /// Bitwarden vault item ID backing this capability.
    #[serde(default)]
    pub vault_item_id: Option<String>,
    /// Optional custom field name inside the vault item (otherwise defaults to `login.password`).
    #[serde(default)]
    pub vault_field: Option<String>,
    /// Reverse proxy `/<service_prefix>/...` route name.
    #[serde(default)]
    pub service_prefix: Option<String>,
    /// When true, also register this route on the forward MITM proxy for `host:port`.
    #[serde(default)]
    pub forward_mitm: bool,
    #[serde(default = "default_https")]
    pub scheme: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_glob")]
    pub path_glob: String,
    #[serde(default = "default_auth_header")]
    pub slot_header: String,
    #[serde(default)]
    pub slot_body_field: Option<String>,
    #[serde(default)]
    pub allow_credential_minting: bool,
    #[serde(default)]
    pub oauth_capture: bool,
    #[serde(default)]
    pub block_redirects: bool,
    /// Lets this capability's proxy routes dial RFC1918/CGNAT/ULA upstreams (tailnet or LAN
    /// services) without relaxing the global SSRF policy for any other route or tunnel.
    #[serde(default)]
    pub allow_private_ip: bool,
    /// Raises or lowers this capability's proxy request body bound (default 16 MiB) for routes
    /// that upload large assets; must be in `1..=512 MiB`.
    #[serde(default)]
    pub max_request_body_bytes: Option<usize>,
    #[serde(default)]
    pub signer: SignerKind,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub header_prefix: Option<String>,
    #[serde(default)]
    pub oci_key_id: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub aws_service: Option<String>,
    #[serde(default)]
    pub aws_allowed_regions: Vec<String>,
    #[serde(default)]
    pub aws_endpoint_override: Option<String>,
    #[serde(default)]
    pub github_app_id: Option<String>,
    #[serde(default)]
    pub github_installation_id: Option<String>,
    #[serde(default)]
    pub github_api_base: Option<String>,
    #[serde(default)]
    pub tailscale_api_base: Option<String>,
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default)]
    pub ssh_allow_sshsig: bool,
    #[serde(default = "default_true")]
    pub ssh_allow_login: bool,
    #[serde(default = "default_true")]
    pub ssh_require_session_bind: bool,
    #[serde(default)]
    pub ssh_allowed_host_keys_b64: Vec<String>,
    #[serde(default)]
    pub ssh_allow_forwarding: bool,
    #[serde(default)]
    pub browser_fillable: bool,
    #[serde(default)]
    pub cookie_domain: Option<String>,
    #[serde(default)]
    pub allowed_cookie_names: Vec<String>,
    #[serde(default)]
    pub upstream_base_path: String,
}

const fn default_active_state() -> PendingState {
    PendingState::Active
}

const fn default_ttl() -> u64 {
    900
}

fn default_https() -> String {
    "https".to_owned()
}

fn default_glob() -> String {
    "/**".to_owned()
}

fn default_auth_header() -> String {
    "Authorization".to_owned()
}

impl CapabilityConfig {
    pub fn validate(&self) -> Result<(), DaemonError> {
        if let Some(n) = self.max_request_body_bytes
            && (n == 0 || n > MAX_CONFIGURABLE_REQUEST_BODY_BYTES)
        {
            return Err(DaemonError::Config(format!(
                "capability `{}`: max_request_body_bytes must be in 1..={MAX_CONFIGURABLE_REQUEST_BODY_BYTES}, got {n}",
                self.id
            )));
        }
        Ok(())
    }

    pub fn to_catalog_rule(&self) -> Result<CatalogRule, DaemonError> {
        let cap_id = CapId::new(self.id.clone())
            .map_err(|e| DaemonError::Config(format!("invalid cap_id `{}`: {e}", self.id)))?;
        let target = self.target.clone().or_else(|| {
            self.to_http_policy_rule().map(|r| {
                let default_port = if r.scheme.eq_ignore_ascii_case("https") {
                    443
                } else {
                    80
                };
                if r.port == default_port {
                    format!("{}://{}{}", r.scheme, r.host, r.path_glob)
                } else {
                    format!("{}://{}:{}{}", r.scheme, r.host, r.port, r.path_glob)
                }
            })
        });
        Ok(CatalogRule {
            id: cap_id,
            verb: self.verb,
            description: self.description.clone(),
            target,
            methods: self.methods.clone(),
            approval_tier: self.approval_tier,
            state: self.state,
            default_ttl_secs: self.default_ttl_secs,
            default_max_uses: self.default_max_uses,
        })
    }

    pub fn to_http_policy_rule(&self) -> Option<HttpPolicyRule> {
        let host = self.host.clone()?;
        let default_port = if self.scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        let port = self.port.unwrap_or(default_port);
        let slot = match &self.slot_body_field {
            Some(bf) => InjectionSlot::BodyField(bf.clone()),
            None => InjectionSlot::Header(self.slot_header.clone()),
        };
        let methods = if self.methods.is_empty() {
            vec!["GET".to_owned(), "POST".to_owned()]
        } else {
            self.methods.clone()
        };
        Some(HttpPolicyRule {
            scheme: self.scheme.clone(),
            host,
            port,
            methods,
            path_glob: self.path_glob.clone(),
            slot,
            allow_credential_minting: self.allow_credential_minting,
        })
    }
}

impl DaemonConfig {
    pub fn load_from_path(path: &Path) -> Result<Self, DaemonError> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|e| DaemonError::Config(format!("TOML parse error: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), DaemonError> {
        self.capabilities
            .iter()
            .try_for_each(CapabilityConfig::validate)
    }

    pub fn effective_t3_socket(&self) -> Option<PathBuf> {
        if let Some(p) = &self.daemon.t3_elevation_socket {
            return Some(p.clone());
        }
        std::env::var_os("T3_ELEVATION_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const CAP_TOML: &str = r#"
id = "sparks.b3d"
verb = "http_proxy"
approval_tier = "auto"
host = "sparks.example"
"#;

    const DAEMON_TOML: &str = r#"
[daemon]
agent_socket = "/tmp/latch-test/agent.sock"
betake_socket = "/tmp/latch-test/betake.sock"
admin_socket = "/tmp/latch-test/admin.sock"
ssh_agent_socket = "/tmp/latch-test/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "/tmp/latch-test/vault.db"
audit_log_path = "/tmp/latch-test/audit.jsonl"
audit_head_path = "/tmp/latch-test/audit.head"
keys_dir = "/tmp/latch-test/keys"

[[capabilities]]
id = "sparks.b3d"
verb = "http_proxy"
approval_tier = "auto"
host = "sparks.example"
"#;

    fn cap_with_max(max: Option<usize>) -> Result<CapabilityConfig, toml::de::Error> {
        let mut cap: CapabilityConfig = toml::from_str(CAP_TOML)?;
        cap.max_request_body_bytes = max;
        Ok(cap)
    }

    #[test]
    fn max_request_body_bytes_defaults_to_none_and_parses() -> TestResult {
        assert_eq!(cap_with_max(None)?.max_request_body_bytes, None);
        let raised: CapabilityConfig =
            toml::from_str(&format!("{CAP_TOML}max_request_body_bytes = 268435456\n"))?;
        assert_eq!(raised.max_request_body_bytes, Some(256 * 1024 * 1024));
        Ok(())
    }

    #[test]
    fn max_request_body_bytes_must_be_positive_and_within_ceiling() -> TestResult {
        for ok in [
            None,
            Some(1),
            Some(256 * 1024 * 1024),
            Some(MAX_CONFIGURABLE_REQUEST_BODY_BYTES),
        ] {
            assert!(cap_with_max(ok)?.validate().is_ok(), "{ok:?}");
        }
        for bad in [0, MAX_CONFIGURABLE_REQUEST_BODY_BYTES + 1, usize::MAX] {
            let err = cap_with_max(Some(bad))?
                .validate()
                .err()
                .ok_or("expected rejection")?;
            assert!(
                err.to_string().contains("max_request_body_bytes"),
                "{bad}: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn load_from_path_rejects_out_of_range_body_limit() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("latch.toml");
        std::fs::write(
            &path,
            format!("{DAEMON_TOML}max_request_body_bytes = 33554432\n"),
        )?;
        let cfg = DaemonConfig::load_from_path(&path)?;
        assert_eq!(
            cfg.capabilities
                .first()
                .and_then(|c| c.max_request_body_bytes),
            Some(32 * 1024 * 1024)
        );
        for bad in [0, MAX_CONFIGURABLE_REQUEST_BODY_BYTES + 1] {
            std::fs::write(
                &path,
                format!("{DAEMON_TOML}max_request_body_bytes = {bad}\n"),
            )?;
            let err = DaemonConfig::load_from_path(&path)
                .err()
                .ok_or("expected rejection")?;
            assert!(
                err.to_string().contains("max_request_body_bytes"),
                "{bad}: {err}"
            );
        }
        Ok(())
    }
}
