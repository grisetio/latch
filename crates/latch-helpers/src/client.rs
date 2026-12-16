//! Lightweight synchronous NDJSON client and environment resolvers for Latch helpers.

use latch_platform::paths::{
    PERSONAL_PROFILE_NAME, ProfilePaths, default_config_dir_with, default_data_dir_with,
    default_runtime_dir_with, resolve_client_socket, validate_profile_name,
};
use latch_protocol::{
    AgentEnvelope, AgentRequest, AgentResponse, DEFAULT_SESSION_ENV_VARS, MAX_RPC_RESPONSE_BYTES,
    PROTOCOL_VERSION, ProtocolError, decode_ndjson_line_with_limit, encode_ndjson_line,
};
use serde::de::DeserializeOwned;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::{Zeroize as _, Zeroizing};

/// Default socket write timeout for helper RPCs.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket read timeout for non-waiting helper RPCs.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default inline approval wait timeout requested by credential helpers.
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 120;

/// Extra headroom on top of `wait_timeout_secs` for the socket read timeout.
pub const APPROVAL_READ_HEADROOM_SECS: u64 = 15;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generates a unique request identifier within this helper process.
pub fn next_request_id(prefix: &str) -> String {
    let seq = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq}", std::process::id())
}

/// Errors produced while locating, verifying, or communicating with a Latch Unix socket.
#[derive(Debug)]
pub enum ClientError {
    /// Socket does not exist or daemon refused the connection.
    Unavailable {
        path: String,
        source: std::io::Error,
    },
    /// Socket failed ownership or file-type verification.
    UntrustedSocket { path: String, detail: String },
    /// General socket I/O error.
    Io(std::io::Error),
    /// Wire encoding, decoding, or framing limit violation.
    Protocol(ProtocolError),
    /// Daemon closed the socket without returning a line.
    EmptyReply,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { path, source } => {
                write!(f, "unable to reach latchd socket `{path}`: {source}")
            }
            Self::UntrustedSocket { path, detail } => {
                write!(
                    f,
                    "refusing to connect to untrusted socket `{path}`: {detail}"
                )
            }
            Self::Io(err) => write!(f, "socket I/O error: {err}"),
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::EmptyReply => f.write_str("latchd closed connection without replying"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unavailable { source, .. } => Some(source),
            Self::Io(err) => Some(err),
            Self::Protocol(err) => Some(err),
            Self::UntrustedSocket { .. } | Self::EmptyReply => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ProtocolError> for ClientError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

fn std_env(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

/// The `latchd` socket a helper connects to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaemonSocket {
    Agent,
    Browser,
}

impl DaemonSocket {
    /// Ambient override variable, honored only for the `personal` profile.
    const fn personal_env_var(self) -> &'static str {
        match self {
            Self::Agent => "LATCH_AGENT_SOCKET",
            Self::Browser => "LATCH_BROWSER_SOCKET",
        }
    }
}

/// Socket paths read from the `[daemon]` table of a profile's `latch.toml`. Every other key is
/// ignored so helpers tolerate the full daemon configuration schema.
#[derive(Default, serde::Deserialize)]
struct ProfileConfigFile {
    #[serde(default)]
    daemon: ProfileDaemonSockets,
}

#[derive(Default, serde::Deserialize)]
struct ProfileDaemonSockets {
    #[serde(default)]
    agent_socket: Option<PathBuf>,
    #[serde(default)]
    browser_socket: Option<PathBuf>,
}

fn configured_socket(config_file: &Path, which: DaemonSocket) -> Option<PathBuf> {
    let text = std::fs::read_to_string(config_file).ok()?;
    let parsed = toml::from_str::<ProfileConfigFile>(&text).ok()?;
    match which {
        DaemonSocket::Agent => parsed.daemon.agent_socket,
        DaemonSocket::Browser => parsed.daemon.browser_socket,
    }
}

/// Resolves the active profile from `LATCH_PROFILE` (unset or blank selects `personal`).
/// A malformed name is an error rather than a silent fallback onto the personal daemon.
fn active_profile<F>(env: &F) -> Result<String, String>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = env("LATCH_PROFILE").unwrap_or_default();
    let name = raw.trim();
    if name.is_empty() {
        return Ok(PERSONAL_PROFILE_NAME.to_owned());
    }
    validate_profile_name(name).map_err(|e| format!("invalid LATCH_PROFILE `{name}`: {e}"))?;
    Ok(name.to_owned())
}

/// Resolves the active profile's paths (`LATCH_PROFILE` aware) from the supplied environment and
/// effective UID. For `personal`, a non-empty `LATCH_CONFIG` naming an existing file replaces the
/// default `latch.toml`, matching `latch`'s config lookup. Named profiles ignore `LATCH_CONFIG`.
pub fn profile_paths_with<F>(env: F, uid: u32) -> Result<ProfilePaths, String>
where
    F: Fn(&str) -> Option<String>,
{
    let profile = active_profile(&env)?;
    let mut paths = ProfilePaths::for_profile_with_base(
        &profile,
        &default_config_dir_with(&env, uid),
        &default_data_dir_with(&env, uid),
        &default_runtime_dir_with(&env, uid),
    )?;
    if paths.profile == PERSONAL_PROFILE_NAME
        && let Some(config) = env("LATCH_CONFIG")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.exists())
    {
        paths.config_file = config;
    }
    Ok(paths)
}

fn resolve_socket_with<F>(
    env: F,
    uid: u32,
    which: DaemonSocket,
    explicit: Option<&Path>,
) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<String>,
{
    let paths = profile_paths_with(&env, uid)?;
    let runtime_default = match which {
        DaemonSocket::Agent => &paths.agent_socket,
        DaemonSocket::Browser => &paths.browser_socket,
    };
    let personal_env = env(which.personal_env_var()).map(PathBuf::from);
    let configured = configured_socket(&paths.config_file, which);
    Ok(resolve_client_socket(
        &paths.profile,
        explicit,
        personal_env.as_deref(),
        configured.as_deref(),
        runtime_default,
    ))
}

/// Resolves the path to `agent.sock` for the active profile: `LATCH_AGENT_SOCKET` (only for
/// `personal`), then the profile's `latch.toml` (`LATCH_CONFIG` for `personal`)
/// `[daemon] agent_socket`, then the profile's runtime directory. Named profiles never connect
/// to an ambient personal socket or read `LATCH_CONFIG`.
pub fn resolve_agent_socket() -> Result<PathBuf, String> {
    resolve_agent_socket_with(std_env, latch_platform::current_uid())
}

/// Pure resolver for `agent.sock` (honors the profile's `latch.toml` under `XDG_CONFIG_HOME`
/// or `HOME`).
pub fn resolve_agent_socket_with<F>(env: F, uid: u32) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_socket_with(env, uid, DaemonSocket::Agent, None)
}

/// Resolves the path to `browser.sock` for the active profile: an explicit `--socket` flag,
/// then `LATCH_BROWSER_SOCKET` (only for `personal`), then the profile's `latch.toml`
/// (`LATCH_CONFIG` for `personal`) `[daemon] browser_socket`, then the profile's runtime
/// directory.
pub fn resolve_browser_socket(explicit: Option<&Path>) -> Result<PathBuf, String> {
    resolve_browser_socket_with(std_env, latch_platform::current_uid(), explicit)
}

/// Pure resolver for `browser.sock`.
pub fn resolve_browser_socket_with<F>(
    env: F,
    uid: u32,
    explicit: Option<&Path>,
) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_socket_with(env, uid, DaemonSocket::Browser, explicit)
}

/// Resolves the session identifier from `LATCH_SESSION_ID`, then the first non-blank variable
/// named in `LATCH_SESSION_ENV_VARS` (defaulting to [`DEFAULT_SESSION_ENV_VARS`]), then
/// `helper-<pid>`.
pub fn resolve_session_id() -> String {
    resolve_session_id_with(std_env, std::process::id())
}

/// Pure resolver for the helper session identifier. Values and variable names are trimmed.
pub fn resolve_session_id_with<F>(env: F, pid: u32) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let non_blank = |value: String| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };
    if let Some(explicit) = env("LATCH_SESSION_ID").and_then(non_blank) {
        return explicit;
    }
    let var_list = env("LATCH_SESSION_ENV_VARS")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SESSION_ENV_VARS.to_owned());
    var_list
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .find_map(|name| env(name).and_then(non_blank))
        .unwrap_or_else(|| format!("helper-{pid}"))
}

/// Returns true when `LATCH_ALLOW_LOOPBACK_HTTP=1` is set in the environment.
pub fn allow_loopback_http() -> bool {
    std::env::var("LATCH_ALLOW_LOOPBACK_HTTP").ok().as_deref() == Some("1")
}

/// Returns true if `host` (with optional `:port` and IPv6 brackets) refers to loopback.
pub fn is_loopback_host(host: &str) -> bool {
    let Some(bare) = strip_optional_port(host) else {
        return false;
    };
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Extracts the bare hostname or IP literal from `host` or `host:port` (or `[::1]:port`).
pub fn strip_optional_port(authority: &str) -> Option<&str> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        if ip.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some(ip);
        }
        let port = after.strip_prefix(':')?;
        if is_valid_port(port) {
            return Some(ip);
        }
        return None;
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        // Reject unbracketed IPv6 literals (multiple colons).
        if host.contains(':') || host.is_empty() || !is_valid_port(port) {
            return None;
        }
        return Some(host);
    }
    Some(authority)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Verifies that `socket_path` is a real Unix socket owned by the current user, then connects
/// and applies read/write timeouts.
pub fn verify_and_connect(
    socket_path: &Path,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
) -> Result<UnixStream, ClientError> {
    let uid = latch_platform::current_uid();
    if let Err(err) = latch_platform::verify_socket_owner(socket_path, uid) {
        if let Err(io_err) = std::fs::symlink_metadata(socket_path)
            && io_err.kind() == ErrorKind::NotFound
        {
            return Err(ClientError::Unavailable {
                path: socket_path.display().to_string(),
                source: io_err,
            });
        }
        return Err(ClientError::UntrustedSocket {
            path: socket_path.display().to_string(),
            detail: err.to_string(),
        });
    }

    let stream = UnixStream::connect(socket_path).map_err(|source| ClientError::Unavailable {
        path: socket_path.display().to_string(),
        source,
    })?;
    stream.set_read_timeout(read_timeout)?;
    stream.set_write_timeout(write_timeout)?;
    Ok(stream)
}

/// Bounded NDJSON line reader backed by a `Zeroizing<Vec<u8>>` so secrets are never left
/// lingering in a standard `BufReader` buffer between reads.
pub struct ZeroizingLineReader<R> {
    reader: R,
    buf: Zeroizing<Vec<u8>>,
    max_bytes: usize,
}

impl<R: Read> ZeroizingLineReader<R> {
    /// Creates a new line reader capping each line (excluding the trailing newline) at `max_bytes`.
    pub fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            reader,
            buf: Zeroizing::new(Vec::new()),
            max_bytes,
        }
    }

    /// Reads the next NDJSON line, returning `Ok(None)` on clean EOF.
    pub fn read_line(&mut self) -> Result<Option<Zeroizing<String>>, ClientError> {
        let mut scanned = 0usize;
        let max_with_lf = self.max_bytes.saturating_add(1);
        let mut chunk = Zeroizing::new([0u8; 4096]);

        let line_end = loop {
            if let Some(pos) = self
                .buf
                .get(scanned..)
                .and_then(|tail| tail.iter().position(|&b| b == b'\n'))
            {
                break scanned.saturating_add(pos).saturating_add(1);
            }
            scanned = self.buf.len();
            if scanned > max_with_lf {
                self.buf.zeroize();
                self.buf.clear();
                return Err(ClientError::Protocol(ProtocolError::LineTooLarge {
                    max: self.max_bytes,
                    actual: scanned,
                }));
            }
            let remaining_cap = max_with_lf.saturating_add(1).saturating_sub(scanned);
            let to_read = remaining_cap.min(chunk.len());
            if to_read == 0 {
                self.buf.zeroize();
                self.buf.clear();
                return Err(ClientError::Protocol(ProtocolError::LineTooLarge {
                    max: self.max_bytes,
                    actual: scanned,
                }));
            }
            let n = match self.reader.read(&mut chunk[..to_read]) {
                Ok(n) => n,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(ClientError::Io(err)),
            };
            if n == 0 {
                break scanned;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        };

        if line_end == 0 {
            return Ok(None);
        }

        let Some(raw_line) = self.buf.get(..line_end) else {
            return Err(ClientError::EmptyReply);
        };
        let payload_len = match raw_line.last() {
            Some(b'\n') => line_end.saturating_sub(1),
            Some(_) | None => line_end,
        };
        let payload_len = if payload_len > 0 && raw_line.get(payload_len - 1) == Some(&b'\r') {
            payload_len.saturating_sub(1)
        } else {
            payload_len
        };
        if payload_len > self.max_bytes {
            self.buf.zeroize();
            self.buf.clear();
            return Err(ClientError::Protocol(ProtocolError::LineTooLarge {
                max: self.max_bytes,
                actual: payload_len,
            }));
        }

        let text = std::str::from_utf8(raw_line)
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "invalid UTF-8"))?;
        let line = Zeroizing::new(text.to_owned());

        let remaining = self.buf.len().saturating_sub(line_end);
        self.buf.copy_within(line_end.., 0);
        if let Some(stale) = self.buf.get_mut(remaining..) {
            stale.zeroize();
        }
        self.buf.truncate(remaining);

        Ok(Some(line))
    }
}

/// Writes a single compact NDJSON request line onto `writer`, immediately zeroizing the buffer.
pub fn write_ndjson_line<W: Write, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), ClientError> {
    let encoded = Zeroizing::new(encode_ndjson_line(value)?);
    writer.write_all(encoded.as_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Performs a single bounded request/response NDJSON roundtrip over a verified Unix socket.
pub fn roundtrip_ndjson<Req: serde::Serialize, Resp: DeserializeOwned>(
    socket_path: &Path,
    request: &Req,
    read_timeout: Option<Duration>,
    max_response_bytes: usize,
) -> Result<Resp, ClientError> {
    let mut stream = verify_and_connect(socket_path, read_timeout, Some(DEFAULT_WRITE_TIMEOUT))?;
    write_ndjson_line(&mut stream, request)?;

    let mut reader = ZeroizingLineReader::new(stream, max_response_bytes);
    let Some(reply_line) = reader.read_line()? else {
        return Err(ClientError::EmptyReply);
    };
    let decoded = decode_ndjson_line_with_limit(&reply_line, max_response_bytes)?;
    drop(reply_line);
    Ok(decoded)
}

/// Sends an `AgentRequest` over `agent.sock` with the default read timeout.
pub fn send_agent_request(
    socket_path: &Path,
    session_id: &str,
    request: AgentRequest,
) -> Result<AgentResponse, ClientError> {
    send_agent_request_with_timeout(socket_path, session_id, request, DEFAULT_READ_TIMEOUT)
}

/// Sends an `AgentRequest` over `agent.sock` with an explicit read timeout.
pub fn send_agent_request_with_timeout(
    socket_path: &Path,
    session_id: &str,
    request: AgentRequest,
    read_timeout: Duration,
) -> Result<AgentResponse, ClientError> {
    let env = AgentEnvelope {
        v: PROTOCOL_VERSION,
        id: next_request_id("helper"),
        session_id: session_id.to_owned(),
        request,
    };
    roundtrip_ndjson(
        socket_path,
        &env,
        Some(read_timeout),
        MAX_RPC_RESPONSE_BYTES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestTempDir;
    use latch_protocol::{AgentResponsePayload, DecisionCode, RedactedCredential};
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn map_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn resolves_agent_and_browser_sockets_with_env_and_fallbacks() -> TestResult {
        let env = map_env(&[("LATCH_AGENT_SOCKET", " /run/custom/agent.sock ")]);
        assert_eq!(
            resolve_agent_socket_with(env, 501)?,
            PathBuf::from("/run/custom/agent.sock")
        );

        let env_xdg = map_env(&[("XDG_RUNTIME_DIR", "/run/user/501")]);
        assert_eq!(
            resolve_agent_socket_with(&env_xdg, 501)?,
            PathBuf::from("/run/user/501/latch/agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_xdg, 501, None)?,
            PathBuf::from("/run/user/501/latch/browser.sock")
        );

        // No runtime or home directory: per-UID fallback shared with every Latch program.
        assert_eq!(
            resolve_agent_socket_with(map_env(&[]), 501)?,
            PathBuf::from("/tmp/latch-501/agent.sock")
        );

        // LATCH_BROWSER_SOCKET is honored, and an explicit `--socket` flag beats it.
        let env_browser = map_env(&[("LATCH_BROWSER_SOCKET", "/custom/browser.sock")]);
        assert_eq!(
            resolve_browser_socket_with(&env_browser, 501, None)?,
            PathBuf::from("/custom/browser.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_browser, 501, Some(Path::new("/flag.sock")))?,
            PathBuf::from("/flag.sock")
        );

        // Named profile resolves into profiles/<name>.
        let env_profile = map_env(&[
            ("XDG_RUNTIME_DIR", "/run/user/501"),
            ("LATCH_PROFILE", " work "),
        ]);
        assert_eq!(
            resolve_agent_socket_with(env_profile, 501)?,
            PathBuf::from("/run/user/501/latch/profiles/work/agent.sock")
        );
        Ok(())
    }

    #[test]
    fn malformed_profile_names_fail_closed_instead_of_using_personal_sockets() {
        for bad in ["Work", "../personal", "a/b", "a.b", "-x", &"a".repeat(33)] {
            let env = map_env(&[
                ("LATCH_PROFILE", bad),
                ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
                ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
            ]);
            assert!(resolve_agent_socket_with(&env, 501).is_err(), "{bad:?}");
            assert!(
                resolve_browser_socket_with(&env, 501, None).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn named_profile_ignores_ambient_personal_sockets_and_honors_profile_config() -> TestResult {
        let dir = TestTempDir::new("client-profile-cfg")?;
        let xdg_cfg = dir.path().join("cfg");
        let xdg_cfg_str = xdg_cfg.to_str().ok_or("utf8 path")?;
        let personal_dir = xdg_cfg.join("latch");
        let work_dir = xdg_cfg.join("latch/profiles/work");
        let client_dir = xdg_cfg.join("latch/profiles/clienta");
        std::fs::create_dir_all(&work_dir)?;
        std::fs::create_dir_all(&client_dir)?;

        // 1. Named profile without config file ignores ambient personal LATCH_*_SOCKET env vars.
        let env_no_cfg = map_env(&[
            ("XDG_RUNTIME_DIR", "/run/user/501"),
            ("XDG_CONFIG_HOME", xdg_cfg_str),
            ("LATCH_PROFILE", "sandbox"),
            ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
            ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
        ]);
        assert_eq!(
            resolve_agent_socket_with(&env_no_cfg, 501)?,
            PathBuf::from("/run/user/501/latch/profiles/sandbox/agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_no_cfg, 501, None)?,
            PathBuf::from("/run/user/501/latch/profiles/sandbox/browser.sock")
        );

        // 2. Named profile reads `latch.toml` `[daemon]` socket paths and ignores ambient
        //    overrides. Unrelated daemon keys are tolerated.
        std::fs::write(
            work_dir.join("latch.toml"),
            r#"
config_version = 1

[daemon]
agent_socket = "/srv/work/custom-agent.sock"
browser_socket = "/srv/work/custom-browser.sock"
admin_socket = "/srv/work/admin.sock"
"#,
        )?;
        let env_work = map_env(&[
            ("XDG_RUNTIME_DIR", "/run/user/501"),
            ("XDG_CONFIG_HOME", xdg_cfg_str),
            ("LATCH_PROFILE", "work"),
            ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
            ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
        ]);
        assert_eq!(
            resolve_agent_socket_with(&env_work, 501)?,
            PathBuf::from("/srv/work/custom-agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_work, 501, None)?,
            PathBuf::from("/srv/work/custom-browser.sock")
        );

        // 3. Only `latch.toml` `[daemon]` keys count, matching what `latchd` itself reads:
        //    `config.toml` files and top-level socket keys are ignored.
        std::fs::write(
            client_dir.join("config.toml"),
            "[daemon]\nagent_socket = \"/srv/clienta/agent.sock\"\n",
        )?;
        std::fs::write(
            client_dir.join("latch.toml"),
            "browser_socket = \"/srv/clienta/top-level.sock\"\n",
        )?;
        let env_client = map_env(&[
            ("XDG_RUNTIME_DIR", "/run/user/501"),
            ("XDG_CONFIG_HOME", xdg_cfg_str),
            ("LATCH_PROFILE", "clienta"),
            ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
            ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
        ]);
        assert_eq!(
            resolve_agent_socket_with(&env_client, 501)?,
            PathBuf::from("/run/user/501/latch/profiles/clienta/agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_client, 501, None)?,
            PathBuf::from("/run/user/501/latch/profiles/clienta/browser.sock")
        );

        // 4. Explicit `personal` (and blank) profiles honor ambient socket env vars first, then
        //    the personal `latch.toml`, then the runtime directory.
        std::fs::write(
            personal_dir.join("latch.toml"),
            "[daemon]\nagent_socket = \"/srv/personal/agent.sock\"\n",
        )?;
        for default_name in ["personal", "", "  "] {
            let env_def = map_env(&[
                ("XDG_RUNTIME_DIR", "/run/user/501"),
                ("XDG_CONFIG_HOME", xdg_cfg_str),
                ("LATCH_PROFILE", default_name),
                ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
                ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
            ]);
            assert_eq!(
                resolve_agent_socket_with(&env_def, 501)?,
                PathBuf::from("/personal/agent.sock")
            );
            assert_eq!(
                resolve_browser_socket_with(&env_def, 501, None)?,
                PathBuf::from("/personal/browser.sock")
            );
            let env_cfg_only = map_env(&[
                ("XDG_RUNTIME_DIR", "/run/user/501"),
                ("XDG_CONFIG_HOME", xdg_cfg_str),
                ("LATCH_PROFILE", default_name),
            ]);
            assert_eq!(
                resolve_agent_socket_with(&env_cfg_only, 501)?,
                PathBuf::from("/srv/personal/agent.sock")
            );
            assert_eq!(
                resolve_browser_socket_with(&env_cfg_only, 501, None)?,
                PathBuf::from("/run/user/501/latch/browser.sock")
            );
        }

        // 5. `default` is an ordinary named profile, NOT an alias for `personal`:
        // it ignores ambient personal socket env vars and resolves `profiles/default/*.sock`.
        let env_named_default = map_env(&[
            ("XDG_RUNTIME_DIR", "/run/user/501"),
            ("XDG_CONFIG_HOME", xdg_cfg_str),
            ("LATCH_PROFILE", "default"),
            ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
            ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
        ]);
        assert_eq!(
            resolve_agent_socket_with(&env_named_default, 501)?,
            PathBuf::from("/run/user/501/latch/profiles/default/agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_named_default, 501, None)?,
            PathBuf::from("/run/user/501/latch/profiles/default/browser.sock")
        );

        // 6. An explicit `--socket` flag still wins for named profiles.
        assert_eq!(
            resolve_browser_socket_with(&env_work, 501, Some(Path::new("/flag.sock")))?,
            PathBuf::from("/flag.sock")
        );
        Ok(())
    }

    /// Writes a `latch.toml` whose `[daemon]` table names `<tag>-agent.sock` and
    /// `<tag>-browser.sock`.
    fn write_socket_config(path: &Path, tag: &str) -> TestResult {
        std::fs::write(
            path,
            format!(
                "[daemon]\nagent_socket = \"/srv/{tag}-agent.sock\"\n\
                 browser_socket = \"/srv/{tag}-browser.sock\"\n"
            ),
        )?;
        Ok(())
    }

    #[test]
    fn latch_config_overrides_personal_profile_config() -> TestResult {
        let dir = TestTempDir::new("client-latch-config")?;
        let xdg_cfg = dir.path().join("cfg");
        let xdg_cfg_str = xdg_cfg.to_str().ok_or("utf8 path")?;
        std::fs::create_dir_all(xdg_cfg.join("latch"))?;
        write_socket_config(&xdg_cfg.join("latch/latch.toml"), "default")?;
        let override_cfg = dir.path().join("override.toml");
        write_socket_config(&override_cfg, "override")?;
        let override_str = override_cfg.to_str().ok_or("utf8 path")?;
        let missing = dir.path().join("missing.toml");
        let missing_str = missing.to_str().ok_or("utf8 path")?;

        let env_with = |profile: &str, latch_config: &str| {
            map_env(&[
                ("XDG_RUNTIME_DIR", "/run/user/501"),
                ("XDG_CONFIG_HOME", xdg_cfg_str),
                ("LATCH_PROFILE", profile),
                ("LATCH_CONFIG", latch_config),
            ])
        };

        // `LATCH_CONFIG` replaces the personal `latch.toml`, whether `personal` is implicit
        // (blank `LATCH_PROFILE`) or named explicitly.
        for profile in ["", "personal"] {
            let env = env_with(profile, override_str);
            assert_eq!(profile_paths_with(&env, 501)?.config_file, override_cfg);
            assert_eq!(
                resolve_agent_socket_with(&env, 501)?,
                PathBuf::from("/srv/override-agent.sock")
            );
            assert_eq!(
                resolve_browser_socket_with(&env, 501, None)?,
                PathBuf::from("/srv/override-browser.sock")
            );
        }

        // An empty or missing `LATCH_CONFIG` falls back to the personal `latch.toml`, as in `latch`.
        for latch_config in ["", missing_str] {
            let env = env_with("personal", latch_config);
            assert_eq!(
                resolve_agent_socket_with(&env, 501)?,
                PathBuf::from("/srv/default-agent.sock")
            );
        }

        // The ambient personal socket variable still beats the configured socket.
        let env_socket = map_env(&[
            ("XDG_RUNTIME_DIR", "/run/user/501"),
            ("XDG_CONFIG_HOME", xdg_cfg_str),
            ("LATCH_CONFIG", override_str),
            ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
        ]);
        assert_eq!(
            resolve_agent_socket_with(&env_socket, 501)?,
            PathBuf::from("/personal/agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_socket, 501, None)?,
            PathBuf::from("/srv/override-browser.sock")
        );
        Ok(())
    }

    #[test]
    fn named_profile_ignores_latch_config() -> TestResult {
        let dir = TestTempDir::new("client-named-latch-config")?;
        let xdg_cfg = dir.path().join("cfg");
        let xdg_cfg_str = xdg_cfg.to_str().ok_or("utf8 path")?;
        let work_dir = xdg_cfg.join("latch/profiles/work");
        std::fs::create_dir_all(&work_dir)?;
        write_socket_config(&work_dir.join("latch.toml"), "work")?;
        let override_cfg = dir.path().join("override.toml");
        write_socket_config(&override_cfg, "override")?;
        let override_str = override_cfg.to_str().ok_or("utf8 path")?;

        let env_named = |profile: &str| {
            map_env(&[
                ("XDG_RUNTIME_DIR", "/run/user/501"),
                ("XDG_CONFIG_HOME", xdg_cfg_str),
                ("LATCH_PROFILE", profile),
                ("LATCH_CONFIG", override_str),
                ("LATCH_AGENT_SOCKET", "/personal/agent.sock"),
                ("LATCH_BROWSER_SOCKET", "/personal/browser.sock"),
            ])
        };

        // A named profile reads only its own `latch.toml`.
        let env_work = env_named("work");
        assert_eq!(
            profile_paths_with(&env_work, 501)?.config_file,
            work_dir.join("latch.toml")
        );
        assert_eq!(
            resolve_agent_socket_with(&env_work, 501)?,
            PathBuf::from("/srv/work-agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_work, 501, None)?,
            PathBuf::from("/srv/work-browser.sock")
        );

        // Without its own config, a named profile uses its runtime sockets, not `LATCH_CONFIG`.
        let env_sandbox = env_named("sandbox");
        assert_eq!(
            resolve_agent_socket_with(&env_sandbox, 501)?,
            PathBuf::from("/run/user/501/latch/profiles/sandbox/agent.sock")
        );
        assert_eq!(
            resolve_browser_socket_with(&env_sandbox, 501, None)?,
            PathBuf::from("/run/user/501/latch/profiles/sandbox/browser.sock")
        );
        Ok(())
    }

    #[test]
    fn resolves_session_id_precedence() {
        let explicit = map_env(&[
            ("LATCH_SESSION_ID", " explicit-sess "),
            ("SESSION_ID", "s-456"),
        ]);
        assert_eq!(resolve_session_id_with(explicit, 42), "explicit-sess");

        let default_sess = map_env(&[("SESSION_ID", "  s-456\n")]);
        assert_eq!(resolve_session_id_with(default_sess, 42), "s-456");

        // Only the protocol default (`SESSION_ID`) is consulted without LATCH_SESSION_ENV_VARS.
        let harness_only = map_env(&[("AGENT_THREAD_ID", "thread-1")]);
        assert_eq!(resolve_session_id_with(harness_only, 42), "helper-42");

        let custom_vars = map_env(&[
            ("LATCH_SESSION_ENV_VARS", " MY_AGENT_SID , ,OTHER_SID "),
            ("MY_AGENT_SID", "   "),
            ("OTHER_SID", " custom-99 "),
            ("SESSION_ID", "ignored"),
        ]);
        assert_eq!(resolve_session_id_with(custom_vars, 42), "custom-99");

        let blank_override = map_env(&[
            ("LATCH_SESSION_ID", "   "),
            ("LATCH_SESSION_ENV_VARS", "  "),
            ("SESSION_ID", "s-1"),
        ]);
        assert_eq!(resolve_session_id_with(blank_override, 42), "s-1");

        let empty = map_env(&[]);
        assert_eq!(resolve_session_id_with(empty, 42), "helper-42");
    }

    #[test]
    fn loopback_host_detection_is_strict() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST:8080"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.1:5000"));
        assert!(is_loopback_host("127.0.1.1:80"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("[::1]:8080"));

        assert!(!is_loopback_host("localhost.evil.com"));
        assert!(!is_loopback_host("127.0.0.1.evil.com"));
        assert!(!is_loopback_host("example.com"));
        assert!(!is_loopback_host("192.168.1.1:8080"));
        assert!(!is_loopback_host(""));
        assert!(!is_loopback_host("localhost:0"));
    }

    #[test]
    fn verify_and_connect_rejects_symlinks_and_regular_files() -> TestResult {
        let dir = TestTempDir::new("client-verify")?;
        let sock_path = dir.path().join("real.sock");
        let _listener = UnixListener::bind(&sock_path)?;

        let link_path = dir.path().join("link.sock");
        symlink(&sock_path, &link_path)?;
        let err = verify_and_connect(&link_path, None, None);
        assert!(matches!(err, Err(ClientError::UntrustedSocket { .. })));

        let file_path = dir.path().join("not-a-sock");
        std::fs::write(&file_path, b"nope")?;
        let err = verify_and_connect(&file_path, None, None);
        assert!(matches!(err, Err(ClientError::UntrustedSocket { .. })));

        let missing = dir.path().join("missing.sock");
        let err = verify_and_connect(&missing, None, None);
        assert!(matches!(err, Err(ClientError::Unavailable { .. })));
        Ok(())
    }

    #[test]
    fn zeroizing_line_reader_handles_multiple_lines_and_bounds() -> TestResult {
        let input = b"{\"a\":1}\n{\"b\":2}\r\n{\"c\":3}";
        let mut reader = ZeroizingLineReader::new(&input[..], 64);
        assert_eq!(
            reader.read_line()?.as_deref().map(String::as_str),
            Some("{\"a\":1}\n")
        );
        assert_eq!(
            reader.read_line()?.as_deref().map(String::as_str),
            Some("{\"b\":2}\r\n")
        );
        assert_eq!(
            reader.read_line()?.as_deref().map(String::as_str),
            Some("{\"c\":3}")
        );
        assert!(reader.read_line()?.is_none());

        let oversized = [b'x'; 80];
        let mut bounded = ZeroizingLineReader::new(&oversized[..], 64);
        assert!(matches!(
            bounded.read_line(),
            Err(ClientError::Protocol(ProtocolError::LineTooLarge {
                max: 64,
                ..
            }))
        ));
        Ok(())
    }

    #[test]
    fn send_agent_request_roundtrips_over_unix_socket() -> TestResult {
        let dir = TestTempDir::new("client-rt")?;
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<AgentEnvelope, String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader =
                ZeroizingLineReader::new(stream.try_clone().map_err(|e| e.to_string())?, 65_536);
            let line = reader
                .read_line()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "missing request".to_owned())?;
            let env: AgentEnvelope =
                decode_ndjson_line_with_limit(&line, 65_536).map_err(|e| e.to_string())?;
            let resp = AgentResponse {
                v: PROTOCOL_VERSION,
                id: env.id.clone(),
                code: DecisionCode::Ok,
                request_id: None,
                message: None,
                payload: Some(AgentResponsePayload::CredentialResolved(
                    RedactedCredential {
                        username: Some("octocat".to_owned()),
                        secret: "ghp_secret".to_owned(),
                    },
                )),
            };
            write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
            Ok(env)
        });

        let resp = send_agent_request(
            &sock_path,
            "sess-1",
            AgentRequest::CredentialHelper {
                protocol: "https".to_owned(),
                host: "github.com".to_owned(),
                path: Some("org/repo.git".to_owned()),
                username: None,
                wait_timeout_secs: Some(120),
                lease_token: None,
            },
        )?;

        let got_env = server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        assert_eq!(got_env.session_id, "sess-1");
        assert_eq!(resp.code, DecisionCode::Ok);
        assert!(matches!(
            resp.payload,
            Some(AgentResponsePayload::CredentialResolved(ref cred))
                if cred.username.as_deref() == Some("octocat") && cred.secret == "ghp_secret"
        ));
        Ok(())
    }
}
