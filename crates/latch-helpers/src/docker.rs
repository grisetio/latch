//! Standard Docker/OCI credential helper (`docker-credential-helpers`) backed by `latchd`'s
//! `agent.sock`.

use crate::client::{
    APPROVAL_READ_HEADROOM_SECS, ClientError, DEFAULT_WAIT_TIMEOUT_SECS, allow_loopback_http,
    is_loopback_host, resolve_agent_socket, resolve_session_id, send_agent_request_with_timeout,
};
use latch_protocol::{
    AgentRequest, AgentResponsePayload, DecisionCode, RedactedCredential, format_latch_error,
};
use serde::Serialize;
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Upper bound for the server URL read from stdin.
const MAX_DOCKER_STDIN_BYTES: usize = 4096;

/// Read-only helper diagnostic returned on `store` and `erase`.
pub const READ_ONLY_MESSAGE: &str = "managed by latch; use latch secret or vault commands";

/// Parsed Docker registry server target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerServerTarget {
    /// Original trimmed server URL echoed back in `ServerURL`.
    pub server_url: String,
    /// Normalized scheme (`"https"`, or `"http"` when loopback HTTP is allowed).
    pub protocol: String,
    /// Extracted canonical host (with optional non-default `:port`).
    pub host: String,
    /// Normalized registry path when non-root (e.g. `Some("/v1/")` for `https://index.docker.io/v1/`).
    pub path: Option<String>,
}

/// Errors produced by `docker-credential-latch`. Never embeds secret material.
#[derive(Debug)]
pub enum DockerHelperError {
    InvalidInput(String),
    InsecureProtocol(String),
    Client(ClientError),
    Denied(String),
    Serialization(String),
    Io(std::io::Error),
}

impl DockerHelperError {
    /// Formats a clear stderr message safe from secret leakage.
    pub fn to_stderr_message(&self) -> String {
        match self {
            Self::InvalidInput(msg) => format!("latch: invalid docker server URL: {msg}"),
            Self::InsecureProtocol(msg) => format!("latch: denied ({msg})"),
            Self::Client(ClientError::Unavailable { .. }) => format_latch_error(
                DecisionCode::BrokerDown,
                "cannot reach agent.sock",
                None,
                None,
            ),
            Self::Client(err) => format!("latch: {err}"),
            Self::Denied(msg) => msg.clone(),
            Self::Serialization(msg) => format!("latch: serialization error: {msg}"),
            Self::Io(err) => format!("latch: I/O error: {err}"),
        }
    }
}

impl fmt::Display for DockerHelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_stderr_message())
    }
}

impl std::error::Error for DockerHelperError {}

impl From<ClientError> for DockerHelperError {
    fn from(value: ClientError) -> Self {
        Self::Client(value)
    }
}

impl From<std::io::Error> for DockerHelperError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct DockerCredentialOutput {
    #[serde(rename = "ServerURL")]
    server_url: String,
    #[serde(rename = "Username")]
    username: String,
    #[serde(rename = "Secret")]
    secret: String,
}

/// Reads and parses the server URL passed on stdin for `docker-credential-latch get`.
pub fn read_docker_server_url<R: Read>(
    reader: R,
    allow_loopback: bool,
) -> Result<DockerServerTarget, DockerHelperError> {
    let mut raw = Zeroizing::new(Vec::new());
    let mut limited = reader.take((MAX_DOCKER_STDIN_BYTES + 1) as u64);
    limited.read_to_end(&mut raw)?;
    if raw.len() > MAX_DOCKER_STDIN_BYTES {
        return Err(DockerHelperError::InvalidInput(
            "server URL exceeds 4 KiB limit".to_owned(),
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| DockerHelperError::InvalidInput("input is not valid UTF-8".to_owned()))?;
    parse_docker_server_url(text, allow_loopback)
}

/// Parses a Docker registry server URL (full URL or bare registry hostname) and extracts
/// `(server_url, protocol, host, path)`, preserving normalized registry paths such as `/v1/`.
pub fn parse_docker_server_url(
    raw: &str,
    allow_loopback: bool,
) -> Result<DockerServerTarget, DockerHelperError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DockerHelperError::InvalidInput(
            "server URL is empty".to_owned(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(DockerHelperError::InvalidInput(
            "server URL contains control or whitespace characters".to_owned(),
        ));
    }

    let (scheme, to_parse) = match trimmed.split_once("://") {
        Some((s, _)) => (s.to_ascii_lowercase(), trimmed.to_owned()),
        None => ("https".to_owned(), format!("https://{trimmed}")),
    };

    if scheme != "https" && scheme != "http" {
        return Err(DockerHelperError::InsecureProtocol(format!(
            "refusing unsupported scheme `{scheme}`"
        )));
    }

    let parsed = url::Url::parse(&to_parse)
        .map_err(|e| DockerHelperError::InvalidInput(format!("malformed server URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DockerHelperError::InvalidInput(
            "userinfo is not permitted in server URL".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(DockerHelperError::InvalidInput(
            "query and fragment are not permitted in server URL".to_owned(),
        ));
    }

    let Some(host_str) = parsed.host_str() else {
        return Err(DockerHelperError::InvalidInput(
            "missing host in server URL".to_owned(),
        ));
    };
    if host_str.is_empty() {
        return Err(DockerHelperError::InvalidInput(
            "missing host in server URL".to_owned(),
        ));
    }

    let host = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str.to_owned(),
    };

    let protocol = if scheme == "https" {
        "https".to_owned()
    } else if allow_loopback && is_loopback_host(&host) {
        "http".to_owned()
    } else {
        return Err(DockerHelperError::InsecureProtocol(
            "refusing non-HTTPS server URL; set LATCH_ALLOW_LOOPBACK_HTTP=1 only for loopback registries"
                .to_owned(),
        ));
    };

    let raw_path = parsed.path();
    if raw_path.contains('%') {
        return Err(DockerHelperError::InvalidInput(
            "percent-encoded path segments are not permitted in server URL".to_owned(),
        ));
    }
    let path = if raw_path.is_empty() || raw_path == "/" {
        None
    } else {
        Some(raw_path.to_owned())
    };

    Ok(DockerServerTarget {
        server_url: trimmed.to_owned(),
        protocol,
        host,
        path,
    })
}

/// Serializes a resolved Docker credential as compact JSON into a zeroizing buffer.
pub fn format_docker_output(
    server_url: &str,
    cred: &RedactedCredential,
) -> Result<Zeroizing<String>, DockerHelperError> {
    if cred.secret.is_empty() {
        return Err(DockerHelperError::Denied(format_latch_error(
            DecisionCode::NoCapability,
            "broker returned an empty secret",
            None,
            None,
        )));
    }
    let output = DockerCredentialOutput {
        server_url: server_url.to_owned(),
        username: cred.username.clone().unwrap_or_default(),
        secret: cred.secret.clone(),
    };
    let mut json = Zeroizing::new(
        serde_json::to_string(&output)
            .map_err(|e| DockerHelperError::Serialization(e.to_string()))?,
    );
    json.push('\n');
    drop(output);
    Ok(json)
}

/// Executes the Docker credential `get` operation end-to-end against `socket_path`.
pub fn run_docker_get<R: Read, W: Write>(
    stdin: R,
    mut stdout: W,
    socket_path: &Path,
    session_id: &str,
    allow_loopback: bool,
) -> Result<(), DockerHelperError> {
    let target = read_docker_server_url(stdin, allow_loopback)?;
    let request = AgentRequest::CredentialHelper {
        protocol: target.protocol,
        host: target.host,
        path: target.path,
        username: None,
        wait_timeout_secs: Some(DEFAULT_WAIT_TIMEOUT_SECS),
        lease_token: None,
    };
    let read_timeout = Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS + APPROVAL_READ_HEADROOM_SECS);
    let resp = send_agent_request_with_timeout(socket_path, session_id, request, read_timeout)?;

    if resp.code != DecisionCode::Ok {
        let detail = resp.message.as_deref().unwrap_or("");
        return Err(DockerHelperError::Denied(format_latch_error(
            resp.code,
            detail,
            resp.request_id.as_deref(),
            None,
        )));
    }

    if let Some(AgentResponsePayload::CredentialResolved(cred)) = resp.payload {
        let formatted = format_docker_output(&target.server_url, &cred)?;
        stdout.write_all(formatted.as_bytes())?;
        stdout.flush()?;
        drop(formatted);
        drop(cred);
        Ok(())
    } else {
        Err(DockerHelperError::Denied(format_latch_error(
            DecisionCode::Denied,
            "unexpected broker response payload for credential helper",
            resp.request_id.as_deref(),
            None,
        )))
    }
}

/// Runs the `docker-credential-latch` CLI logic with injected I/O streams and returns the exit code.
pub fn run_docker_cli<R: Read, W: Write, E: Write>(
    args: &[String],
    stdin: R,
    mut stdout: W,
    mut stderr: E,
    socket_path: &Path,
    session_id: &str,
    allow_loopback: bool,
) -> u8 {
    let cmd = args.get(1).map(String::as_str);
    match cmd {
        Some("get") => {
            match run_docker_get(stdin, stdout, socket_path, session_id, allow_loopback) {
                Ok(()) => 0,
                Err(err) => {
                    let _ = writeln!(stderr, "{}", err.to_stderr_message());
                    1
                }
            }
        }
        Some("list") => {
            if writeln!(stdout, "{{}}").is_err() || stdout.flush().is_err() {
                return 1;
            }
            0
        }
        Some("store" | "erase") => {
            let _ = writeln!(stderr, "{READ_ONLY_MESSAGE}");
            1
        }
        Some("version") => {
            if writeln!(
                stdout,
                "docker-credential-latch {}",
                env!("CARGO_PKG_VERSION")
            )
            .is_err()
            {
                return 1;
            }
            0
        }
        Some(other) => {
            let _ = writeln!(
                stderr,
                "latch: unsupported docker credential command `{other}` (expected get, list, store, erase, or version)"
            );
            2
        }
        None => {
            let _ = writeln!(
                stderr,
                "usage: docker-credential-latch <get|list|store|erase|version>"
            );
            2
        }
    }
}

/// Process entry point for the `docker-credential-latch` binary.
pub fn run_cli_main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let socket_path = match resolve_agent_socket() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("docker-credential-latch: {err}");
            return ExitCode::from(1);
        }
    };
    let session_id = resolve_session_id();
    let allow_loopback = allow_loopback_http();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = run_docker_cli(
        &args,
        stdin.lock(),
        stdout.lock(),
        stderr.lock(),
        &socket_path,
        &session_id,
        allow_loopback,
    );
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ZeroizingLineReader, write_ndjson_line};
    use crate::test_util::TestTempDir;
    use latch_protocol::{
        AgentEnvelope, AgentResponse, MAX_NDJSON_LINE_BYTES, PROTOCOL_VERSION,
        decode_ndjson_line_with_limit,
    };
    use std::os::unix::net::UnixListener;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn parses_docker_server_urls_and_rejects_invalid_schemes() -> TestResult {
        assert_eq!(
            parse_docker_server_url("https://index.docker.io/v1/\n", false)?,
            DockerServerTarget {
                server_url: "https://index.docker.io/v1/".to_owned(),
                protocol: "https".to_owned(),
                host: "index.docker.io".to_owned(),
                path: Some("/v1/".to_owned()),
            }
        );

        assert_eq!(
            parse_docker_server_url("  GHCR.IO  \n", false)?,
            DockerServerTarget {
                server_url: "GHCR.IO".to_owned(),
                protocol: "https".to_owned(),
                host: "ghcr.io".to_owned(),
                path: None,
            }
        );

        assert_eq!(
            parse_docker_server_url("registry.internal:5000/v2/", false)?,
            DockerServerTarget {
                server_url: "registry.internal:5000/v2/".to_owned(),
                protocol: "https".to_owned(),
                host: "registry.internal:5000".to_owned(),
                path: Some("/v2/".to_owned()),
            }
        );

        assert!(matches!(
            parse_docker_server_url("http://registry.example.com", false),
            Err(DockerHelperError::InsecureProtocol(_))
        ));
        assert!(matches!(
            parse_docker_server_url("http://127.0.0.1:5000", false),
            Err(DockerHelperError::InsecureProtocol(_))
        ));
        assert_eq!(
            parse_docker_server_url("http://127.0.0.1:5000/v2/", true)?,
            DockerServerTarget {
                server_url: "http://127.0.0.1:5000/v2/".to_owned(),
                protocol: "http".to_owned(),
                host: "127.0.0.1:5000".to_owned(),
                path: Some("/v2/".to_owned()),
            }
        );
        assert!(matches!(
            parse_docker_server_url("https://user@ghcr.io", false),
            Err(DockerHelperError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_docker_server_url("   \n", false),
            Err(DockerHelperError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_docker_server_url("ghcr.io\nevil.io", false),
            Err(DockerHelperError::InvalidInput(_))
        ));
        Ok(())
    }

    #[test]
    fn formats_docker_json_output() -> TestResult {
        let cred = RedactedCredential {
            username: Some("builder".to_owned()),
            secret: "dckr_pat_xyz".to_owned(),
        };
        let out = format_docker_output("https://index.docker.io/v1/", &cred)?;
        let parsed: serde_json::Value = serde_json::from_str(&out)?;
        assert_eq!(parsed["ServerURL"], "https://index.docker.io/v1/");
        assert_eq!(parsed["Username"], "builder");
        assert_eq!(parsed["Secret"], "dckr_pat_xyz");
        Ok(())
    }

    #[test]
    fn end_to_end_docker_get_list_store_erase_against_mock_agent_sock() -> TestResult {
        let dir = TestTempDir::new("docker-e2e")?;
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<Vec<AgentEnvelope>, String> {
            let mut seen = Vec::new();
            for ok in [true, false] {
                let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
                let mut reader = ZeroizingLineReader::new(
                    stream.try_clone().map_err(|e| e.to_string())?,
                    MAX_NDJSON_LINE_BYTES,
                );
                let line = reader
                    .read_line()
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "missing request".to_owned())?;
                let env: AgentEnvelope =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                let resp = if ok {
                    AgentResponse {
                        v: PROTOCOL_VERSION,
                        id: env.id.clone(),
                        code: DecisionCode::Ok,
                        request_id: None,
                        message: None,
                        payload: Some(AgentResponsePayload::CredentialResolved(
                            RedactedCredential {
                                username: Some("alice".to_owned()),
                                secret: "ghcr_token_777".to_owned(),
                            },
                        )),
                    }
                } else {
                    AgentResponse {
                        v: PROTOCOL_VERSION,
                        id: env.id.clone(),
                        code: DecisionCode::NoCapability,
                        request_id: None,
                        message: Some("no registry credential".to_owned()),
                        payload: None,
                    }
                };
                seen.push(env);
                write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
            }
            Ok(seen)
        });

        // 1. Successful get
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_docker_cli(
            &["docker-credential-latch".to_owned(), "get".to_owned()],
            "https://ghcr.io/v2/\n".as_bytes(),
            &mut stdout,
            &mut stderr,
            &sock_path,
            "sess-docker-1",
            false,
        );
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let parsed: serde_json::Value = serde_json::from_slice(&stdout)?;
        assert_eq!(parsed["ServerURL"], "https://ghcr.io/v2/");
        assert_eq!(parsed["Username"], "alice");
        assert_eq!(parsed["Secret"], "ghcr_token_777");

        // 2. Missing credential -> exit 1 + stderr
        let mut stdout_err = Vec::new();
        let mut stderr_err = Vec::new();
        let code_err = run_docker_cli(
            &["docker-credential-latch".to_owned(), "get".to_owned()],
            "missing.registry.io\n".as_bytes(),
            &mut stdout_err,
            &mut stderr_err,
            &sock_path,
            "sess-docker-1",
            false,
        );
        assert_eq!(code_err, 1);
        assert!(stdout_err.is_empty());
        assert!(String::from_utf8(stderr_err)?.contains("no_capability"));

        // 3. list -> {} exit 0
        let mut list_out = Vec::new();
        let mut list_err = Vec::new();
        let list_code = run_docker_cli(
            &["docker-credential-latch".to_owned(), "list".to_owned()],
            &[][..],
            &mut list_out,
            &mut list_err,
            &sock_path,
            "sess-docker-1",
            false,
        );
        assert_eq!(list_code, 0);
        assert_eq!(String::from_utf8(list_out)?, "{}\n");
        assert!(list_err.is_empty());

        // 4. store and erase -> exit 1 with read-only message
        for cmd in ["store", "erase"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let exit = run_docker_cli(
                &["docker-credential-latch".to_owned(), cmd.to_owned()],
                &[][..],
                &mut out,
                &mut err,
                &sock_path,
                "sess-docker-1",
                false,
            );
            assert_eq!(exit, 1);
            assert!(out.is_empty());
            assert_eq!(String::from_utf8(err)?.trim(), READ_ONLY_MESSAGE);
        }

        let requests = server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].request,
            AgentRequest::CredentialHelper {
                protocol: "https".to_owned(),
                host: "ghcr.io".to_owned(),
                path: Some("/v2/".to_owned()),
                username: None,
                wait_timeout_secs: Some(DEFAULT_WAIT_TIMEOUT_SECS),
                lease_token: None,
            }
        );
        Ok(())
    }

    #[test]
    fn docker_hub_v1_preserves_path_and_matches_daemon_origin_path_logic() -> TestResult {
        let dir = TestTempDir::new("docker-v1-path")?;
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<AgentEnvelope, String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = ZeroizingLineReader::new(
                stream.try_clone().map_err(|e| e.to_string())?,
                MAX_NDJSON_LINE_BYTES,
            );
            let line = reader
                .read_line()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "missing request".to_owned())?;
            let env: AgentEnvelope = decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                .map_err(|e| e.to_string())?;
            let resp = AgentResponse {
                v: PROTOCOL_VERSION,
                id: env.id.clone(),
                code: DecisionCode::Ok,
                request_id: None,
                message: None,
                payload: Some(AgentResponsePayload::CredentialResolved(
                    RedactedCredential {
                        username: Some("dockeruser".to_owned()),
                        secret: "dckr_pat_v1".to_owned(),
                    },
                )),
            };
            write_ndjson_line(&mut stream, &resp).map_err(|e| e.to_string())?;
            Ok(env)
        });

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_docker_cli(
            &["docker-credential-latch".to_owned(), "get".to_owned()],
            "https://index.docker.io/v1/\n".as_bytes(),
            &mut stdout,
            &mut stderr,
            &sock_path,
            "sess-docker-v1",
            false,
        );
        assert_eq!(code, 0);
        assert!(stderr.is_empty());

        let env = server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        let AgentRequest::CredentialHelper {
            protocol,
            host,
            path,
            ..
        } = env.request
        else {
            return Err("expected CredentialHelper request".into());
        };
        assert_eq!(protocol, "https");
        assert_eq!(host, "index.docker.io");
        assert_eq!(path.as_deref(), Some("/v1/"));

        // Mirror `latch-daemon/src/state/access.rs::credential` validation & matching logic.
        let origin = format!("{protocol}://{host}");
        let daemon_path = path.as_deref().unwrap_or("").trim_start_matches('/');
        let target = format!("{origin}/{daemon_path}");
        let parsed_target = url::Url::parse(&target)?;
        assert_eq!(parsed_target.as_str(), target);
        assert!(parsed_target.query().is_none());
        assert!(parsed_target.fragment().is_none());
        assert!(!daemon_path.contains('%'));

        let matches_saved = |saved_uri: &str| -> bool {
            url::Url::parse(saved_uri).is_ok_and(|u| {
                let base = u.path().trim_matches('/');
                u.origin().ascii_serialization() == origin
                    && u.username().is_empty()
                    && u.password().is_none()
                    && (base.is_empty()
                        || base == daemon_path
                        || daemon_path
                            .strip_prefix(base)
                            .is_some_and(|tail| tail.starts_with('/')))
            })
        };

        assert!(matches_saved("https://index.docker.io/v1/"));
        assert!(matches_saved("https://index.docker.io/v1"));
        assert!(matches_saved("https://index.docker.io"));
        assert!(!matches_saved("https://index.docker.io/v2/"));
        Ok(())
    }
}
