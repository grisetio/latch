//! Standard Git credential helper (`git-credential(1)`) backed by `latchd`'s `agent.sock`.

use crate::client::{
    APPROVAL_READ_HEADROOM_SECS, ClientError, DEFAULT_WAIT_TIMEOUT_SECS, allow_loopback_http,
    is_loopback_host, resolve_agent_socket, resolve_session_id, send_agent_request_with_timeout,
};
use latch_protocol::{
    AgentRequest, AgentResponsePayload, DecisionCode, RedactedCredential, format_latch_error,
};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use zeroize::Zeroizing;

/// Upper bound for stdin read from Git (`git-credential(1)` payloads are a few hundred bytes).
const MAX_GIT_STDIN_BYTES: usize = 64 * 1024;

/// Default username emitted when the broker returns a token without a username.
pub const DEFAULT_GIT_USERNAME: &str = "x-access-token";

/// Parsed `git-credential(1)` attribute block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCredentialInput {
    pub protocol: String,
    pub host: String,
    pub path: Option<String>,
    pub username: Option<String>,
}

/// Errors produced by `git-credential-latch`. Never embeds secret material.
#[derive(Debug)]
pub enum GitHelperError {
    InvalidInput(String),
    InsecureProtocol(String),
    InjectionDetected(&'static str),
    Client(ClientError),
    Denied(String),
    Io(std::io::Error),
}

impl GitHelperError {
    /// Formats a concise `latch:` diagnostic safe for stderr (never contains secrets).
    pub fn to_latch_diagnostic(&self) -> String {
        match self {
            Self::InvalidInput(msg) => format!("latch: invalid git credential input: {msg}"),
            Self::InsecureProtocol(msg) => format!("latch: denied ({msg})"),
            Self::InjectionDetected(field) => {
                format!("latch: denied (control or newline characters rejected in {field})")
            }
            Self::Client(ClientError::Unavailable { .. }) => format_latch_error(
                DecisionCode::BrokerDown,
                "cannot reach agent.sock",
                None,
                None,
            ),
            Self::Client(err) => format!("latch: {err}"),
            Self::Denied(msg) => msg.clone(),
            Self::Io(err) => format!("latch: I/O error: {err}"),
        }
    }
}

impl fmt::Display for GitHelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_latch_diagnostic())
    }
}

impl std::error::Error for GitHelperError {}

impl From<ClientError> for GitHelperError {
    fn from(value: ClientError) -> Self {
        Self::Client(value)
    }
}

impl From<std::io::Error> for GitHelperError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

fn check_no_control_newlines(field: &'static str, value: &str) -> Result<(), GitHelperError> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(GitHelperError::InjectionDetected(field));
    }
    Ok(())
}

fn validate_host_chars(host: &str) -> Result<(), GitHelperError> {
    check_no_control_newlines("host", host)?;
    if host.is_empty() {
        return Err(GitHelperError::InvalidInput("host is empty".to_owned()));
    }
    if host.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'@' | b'?' | b'#')
    }) {
        return Err(GitHelperError::InvalidInput(
            "host contains forbidden authority or whitespace characters".to_owned(),
        ));
    }
    Ok(())
}

/// Parses a `git-credential(1)` `key=value\n` input block until a blank line or EOF.
/// Rejects `\r` and `\0` anywhere in the input to prevent credential smuggling.
pub fn parse_git_input<R: Read>(reader: R) -> Result<GitCredentialInput, GitHelperError> {
    let mut raw = Zeroizing::new(Vec::new());
    let mut limited = reader.take((MAX_GIT_STDIN_BYTES + 1) as u64);
    limited.read_to_end(&mut raw)?;
    if raw.len() > MAX_GIT_STDIN_BYTES {
        return Err(GitHelperError::InvalidInput(
            "git credential input exceeds 64 KiB limit".to_owned(),
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| GitHelperError::InvalidInput("input is not valid UTF-8".to_owned()))?;
    parse_git_input_str(text)
}

/// Pure string parser for `git-credential(1)` `key=value\n` lines.
pub fn parse_git_input_str(text: &str) -> Result<GitCredentialInput, GitHelperError> {
    if text.contains('\r') {
        return Err(GitHelperError::InjectionDetected("input"));
    }
    if text.contains('\0') {
        return Err(GitHelperError::InjectionDetected("input"));
    }

    let mut protocol: Option<String> = None;
    let mut host: Option<String> = None;
    let mut path: Option<String> = None;
    let mut username: Option<String> = None;

    for line in text.split('\n') {
        if line.is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(GitHelperError::InvalidInput(
                "expected key=value line".to_owned(),
            ));
        };
        match key {
            "protocol" => {
                check_no_control_newlines("protocol", value)?;
                protocol = Some(value.to_owned());
            }
            "host" => {
                validate_host_chars(value)?;
                host = Some(value.to_owned());
            }
            "path" => {
                check_no_control_newlines("path", value)?;
                if !value.is_empty() {
                    path = Some(value.to_owned());
                }
            }
            "username" => {
                check_no_control_newlines("username", value)?;
                if !value.is_empty() {
                    username = Some(value.to_owned());
                }
            }
            _ => {
                // Ignore other standard git-credential attributes (e.g., capability[], wwwauth[],
                // password, password_expiry_utc, state[]) safely.
            }
        }
    }

    let protocol = protocol
        .filter(|p| !p.is_empty())
        .ok_or_else(|| GitHelperError::InvalidInput("missing required `protocol`".to_owned()))?;
    let host = host
        .filter(|h| !h.is_empty())
        .ok_or_else(|| GitHelperError::InvalidInput("missing required `host`".to_owned()))?;

    validate_git_input(&GitCredentialInput {
        protocol,
        host,
        path,
        username,
    })
}

/// Validates a constructed `GitCredentialInput` for newline/control injection and authority safety.
pub fn validate_git_input(
    input: &GitCredentialInput,
) -> Result<GitCredentialInput, GitHelperError> {
    check_no_control_newlines("protocol", &input.protocol)?;
    if input.protocol.is_empty()
        || !input
            .protocol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(GitHelperError::InvalidInput(
            "protocol contains invalid characters".to_owned(),
        ));
    }
    validate_host_chars(&input.host)?;
    if let Some(path) = input.path.as_deref() {
        check_no_control_newlines("path", path)?;
    }
    if let Some(username) = input.username.as_deref() {
        check_no_control_newlines("username", username)?;
    }
    Ok(input.clone())
}

/// Enforces HTTPS unless `allow_loopback_http` is enabled for a loopback host.
/// Returns the normalized lowercase protocol (`"https"` or `"http"`).
pub fn validate_git_protocol(
    input: &GitCredentialInput,
    allow_loopback_http: bool,
) -> Result<String, GitHelperError> {
    let proto = input.protocol.to_ascii_lowercase();
    if proto == "https" {
        return Ok(proto);
    }
    if proto == "http" && allow_loopback_http && is_loopback_host(&input.host) {
        return Ok(proto);
    }
    if proto == "http" {
        return Err(GitHelperError::InsecureProtocol(
            "refusing non-HTTPS protocol `http`; set LATCH_ALLOW_LOOPBACK_HTTP=1 only for loopback hosts"
                .to_owned(),
        ));
    }
    Err(GitHelperError::InsecureProtocol(format!(
        "refusing non-HTTPS protocol `{proto}`"
    )))
}

/// Formats a resolved credential in `git-credential(1)` wire format, rejecting `\r`, `\n`, and
/// `\0` in both username and secret to prevent attribute injection.
pub fn format_git_output(cred: &RedactedCredential) -> Result<Zeroizing<String>, GitHelperError> {
    let username = cred
        .username
        .as_deref()
        .filter(|u| !u.is_empty())
        .unwrap_or(DEFAULT_GIT_USERNAME);
    check_no_control_newlines("username", username)?;
    check_no_control_newlines("secret", &cred.secret)?;
    if cred.secret.is_empty() {
        return Err(GitHelperError::Denied(format_latch_error(
            DecisionCode::NoCapability,
            "broker returned an empty secret",
            None,
            None,
        )));
    }
    Ok(Zeroizing::new(format!(
        "username={username}\npassword={}\n",
        cred.secret
    )))
}

/// Executes the Git credential `get` operation end-to-end against `socket_path`.
pub fn run_git_get<R: Read, W: Write>(
    stdin: R,
    mut stdout: W,
    socket_path: &Path,
    session_id: &str,
    allow_loopback: bool,
) -> Result<(), GitHelperError> {
    let input = parse_git_input(stdin)?;
    let protocol = validate_git_protocol(&input, allow_loopback)?;

    let request = AgentRequest::CredentialHelper {
        protocol,
        host: input.host,
        path: input.path,
        username: input.username,
        wait_timeout_secs: Some(DEFAULT_WAIT_TIMEOUT_SECS),
        lease_token: None,
    };
    let read_timeout = Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS + APPROVAL_READ_HEADROOM_SECS);
    let resp = send_agent_request_with_timeout(socket_path, session_id, request, read_timeout)?;

    if resp.code != DecisionCode::Ok {
        let detail = resp.message.as_deref().unwrap_or("");
        return Err(GitHelperError::Denied(format_latch_error(
            resp.code,
            detail,
            resp.request_id.as_deref(),
            None,
        )));
    }

    if let Some(AgentResponsePayload::CredentialResolved(cred)) = resp.payload {
        let formatted = format_git_output(&cred)?;
        stdout.write_all(formatted.as_bytes())?;
        stdout.flush()?;
        drop(formatted);
        drop(cred);
        Ok(())
    } else {
        Err(GitHelperError::Denied(format_latch_error(
            DecisionCode::Denied,
            "unexpected broker response payload for credential helper",
            resp.request_id.as_deref(),
            None,
        )))
    }
}

/// Runs the `git-credential-latch` CLI logic with injected I/O streams and returns the exit code.
pub fn run_git_cli<R: Read, W: Write, E: Write>(
    args: &[String],
    stdin: R,
    stdout: W,
    mut stderr: E,
    socket_path: &Path,
    session_id: &str,
    allow_loopback: bool,
) -> u8 {
    let op = args.get(1).map(String::as_str);
    match op {
        Some("get") => match run_git_get(stdin, stdout, socket_path, session_id, allow_loopback) {
            Ok(()) => 0,
            Err(err) => {
                let _ = writeln!(stderr, "{}", err.to_latch_diagnostic());
                1
            }
        },
        Some("store" | "erase") => {
            // Latch broker owns vault writes; helpers never mutate secrets silently.
            0
        }
        Some(other) => {
            let _ = writeln!(
                stderr,
                "latch: unsupported git credential operation `{other}` (expected get, store, or erase)"
            );
            2
        }
        None => {
            let _ = writeln!(stderr, "usage: git-credential-latch <get|store|erase>");
            2
        }
    }
}

/// Process entry point for the `git-credential-latch` binary.
pub fn run_cli_main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let socket_path = match resolve_agent_socket() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("git-credential-latch: {err}");
            return ExitCode::from(1);
        }
    };
    let session_id = resolve_session_id();
    let allow_loopback = allow_loopback_http();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = run_git_cli(
        &args,
        stdin.lock(),
        stdout.lock(),
        stderr.lock(),
        &socket_path,
        &session_id,
        allow_loopback,
    );
    if code != 0
        && std::io::stderr()
            .flush()
            .is_err_and(|e| e.kind() == ErrorKind::BrokenPipe)
    {
        return ExitCode::from(code);
    }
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
    fn parses_standard_git_credential_input() -> TestResult {
        let raw = "protocol=https\nhost=github.com\npath=org/repo.git\nusername=octocat\ncapability[]=authtype\n\nextra=ignored\n";
        let parsed = parse_git_input_str(raw)?;
        assert_eq!(
            parsed,
            GitCredentialInput {
                protocol: "https".to_owned(),
                host: "github.com".to_owned(),
                path: Some("org/repo.git".to_owned()),
                username: Some("octocat".to_owned()),
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_newline_and_cr_injection_in_input_and_output() {
        // \r in input (CVE-2020-5260 style smuggling)
        assert!(matches!(
            parse_git_input_str("protocol=https\r\nhost=github.com\n"),
            Err(GitHelperError::InjectionDetected(_))
        ));
        assert!(matches!(
            parse_git_input_str("protocol=https\nhost=github.com\r\n"),
            Err(GitHelperError::InjectionDetected(_))
        ));
        assert!(matches!(
            parse_git_input_str("protocol=https\nhost=github.com\nusername=alice\r\n"),
            Err(GitHelperError::InjectionDetected(_))
        ));

        // Direct struct validation rejects \n and \r in protocol, host, username
        assert!(matches!(
            validate_git_input(&GitCredentialInput {
                protocol: "https\nfoo".to_owned(),
                host: "github.com".to_owned(),
                path: None,
                username: None,
            }),
            Err(GitHelperError::InjectionDetected("protocol"))
        ));
        assert!(matches!(
            validate_git_input(&GitCredentialInput {
                protocol: "https".to_owned(),
                host: "github.com\nevil.com".to_owned(),
                path: None,
                username: None,
            }),
            Err(GitHelperError::InjectionDetected("host"))
        ));
        assert!(matches!(
            validate_git_input(&GitCredentialInput {
                protocol: "https".to_owned(),
                host: "github.com".to_owned(),
                path: None,
                username: Some("user\npassword=leaked".to_owned()),
            }),
            Err(GitHelperError::InjectionDetected("username"))
        ));

        // Authority smuggling characters in host
        assert!(matches!(
            parse_git_input_str("protocol=https\nhost=user@github.com\n"),
            Err(GitHelperError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_git_input_str("protocol=https\nhost=github.com/evil\n"),
            Err(GitHelperError::InvalidInput(_))
        ));

        // Output formatting rejects \r and \n in username and secret
        let bad_user = RedactedCredential {
            username: Some("alice\npassword=injected".to_owned()),
            secret: "tok".to_owned(),
        };
        assert!(matches!(
            format_git_output(&bad_user),
            Err(GitHelperError::InjectionDetected("username"))
        ));

        let bad_secret_lf = RedactedCredential {
            username: Some("alice".to_owned()),
            secret: "tok\nhost=evil.com".to_owned(),
        };
        let err = format_git_output(&bad_secret_lf);
        assert!(matches!(
            err,
            Err(GitHelperError::InjectionDetected("secret"))
        ));
        // Ensure diagnostic never leaks the secret.
        if let Err(e) = err {
            assert!(!e.to_latch_diagnostic().contains("tok"));
        }

        let bad_secret_cr = RedactedCredential {
            username: None,
            secret: "tok\rsmuggle".to_owned(),
        };
        assert!(matches!(
            format_git_output(&bad_secret_cr),
            Err(GitHelperError::InjectionDetected("secret"))
        ));
    }

    #[test]
    fn enforces_https_and_loopback_http_policy() -> TestResult {
        let https_in = parse_git_input_str("protocol=HTTPS\nhost=github.com\n")?;
        assert_eq!(validate_git_protocol(&https_in, false)?, "https");

        let http_remote = parse_git_input_str("protocol=http\nhost=github.com\n")?;
        assert!(matches!(
            validate_git_protocol(&http_remote, false),
            Err(GitHelperError::InsecureProtocol(_))
        ));
        assert!(matches!(
            validate_git_protocol(&http_remote, true),
            Err(GitHelperError::InsecureProtocol(_))
        ));

        let http_local = parse_git_input_str("protocol=http\nhost=127.0.0.1:8080\n")?;
        assert!(matches!(
            validate_git_protocol(&http_local, false),
            Err(GitHelperError::InsecureProtocol(_))
        ));
        assert_eq!(validate_git_protocol(&http_local, true)?, "http");

        let http_evil_local = parse_git_input_str("protocol=http\nhost=localhost.evil.com\n")?;
        assert!(matches!(
            validate_git_protocol(&http_evil_local, true),
            Err(GitHelperError::InsecureProtocol(_))
        ));
        Ok(())
    }

    #[test]
    fn formats_output_with_default_username_fallback() -> TestResult {
        let with_user = RedactedCredential {
            username: Some("octocat".to_owned()),
            secret: "ghp_12345".to_owned(),
        };
        assert_eq!(
            format_git_output(&with_user)?.as_str(),
            "username=octocat\npassword=ghp_12345\n"
        );

        let without_user = RedactedCredential {
            username: None,
            secret: "ghp_token_only".to_owned(),
        };
        assert_eq!(
            format_git_output(&without_user)?.as_str(),
            "username=x-access-token\npassword=ghp_token_only\n"
        );
        Ok(())
    }

    #[test]
    fn end_to_end_git_get_store_erase_and_denied_against_mock_agent_sock() -> TestResult {
        let dir = TestTempDir::new("git-e2e")?;
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || -> Result<Vec<AgentEnvelope>, String> {
            let mut seen = Vec::new();
            for reply_ok in [true, false] {
                let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
                let mut reader = ZeroizingLineReader::new(
                    stream.try_clone().map_err(|e| e.to_string())?,
                    MAX_NDJSON_LINE_BYTES,
                );
                let line = reader
                    .read_line()
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "expected request".to_owned())?;
                let env: AgentEnvelope =
                    decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
                        .map_err(|e| e.to_string())?;
                let resp = if reply_ok {
                    AgentResponse {
                        v: PROTOCOL_VERSION,
                        id: env.id.clone(),
                        code: DecisionCode::Ok,
                        request_id: None,
                        message: None,
                        payload: Some(AgentResponsePayload::CredentialResolved(
                            RedactedCredential {
                                username: None,
                                secret: "ghp_e2e_secret_999".to_owned(),
                            },
                        )),
                    }
                } else {
                    AgentResponse {
                        v: PROTOCOL_VERSION,
                        id: env.id.clone(),
                        code: DecisionCode::Denied,
                        request_id: Some("req-77".to_owned()),
                        message: Some("no matching credential for host".to_owned()),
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
        let exit = run_git_cli(
            &["git-credential-latch".to_owned(), "get".to_owned()],
            "protocol=https\nhost=github.com\npath=grisetio/latch.git\n".as_bytes(),
            &mut stdout,
            &mut stderr,
            &sock_path,
            "sess-git-1",
            false,
        );
        assert_eq!(exit, 0);
        assert_eq!(
            String::from_utf8(stdout)?,
            "username=x-access-token\npassword=ghp_e2e_secret_999\n"
        );
        assert!(stderr.is_empty());

        // 2. Denied get -> non-zero exit with `latch:` stderr diagnostic
        let mut stdout_denied = Vec::new();
        let mut stderr_denied = Vec::new();
        let exit_denied = run_git_cli(
            &["git-credential-latch".to_owned(), "get".to_owned()],
            "protocol=https\nhost=unknown.example.com\n".as_bytes(),
            &mut stdout_denied,
            &mut stderr_denied,
            &sock_path,
            "sess-git-1",
            false,
        );
        assert_eq!(exit_denied, 1);
        assert!(stdout_denied.is_empty());
        let err_text = String::from_utf8(stderr_denied)?;
        assert!(err_text.starts_with("latch: denied"));
        assert!(err_text.contains("req-77"));

        // 3. store and erase are no-ops returning 0 without touching the socket
        for op in ["store", "erase"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_git_cli(
                &["git-credential-latch".to_owned(), op.to_owned()],
                "protocol=https\nhost=github.com\nusername=a\npassword=b\n".as_bytes(),
                &mut out,
                &mut err,
                &sock_path,
                "sess-git-1",
                false,
            );
            assert_eq!(code, 0);
            assert!(out.is_empty());
            assert!(err.is_empty());
        }

        let requests = server
            .join()
            .map_err(|_| "mock server panicked".to_owned())??;
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].request,
            AgentRequest::CredentialHelper {
                protocol: "https".to_owned(),
                host: "github.com".to_owned(),
                path: Some("grisetio/latch.git".to_owned()),
                username: None,
                wait_timeout_secs: Some(DEFAULT_WAIT_TIMEOUT_SECS),
                lease_token: None,
            }
        );
        Ok(())
    }
}
