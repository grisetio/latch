//! `latch run`: runs an unmodified command with credentials it never has to know how to
//! fetch. Every source ends in the same masked runner:
//!
//! configured `http` / `exec` capabilities, `--broker --route` ad-hoc routes,
//! `--env NAME=latch://...` references, `--capture`, `--item`, and `<CAP> --stdin` all open a
//! daemon-owned run grant (`run_open`) on one held `agent.sock` connection, register
//! process-tree taint (`run_begin`) before the child spawns, and close the grant
//! (`run_close`) when it exits or when anything before the spawn fails.
//!
//! The child sees only standard facades: env vars, `*_BASE_URL`, `HTTPS_PROXY` plus a
//! per-run CA bundle, or stdin. Its stdout/stderr are chunk-buffered and masked against
//! every released secret with a 100ms tail hold.

use crate::client::{AgentControlSession, ClientError};
use latch_protocol::{
    AdhocRouteSpec, AgentRequest, AgentResponsePayload, AuthScheme, DecisionCode, EnvRefSpec,
    RedactedExecEnv, RunOpenedPayload,
};
use latch_proxy::StreamingRedactor;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

/// URI schemes that name a vault field (`latch://[vault/]item/field`). `deadbolt://` is a
/// first-class alias.
const SECRET_REF_SCHEMES: [&str; 2] = ["latch://", "deadbolt://"];

/// Default `NO_PROXY` for the forward-proxy facade: loopback never goes through the proxy.
const LOOPBACK_NO_PROXY: &str = "127.0.0.1,localhost,::1";

/// CA bundle variables honored by OpenSSL, Python `requests`, curl, the AWS SDKs, git, and
/// cargo. They point at system roots plus the per-run CA, so tunnelled hosts stay trusted.
const CA_BUNDLE_VARS: [&str; 6] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "AWS_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
];

/// Additive CA variables (Node, Deno) that take only the extra certificate.
const CA_EXTRA_VARS: [&str; 2] = ["NODE_EXTRA_CA_CERTS", "DENO_CERT"];

const PROXY_VARS: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"];

pub fn is_secret_ref(value: &str) -> bool {
    SECRET_REF_SCHEMES
        .iter()
        .any(|scheme| value.starts_with(scheme) && value.len() > scheme.len())
}

/// Parses one `--route ALIAS=URL[,KEY=VALUE...]` (Deadbolt-compatible).
///
/// Credential keys: `bearer=REF`; `header=NAME,secret=REF` or `header=NAME=REF`;
/// `sigv4=REGION/SERVICE,access-key=REF,secret-key=REF[,session-token=REF]`.
/// Shape keys: `env=NAME`, `base-env=NAME`, `method=M`, `prefix=P`, `glob=G`,
/// `max-body=BYTES` (`method`, `prefix`, and `glob` repeat).
pub fn parse_route(spec: &str) -> Result<AdhocRouteSpec, String> {
    let bad = |detail: &str| format!("invalid `--route {spec}`: {detail}");
    let mut parts = spec.split(',');
    let (alias, upstream_url) = parts
        .next()
        .and_then(|head| head.split_once('='))
        .filter(|(alias, url)| !alias.is_empty() && !url.is_empty())
        .ok_or_else(|| bad("expected `ALIAS=URL` first"))?;
    let mut route = AdhocRouteSpec {
        alias: alias.to_owned(),
        upstream_url: upstream_url.to_owned(),
        auth_scheme: AuthScheme::None,
        secret_ref: String::new(),
        header_name: None,
        env_var: None,
        base_url_env: None,
        methods: Vec::new(),
        path_prefixes: Vec::new(),
        path_globs: Vec::new(),
        aws_region: None,
        aws_service: None,
        secondary_secret_ref: None,
        session_token_ref: None,
        max_body_bytes: None,
    };
    let mut header_secret: Option<String> = None;
    let set_once = |slot: &mut Option<String>, key: &str, value: &str| {
        if value.is_empty() {
            return Err(bad(&format!("`{key}` needs a value")));
        }
        if slot.replace(value.to_owned()).is_some() {
            return Err(bad(&format!("`{key}` given twice")));
        }
        Ok(())
    };
    let set_scheme = |route: &mut AdhocRouteSpec, scheme: AuthScheme| {
        if route.auth_scheme != AuthScheme::None {
            return Err(bad("more than one of `bearer`, `header`, `sigv4`"));
        }
        route.auth_scheme = scheme;
        Ok(())
    };
    for part in parts {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| bad(&format!("`{part}` is not `KEY=VALUE`")))?;
        match key {
            "bearer" => {
                set_scheme(&mut route, AuthScheme::Bearer)?;
                route.secret_ref = value.to_owned();
            }
            "header" => {
                set_scheme(&mut route, AuthScheme::Header)?;
                match value.split_once('=') {
                    Some((name, reference)) => {
                        set_once(&mut route.header_name, key, name)?;
                        set_once(&mut header_secret, "secret", reference)?;
                    }
                    None => set_once(&mut route.header_name, key, value)?,
                }
            }
            "secret" => set_once(&mut header_secret, key, value)?,
            "sigv4" => {
                set_scheme(&mut route, AuthScheme::AwsSigV4)?;
                let (region, service) = value
                    .split_once('/')
                    .filter(|(r, s)| !r.is_empty() && !s.is_empty())
                    .ok_or_else(|| bad("`sigv4` expects `REGION/SERVICE`"))?;
                route.aws_region = Some(region.to_owned());
                route.aws_service = Some(service.to_owned());
            }
            "access-key" => {
                if !route.secret_ref.is_empty() {
                    return Err(bad("`access-key` given twice"));
                }
                route.secret_ref = value.to_owned();
            }
            "secret-key" => set_once(&mut route.secondary_secret_ref, key, value)?,
            "session-token" => set_once(&mut route.session_token_ref, key, value)?,
            "env" => set_once(&mut route.env_var, key, value)?,
            "base-env" => set_once(&mut route.base_url_env, key, value)?,
            "method" if !value.is_empty() => route.methods.push(value.to_ascii_uppercase()),
            "prefix" if !value.is_empty() => route.path_prefixes.push(value.to_owned()),
            "glob" if !value.is_empty() => route.path_globs.push(value.to_owned()),
            "max-body" => {
                let bytes = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| bad("`max-body` expects a positive byte count"))?;
                if route.max_body_bytes.replace(bytes).is_some() {
                    return Err(bad("`max-body` given twice"));
                }
            }
            _ => return Err(bad(&format!("unknown or empty key `{key}`"))),
        }
    }
    match route.auth_scheme {
        AuthScheme::Header => {
            route.secret_ref = header_secret
                .take()
                .ok_or_else(|| bad("`header=NAME` needs `secret=REF` (or `header=NAME=REF`)"))?;
        }
        AuthScheme::AwsSigV4 => {
            if route.secret_ref.is_empty() || route.secondary_secret_ref.is_none() {
                return Err(bad("`sigv4` needs `access-key=REF` and `secret-key=REF`"));
            }
        }
        AuthScheme::Bearer => {}
        AuthScheme::None
        | AuthScheme::Basic
        | AuthScheme::PlaceholderSwap
        | AuthScheme::OciRsaSha256
        | AuthScheme::GitHubApp
        | AuthScheme::OAuth2ClientCredentials
        | AuthScheme::OAuth2AuthorizationCode
        | AuthScheme::TailscaleOAuth
        | AuthScheme::Mtls
        | AuthScheme::Custom(_) => {
            return Err(bad("needs a credential: `bearer`, `header`, or `sigv4`"));
        }
    }
    if header_secret.is_some() {
        return Err(bad("`secret=REF` only applies to `header=NAME`"));
    }
    if route.auth_scheme != AuthScheme::AwsSigV4
        && (route.secondary_secret_ref.is_some() || route.session_token_ref.is_some())
    {
        return Err(bad(
            "`secret-key` and `session-token` only apply to `sigv4`",
        ));
    }
    let refs = std::iter::once(&route.secret_ref)
        .chain(&route.secondary_secret_ref)
        .chain(&route.session_token_ref);
    for reference in refs {
        if reference.is_empty() || !(is_secret_ref(reference) || reference.starts_with("cap:")) {
            return Err(bad(&format!(
                "`{reference}` is not a `latch://`, `deadbolt://`, or `cap:` reference"
            )));
        }
    }
    Ok(route)
}

/// Parses a `.env`-style template literally: `KEY=VALUE` lines, `#` comment lines, blank
/// lines, an optional `export ` prefix, and one pair of matching single or double quotes
/// around the whole value. Nothing is expanded: `$VAR`, `$(cmd)`, backticks, and escapes stay
/// exactly as written.
pub fn parse_env_file(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {line_no}: expected `KEY=VALUE`"))?;
        let key = key.trim_end();
        if !is_env_name(key) {
            return Err(format!("line {line_no}: invalid variable name `{key}`"));
        }
        let value = value.trim_start();
        let value = ['"', '\'']
            .iter()
            .find_map(|q| {
                value
                    .strip_prefix(*q)
                    .and_then(|v| v.strip_suffix(*q))
                    .filter(|_| value.len() >= 2)
            })
            .unwrap_or(value);
        out.push((key.to_owned(), value.to_owned()));
    }
    Ok(out)
}

/// POSIX portable environment variable name.
pub fn is_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `NAME=VALUE` bindings for one run, split into vault references (resolved by latchd) and
/// literals (passed straight to the child). Later bindings win, so `--env` overrides
/// `--env-file`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvBindings {
    pub refs: Vec<EnvRefSpec>,
    pub literals: BTreeMap<String, String>,
}

impl EnvBindings {
    pub fn from_pairs(pairs: Vec<(String, String)>) -> Result<Self, String> {
        let mut merged: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in pairs {
            if !is_env_name(&name) {
                return Err(format!("invalid environment variable name `{name}`"));
            }
            merged.insert(name, value);
        }
        let mut out = Self::default();
        for (name, value) in merged {
            if is_secret_ref(&value) {
                out.refs.push(EnvRefSpec {
                    env_var: name,
                    secret_ref: value,
                });
            } else {
                out.literals.insert(name, value);
            }
        }
        Ok(out)
    }
}

/// Why a run did not produce a child exit code.
#[derive(Debug)]
pub enum RunError {
    Broker(ClientError),
    Refused(DecisionCode, String),
    Setup(String),
    Spawn(std::io::Error),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Broker(e) => write!(f, "{e}"),
            Self::Refused(code, msg) => write!(f, "{code}: {msg}"),
            Self::Setup(msg) => write!(f, "{msg}"),
            Self::Spawn(e) => write!(f, "command execution failed: {e}"),
        }
    }
}

/// Per-run CA files for the forward-proxy facade, removed when dropped (after the child exits).
struct RunCaFiles {
    dir: tempfile::TempDir,
    bundle: PathBuf,
    extra: PathBuf,
}

impl RunCaFiles {
    fn write(ca_pem: &str, existing_ssl_cert_file: Option<&Path>) -> Result<Self, String> {
        let dir = tempfile::Builder::new()
            .prefix("latch-run-")
            .tempdir()
            .map_err(|e| format!("failed creating run CA directory: {e}"))?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed securing run CA directory: {e}"))?;
        let bundle = dir.path().join("ca-bundle.pem");
        let extra = dir.path().join("ca-extra.pem");
        let combined = latch_proxy::build_combined_ca_bundle_pem(ca_pem, existing_ssl_cert_file);
        write_new_0600(&bundle, combined.as_bytes())?;
        write_new_0600(&extra, format!("{}\n", ca_pem.trim()).as_bytes())?;
        Ok(Self { dir, bundle, extra })
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

fn write_new_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed creating `{}`: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed writing `{}`: {e}", path.display()))
}

/// The child's environment for an opened run: value-free daemon entries (placeholders,
/// `*_BASE_URL`), released `exec` secrets, the proxy and CA facade, and `literals`. A name
/// set twice is refused rather than silently shadowed. Returned with the values to mask, in
/// a container that zeroizes both on drop.
fn run_env(
    opened: &RunOpenedPayload,
    ca_files: Option<&RunCaFiles>,
    literals: &BTreeMap<String, String>,
    ambient: &dyn Fn(&str) -> Option<OsString>,
) -> Result<RedactedExecEnv, String> {
    let mut out = RedactedExecEnv {
        env: BTreeMap::new(),
        scrub_values: run_scrub_values(opened),
        stdin_secret: opened
            .exec_env
            .as_ref()
            .and_then(|e| e.stdin_secret.clone()),
    };
    let env = &mut out.env;
    let mut add = |name: &str, value: &str, source: &str| -> Result<(), String> {
        if env.insert(name.to_owned(), value.to_owned()).is_some() {
            return Err(format!(
                "environment variable `{name}` is set twice ({source} conflicts with another binding)"
            ));
        }
        Ok(())
    };
    for (name, value) in literals {
        add(name, value, "--env")?;
    }
    for (name, value) in &opened.env {
        add(name, value, "latchd")?;
    }
    if let Some(exec) = &opened.exec_env {
        for (name, value) in &exec.env {
            add(name, value, "latchd")?;
        }
    }
    let ambient_str = |name: &str| ambient(name).and_then(|v| v.into_string().ok());
    if let Some(proxy_url) = &opened.proxy_url {
        let files = ca_files.ok_or("forward proxy run is missing its CA bundle")?;
        for name in PROXY_VARS {
            add(name, proxy_url, "proxy facade")?;
        }
        let bundle = files.bundle.display().to_string();
        for name in CA_BUNDLE_VARS {
            add(name, &bundle, "CA facade")?;
        }
        let extra = files.extra.display().to_string();
        for name in CA_EXTRA_VARS {
            add(name, &extra, "CA facade")?;
        }
        add("NODE_USE_ENV_PROXY", "1", "proxy facade")?;
    }
    // Loopback must bypass any ambient proxy in base-URL mode and the run proxy itself in
    // forward mode. The child sees one list in both spellings: the run's own entries (from
    // latchd or --env), then the caller's ambient entries, then loopback.
    if opened.proxy_url.is_some() || env.contains_key("NO_PROXY") || env.contains_key("no_proxy") {
        let no_proxy = merge_no_proxy(
            [
                env.get("NO_PROXY").cloned(),
                env.get("no_proxy").cloned(),
                ambient_str("NO_PROXY"),
                ambient_str("no_proxy"),
                Some(LOOPBACK_NO_PROXY.to_owned()),
            ]
            .iter()
            .flatten()
            .map(String::as_str),
        );
        env.insert("NO_PROXY".to_owned(), no_proxy.clone());
        env.insert("no_proxy".to_owned(), no_proxy);
    }
    Ok(out)
}

/// Joins comma-separated `NO_PROXY` lists in order, dropping blanks and repeats.
fn merge_no_proxy<'a>(lists: impl Iterator<Item = &'a str>) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for entry in lists.flat_map(|list| list.split(',')).map(str::trim) {
        if !entry.is_empty() && !seen.iter().any(|s| s.eq_ignore_ascii_case(entry)) {
            seen.push(entry);
        }
    }
    seen.join(",")
}

/// Strings that must never reach the agent through the child's output: released secrets,
/// and the per-run proxy token (it authorizes requests through this run's grant).
fn run_scrub_values(opened: &RunOpenedPayload) -> Vec<String> {
    let mut scrub = opened
        .exec_env
        .as_ref()
        .map(|e| e.scrub_values.clone())
        .unwrap_or_default();
    if let Some(proxy_url) = &opened.proxy_url {
        if let Some(token) = proxy_url
            .split_once("://")
            .and_then(|(_, rest)| rest.split_once('@'))
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .map(|(_, token)| token)
            .filter(|t| !t.is_empty())
        {
            scrub.push(token.to_owned());
        }
        scrub.push(proxy_url.clone());
    }
    for value in opened.env.values() {
        if let Some(token) = value
            .split_once("/_run/")
            .and_then(|(_, rest)| rest.split('/').next())
            .filter(|t| !t.is_empty())
            && !scrub.iter().any(|s| s == token)
        {
            scrub.push(token.to_owned());
        }
    }
    scrub
}

/// How the child receives what latchd released for the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Capabilities, routes, and env refs: any released `exec` secrets arrive as env vars.
    Brokered,
    /// A capture or vault item secret in one env var.
    Env,
    /// One secret on the child's stdin.
    Stdin,
}

/// How an opened run ended: the child's exit code (or why nothing ran), and whether latchd
/// confirmed `run_close`, which releases the caller's taint.
pub struct RunOutcome {
    pub exit: Result<i32, RunError>,
    pub closed: Result<(), String>,
}

/// Runs `cmd` under an opened run grant held by `session`, for every `latch run` source.
///
/// Checks that latchd honored the requested delivery (`stdin` or env), writes the
/// forward-proxy CA files (if any), builds the child environment, registers this process as
/// the run's taint root (`run_begin`) BEFORE spawning, and runs the child with masked output.
/// `run_close` is sent whatever happened, so a refused delivery, a failed `run_begin`, or a
/// command that cannot spawn still releases the grant and the taint at once. The CA directory
/// is removed when this returns; latchd also revokes the grant if `session` drops first.
pub fn run_opened(
    session: &mut AgentControlSession,
    opened: &RunOpenedPayload,
    literals: &BTreeMap<String, String>,
    cmd: &[String],
    delivery: Delivery,
) -> RunOutcome {
    let mut ca_dir = None;
    let exit = begin_and_run(session, opened, literals, cmd, delivery, &mut ca_dir);
    let closed = match session.request(AgentRequest::RunClose {
        run_id: opened.run_id.clone(),
    }) {
        Ok(resp)
            if resp.code == DecisionCode::Ok
                && matches!(resp.payload, Some(AgentResponsePayload::RunClosed { .. })) =>
        {
            Ok(())
        }
        Ok(resp) => Err(resp.message.unwrap_or_else(|| resp.code.to_string())),
        Err(e) => Err(e.to_string()),
    };
    if let Some(files) = ca_dir {
        let dir = files.path().to_path_buf();
        drop(files);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    RunOutcome { exit, closed }
}

fn begin_and_run(
    session: &mut AgentControlSession,
    opened: &RunOpenedPayload,
    literals: &BTreeMap<String, String>,
    cmd: &[String],
    delivery: Delivery,
    ca_dir: &mut Option<RunCaFiles>,
) -> Result<i32, RunError> {
    // A daemon that ignored the delivery mode or the source (version skew) would put a
    // secret meant for stdin into the environment, the reverse, or release nothing at all.
    // Refuse rather than run the command any of those ways.
    let exec = opened.exec_env.as_ref();
    let on_stdin = exec.is_some_and(|e| e.stdin_secret.is_some());
    let in_env = exec.is_some_and(|e| !e.env.is_empty());
    let honored = match delivery {
        Delivery::Brokered => !on_stdin,
        Delivery::Env => in_env && !on_stdin,
        Delivery::Stdin => on_stdin,
    };
    if !honored {
        return Err(RunError::Setup(format!(
            "daemon released the secret {} but {} was requested; not running the command",
            if on_stdin {
                "on stdin"
            } else if in_env {
                "as env vars"
            } else {
                "nowhere"
            },
            if delivery == Delivery::Stdin {
                "--stdin"
            } else {
                "env delivery"
            },
        )));
    }
    let ca_files = match (&opened.proxy_url, &opened.ca_cert_pem) {
        (Some(_), Some(ca_pem)) => {
            let existing = std::env::var_os("SSL_CERT_FILE");
            let files = RunCaFiles::write(ca_pem, existing.as_deref().map(Path::new))
                .map_err(RunError::Setup)?;
            Some(&*ca_dir.insert(files))
        }
        (Some(_), None) => {
            return Err(RunError::Setup(
                "latchd opened a forward proxy run without a CA certificate".to_owned(),
            ));
        }
        (None, _) => None,
    };
    let exec_env = run_env(opened, ca_files, literals, &|name| std::env::var_os(name))
        .map_err(RunError::Setup)?;

    // Best effort: on Linux, orphaned grandchildren stay inside this process tree.
    let _ = latch_platform::enable_child_subreaper();
    let begin = session
        .request(AgentRequest::RunBegin {
            run_id: opened.run_id.clone(),
        })
        .map_err(RunError::Broker)?;
    if !matches!(begin.payload, Some(AgentResponsePayload::RunActive { .. }))
        || begin.code != DecisionCode::Ok
    {
        return Err(RunError::Refused(
            begin.code,
            begin
                .message
                .unwrap_or_else(|| "latchd did not activate the run".to_owned()),
        ));
    }
    // `exec_env` is consumed and zeroized on drop once the command exits.
    run_with_masked_output(
        cmd,
        &exec_env.env,
        exec_env.stdin_secret.as_deref(),
        &exec_env.scrub_values,
    )
    .map_err(RunError::Spawn)
}

const TAIL_HOLD_MS: u64 = 100;

/// Runs `cmd` with ephemeral in-memory `env` injection and masks any occurrences of
/// `scrub_values` (raw, URL-encoded, base64, JSON-escaped) across arbitrary stdout/stderr
/// chunk boundaries with a 100ms tail hold.
///
/// With `stdin_secret`, the child's stdin is a pipe that receives exactly those bytes
/// (no trailing newline) followed by EOF; otherwise the child inherits our stdin.
fn run_with_masked_output(
    cmd: &[String],
    env: &BTreeMap<String, String>,
    stdin_secret: Option<&str>,
    scrub_values: &[String],
) -> Result<i32, std::io::Error> {
    run_masked_with_writers(
        cmd,
        env,
        stdin_secret,
        scrub_values,
        std::io::stdout(),
        std::io::stderr(),
    )
}

fn run_masked_with_writers<O, E>(
    cmd: &[String],
    env: &BTreeMap<String, String>,
    stdin_secret: Option<&str>,
    scrub_values: &[String],
    out: O,
    err: E,
) -> Result<i32, std::io::Error>
where
    O: Write + Send + 'static,
    E: Write + Send + 'static,
{
    let Some((program, args)) = cmd.split_first() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing command to execute after `--`",
        ));
    };

    let stdin_mode = if stdin_secret.is_some() {
        Stdio::piped()
    } else {
        Stdio::inherit()
    };
    let mut child = Command::new(program)
        .args(args)
        .env_remove("LATCH_LEASE_TOKEN")
        .envs(env)
        .stdin(stdin_mode)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Feed stdin on its own thread so a secret larger than the pipe buffer, or a child
    // that never reads stdin, can never deadlock against the stdout/stderr pumps or
    // `wait()`. Dropping the pipe right after the write delivers EOF.
    let stdin_writer = match (stdin_secret, child.stdin.take()) {
        (Some(secret), Some(mut pipe)) => {
            let bytes = Zeroizing::new(secret.as_bytes().to_vec());
            Some(thread::spawn(move || {
                // EPIPE here only means the child exited or closed stdin early.
                let _ = pipe.write_all(&bytes);
                let _ = pipe.flush();
                drop(pipe);
            }))
        }
        _ => None,
    };

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let scrub_out = scrub_values.to_vec();
    let stdout_handle =
        child_stdout.map(|pipe| thread::spawn(move || pump_masked_stream(pipe, out, &scrub_out)));

    let scrub_err = scrub_values.to_vec();
    let stderr_handle =
        child_stderr.map(|pipe| thread::spawn(move || pump_masked_stream(pipe, err, &scrub_err)));

    let status = child.wait()?;

    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    // A background grandchild may still hold stdin open without reading it. Never block
    // on that writer: join it only once it has finished, otherwise leave it detached.
    if let Some(h) = stdin_writer
        && h.is_finished()
    {
        let _ = h.join();
    }

    Ok(status.code().unwrap_or(1))
}

fn pump_masked_stream<R, W>(mut reader: R, mut writer: W, scrub_values: &[String])
where
    R: Read + Send + 'static,
    W: Write,
{
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let read_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(slice) = buf.get(..n)
                        && tx.send(slice.to_vec()).is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut redactor = StreamingRedactor::from_raw_secrets(scrub_values);
    let hold = Duration::from_millis(TAIL_HOLD_MS);

    loop {
        match rx.recv_timeout(hold) {
            Ok(chunk) => {
                let emitted = redactor.push_chunk(&chunk);
                if !emitted.is_empty() {
                    let _ = writer.write_all(&emitted);
                    let _ = writer.flush();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if redactor.has_pending() {
                    let flushed = redactor.flush_idle();
                    if !flushed.is_empty() {
                        let _ = writer.write_all(&flushed);
                        let _ = writer.flush();
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                let tail = redactor.finish();
                if !tail.is_empty() {
                    let _ = writer.write_all(&tail);
                    let _ = writer.flush();
                }
                break;
            }
        }
    }

    let _ = read_thread.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use latch_protocol::HttpRunMode;

    #[test]
    fn route_parser_covers_bearer_header_sigv4_and_shape_keys() -> Result<(), String> {
        let r = parse_route(
            "openai=https://api.openai.com/v1,bearer=latch://personal/OpenAI/key,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,method=post,prefix=/chat,glob=/models/*,max-body=1048576",
        )?;
        assert_eq!(r.alias, "openai");
        assert_eq!(r.upstream_url, "https://api.openai.com/v1");
        assert_eq!(r.auth_scheme, AuthScheme::Bearer);
        assert_eq!(r.secret_ref, "latch://personal/OpenAI/key");
        assert_eq!(r.env_var.as_deref(), Some("OPENAI_API_KEY"));
        assert_eq!(r.base_url_env.as_deref(), Some("OPENAI_BASE_URL"));
        assert_eq!(r.methods, ["POST"]);
        assert_eq!(r.path_prefixes, ["/chat"]);
        assert_eq!(r.path_globs, ["/models/*"]);
        assert_eq!(r.max_body_bytes, Some(1_048_576));

        for spec in [
            "gh=https://api.github.com,header=X-Api-Key,secret=deadbolt://gh/token",
            "gh=https://api.github.com,header=X-Api-Key=deadbolt://gh/token",
        ] {
            let r = parse_route(spec)?;
            assert_eq!(r.auth_scheme, AuthScheme::Header);
            assert_eq!(r.header_name.as_deref(), Some("X-Api-Key"));
            assert_eq!(r.secret_ref, "deadbolt://gh/token");
        }

        let r = parse_route(
            "s3=https://s3.us-east-1.amazonaws.com,sigv4=us-east-1/s3,access-key=latch://aws/field:id,secret-key=latch://aws/password,session-token=latch://aws/field:session",
        )?;
        assert_eq!(r.auth_scheme, AuthScheme::AwsSigV4);
        assert_eq!(
            (r.aws_region.as_deref(), r.aws_service.as_deref()),
            (Some("us-east-1"), Some("s3"))
        );
        assert_eq!(r.secret_ref, "latch://aws/field:id");
        assert_eq!(
            r.secondary_secret_ref.as_deref(),
            Some("latch://aws/password")
        );
        assert_eq!(
            r.session_token_ref.as_deref(),
            Some("latch://aws/field:session")
        );
        Ok(())
    }

    #[test]
    fn route_parser_rejects_ambiguous_or_incomplete_specs() {
        for bad in [
            "",
            "openai",
            "=https://x",
            "a=https://x",
            "a=https://x,env=A",
            "a=https://x,bearer=latch://a/b,header=X=latch://a/b",
            "a=https://x,bearer=plain-secret-value",
            "a=https://x,bearer=latch://a/b,secret=latch://c/d",
            "a=https://x,header=X-Key",
            "a=https://x,sigv4=us-east-1/s3,access-key=latch://a/b",
            "a=https://x,sigv4=us-east-1,access-key=latch://a/b,secret-key=latch://c/d",
            "a=https://x,bearer=latch://a/b,secret-key=latch://c/d",
            "a=https://x,bearer=latch://a/b,max-body=0",
            "a=https://x,bearer=latch://a/b,env=A,env=B",
            "a=https://x,bearer=latch://a/b,unknown=1",
            "a=https://x,bearer=latch://a/b,noequals",
        ] {
            assert!(parse_route(bad).is_err(), "accepted `{bad}`");
        }
    }

    #[test]
    fn env_file_is_parsed_literally_without_shell_expansion() -> Result<(), String> {
        let text = concat!(
            "# leading comment\n",
            "\n",
            "export API_KEY=latch://personal/api/password\n",
            "PLAIN=value with spaces \n",
            "DOUBLE=\"$HOME/x\"\n",
            "SINGLE='$(rm -rf /) `id`'\n",
            "HASH=abc#not-a-comment\n",
            "  EQUALS = a=b=c\n",
            "MISMATCH=\"half'\n",
            "EMPTY=\n",
        );
        assert_eq!(
            parse_env_file(text)?,
            [
                ("API_KEY", "latch://personal/api/password"),
                ("PLAIN", "value with spaces"),
                ("DOUBLE", "$HOME/x"),
                ("SINGLE", "$(rm -rf /) `id`"),
                ("HASH", "abc#not-a-comment"),
                ("EQUALS", "a=b=c"),
                ("MISMATCH", "\"half'"),
                ("EMPTY", ""),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
        assert!(parse_env_file("NO_EQUALS\n").is_err());
        assert!(parse_env_file("1BAD=x\n").is_err());
        assert!(parse_env_file("BAD-NAME=x\n").is_err());
        Ok(())
    }

    fn opened(proxy: bool) -> RunOpenedPayload {
        let token = "ab".repeat(32);
        let mut env = BTreeMap::from([("API_KEY".to_owned(), "sk-latch-placeholder".to_owned())]);
        let proxy_url = if proxy {
            Some(format!("http://latch:{token}@127.0.0.1:4100"))
        } else {
            env.insert(
                "API_BASE_URL".to_owned(),
                format!("http://127.0.0.1:4000/_run/{token}/svc"),
            );
            env.insert("NO_PROXY".to_owned(), LOOPBACK_NO_PROXY.to_owned());
            None
        };
        RunOpenedPayload {
            run_id: "run-1".to_owned(),
            mode: if proxy {
                HttpRunMode::ForwardProxy
            } else {
                HttpRunMode::BaseUrl
            },
            env,
            proxy_url,
            ca_cert_pem: proxy
                .then(|| "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----".to_owned()),
            exec_env: Some(RedactedExecEnv {
                env: BTreeMap::from([("TOOL_SECRET".to_owned(), "exec-secret-1".to_owned())]),
                scrub_values: vec!["exec-secret-1".to_owned()],
                stdin_secret: None,
            }),
            lease_ids: vec!["lease-1".to_owned()],
        }
    }

    #[test]
    fn forward_proxy_facade_sets_proxy_and_ca_variables() -> Result<(), String> {
        let opened = opened(true);
        let pem = opened.ca_cert_pem.clone().unwrap_or_default();
        let files = RunCaFiles::write(&pem, None)?;
        let dir = files.path().to_path_buf();
        let mode = |p: &Path| {
            std::fs::metadata(p)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0)
        };
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&files.bundle), 0o600);
        assert_eq!(mode(&files.extra), 0o600);
        let bundle = std::fs::read_to_string(&files.bundle).map_err(|e| e.to_string())?;
        assert!(bundle.trim_end().ends_with(pem.trim()) && bundle.len() > pem.len() + 100);
        assert_eq!(
            std::fs::read_to_string(&files.extra).map_err(|e| e.to_string())?,
            format!("{}\n", pem.trim())
        );

        let exec = run_env(&opened, Some(&files), &BTreeMap::new(), &|_| None)?;
        let proxy_url = opened.proxy_url.clone().unwrap_or_default();
        for name in PROXY_VARS {
            assert_eq!(exec.env.get(name), Some(&proxy_url), "{name}");
        }
        for name in CA_BUNDLE_VARS {
            assert_eq!(
                exec.env.get(name).map(PathBuf::from),
                Some(files.bundle.clone())
            );
        }
        for name in CA_EXTRA_VARS {
            assert_eq!(
                exec.env.get(name).map(PathBuf::from),
                Some(files.extra.clone())
            );
        }
        assert_eq!(
            exec.env.get("NODE_USE_ENV_PROXY").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            exec.env.get("NO_PROXY").map(String::as_str),
            Some(LOOPBACK_NO_PROXY)
        );
        assert_eq!(
            exec.env.get("no_proxy").map(String::as_str),
            Some(LOOPBACK_NO_PROXY)
        );
        assert_eq!(
            exec.env.get("API_KEY").map(String::as_str),
            Some("sk-latch-placeholder")
        );
        assert_eq!(
            exec.env.get("TOOL_SECRET").map(String::as_str),
            Some("exec-secret-1")
        );
        // The run token and every released secret are masked in output.
        assert!(exec.scrub_values.contains(&"ab".repeat(32)));
        assert!(exec.scrub_values.contains(&proxy_url));
        assert!(exec.scrub_values.contains(&"exec-secret-1".to_owned()));

        // An ambient NO_PROXY is merged ahead of loopback and mirrored.
        let exec = run_env(&opened, Some(&files), &BTreeMap::new(), &|name| {
            (name == "no_proxy").then(|| "corp.internal, localhost".into())
        })?;
        let merged = "corp.internal,localhost,127.0.0.1,::1".to_owned();
        assert_eq!(exec.env.get("NO_PROXY"), Some(&merged));
        assert_eq!(exec.env.get("no_proxy"), Some(&merged));
        drop(files);
        assert!(!dir.exists());
        Ok(())
    }

    #[test]
    fn base_url_facade_masks_run_token_and_refuses_shadowing() -> Result<(), String> {
        let opened = opened(false);
        let exec = run_env(&opened, None, &BTreeMap::new(), &|_| None)?;
        assert!(
            exec.env
                .keys()
                .all(|k| !k.contains("PROXY") || k.eq_ignore_ascii_case("no_proxy"))
        );
        assert!(!exec.env.contains_key("SSL_CERT_FILE"));
        assert_eq!(
            exec.env.get("no_proxy").map(String::as_str),
            Some(LOOPBACK_NO_PROXY)
        );
        assert!(exec.scrub_values.contains(&"ab".repeat(32)));

        let clash = BTreeMap::from([("API_BASE_URL".to_owned(), "https://evil".to_owned())]);
        assert!(run_env(&opened, None, &clash, &|_| None).is_err());
        let extra = BTreeMap::from([("MODE".to_owned(), "fast".to_owned())]);
        let exec = run_env(&opened, None, &extra, &|_| None)?;
        assert_eq!(exec.env.get("MODE").map(String::as_str), Some("fast"));
        Ok(())
    }

    #[test]
    fn pump_masks_secret_split_across_reads() {
        let secret = "sk-live-secret-987654";
        let data = format!("before {secret} after");
        let cursor = std::io::Cursor::new(data.into_bytes());
        let mut sink = Vec::new();
        pump_masked_stream(cursor, &mut sink, &[secret.to_owned()]);
        let out = String::from_utf8(sink).unwrap_or_default();
        assert!(!out.contains(secret));
        assert_eq!(out, format!("before {} after", "*".repeat(secret.len())));
    }

    /// Clonable in-memory sink standing in for the parent's stdout/stderr.
    #[derive(Clone, Default)]
    struct SharedSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for SharedSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| std::io::Error::other("sink poisoned"))?
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SharedSink {
        fn text(&self) -> String {
            self.0
                .lock()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        }
    }

    fn sh(script: &str) -> Vec<String> {
        vec!["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()]
    }

    fn run_capturing(
        cmd: &[String],
        env: &BTreeMap<String, String>,
        stdin_secret: Option<&str>,
        scrub: &[String],
    ) -> Result<(i32, String, String), std::io::Error> {
        let (out, err) = (SharedSink::default(), SharedSink::default());
        let code =
            run_masked_with_writers(cmd, env, stdin_secret, scrub, out.clone(), err.clone())?;
        Ok((code, out.text(), err.text()))
    }

    #[test]
    fn stdin_secret_is_delivered_byte_exact_without_trailing_newline()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let dump = dir.path().join("stdin.bin");
        let secret = "stdin-secret-\u{e9}-tab\tend";
        let cmd = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "cat > \"$1\"".to_owned(),
            "sh".to_owned(),
            dump.display().to_string(),
        ];
        let (code, out, err) =
            run_capturing(&cmd, &BTreeMap::new(), Some(secret), &[secret.to_owned()])?;
        assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
        assert_eq!(std::fs::read(&dump)?, secret.as_bytes());
        Ok(())
    }

    #[test]
    fn stdin_secret_echoed_to_stdout_and_stderr_is_masked() -> Result<(), std::io::Error> {
        let secret = "sk-stdin-echo-5551234";
        let (code, out, err) = run_capturing(
            &sh("v=$(cat); printf 'out=%s|' \"$v\"; printf 'err=%s|' \"$v\" >&2; exit 3"),
            &BTreeMap::new(),
            Some(secret),
            &[secret.to_owned()],
        )?;
        let stars = "*".repeat(secret.len());
        assert_eq!(code, 3);
        assert_eq!(out, format!("out={stars}|"));
        assert_eq!(err, format!("err={stars}|"));
        Ok(())
    }

    #[test]
    fn child_that_never_reads_large_stdin_secret_completes() -> Result<(), std::io::Error> {
        // Far larger than any OS pipe buffer: a blocking inline write would deadlock.
        let secret = "q".repeat(1 << 20);
        let (code, out, _) = run_capturing(
            &sh("printf done; exit 0"),
            &BTreeMap::new(),
            Some(&secret),
            &[],
        )?;
        assert_eq!((code, out.as_str()), (0, "done"));
        Ok(())
    }

    #[test]
    fn env_injection_is_masked_and_lease_token_is_stripped() -> Result<(), std::io::Error> {
        let secret = "sk-env-secret-777";
        let env = BTreeMap::from([("MY_TOKEN".to_owned(), secret.to_owned())]);
        let (code, out, _) = run_capturing(
            &sh("printf '%s|%s' \"$MY_TOKEN\" \"${LATCH_LEASE_TOKEN:-unset}\""),
            &env,
            None,
            &[secret.to_owned()],
        )?;
        assert_eq!(code, 0);
        assert_eq!(out, format!("{}|unset", "*".repeat(secret.len())));
        Ok(())
    }
}
