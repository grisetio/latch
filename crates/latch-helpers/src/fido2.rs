//! Standalone FIDO2/CTAP2 local hardware approver and enrollment tool (`latch-approve-fido2`).
//!
//! `latch-approve-fido2 approve [--pin] [--device <path>] [--key-file <path>] [--keys-dir <dir>]...
//! [--fido2-assert-bin <path>] [--fido2-token-bin <path>]` is invoked by `latchd`'s `local_fido2`
//! approver transport. It reads one `latch-approval-v1` NDJSON request line from stdin
//! (`{"type":"request","payload":"<b64url>"}`), validates the canonical
//! `CapabilityApprovalPayload`, signs the `latch-capability-v1\0` WebAuthn challenge via
//! `fido2-assert -G -t up=true -t uv=true <device>` (adding `-v` only when `--pin` is explicitly
//! requested for interactive terminal PIN entry), and prints one NDJSON `response` or `cancel`
//! line to stdout.
//!
//! `latch-approve-fido2 enroll --label <label> [--rp-id <rp-id>] [--origin <origin>]
//! [--device <path>] [--out <path>] [--pin] [--allow-synced]` registers a WebAuthn ES256
//! credential with `fido2-cred -M`, verifies its attestation signature and user verification with
//! `fido2-cred -V -v es256`, and emits a v1 `<keyId>.json` key file for
//! `/etc/latch/keys/<user>/`.

use crate::client::ZeroizingLineReader;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use latch_platform::paths::{current_username, default_keys_dir_for_current_user};
use latch_protocol::{
    ApproverTransportMessage, ApproverTransportRequest, CapabilityApprovalPayload, EnrolledKey,
    KeyFile, LATCH_CAPABILITY_CONTEXT, MAX_NDJSON_LINE_BYTES, WebauthnAssertion, WebauthnBinding,
    b64, decode_ndjson_line_with_limit, encode_ndjson_line, is_key_id, key_id, load_keys_dir,
    parse_key_file, webauthn_challenge, webauthn_site,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_FIDO2_ASSERT_BIN: &str = "fido2-assert";
const DEFAULT_FIDO2_CRED_BIN: &str = "fido2-cred";
const DEFAULT_FIDO2_TOKEN_BIN: &str = "fido2-token";
const DEFAULT_KEYS_DIRS_ENV: &str = "LATCH_KEYS_DIRS";

/// Default WebAuthn relying party ID for enrolled Latch approver credentials.
pub const DEFAULT_ENROLL_RP_ID: &str = "approve.latch.local";

/// Maximum length (in characters) of an enrolled key label.
const MAX_LABEL_CHARS: usize = 128;

/// Maximum credential ID length accepted from an authenticator (CTAP2 caps it at 1023 bytes).
const MAX_CREDENTIAL_ID_BYTES: usize = 1023;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_AT: u8 = 0x40;

const PIN_REQUIRED_APPROVE: &str = "FIDO2 token requires a PIN or interactive user verification; run `latch approve <request_id>` in a terminal";

const USAGE: &str = "\
usage: latch-approve-fido2 approve [--pin] [--device <path>] [--key-file <path>] [--keys-dir <dir>]...
                                   [--fido2-assert-bin <path>] [--fido2-token-bin <path>]
       latch-approve-fido2 enroll --label <label> [--rp-id <rp-id>] [--origin <origin>]
                                  [--device <path>] [--out <path>] [--pin] [--allow-synced]
                                  [--fido2-cred-bin <path>] [--fido2-token-bin <path>]

approve  Sign one latch-approval-v1 request read from stdin with an enrolled FIDO2 credential.
enroll   Register a new FIDO2 credential and emit its <keyId>.json key file.
         --rp-id defaults to approve.latch.local; --origin defaults to https://<rp-id>
         (http://localhost for localhost). Without --out the key file is printed to stdout.
         --out <dir> writes <dir>/<keyId>.json; --out <file> must be named <keyId>.json.
         Existing files are never overwritten. --pin prompts for the token PIN on the
         terminal. --allow-synced accepts backup-eligible (synced) passkeys.";

/// Errors produced by `latch-approve-fido2` CLI argument parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fido2CliError {
    InvalidArgument(String),
}

impl fmt::Display for Fido2CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for Fido2CliError {}

fn invalid(msg: impl Into<String>) -> Fido2CliError {
    Fido2CliError::InvalidArgument(msg.into())
}

/// A parsed `latch-approve-fido2` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fido2Command {
    Help,
    Approve(ApproveArgs),
    Enroll(EnrollArgs),
}

/// Options for `latch-approve-fido2 approve`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproveArgs {
    pub pin: bool,
    pub device: Option<String>,
    pub key_file: Option<PathBuf>,
    pub keys_dirs: Vec<PathBuf>,
    pub fido2_assert_bin: PathBuf,
    pub fido2_token_bin: PathBuf,
}

/// Options for `latch-approve-fido2 enroll`. `rp_id` and `origin` are a validated WebAuthn site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollArgs {
    pub label: String,
    pub rp_id: String,
    pub origin: String,
    pub device: Option<String>,
    pub out: Option<PathBuf>,
    pub pin: bool,
    pub allow_synced: bool,
    pub fido2_cred_bin: PathBuf,
    pub fido2_token_bin: PathBuf,
}

/// Walks `--flag value` / `--flag=value` arguments.
struct FlagParser<'a> {
    iter: std::slice::Iter<'a, String>,
}

impl<'a> FlagParser<'a> {
    fn next_flag(&mut self) -> Option<(&'a str, Option<&'a str>)> {
        let arg = self.iter.next()?;
        Some(match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            Some(_) | None => (arg.as_str(), None),
        })
    }

    fn value(&mut self, name: &str, inline: Option<&'a str>) -> Result<&'a str, Fido2CliError> {
        let value = match inline {
            Some(value) => value,
            None => self
                .iter
                .next()
                .map(String::as_str)
                .ok_or_else(|| invalid(format!("{name} requires a value")))?,
        };
        if value.trim().is_empty() {
            return Err(invalid(format!("{name} must not be empty")));
        }
        Ok(value)
    }

    fn switch(name: &str, inline: Option<&str>) -> Result<(), Fido2CliError> {
        match inline {
            Some(_) => Err(invalid(format!("{name} does not take a value"))),
            None => Ok(()),
        }
    }
}

/// Parses `latch-approve-fido2 <approve|enroll> [...]`.
pub fn parse_cli_args(args: &[String]) -> Result<Fido2Command, Fido2CliError> {
    let Some(subcmd) = args.get(1).map(String::as_str) else {
        return Err(invalid(
            "missing subcommand (expected `approve` or `enroll`)",
        ));
    };
    let flags = FlagParser {
        iter: args.get(2..).unwrap_or_default().iter(),
    };
    match subcmd {
        "--help" | "-h" | "help" => Ok(Fido2Command::Help),
        "approve" => parse_approve_args(flags),
        "enroll" => parse_enroll_args(flags),
        other => Err(invalid(format!(
            "unsupported subcommand `{other}` (expected `approve` or `enroll`)"
        ))),
    }
}

fn parse_approve_args(mut flags: FlagParser<'_>) -> Result<Fido2Command, Fido2CliError> {
    let mut parsed = ApproveArgs {
        pin: false,
        device: None,
        key_file: None,
        keys_dirs: Vec::new(),
        fido2_assert_bin: PathBuf::from(DEFAULT_FIDO2_ASSERT_BIN),
        fido2_token_bin: PathBuf::from(DEFAULT_FIDO2_TOKEN_BIN),
    };
    while let Some((name, inline)) = flags.next_flag() {
        match name {
            "--help" | "-h" => return Ok(Fido2Command::Help),
            "--pin" | "--interactive" => {
                FlagParser::switch(name, inline)?;
                parsed.pin = true;
            }
            "--device" => parsed.device = Some(flags.value(name, inline)?.to_owned()),
            "--key-file" => parsed.key_file = Some(PathBuf::from(flags.value(name, inline)?)),
            "--keys-dir" => parsed
                .keys_dirs
                .push(PathBuf::from(flags.value(name, inline)?)),
            "--fido2-assert-bin" => {
                parsed.fido2_assert_bin = PathBuf::from(flags.value(name, inline)?);
            }
            "--fido2-token-bin" => {
                parsed.fido2_token_bin = PathBuf::from(flags.value(name, inline)?);
            }
            other => return Err(invalid(format!("unexpected argument `{other}`"))),
        }
    }
    Ok(Fido2Command::Approve(parsed))
}

fn parse_enroll_args(mut flags: FlagParser<'_>) -> Result<Fido2Command, Fido2CliError> {
    let mut label = None;
    let mut rp_id = None;
    let mut origin = None;
    let mut device = None;
    let mut out = None;
    let mut pin = false;
    let mut allow_synced = false;
    let mut fido2_cred_bin = PathBuf::from(DEFAULT_FIDO2_CRED_BIN);
    let mut fido2_token_bin = PathBuf::from(DEFAULT_FIDO2_TOKEN_BIN);
    while let Some((name, inline)) = flags.next_flag() {
        match name {
            "--help" | "-h" => return Ok(Fido2Command::Help),
            "--label" => label = Some(flags.value(name, inline)?.to_owned()),
            "--rp-id" => rp_id = Some(flags.value(name, inline)?.to_owned()),
            "--origin" => origin = Some(flags.value(name, inline)?.to_owned()),
            "--device" => device = Some(flags.value(name, inline)?.to_owned()),
            "--out" => out = Some(PathBuf::from(flags.value(name, inline)?)),
            "--pin" => {
                FlagParser::switch(name, inline)?;
                pin = true;
            }
            "--allow-synced" => {
                FlagParser::switch(name, inline)?;
                allow_synced = true;
            }
            "--fido2-cred-bin" => fido2_cred_bin = PathBuf::from(flags.value(name, inline)?),
            "--fido2-token-bin" => fido2_token_bin = PathBuf::from(flags.value(name, inline)?),
            other => return Err(invalid(format!("unexpected argument `{other}`"))),
        }
    }

    let label = label.ok_or_else(|| invalid("enroll requires --label <label>"))?;
    reject_control_chars("--label", &label)?;
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(invalid(format!(
            "--label must be at most {MAX_LABEL_CHARS} characters"
        )));
    }
    let rp_id = rp_id.unwrap_or_else(|| DEFAULT_ENROLL_RP_ID.to_owned());
    reject_control_chars("--rp-id", &rp_id)?;
    let origin = origin.unwrap_or_else(|| default_origin_for(&rp_id));
    reject_control_chars("--origin", &origin)?;
    if webauthn_site(&rp_id, &origin).is_none() {
        return Err(invalid(format!(
            "`{origin}` is not a valid WebAuthn origin for RP ID `{rp_id}` (expected a lowercase \
             https origin, or http://localhost, whose host is the RP ID or one of its subdomains, \
             with no path, trailing slash, or default port)"
        )));
    }
    if let Some(out) = &out {
        precheck_out_path(out)?;
    }
    Ok(Fido2Command::Enroll(EnrollArgs {
        label,
        rp_id,
        origin,
        device,
        out,
        pin,
        allow_synced,
        fido2_cred_bin,
        fido2_token_bin,
    }))
}

/// `https://<rp-id>`, except `http://localhost` for the `localhost` RP ID.
fn default_origin_for(rp_id: &str) -> String {
    if rp_id == "localhost" {
        "http://localhost".to_owned()
    } else {
        format!("https://{rp_id}")
    }
}

/// Rejects values that would corrupt `fido2-cred`'s newline-delimited stdin protocol.
fn reject_control_chars(name: &str, value: &str) -> Result<(), Fido2CliError> {
    if value.trim().is_empty() {
        return Err(invalid(format!("{name} must not be empty")));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(format!(
            "{name} must not contain newlines or control characters"
        )));
    }
    Ok(())
}

/// WebAuthn `clientDataJSON` matching `latch_cli::approve::client_data_json` and
/// `latch_protocol::check_webauthn_with_context`.
#[derive(Serialize)]
struct ClientData<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    challenge: String,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

/// Builds the canonical `clientDataJSON` bytes for a `latch-capability-v1\0` WebAuthn assertion.
pub fn build_client_data_json(payload: &[u8], origin: &str) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&ClientData {
        kind: "webauthn.get",
        challenge: b64::encode(&webauthn_challenge(LATCH_CAPABILITY_CONTEXT, payload)),
        origin,
        cross_origin: false,
    })
    .map_err(|e| format!("failed encoding clientDataJSON: {e}"))
}

/// Builds the `clientDataJSON` bytes for a WebAuthn registration (`webauthn.create`) ceremony.
pub fn build_registration_client_data_json(
    challenge: &[u8],
    origin: &str,
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&ClientData {
        kind: "webauthn.create",
        challenge: b64::encode(challenge),
        origin,
        cross_origin: false,
    })
    .map_err(|e| format!("failed encoding clientDataJSON: {e}"))
}

/// Decodes a CBOR byte string (`fido2-assert` and `fido2-cred` emit CBOR-wrapped
/// authenticatorData); raw authenticatorData passes through unchanged.
pub fn unwrap_cbor_bytes(data: &[u8]) -> &[u8] {
    let Some((&head, rest)) = data.split_first() else {
        return data;
    };
    if head >> 5 != 2 {
        return data;
    }
    let (len, body) = match head & 0x1f {
        n @ 0..=23 => (usize::from(n), rest),
        24 => match rest.split_first() {
            Some((&n, body)) => (usize::from(n), body),
            None => return data,
        },
        25 => match (rest.first(), rest.get(1), rest.get(2..)) {
            (Some(&a), Some(&b), Some(body)) => (usize::from(u16::from_be_bytes([a, b])), body),
            _ => return data,
        },
        _ => return data,
    };
    if body.len() == len { body } else { data }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// How a spawned FIDO2 tool's stderr is wired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolStderr {
    /// Captured so its diagnostic can be reported.
    Capture,
    /// Inherited so the user sees PIN prompts on the terminal.
    Terminal,
}

/// Runs `bin args...`, feeds `input` on stdin, and always collects the exit status and output.
///
/// A tool that fails early (for example with `FIDO_ERR_PIN_REQUIRED`) may exit before reading
/// stdin, so writing fails with `BrokenPipe`. That error is ignored: stdin is closed and the
/// child's own status and stderr diagnostic are returned instead.
fn run_tool(bin: &Path, args: &[&str], input: &[u8], stderr: ToolStderr) -> Result<Output, String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(match stderr {
            ToolStderr::Capture => Stdio::piped(),
            ToolStderr::Terminal => Stdio::inherit(),
        })
        .spawn()
        .map_err(|e| format!("cannot run `{}`: {e}", bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let fed = stdin.write_all(input).and_then(|()| stdin.flush());
        drop(stdin);
        if let Err(err) = fed
            && err.kind() != ErrorKind::BrokenPipe
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("cannot write to `{}`: {err}", bin.display()));
        }
    }

    child
        .wait_with_output()
        .map_err(|e| format!("`{}` failed: {e}", bin.display()))
}

fn is_pin_or_uv_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("fido_err_pin_required")
        || lower.contains("fido_err_pin_not_set")
        || lower.contains("fido_err_uv_")
        || lower.contains("fido_err_unsupported_option")
        || lower.contains("pin required")
        || lower.contains("pin is required")
        || lower.contains("user verification")
}

/// Describes a failed tool run, including its captured stderr diagnostic when available.
fn tool_failure(bin: &Path, out: &Output) -> String {
    let detail = String::from_utf8_lossy(&out.stderr);
    let detail = detail.trim();
    if detail.is_empty() {
        format!("`{}` exited with {}", bin.display(), out.status)
    } else {
        format!("`{}` exited with {}: {detail}", bin.display(), out.status)
    }
}

/// Parses `fido2-token -L` output (`<device>: vendor=0x..., product=0x... (<name>)`) into
/// device paths, in listing order.
pub fn parse_fido2_token_list(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            line.split_once(": ")
                .map(|(dev, _)| dev.trim().to_owned())
                .filter(|dev| !dev.is_empty())
        })
        .collect()
}

fn list_fido2_devices(fido2_token_bin: &Path) -> Result<Vec<String>, String> {
    let out = Command::new(fido2_token_bin)
        .arg("-L")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run `{}` -L: {e}", fido2_token_bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "`{}` -L exited with {}",
            fido2_token_bin.display(),
            out.status
        ));
    }
    let devices = parse_fido2_token_list(&String::from_utf8_lossy(&out.stdout));
    if devices.is_empty() {
        return Err("no FIDO2 device found".to_owned());
    }
    Ok(devices)
}

fn load_single_key_file(path: &Path) -> Result<EnrolledKey, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid key file name `{}`", path.display()))?;
    parse_key_file(name, &bytes).ok_or_else(|| {
        format!(
            "`{}` is not a valid enrolled key file (`<keyId>.json`)",
            path.display()
        )
    })
}

fn discover_matching_keys(
    args: &ApproveArgs,
    payload: &CapabilityApprovalPayload,
) -> Result<Vec<EnrolledKey>, String> {
    let mut by_id = BTreeMap::<String, EnrolledKey>::new();
    let mut insert_checked = |key: EnrolledKey| -> Result<(), String> {
        if let Some(existing) = by_id.get(&key.key_id) {
            if existing.verifying_key != key.verifying_key
                || existing.file.webauthn != key.file.webauthn
                || existing.file.synced != key.file.synced
            {
                return Err(format!("conflicting enrolled key `{}`", key.key_id));
            }
        } else {
            by_id.insert(key.key_id.clone(), key);
        }
        Ok(())
    };

    if let Some(key_file) = &args.key_file {
        insert_checked(load_single_key_file(key_file)?)?;
    }

    let dirs: Vec<PathBuf> = if !args.keys_dirs.is_empty() {
        args.keys_dirs.clone()
    } else if args.key_file.is_some() {
        Vec::new()
    } else {
        default_keys_dirs(std::env::var(DEFAULT_KEYS_DIRS_ENV).ok().as_deref())
    };

    let ignore_missing = dirs.len() > 1 || (args.keys_dirs.is_empty() && args.key_file.is_none());
    for dir in &dirs {
        match load_keys_dir(dir) {
            Ok(keys) => {
                for key in keys {
                    insert_checked(key)?;
                }
            }
            Err(err) => {
                let is_not_found = matches!(&err, latch_protocol::approval::KeyLoadError::Io(io_err)
                        if io_err.kind() == ErrorKind::NotFound);
                if ignore_missing && is_not_found {
                    continue;
                }
                return Err(format!(
                    "failed loading keys from `{}`: {err}",
                    dir.display()
                ));
            }
        }
    }

    let matching: Vec<EnrolledKey> = by_id
        .into_values()
        .filter(|key| {
            key.file.alg == "webauthn-es256"
                && key.file.webauthn.is_some()
                && payload.key_ids.contains(&key.key_id)
        })
        .collect();

    if matching.is_empty() {
        return Err("no enrolled webauthn-es256 key matches request keyIds".to_owned());
    }
    Ok(matching)
}

/// Key directories searched when neither `--key-file` nor `--keys-dir` is given: the
/// colon-separated `LATCH_KEYS_DIRS` value when non-blank, else `/etc/latch/keys/<user>`.
fn default_keys_dirs(env_value: Option<&str>) -> Vec<PathBuf> {
    let env_dirs: Vec<PathBuf> = env_value
        .unwrap_or_default()
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    if env_dirs.is_empty() {
        vec![default_keys_dir_for_current_user()]
    } else {
        env_dirs
    }
}

fn sign_with_fido2_assert(
    fido2_assert_bin: &Path,
    device: &str,
    key: &EnrolledKey,
    payload: &[u8],
    use_pin: bool,
) -> Result<ApproverTransportMessage, String> {
    let binding = key
        .file
        .webauthn
        .as_ref()
        .ok_or_else(|| "key is not a webauthn-es256 key".to_owned())?;
    let cred = b64::decode(&binding.credential_id)
        .ok_or_else(|| "enrolled credentialId is not unpadded base64url".to_owned())?;
    let client_data = build_client_data_json(payload, &binding.origin)?;
    let input = format!(
        "{}\n{}\n{}\n",
        STANDARD.encode(Sha256::digest(&client_data)),
        binding.rp_id,
        STANDARD.encode(&cred)
    );

    let mut args = vec!["-G"];
    if use_pin {
        args.push("-v");
    }
    args.extend(["-t", "up=true", "-t", "uv=true", device]);
    let stderr_mode = if use_pin {
        ToolStderr::Terminal
    } else {
        ToolStderr::Capture
    };
    let out = run_tool(fido2_assert_bin, &args, input.as_bytes(), stderr_mode)?;
    if !out.status.success() {
        if stderr_mode == ToolStderr::Capture
            && is_pin_or_uv_error(&String::from_utf8_lossy(&out.stderr))
        {
            return Err(PIN_REQUIRED_APPROVE.to_owned());
        }
        return Err(tool_failure(fido2_assert_bin, &out));
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let (Some(auth_data_b64), Some(sig_b64)) = (lines.get(2), lines.get(3)) else {
        return Err("unexpected fido2-assert output".to_owned());
    };
    let auth_data = STANDARD
        .decode(auth_data_b64)
        .map_err(|_| "fido2-assert authenticatorData is not valid base64".to_owned())?;
    let signature = STANDARD
        .decode(sig_b64)
        .map_err(|_| "fido2-assert signature is not valid base64".to_owned())?;

    Ok(ApproverTransportMessage::Response {
        decision: "approve".to_owned(),
        key_id: Some(key.key_id.clone()),
        alg: Some("webauthn-es256".to_owned()),
        signature: Some(b64::encode(&signature)),
        webauthn: Some(WebauthnAssertion {
            authenticator_data: b64::encode(unwrap_cbor_bytes(&auth_data)),
            client_data_json: b64::encode(&client_data),
        }),
    })
}

fn execute_approve<R: Read>(
    stdin: R,
    args: &ApproveArgs,
    now: i64,
) -> Result<ApproverTransportMessage, String> {
    let mut reader = ZeroizingLineReader::new(stdin, MAX_NDJSON_LINE_BYTES);
    let Some(line) = reader
        .read_line()
        .map_err(|e| format!("failed reading approval request: {e}"))?
    else {
        return Err("stdin closed before approval request".to_owned());
    };
    let req: ApproverTransportRequest = decode_ndjson_line_with_limit(&line, MAX_NDJSON_LINE_BYTES)
        .map_err(|e| format!("invalid approval request JSON: {e}"))?;
    if !req.is_request() {
        return Err(format!("unexpected message type `{}`", req.r#type));
    }

    let payload_bytes = b64::decode(req.payload.trim())
        .ok_or_else(|| "approval payload is not unpadded base64url".to_owned())?;
    let parsed = CapabilityApprovalPayload::from_canonical_bytes(&payload_bytes)
        .map_err(|e| format!("non-canonical approval payload: {e}"))?;
    if parsed.expires_at <= now {
        return Err("approval payload expired".to_owned());
    }

    let keys = discover_matching_keys(args, &parsed)?;
    let device = match &args.device {
        Some(dev) => dev.clone(),
        None => list_fido2_devices(&args.fido2_token_bin)?
            .into_iter()
            .next()
            .ok_or_else(|| "no FIDO2 device found".to_owned())?,
    };

    let mut last_err = "fido2 signing failed".to_owned();
    let mut pin_err: Option<String> = None;
    for key in &keys {
        match sign_with_fido2_assert(
            &args.fido2_assert_bin,
            &device,
            key,
            &payload_bytes,
            args.pin,
        ) {
            Ok(resp) => return Ok(resp),
            Err(err) => {
                if err == PIN_REQUIRED_APPROVE && pin_err.is_none() {
                    pin_err = Some(err.clone());
                }
                last_err = err;
            }
        }
    }
    Err(pin_err.unwrap_or(last_err))
}

fn write_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), std::io::Error> {
    let encoded = encode_ndjson_line(value).map_err(|e| std::io::Error::other(e.to_string()))?;
    writer.write_all(encoded.as_bytes())?;
    writer.flush()
}

/// Runs one `latch-approve-fido2` NDJSON approval exchange against injected I/O streams.
/// Always emits one NDJSON line (`response` or `cancel`) to `stdout` on valid invocation.
pub fn run_fido2_approve<R: Read, W: Write>(
    stdin: R,
    mut stdout: W,
    args: &ApproveArgs,
    now: i64,
) -> Result<u8, std::io::Error> {
    match execute_approve(stdin, args, now) {
        Ok(resp) => {
            write_line(&mut stdout, &resp)?;
            Ok(0)
        }
        Err(reason) => {
            let cancel = ApproverTransportMessage::Cancel {
                reason: Some(reason),
            };
            write_line(&mut stdout, &cancel)?;
            Ok(1)
        }
    }
}

/// Result of `fido2-cred -M` after checking it against the registration request.
#[derive(Debug)]
struct MadeCredential {
    /// The complete `-M` stdout, fed unchanged into `fido2-cred -V`.
    raw: Vec<u8>,
    credential_id: Vec<u8>,
    backup_eligible: bool,
}

/// One registration ceremony: a fresh challenge bound into `clientDataJSON` and a fresh user
/// handle, both from the OS CSPRNG.
struct Registration {
    client_data_hash: [u8; 32],
    user_handle: [u8; 32],
    username: String,
}

impl Registration {
    fn new(origin: &str, username: String) -> Result<Self, String> {
        let mut challenge = [0u8; 32];
        let mut user_handle = [0u8; 32];
        getrandom::getrandom(&mut challenge)
            .and_then(|()| getrandom::getrandom(&mut user_handle))
            .map_err(|e| format!("cannot read OS randomness: {e}"))?;
        let client_data = build_registration_client_data_json(&challenge, origin)?;
        Ok(Self {
            client_data_hash: Sha256::digest(&client_data).into(),
            user_handle,
            username,
        })
    }

    /// The four newline-terminated `fido2-cred -M` input fields.
    fn make_credential_input(&self, rp_id: &str) -> String {
        format!(
            "{}\n{rp_id}\n{}\n{}\n",
            STANDARD.encode(self.client_data_hash),
            self.username,
            STANDARD.encode(self.user_handle)
        )
    }
}

fn decode_std_line(line: Option<&&str>, what: &str) -> Result<Vec<u8>, String> {
    let text = line.ok_or_else(|| format!("fido2-cred output is missing the {what}"))?;
    STANDARD
        .decode(text)
        .map_err(|_| format!("fido2-cred {what} is not valid base64"))
}

/// Checks `fido2-cred -M` stdout (`cdh`, `rp_id`, `fmt`, `authData`, `credId`, `sig`,
/// optional `x5c`) against the request and the enrollment policy.
fn check_made_credential(
    raw: Vec<u8>,
    client_data_hash: &[u8; 32],
    rp_id: &str,
    allow_synced: bool,
) -> Result<MadeCredential, String> {
    let text =
        std::str::from_utf8(&raw).map_err(|_| "fido2-cred output is not UTF-8".to_owned())?;
    let lines: Vec<&str> = text.lines().map(str::trim).collect();

    let cdh = decode_std_line(lines.first(), "client data hash")?;
    if cdh.as_slice() != client_data_hash.as_slice() {
        return Err("fido2-cred returned a different client data hash than requested".to_owned());
    }
    if lines.get(1).copied() != Some(rp_id) {
        return Err(format!(
            "fido2-cred returned a different relying party ID than `{rp_id}`"
        ));
    }
    if lines.get(2).is_none_or(|fmt| fmt.is_empty()) {
        return Err("fido2-cred output is missing the attestation format".to_owned());
    }
    let auth_data_cbor = decode_std_line(lines.get(3), "authenticator data")?;
    let credential_id = decode_std_line(lines.get(4), "credential ID")?;
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_BYTES {
        return Err("fido2-cred returned an empty or oversized credential ID".to_owned());
    }
    decode_std_line(lines.get(5), "attestation signature")?;

    let auth_data = unwrap_cbor_bytes(&auth_data_cbor);
    if auth_data.get(..32) != Some(Sha256::digest(rp_id.as_bytes()).as_slice()) {
        return Err("authenticator data RP ID hash does not match the requested RP ID".to_owned());
    }
    let flags = auth_data
        .get(32)
        .copied()
        .ok_or_else(|| "authenticator data is truncated".to_owned())?;
    if flags & FLAG_UP == 0 {
        return Err("authenticator did not report user presence (UP)".to_owned());
    }
    if flags & FLAG_UV == 0 {
        return Err("authenticator did not report user verification (UV)".to_owned());
    }
    let backup_eligible = flags & FLAG_BE != 0;
    if backup_eligible && !allow_synced {
        return Err(
            "credential is backup-eligible (a synced passkey); pass --allow-synced to enroll it"
                .to_owned(),
        );
    }
    if flags & FLAG_AT == 0 {
        return Err("authenticator data carries no attested credential data".to_owned());
    }
    // rpIdHash(32) | flags(1) | signCount(4) | aaguid(16) | credIdLen(2) | credId | key
    let attested_id = auth_data
        .get(53..55)
        .map(|len| usize::from(u16::from_be_bytes([len[0], len[1]])))
        .and_then(|len| auth_data.get(55..55usize.saturating_add(len)))
        .ok_or_else(|| "authenticator data attested credential is truncated".to_owned())?;
    if attested_id != credential_id.as_slice() {
        return Err(
            "authenticator data credential ID differs from the reported credential ID".to_owned(),
        );
    }

    Ok(MadeCredential {
        raw,
        credential_id,
        backup_eligible,
    })
}

/// Parses `fido2-cred -V` stdout: a standard Base64 credential ID line followed by the PEM
/// `PUBLIC KEY` block. Returns `(credential_id, spki_der)`.
fn parse_verified_credential(stdout: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let text =
        std::str::from_utf8(stdout).map_err(|_| "fido2-cred -V output is not UTF-8".to_owned())?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let credential_id = lines
        .next()
        .and_then(|line| STANDARD.decode(line).ok())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| "fido2-cred -V did not print a credential ID".to_owned())?;
    if lines.next() != Some("-----BEGIN PUBLIC KEY-----") {
        return Err("fido2-cred -V did not print a PEM public key".to_owned());
    }
    let mut body = String::new();
    let mut terminated = false;
    for line in lines.by_ref() {
        if line == "-----END PUBLIC KEY-----" {
            terminated = true;
            break;
        }
        body.push_str(line);
    }
    if !terminated || lines.next().is_some() {
        return Err("fido2-cred -V printed a malformed PEM public key".to_owned());
    }
    let spki = STANDARD
        .decode(body)
        .map_err(|_| "fido2-cred -V public key is not valid base64".to_owned())?;
    Ok((credential_id, spki))
}

/// A verified, serialized key file ready to install.
#[derive(Debug)]
pub struct Enrollment {
    pub key_file: KeyFile,
    /// Pretty-printed JSON with a trailing newline; accepted by `parse_key_file`.
    pub json: String,
}

fn rfc3339_utc(now: i64) -> Result<String, String> {
    chrono::DateTime::from_timestamp(now, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .ok_or_else(|| format!("timestamp {now} is out of range"))
}

fn enroll_device(args: &EnrollArgs) -> Result<String, String> {
    if let Some(device) = &args.device {
        return Ok(device.clone());
    }
    let devices = list_fido2_devices(&args.fido2_token_bin)?;
    match devices.as_slice() {
        [only] => Ok(only.clone()),
        _ => Err(format!(
            "multiple FIDO2 devices found ({}); choose one with --device",
            devices.join(", ")
        )),
    }
}

/// Quotes `word` for a POSIX shell, leaving words made only of unambiguous characters bare.
fn shell_quote(word: &str) -> String {
    let bare = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:@%+=,".contains(c));
    if bare {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The `enroll` command to re-run in a terminal with `--pin`. It keeps every option the user
/// passed (options left at their defaults are omitted) and is shell-quoted for copy and paste.
fn pin_retry_command(args: &EnrollArgs) -> String {
    let mut words: Vec<String> = vec!["latch-approve-fido2".into(), "enroll".into()];
    let mut option = |flag: &str, value: &str| {
        words.push(flag.to_owned());
        words.push(shell_quote(value));
    };
    option("--label", &args.label);
    if args.rp_id != DEFAULT_ENROLL_RP_ID {
        option("--rp-id", &args.rp_id);
    }
    if args.origin != default_origin_for(&args.rp_id) {
        option("--origin", &args.origin);
    }
    if let Some(device) = &args.device {
        option("--device", device);
    }
    if let Some(out) = &args.out {
        option("--out", &out.to_string_lossy());
    }
    if args.fido2_cred_bin != Path::new(DEFAULT_FIDO2_CRED_BIN) {
        option("--fido2-cred-bin", &args.fido2_cred_bin.to_string_lossy());
    }
    if args.fido2_token_bin != Path::new(DEFAULT_FIDO2_TOKEN_BIN) {
        option("--fido2-token-bin", &args.fido2_token_bin.to_string_lossy());
    }
    if args.allow_synced {
        words.push("--allow-synced".into());
    }
    words.push("--pin".into());
    words.join(" ")
}

/// Registers a credential and builds its verified key file without touching the filesystem.
pub fn enroll_credential(args: &EnrollArgs, now: i64) -> Result<Enrollment, String> {
    let username = current_username();
    if username.is_empty() || username.chars().any(char::is_control) {
        return Err("current username is empty or contains control characters".to_owned());
    }
    let device = enroll_device(args)?;
    let registration = Registration::new(&args.origin, username)?;
    let cred_bin = &args.fido2_cred_bin;

    // `-v` requests user verification in both modes. On `FIDO_ERR_PIN_REQUIRED`, `fido2-cred`
    // (libfido2 1.14 and later) prompts for the PIN on the controlling terminal unless `-q` is
    // given, so `--pin` drops `-q` and inherits stderr for the prompt. `-t pin=true` is avoided
    // because libfido2 1.14 does not accept `-t` on `fido2-cred`. Stdin stays piped because it
    // carries the registration parameters; the PIN prompt reads `/dev/tty`.
    let (mode_args, stderr_mode): (&[&str], _) = if args.pin {
        (&["-M", "-v"], ToolStderr::Terminal)
    } else {
        (&["-M", "-q", "-v"], ToolStderr::Capture)
    };
    let mut make_args = mode_args.to_vec();
    make_args.extend([device.as_str(), "es256"]);
    let input = registration.make_credential_input(&args.rp_id);
    let made = run_tool(cred_bin, &make_args, input.as_bytes(), stderr_mode)?;
    if !made.status.success() {
        let failure = tool_failure(cred_bin, &made);
        if stderr_mode == ToolStderr::Capture
            && is_pin_or_uv_error(&String::from_utf8_lossy(&made.stderr))
        {
            return Err(format!(
                "FIDO2 token requires a PIN or interactive user verification; re-run `{}` in a \
                 terminal ({failure})",
                pin_retry_command(args)
            ));
        }
        return Err(failure);
    }
    let made = check_made_credential(
        made.stdout,
        &registration.client_data_hash,
        &args.rp_id,
        args.allow_synced,
    )?;

    let verified = run_tool(
        cred_bin,
        &["-V", "-v", "es256"],
        &made.raw,
        ToolStderr::Capture,
    )?;
    if !verified.status.success() {
        return Err(format!(
            "attestation verification failed: {}",
            tool_failure(cred_bin, &verified)
        ));
    }
    let (verified_id, spki_der) = parse_verified_credential(&verified.stdout)?;
    if verified_id != made.credential_id {
        return Err("fido2-cred -V verified a different credential ID".to_owned());
    }

    let kid = key_id(&spki_der);
    let key_file = KeyFile {
        version: 1,
        key_id: kid.clone(),
        alg: "webauthn-es256".to_owned(),
        public_key: b64::encode(&spki_der),
        label: args.label.clone(),
        security_level: if made.backup_eligible {
            "synced_passkey"
        } else {
            "security_key"
        }
        .to_owned(),
        enrolled_at: rfc3339_utc(now)?,
        attestation_summary: None,
        webauthn: Some(WebauthnBinding {
            rp_id: args.rp_id.clone(),
            origin: args.origin.clone(),
            credential_id: b64::encode(&made.credential_id),
        }),
        synced: made.backup_eligible,
        aaguid: None,
    };
    let mut json = serde_json::to_string_pretty(&key_file)
        .map_err(|e| format!("failed encoding key file: {e}"))?;
    json.push('\n');
    if parse_key_file(&format!("{kid}.json"), json.as_bytes()).is_none() {
        return Err("internal error: generated key file does not pass validation".to_owned());
    }
    Ok(Enrollment { key_file, json })
}

fn names_directory(out: &Path) -> bool {
    out.as_os_str().as_bytes().ends_with(b"/") || out.is_dir()
}

/// Rejects an `--out` path that cannot hold a key file before the user touches the token.
fn precheck_out_path(out: &Path) -> Result<(), Fido2CliError> {
    if names_directory(out) {
        if !out.is_dir() {
            return Err(invalid(format!(
                "--out directory `{}` does not exist",
                out.display()
            )));
        }
        return Ok(());
    }
    let shaped = out
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".json"))
        .is_some_and(is_key_id);
    if !shaped {
        return Err(invalid(format!(
            "--out `{}` must be a directory or a file named `<keyId>.json`",
            out.display()
        )));
    }
    Ok(())
}

/// Resolves where the key file goes: `<dir>/<keyId>.json`, or `out` itself when its file name
/// is exactly `<keyId>.json` (latchd ignores key files whose name differs from their keyId).
fn resolve_out_path(out: &Path, kid: &str) -> Result<PathBuf, String> {
    let file_name = format!("{kid}.json");
    if names_directory(out) {
        return Ok(out.join(file_name));
    }
    if out.file_name().and_then(|n| n.to_str()) != Some(file_name.as_str()) {
        return Err(format!(
            "--out `{}` must be named `{file_name}` to match the enrolled key ID; pass a \
             directory to name it automatically",
            out.display()
        ));
    }
    Ok(out.to_path_buf())
}

/// Publishes `contents` at `target` (mode 0644) atomically and without replacing an existing
/// file: a hidden temporary file in the same directory is hard-linked into place.
fn write_new_file(target: &Path, contents: &[u8]) -> Result<(), String> {
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) | None => Path::new("."),
    };
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output path `{}`", target.display()))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let write_tmp = || -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.sync_all()
    };
    let published = write_tmp().and_then(|()| std::fs::hard_link(&tmp, target));
    let _ = std::fs::remove_file(&tmp);
    match published {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Err(format!(
            "`{}` already exists; refusing to overwrite it",
            target.display()
        )),
        Err(err) => Err(format!("cannot write `{}`: {err}", target.display())),
    }
}

fn install_instructions(source: &str, keys_dir: &Path) -> String {
    format!(
        "Install it where latchd reads enrolled keys (root-owned, so agents cannot add approvers):\n  \
         sudo install -d -o root -m 0755 {dir}\n  \
         sudo install -o root -m 0644 {source} {dir}/\n",
        dir = keys_dir.display()
    )
}

/// Runs `latch-approve-fido2 enroll`: registers the credential, then writes the key file to
/// `--out` or prints it to `stdout`, with installation instructions on `stderr`.
pub fn run_fido2_enroll<W: Write, E: Write>(
    args: &EnrollArgs,
    mut stdout: W,
    mut stderr: E,
    now: i64,
) -> u8 {
    let result = enroll_credential(args, now).and_then(|enrollment| {
        let kid = &enrollment.key_file.key_id;
        let keys_dir = default_keys_dir_for_current_user();
        match &args.out {
            Some(out) => {
                let target = resolve_out_path(out, kid)?;
                write_new_file(&target, enrollment.json.as_bytes())?;
                let mut note = format!("Wrote {}\n", target.display());
                if target.parent() != Some(keys_dir.as_path()) {
                    note.push_str(&install_instructions(
                        &target.display().to_string(),
                        &keys_dir,
                    ));
                }
                Ok(note)
            }
            None => {
                stdout
                    .write_all(enrollment.json.as_bytes())
                    .and_then(|()| stdout.flush())
                    .map_err(|e| format!("cannot write key file to stdout: {e}"))?;
                Ok(format!(
                    "Save the key file above as {kid}.json.\n{}",
                    install_instructions(&format!("{kid}.json"), &keys_dir)
                ))
            }
        }
    });
    match result {
        Ok(note) => {
            let _ = stderr.write_all(note.as_bytes());
            0
        }
        Err(err) => {
            let _ = writeln!(stderr, "latch-approve-fido2: enroll failed: {err}");
            1
        }
    }
}

/// Runs the `latch-approve-fido2` CLI with injected I/O streams and explicit timestamp.
pub fn run_fido2_cli<R: Read, W: Write, E: Write>(
    args: &[String],
    stdin: R,
    mut stdout: W,
    mut stderr: E,
    now: i64,
) -> u8 {
    let command = match parse_cli_args(args) {
        Ok(command) => command,
        Err(err) => {
            let _ = writeln!(stderr, "latch-approve-fido2: {err}\n{USAGE}");
            return 2;
        }
    };
    match command {
        Fido2Command::Help => {
            let _ = writeln!(stdout, "{USAGE}");
            0
        }
        Fido2Command::Approve(approve) => match run_fido2_approve(stdin, stdout, &approve, now) {
            Ok(code) => code,
            Err(err) => {
                let _ = writeln!(stderr, "latch-approve-fido2: I/O error: {err}");
                1
            }
        },
        Fido2Command::Enroll(enroll) => run_fido2_enroll(&enroll, stdout, stderr, now),
    }
}

/// Process entry point for the `latch-approve-fido2` binary.
pub fn run_cli_main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = run_fido2_cli(
        &args,
        stdin.lock(),
        stdout.lock(),
        stderr.lock(),
        now_unix(),
    );
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestTempDir;
    use latch_protocol::{
        ApprovalResponse, CapId, CapabilityApprovalSpec, HostInfo, KeyFile, WebauthnBinding,
        key_id, verify_capability,
    };
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::EncodePublicKey as _;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const NOW: i64 = 1_750_000_000;
    const LINUX_DEVICE: &str = "/dev/hidraw0";
    const MACOS_TOKEN_LIST: &str =
        "ioreg://4294971036: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)\n";
    const LINUX_TOKEN_LIST: &str =
        "/dev/hidraw0: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)\n";
    const LINUX_MULTI_TOKEN_LIST: &str = "/dev/hidraw0: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)\n\
         /dev/hidraw3: vendor=0x20a0, product=0x42b1 (Nitrokey Nitrokey 3)\n";

    fn cli(list: &[&str]) -> Vec<String> {
        std::iter::once("latch-approve-fido2")
            .chain(list.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    /// Writes an executable mock through a short-lived `sh` child. Writing it in-process would
    /// let a concurrently forked test child inherit the writable descriptor, making the later
    /// exec fail with `ETXTBSY` ("Text file busy").
    fn write_executable_script(path: &Path, body: &str) -> TestResult {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(body.as_bytes())?;
        }
        if !child.wait()?.success() {
            return Err(format!("cannot write mock `{}`", path.display()).into());
        }
        Ok(())
    }

    fn write_mock_token(path: &Path, listing: &str) -> TestResult {
        write_executable_script(
            path,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"-L\" ]; then\n  printf '%s' '{listing}'\n  exit 0\nfi\nexit 1\n"
            ),
        )
    }

    fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
        Ok(path.to_str().ok_or("non-UTF-8 test path")?)
    }

    fn spki_der(signing_key: &SigningKey) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(signing_key
            .verifying_key()
            .to_public_key_der()?
            .as_bytes()
            .to_vec())
    }

    #[test]
    fn unwrap_cbor_bytes_handles_cbor_and_raw() {
        let raw: Vec<u8> = (0..37u8).collect();
        let mut wrapped = vec![0x58, 37];
        wrapped.extend_from_slice(&raw);
        assert_eq!(unwrap_cbor_bytes(&wrapped), raw.as_slice());
        assert_eq!(unwrap_cbor_bytes(&raw), raw.as_slice());
        assert_eq!(unwrap_cbor_bytes(&[0x43, 1, 2, 3]), &[1, 2, 3]);
        assert_eq!(unwrap_cbor_bytes(&[0x58, 5, 1]), &[0x58, 5, 1]);
        let long: Vec<u8> = vec![7u8; 300];
        let mut wrapped_long = vec![0x59, 0x01, 0x2c];
        wrapped_long.extend_from_slice(&long);
        assert_eq!(unwrap_cbor_bytes(&wrapped_long), long.as_slice());
    }

    #[test]
    fn approve_arg_parsing_supports_all_flags() -> TestResult {
        let Fido2Command::Approve(parsed) = parse_cli_args(&cli(&[
            "approve",
            "--device",
            "ioreg://42",
            "--key-file",
            "/etc/latch/keys/alice/key.json",
            "--keys-dir",
            "/etc/latch/keys/alice",
            "--keys-dir=/srv/latch/keys/alice",
            "--fido2-assert-bin",
            "/opt/bin/fido2-assert",
            "--fido2-token-bin=/opt/bin/fido2-token",
        ]))?
        else {
            return Err("expected approve".into());
        };
        assert!(!parsed.pin);
        assert_eq!(parsed.device.as_deref(), Some("ioreg://42"));
        assert_eq!(
            parsed.key_file,
            Some(PathBuf::from("/etc/latch/keys/alice/key.json"))
        );
        assert_eq!(
            parsed.keys_dirs,
            vec![
                PathBuf::from("/etc/latch/keys/alice"),
                PathBuf::from("/srv/latch/keys/alice"),
            ]
        );
        assert_eq!(
            parsed.fido2_assert_bin,
            PathBuf::from("/opt/bin/fido2-assert")
        );
        assert_eq!(
            parsed.fido2_token_bin,
            PathBuf::from("/opt/bin/fido2-token")
        );

        for flag in ["--pin", "--interactive"] {
            let Fido2Command::Approve(with_pin) = parse_cli_args(&cli(&["approve", flag]))? else {
                return Err("expected approve".into());
            };
            assert!(with_pin.pin);
        }

        assert_eq!(parse_cli_args(&cli(&["--help"]))?, Fido2Command::Help);
        assert_eq!(
            parse_cli_args(&cli(&["approve", "--help"]))?,
            Fido2Command::Help
        );
        for bad in [
            vec![],
            vec!["sign"],
            vec!["approve", "--pin=yes"],
            vec!["approve", "--device"],
            vec!["approve", "--device="],
            vec!["approve", "--device", "  "],
            vec!["approve", "--bogus"],
        ] {
            assert!(parse_cli_args(&cli(&bad)).is_err(), "{bad:?}");
        }
        Ok(())
    }

    fn parse_enroll(list: &[&str]) -> Result<EnrollArgs, Fido2CliError> {
        let mut full = vec!["enroll"];
        full.extend_from_slice(list);
        match parse_cli_args(&cli(&full))? {
            Fido2Command::Enroll(args) => Ok(args),
            Fido2Command::Help | Fido2Command::Approve(_) => {
                Err(invalid("expected enroll command"))
            }
        }
    }

    #[test]
    fn pin_retry_command_preserves_options_and_shell_quotes_them() -> TestResult {
        let defaults = parse_enroll(&["--label", "Desk key"])?;
        assert_eq!(
            pin_retry_command(&defaults),
            "latch-approve-fido2 enroll --label 'Desk key' --pin"
        );

        let custom = parse_enroll(&[
            "--label",
            "Bob's key",
            "--rp-id",
            "example.com",
            "--origin",
            "https://login.example.com",
            "--device",
            LINUX_DEVICE,
            "--allow-synced",
            "--fido2-token-bin",
            "/opt/fido2 tools/fido2-token",
        ])?;
        assert_eq!(
            pin_retry_command(&custom),
            "latch-approve-fido2 enroll --label 'Bob'\\''s key' --rp-id example.com \
             --origin https://login.example.com --device /dev/hidraw0 \
             --fido2-token-bin '/opt/fido2 tools/fido2-token' --allow-synced --pin"
        );

        // A derived origin is a default and is not repeated.
        let derived = parse_enroll(&["--label=k", "--rp-id=localhost"])?;
        assert_eq!(
            pin_retry_command(&derived),
            "latch-approve-fido2 enroll --label k --rp-id localhost --pin"
        );
        assert_eq!(shell_quote(""), "''");
        Ok(())
    }

    #[test]
    fn enroll_arg_parsing_applies_defaults_and_flags() -> TestResult {
        let defaults = parse_enroll(&["--label", "Desk key"])?;
        assert_eq!(
            defaults,
            EnrollArgs {
                label: "Desk key".to_owned(),
                rp_id: "approve.latch.local".to_owned(),
                origin: "https://approve.latch.local".to_owned(),
                device: None,
                out: None,
                pin: false,
                allow_synced: false,
                fido2_cred_bin: PathBuf::from("fido2-cred"),
                fido2_token_bin: PathBuf::from("fido2-token"),
            }
        );

        let derived = parse_enroll(&["--label=k", "--rp-id", "example.com"])?;
        assert_eq!(derived.origin, "https://example.com");
        let local = parse_enroll(&["--label=k", "--rp-id=localhost"])?;
        assert_eq!(local.origin, "http://localhost");
        let sub = parse_enroll(&[
            "--label=k",
            "--rp-id=example.com",
            "--origin=https://login.example.com:8443",
        ])?;
        assert_eq!(sub.origin, "https://login.example.com:8443");

        let dir = TestTempDir::new("fido2-parse")?;
        let full = parse_enroll(&[
            "--label",
            "k",
            "--device",
            LINUX_DEVICE,
            "--out",
            path_str(dir.path())?,
            "--pin",
            "--allow-synced",
            "--fido2-cred-bin=/opt/fido2-cred",
            "--fido2-token-bin",
            "/opt/fido2-token",
        ])?;
        assert_eq!(full.device.as_deref(), Some(LINUX_DEVICE));
        assert_eq!(full.out.as_deref(), Some(dir.path()));
        assert!(full.pin && full.allow_synced);
        assert_eq!(full.fido2_cred_bin, PathBuf::from("/opt/fido2-cred"));
        assert_eq!(full.fido2_token_bin, PathBuf::from("/opt/fido2-token"));

        let named = dir.path().join("AAAAAAAAAAAAAAAAAAAAAA.json");
        assert!(parse_enroll(&["--label=k", "--out", path_str(&named)?]).is_ok());
        Ok(())
    }

    #[test]
    fn enroll_arg_parsing_rejects_invalid_sites_text_and_outputs() -> TestResult {
        let dir = TestTempDir::new("fido2-parse-bad")?;
        let missing_dir = format!("{}/", dir.path().join("missing").display());
        let unnamed = dir.path().join("key.json");
        let too_long = "x".repeat(MAX_LABEL_CHARS + 1);
        let bad: Vec<Vec<&str>> = vec![
            vec![],
            vec!["--rp-id", "example.com"],
            vec!["--label", "   "],
            vec!["--label", "a\nb"],
            vec!["--label", "tab\there"],
            vec!["--label", &too_long],
            vec!["--label=k", "--rp-id", "example.com\n"],
            vec!["--label=k", "--rp-id", "Example.com"],
            vec![
                "--label=k",
                "--rp-id",
                "example.com",
                "--origin",
                "https://example.com/",
            ],
            vec![
                "--label=k",
                "--rp-id",
                "example.com",
                "--origin",
                "https://example.com:443",
            ],
            vec![
                "--label=k",
                "--rp-id",
                "example.com",
                "--origin",
                "https://Example.com",
            ],
            vec![
                "--label=k",
                "--rp-id",
                "example.com",
                "--origin",
                "https://other.com",
            ],
            vec![
                "--label=k",
                "--rp-id",
                "example.com",
                "--origin",
                "http://example.com",
            ],
            vec![
                "--label=k",
                "--rp-id",
                "localhost",
                "--origin",
                "http://localhost:80",
            ],
            vec!["--label=k", "--origin", "https://elsewhere.example"],
            vec!["--label=k", "--origin", "https://approve.latch.local\r"],
            vec!["--label=k", "--pin=1"],
            vec!["--label=k", "--allow-synced=true"],
            vec!["--label=k", "--out", &missing_dir],
            vec!["--label=k", "--out", path_str(&unnamed)?],
            vec!["--label=k", "--keys-dir", "/etc"],
        ];
        for args in bad {
            assert!(parse_enroll(&args).is_err(), "{args:?}");
        }
        Ok(())
    }

    #[test]
    fn fido2_token_listing_parses_macos_linux_and_multiple_devices() {
        assert_eq!(
            parse_fido2_token_list(MACOS_TOKEN_LIST),
            vec!["ioreg://4294971036".to_owned()]
        );
        assert_eq!(
            parse_fido2_token_list(LINUX_TOKEN_LIST),
            vec![LINUX_DEVICE.to_owned()]
        );
        assert_eq!(
            parse_fido2_token_list(LINUX_MULTI_TOKEN_LIST),
            vec![LINUX_DEVICE.to_owned(), "/dev/hidraw3".to_owned()]
        );
        assert!(parse_fido2_token_list("").is_empty());
        assert!(parse_fido2_token_list("no devices\n: vendor=0x1\n").is_empty());
    }

    #[test]
    fn default_keys_dir_is_latch_keys_for_current_user() {
        let user_dir = default_keys_dir_for_current_user();
        assert_eq!(user_dir.parent(), Some(Path::new("/etc/latch/keys")));
        assert_eq!(default_keys_dirs(None), vec![user_dir.clone()]);
        assert_eq!(default_keys_dirs(Some(" : ")), vec![user_dir]);
        assert_eq!(
            default_keys_dirs(Some("/srv/keys/a: /srv/keys/b ")),
            vec![PathBuf::from("/srv/keys/a"), PathBuf::from("/srv/keys/b")]
        );
    }

    #[test]
    fn enrolled_at_is_rfc3339_utc() -> TestResult {
        assert_eq!(rfc3339_utc(NOW)?, "2025-06-15T15:06:40Z");
        assert_eq!(rfc3339_utc(0)?, "1970-01-01T00:00:00Z");
        Ok(())
    }

    struct MockFido2Fixture {
        dir: TestTempDir,
        keys_dir: PathBuf,
        kid: String,
        rp_id: String,
        payload: CapabilityApprovalPayload,
        payload_bytes: Vec<u8>,
        enrolled_key: EnrolledKey,
        req_line: String,
        mock_token: PathBuf,
        expected_cdh_std: String,
        expected_cred_std: String,
        auth_data_std: String,
        sig_std: String,
    }

    impl MockFido2Fixture {
        fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = TestTempDir::new(prefix)?;
            let keys_dir = dir.path().join("keys");
            std::fs::create_dir_all(&keys_dir)?;

            let signing_key = SigningKey::from_slice(&[7u8; 32])?;
            let spki = spki_der(&signing_key)?;
            let kid = key_id(&spki);
            let key_file = KeyFile {
                version: 1,
                key_id: kid.clone(),
                alg: "webauthn-es256".to_owned(),
                public_key: b64::encode(&spki),
                label: "YubiKey Test".to_owned(),
                security_level: "security_key".to_owned(),
                enrolled_at: "2026-01-01T00:00:00Z".to_owned(),
                attestation_summary: None,
                webauthn: Some(WebauthnBinding {
                    rp_id: "approve.example".to_owned(),
                    origin: "https://approve.example".to_owned(),
                    credential_id: b64::encode(b"mock-fido2-credential-id-01"),
                }),
                synced: false,
                aaguid: None,
            };
            let key_bytes = serde_json::to_vec(&key_file)?;
            std::fs::write(keys_dir.join(format!("{kid}.json")), &key_bytes)?;
            let enrolled_key = parse_key_file(&format!("{kid}.json"), &key_bytes)
                .ok_or("parse_key_file failed")?;
            Self::from_enrolled(dir, keys_dir, enrolled_key, &signing_key)
        }

        /// Builds an approval request for `enrolled_key` and the assertion its authenticator
        /// (holding `signing_key`) would return.
        fn from_enrolled(
            dir: TestTempDir,
            keys_dir: PathBuf,
            enrolled_key: EnrolledKey,
            signing_key: &SigningKey,
        ) -> Result<Self, Box<dyn std::error::Error>> {
            let binding = enrolled_key
                .file
                .webauthn
                .clone()
                .ok_or("missing webauthn binding")?;
            let cred_raw = b64::decode(&binding.credential_id).ok_or("credential id")?;
            let kid = enrolled_key.key_id.clone();

            let payload = CapabilityApprovalPayload {
                v: 1,
                kind: "capability".to_owned(),
                nonce: b64::encode(&[0x42u8; 32]),
                issued_at: NOW - 5,
                expires_at: NOW + 120,
                host: HostInfo {
                    name: "workstation".to_owned(),
                    machine_id: b64::encode(&[0x11u8; 32]),
                },
                broker_key_id: kid.clone(),
                user: "alice".to_owned(),
                caller_uid: 501,
                session_id: "sess-fido2-1".to_owned(),
                capability: CapabilityApprovalSpec {
                    id: CapId::new("anthropic.api")?,
                    verb: "http".to_owned(),
                    target: "https://api.anthropic.com/v1/messages".to_owned(),
                    methods: vec!["POST".to_owned()],
                    lease_ttl_secs: 300,
                    max_uses: 10,
                },
                key_ids: vec![kid.clone()],
            };
            let payload_bytes = payload.to_canonical_bytes()?;
            let payload_b64url = b64::encode(&payload_bytes);

            let client_data = build_client_data_json(&payload_bytes, &binding.origin)?;
            let client_data_hash = Sha256::digest(&client_data);
            let mut raw_auth_data = Vec::with_capacity(37);
            raw_auth_data.extend_from_slice(&Sha256::digest(binding.rp_id.as_bytes()));
            raw_auth_data.push(FLAG_UP | FLAG_UV);
            raw_auth_data.extend_from_slice(&1u32.to_be_bytes());
            let mut signed_msg = raw_auth_data.clone();
            signed_msg.extend_from_slice(&client_data_hash);
            let sig: DerSignature = signing_key.sign(&signed_msg);

            let mut cbor_auth_data = vec![0x58u8, 37u8];
            cbor_auth_data.extend_from_slice(&raw_auth_data);

            let mock_token = dir.path().join("mock-fido2-token");
            write_mock_token(
                &mock_token,
                "ioreg://mock-yubikey: vendor=0x1050, product=0x0407 (Yubico YubiKey)\n",
            )?;

            Ok(Self {
                dir,
                keys_dir,
                kid,
                rp_id: binding.rp_id,
                payload,
                payload_bytes,
                enrolled_key,
                req_line: format!("{{\"type\":\"request\",\"payload\":\"{payload_b64url}\"}}\n"),
                mock_token,
                expected_cdh_std: STANDARD.encode(client_data_hash),
                expected_cred_std: STANDARD.encode(&cred_raw),
                auth_data_std: STANDARD.encode(&cbor_auth_data),
                sig_std: STANDARD.encode(sig.as_bytes()),
            })
        }

        fn write_mock_assert(
            &self,
            expected_args: &str,
        ) -> Result<PathBuf, Box<dyn std::error::Error>> {
            let mock_assert = self.dir.path().join("mock-fido2-assert");
            let script = format!(
                "#!/bin/sh\n\
                 set -eu\n\
                 if [ \"$*\" != \"{expected_args}\" ]; then\n\
                   echo \"bad args: $*\" >&2\n\
                   exit 10\n\
                 fi\n\
                 IFS= read -r cdh\n\
                 IFS= read -r rpid\n\
                 IFS= read -r cred\n\
                 if [ \"$cdh\" != \"{expected_cdh_std}\" ]; then exit 11; fi\n\
                 if [ \"$rpid\" != \"{rp_id}\" ]; then exit 12; fi\n\
                 if [ \"$cred\" != \"{expected_cred_std}\" ]; then exit 13; fi\n\
                 printf '%s\\n%s\\n%s\\n%s\\n' \"$cdh\" \"$rpid\" \"{auth_data_std}\" \"{sig_std}\"\n",
                expected_cdh_std = self.expected_cdh_std,
                rp_id = self.rp_id,
                expected_cred_std = self.expected_cred_std,
                auth_data_std = self.auth_data_std,
                sig_std = self.sig_std,
            );
            write_executable_script(&mock_assert, &script)?;
            Ok(mock_assert)
        }

        fn write_script(
            &self,
            name: &str,
            body: &str,
        ) -> Result<PathBuf, Box<dyn std::error::Error>> {
            let path = self.dir.path().join(name);
            write_executable_script(&path, body)?;
            Ok(path)
        }

        fn run_approve(&self, assert_bin: &Path, extra: &[&str]) -> (u8, String, String) {
            let mut args = vec![
                "approve".to_owned(),
                "--keys-dir".to_owned(),
                self.keys_dir.display().to_string(),
                "--fido2-assert-bin".to_owned(),
                assert_bin.display().to_string(),
                "--fido2-token-bin".to_owned(),
                self.mock_token.display().to_string(),
            ];
            args.extend(extra.iter().map(|s| (*s).to_owned()));
            let mut full = vec!["latch-approve-fido2".to_owned()];
            full.extend(args);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = run_fido2_cli(
                &full,
                self.req_line.as_bytes(),
                &mut stdout,
                &mut stderr,
                NOW,
            );
            (
                exit,
                String::from_utf8_lossy(&stdout).into_owned(),
                String::from_utf8_lossy(&stderr).into_owned(),
            )
        }

        /// Verifies a `response` line exactly as `latchd` does.
        fn verify_response(&self, stdout: &str) -> Result<String, Box<dyn std::error::Error>> {
            assert!(stdout.ends_with('\n'));
            assert_eq!(stdout.lines().count(), 1);
            let message: ApproverTransportMessage = serde_json::from_str(stdout.trim())?;
            let ApproverTransportMessage::Response {
                decision,
                key_id: Some(key_id),
                alg: Some(alg),
                signature: Some(signature),
                webauthn,
            } = message
            else {
                return Err(format!("unexpected approver message: {stdout}").into());
            };
            assert_eq!(decision, "approve");
            assert_eq!(alg, "webauthn-es256");
            let approval_resp = ApprovalResponse {
                key_id,
                alg,
                signature,
                webauthn,
            };
            Ok(verify_capability(
                &self.payload_bytes,
                self.payload.expires_at,
                &approval_resp,
                std::slice::from_ref(&self.enrolled_key),
                NOW,
                false,
            )?)
        }
    }

    fn cancel_reason(stdout: &str) -> Result<String, Box<dyn std::error::Error>> {
        match serde_json::from_str::<ApproverTransportMessage>(stdout.trim())? {
            ApproverTransportMessage::Cancel {
                reason: Some(reason),
            } => Ok(reason),
            other @ (ApproverTransportMessage::Cancel { reason: None }
            | ApproverTransportMessage::Response { .. }) => {
                Err(format!("expected cancel with reason, got {other:?}").into())
            }
        }
    }

    #[test]
    fn mock_fido2_assert_produces_verifiable_elevation_response() -> TestResult {
        let fx = MockFido2Fixture::new("fido2-e2e")?;
        // Default daemon/non-interactive mode invokes fido2-assert WITHOUT `-v`.
        let mock_assert = fx.write_mock_assert("-G -t up=true -t uv=true ioreg://mock-yubikey")?;

        let (exit, stdout, stderr) = fx.run_approve(&mock_assert, &[]);
        assert_eq!(exit, 0, "stderr={stderr}");
        assert!(stderr.is_empty());
        let wire: serde_json::Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(wire["type"], "response");
        assert_eq!(wire["keyId"], fx.kid);
        assert_eq!(fx.verify_response(&stdout)?, fx.kid);

        // Verify cancel output when payload is already expired.
        let mut cancel_out = Vec::new();
        let mut cancel_err = Vec::new();
        let expired_exit = run_fido2_cli(
            &cli(&[
                "approve",
                "--keys-dir",
                path_str(&fx.keys_dir)?,
                "--fido2-assert-bin",
                path_str(&mock_assert)?,
                "--fido2-token-bin",
                path_str(&fx.mock_token)?,
            ]),
            fx.req_line.as_bytes(),
            &mut cancel_out,
            &mut cancel_err,
            fx.payload.expires_at + 1,
        );
        assert_eq!(expired_exit, 1);
        let cancel_out = String::from_utf8(cancel_out)?;
        let wire: serde_json::Value = serde_json::from_str(cancel_out.trim())?;
        assert_eq!(wire["type"], "cancel");
        assert!(cancel_reason(&cancel_out)?.contains("expired"));
        Ok(())
    }

    #[test]
    fn approve_discovers_first_linux_hidraw_device() -> TestResult {
        let fx = MockFido2Fixture::new("fido2-linux-dev")?;
        write_mock_token(&fx.mock_token, LINUX_MULTI_TOKEN_LIST)?;
        let mock_assert = fx.write_mock_assert("-G -t up=true -t uv=true /dev/hidraw0")?;
        let (exit, stdout, stderr) = fx.run_approve(&mock_assert, &[]);
        assert_eq!(exit, 0, "stderr={stderr} stdout={stdout}");
        assert_eq!(fx.verify_response(&stdout)?, fx.kid);
        Ok(())
    }

    #[test]
    fn pin_required_error_emits_cancel_instructing_interactive_approve() -> TestResult {
        let fx = MockFido2Fixture::new("fido2-pin-req")?;
        // The mock consumes its whole input before failing, like fido2-assert does once it has
        // parsed the request and contacted the token.
        let mock_assert = fx.write_script(
            "mock-fido2-assert-pin-req",
            "#!/bin/sh\ncat >/dev/null\necho 'fido_dev_get_assert: FIDO_ERR_PIN_REQUIRED' >&2\nexit 1\n",
        )?;
        let (exit, stdout, _) = fx.run_approve(&mock_assert, &[]);
        assert_eq!(exit, 1);
        assert_eq!(cancel_reason(&stdout)?, PIN_REQUIRED_APPROVE);
        Ok(())
    }

    #[test]
    fn assert_exiting_before_reading_stdin_still_surfaces_its_diagnostic() -> TestResult {
        let fx = MockFido2Fixture::new("fido2-early-exit")?;
        let pin_assert = fx.write_script(
            "mock-assert-early-pin",
            "#!/bin/sh\nexec 0<&-\necho 'fido_dev_get_assert: FIDO_ERR_PIN_REQUIRED' >&2\nexit 1\n",
        )?;
        let other_assert = fx.write_script(
            "mock-assert-early-other",
            "#!/bin/sh\nexec 0<&-\necho 'fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS' >&2\nexit 1\n",
        )?;
        for _ in 0..10 {
            let (exit, stdout, _) = fx.run_approve(&pin_assert, &[]);
            assert_eq!(exit, 1);
            assert_eq!(cancel_reason(&stdout)?, PIN_REQUIRED_APPROVE);

            let (exit, stdout, _) = fx.run_approve(&other_assert, &[]);
            assert_eq!(exit, 1);
            let reason = cancel_reason(&stdout)?;
            assert!(reason.contains("FIDO_ERR_NO_CREDENTIALS"), "{reason}");
            assert!(
                !reason.to_ascii_lowercase().contains("broken pipe"),
                "{reason}"
            );
        }
        Ok(())
    }

    #[test]
    fn run_tool_ignores_broken_pipe_and_returns_child_status_and_stderr() -> TestResult {
        let dir = TestTempDir::new("fido2-epipe")?;
        let bin = dir.path().join("exits-early");
        write_executable_script(
            &bin,
            "#!/bin/sh\nexec 0<&-\necho 'fido_dev_make_cred: FIDO_ERR_PIN_REQUIRED' >&2\nexit 3\n",
        )?;
        // Far larger than any pipe buffer, so the write must hit the closed pipe.
        let input = vec![b'x'; 8 * 1024 * 1024];
        let out = run_tool(&bin, &[], &input, ToolStderr::Capture)?;
        assert_eq!(out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&out.stderr).contains("FIDO_ERR_PIN_REQUIRED"));
        assert!(tool_failure(&bin, &out).contains("FIDO_ERR_PIN_REQUIRED"));
        Ok(())
    }

    #[test]
    fn pin_flag_passes_v_to_fido2_assert() -> TestResult {
        let fx = MockFido2Fixture::new("fido2-pin-flag")?;
        // Interactive `--pin` mode passes `-v` to fido2-assert.
        let mock_assert =
            fx.write_mock_assert("-G -v -t up=true -t uv=true ioreg://mock-yubikey")?;
        let (exit, stdout, stderr) = fx.run_approve(&mock_assert, &["--pin"]);
        assert_eq!(exit, 0, "stderr={stderr}");
        assert_eq!(fx.verify_response(&stdout)?, fx.kid);
        Ok(())
    }

    /// Scripted `fido2-cred` covering both `-M` (make) and `-V -v es256` (verify).
    struct CredMock {
        signing_key: SigningKey,
        rp_id: String,
        credential_id: Vec<u8>,
        flags: u8,
        make_args: String,
        cdh_out: Option<String>,
        rp_out: Option<String>,
        verify_credential_id: Option<Vec<u8>>,
    }

    impl CredMock {
        fn new(make_args: &str) -> Result<Self, Box<dyn std::error::Error>> {
            Ok(Self {
                signing_key: SigningKey::from_slice(&[9u8; 32])?,
                rp_id: "approve.example".to_owned(),
                credential_id: b"enrolled-credential-0001".to_vec(),
                flags: FLAG_UP | FLAG_UV | FLAG_AT,
                make_args: make_args.to_owned(),
                cdh_out: None,
                rp_out: None,
                verify_credential_id: None,
            })
        }

        fn spki(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            spki_der(&self.signing_key)
        }

        fn auth_data_cbor(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut raw = Sha256::digest(self.rp_id.as_bytes()).to_vec();
            raw.push(self.flags);
            raw.extend_from_slice(&0u32.to_be_bytes());
            raw.extend_from_slice(&[0x2f; 16]);
            raw.extend_from_slice(&u16::try_from(self.credential_id.len())?.to_be_bytes());
            raw.extend_from_slice(&self.credential_id);
            // Placeholder COSE key; only the mocked `-V` step interprets it.
            raw.extend_from_slice(&[0xa5; 77]);
            let mut wrapped = vec![0x58, u8::try_from(raw.len())?];
            wrapped.extend_from_slice(&raw);
            Ok(wrapped)
        }

        fn pem(&self) -> Result<String, Box<dyn std::error::Error>> {
            let body = STANDARD.encode(self.spki()?);
            let mut pem = "-----BEGIN PUBLIC KEY-----\n".to_owned();
            for chunk in body.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk)?);
                pem.push('\n');
            }
            pem.push_str("-----END PUBLIC KEY-----\n");
            Ok(pem)
        }

        fn write(&self, path: &Path) -> TestResult {
            let auth = STANDARD.encode(self.auth_data_cbor()?);
            let cred = STANDARD.encode(&self.credential_id);
            let verify_cred = STANDARD.encode(
                self.verify_credential_id
                    .as_deref()
                    .unwrap_or(&self.credential_id),
            );
            let script = format!(
                r#"#!/bin/sh
set -eu
if [ "${{1:-}}" = "-V" ]; then
  if [ "$*" != "-V -v es256" ]; then echo "bad verify args: $*" >&2; exit 20; fi
  IFS= read -r cdh
  IFS= read -r rp
  IFS= read -r fmt
  IFS= read -r ad
  IFS= read -r cred
  IFS= read -r sig
  if [ "$fmt" != packed ] || [ "$ad" != '{auth}' ] || [ "$cred" != '{cred}' ]; then
    echo "verify input mismatch" >&2; exit 21
  fi
  printf '%s\n' '{verify_cred}'
  printf '%s' '{pem}'
  exit 0
fi
if [ "$*" != '{make_args}' ]; then echo "bad make args: $*" >&2; exit 10; fi
IFS= read -r cdh
IFS= read -r rp
IFS= read -r user
IFS= read -r uid
if [ "$rp" != '{rp}' ]; then echo "bad rp: $rp" >&2; exit 11; fi
if [ "$user" != '{user}' ]; then echo "bad user: $user" >&2; exit 12; fi
if [ "${{#cdh}}" -ne 44 ] || [ "${{#uid}}" -ne 44 ]; then echo "bad cdh or user id" >&2; exit 13; fi
printf '%s\n' "{cdh_out}" "{rp_out}" packed '{auth}' '{cred}' '{sig}' '{cert}'
"#,
                pem = self.pem()?,
                make_args = self.make_args,
                rp = self.rp_id,
                user = current_username(),
                cdh_out = self.cdh_out.as_deref().unwrap_or("$cdh"),
                rp_out = self.rp_out.as_deref().unwrap_or("$rp"),
                sig = STANDARD.encode(b"attestation-signature"),
                cert = STANDARD.encode(b"attestation-certificate"),
            );
            write_executable_script(path, &script)
        }
    }

    struct EnrollRun {
        dir: TestTempDir,
        keys_dir: PathBuf,
        exit: u8,
        stdout: String,
        stderr: String,
    }

    /// Runs `enroll --label "Desk key" --rp-id <rp> --fido2-cred-bin <mock>` plus `extra`, where
    /// `extra` receives the keys directory so it can name `--out` targets.
    fn run_enroll(
        prefix: &str,
        mock: &CredMock,
        extra: impl Fn(&Path) -> Vec<String>,
    ) -> Result<EnrollRun, Box<dyn std::error::Error>> {
        let dir = TestTempDir::new(prefix)?;
        let keys_dir = dir.path().join("keys");
        std::fs::create_dir_all(&keys_dir)?;
        let cred_bin = dir.path().join("mock-fido2-cred");
        mock.write(&cred_bin)?;
        let mut args = cli(&[
            "enroll",
            "--label",
            "Desk key",
            "--rp-id",
            &mock.rp_id,
            "--fido2-cred-bin",
            path_str(&cred_bin)?,
        ]);
        args.extend(extra(&keys_dir));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_fido2_cli(&args, &b""[..], &mut stdout, &mut stderr, NOW);
        Ok(EnrollRun {
            dir,
            keys_dir,
            exit,
            stdout: String::from_utf8(stdout)?,
            stderr: String::from_utf8(stderr)?,
        })
    }

    fn device_and_out_dir(keys_dir: &Path) -> Vec<String> {
        vec![
            "--device".to_owned(),
            LINUX_DEVICE.to_owned(),
            "--out".to_owned(),
            format!("{}/", keys_dir.display()),
        ]
    }

    fn dir_entries(dir: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    #[test]
    fn enroll_writes_valid_key_file_that_verifies_a_later_approval() -> TestResult {
        let mock = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        let run = run_enroll("fido2-enroll", &mock, device_and_out_dir)?;
        assert_eq!(run.exit, 0, "stderr={}", run.stderr);
        assert!(run.stdout.is_empty());

        let kid = key_id(&mock.spki()?);
        let file_name = format!("{kid}.json");
        let path = run.keys_dir.join(&file_name);
        assert_eq!(dir_entries(&run.keys_dir)?, vec![file_name.clone()]);
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o644
        );
        assert!(run.stderr.contains(&format!("Wrote {}", path.display())));
        assert!(
            run.stderr
                .contains("sudo install -d -o root -m 0755 /etc/latch/keys/")
        );

        let bytes = std::fs::read(&path)?;
        let enrolled = parse_key_file(&file_name, &bytes).ok_or("key file rejected")?;
        assert_eq!(
            enrolled.file,
            KeyFile {
                version: 1,
                key_id: kid.clone(),
                alg: "webauthn-es256".to_owned(),
                public_key: b64::encode(&mock.spki()?),
                label: "Desk key".to_owned(),
                security_level: "security_key".to_owned(),
                enrolled_at: "2025-06-15T15:06:40Z".to_owned(),
                attestation_summary: None,
                webauthn: Some(WebauthnBinding {
                    rp_id: "approve.example".to_owned(),
                    origin: "https://approve.example".to_owned(),
                    credential_id: b64::encode(&mock.credential_id),
                }),
                synced: false,
                aaguid: None,
            }
        );
        assert_eq!(load_keys_dir(&run.keys_dir)?.len(), 1);

        // The enrolled key verifies an approval signed by the same authenticator.
        let fx =
            MockFido2Fixture::from_enrolled(run.dir, run.keys_dir, enrolled, &mock.signing_key)?;
        let mock_assert = fx.write_mock_assert("-G -t up=true -t uv=true ioreg://mock-yubikey")?;
        let (exit, stdout, stderr) = fx.run_approve(&mock_assert, &[]);
        assert_eq!(exit, 0, "stderr={stderr} stdout={stdout}");
        assert_eq!(fx.verify_response(&stdout)?, kid);
        Ok(())
    }

    #[test]
    fn enroll_without_out_prints_key_file_and_root_install_steps() -> TestResult {
        let mock = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        let run = run_enroll("fido2-enroll-stdout", &mock, |_| {
            vec!["--device".to_owned(), LINUX_DEVICE.to_owned()]
        })?;
        assert_eq!(run.exit, 0, "stderr={}", run.stderr);
        let kid = key_id(&mock.spki()?);
        assert!(parse_key_file(&format!("{kid}.json"), run.stdout.as_bytes()).is_some());
        assert!(run.stdout.ends_with("}\n"));
        let keys_dir = default_keys_dir_for_current_user();
        assert!(run.stderr.contains(&format!(
            "sudo install -d -o root -m 0755 {}",
            keys_dir.display()
        )));
        assert!(run.stderr.contains(&format!(
            "sudo install -o root -m 0644 {kid}.json {}/",
            keys_dir.display()
        )));
        assert!(dir_entries(&run.keys_dir)?.is_empty());
        Ok(())
    }

    #[test]
    fn enroll_pin_mode_prompts_via_fido2_cred_and_discovers_single_linux_device() -> TestResult {
        // `--pin` must run `fido2-cred -M -v` with neither `-q` (which suppresses the PIN
        // prompt) nor `-t` (unsupported by libfido2 1.14); the mock rejects any other argv.
        let mock = CredMock::new("-M -v /dev/hidraw0 es256")?;
        let run = run_enroll("fido2-enroll-pin", &mock, |keys_dir| {
            let token = keys_dir.with_file_name("mock-fido2-token");
            let _ = write_mock_token(&token, LINUX_TOKEN_LIST);
            vec![
                "--pin".to_owned(),
                "--fido2-token-bin".to_owned(),
                token.display().to_string(),
                "--out".to_owned(),
                keys_dir.display().to_string(),
            ]
        })?;
        assert_eq!(run.exit, 0, "stderr={}", run.stderr);
        assert_eq!(dir_entries(&run.keys_dir)?.len(), 1);
        Ok(())
    }

    #[test]
    fn enroll_requires_device_choice_when_several_are_connected() -> TestResult {
        let mock = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        let run = run_enroll("fido2-enroll-multi", &mock, |keys_dir| {
            let token = keys_dir.with_file_name("mock-fido2-token");
            let _ = write_mock_token(&token, LINUX_MULTI_TOKEN_LIST);
            vec!["--fido2-token-bin".to_owned(), token.display().to_string()]
        })?;
        assert_eq!(run.exit, 1);
        assert!(
            run.stderr
                .contains("multiple FIDO2 devices found (/dev/hidraw0, /dev/hidraw3)"),
            "{}",
            run.stderr
        );
        assert!(run.stdout.is_empty());
        Ok(())
    }

    fn assert_enroll_rejected(prefix: &str, mock: &CredMock, needle: &str) -> TestResult {
        let run = run_enroll(prefix, mock, device_and_out_dir)?;
        assert_eq!(run.exit, 1, "stderr={}", run.stderr);
        assert!(run.stderr.contains(needle), "stderr={}", run.stderr);
        assert!(run.stdout.is_empty());
        assert!(dir_entries(&run.keys_dir)?.is_empty());
        Ok(())
    }

    #[test]
    fn enroll_rejects_mismatched_hash_or_rp_and_missing_uv() -> TestResult {
        let mut wrong_hash = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        wrong_hash.cdh_out = Some(STANDARD.encode([0u8; 32]));
        assert_enroll_rejected("fido2-bad-cdh", &wrong_hash, "different client data hash")?;

        let mut wrong_rp = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        wrong_rp.rp_out = Some("evil.example".to_owned());
        assert_enroll_rejected("fido2-bad-rp", &wrong_rp, "different relying party ID")?;

        let mut no_uv = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        no_uv.flags = FLAG_UP | FLAG_AT;
        assert_enroll_rejected("fido2-no-uv", &no_uv, "user verification (UV)")?;

        let mut no_up = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        no_up.flags = FLAG_UV | FLAG_AT;
        assert_enroll_rejected("fido2-no-up", &no_up, "user presence (UP)")?;

        let mut wrong_verified = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        wrong_verified.verify_credential_id = Some(b"another-credential".to_vec());
        assert_enroll_rejected(
            "fido2-bad-verify",
            &wrong_verified,
            "verified a different credential ID",
        )?;
        Ok(())
    }

    #[test]
    fn enroll_rejects_backup_eligible_unless_allow_synced() -> TestResult {
        let mut synced = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        synced.flags |= FLAG_BE;
        assert_enroll_rejected("fido2-be", &synced, "--allow-synced")?;

        let run = run_enroll("fido2-be-ok", &synced, |keys_dir| {
            let mut args = device_and_out_dir(keys_dir);
            args.push("--allow-synced".to_owned());
            args
        })?;
        assert_eq!(run.exit, 0, "stderr={}", run.stderr);
        let kid = key_id(&synced.spki()?);
        let bytes = std::fs::read(run.keys_dir.join(format!("{kid}.json")))?;
        let enrolled = parse_key_file(&format!("{kid}.json"), &bytes).ok_or("key file rejected")?;
        assert!(enrolled.file.synced);
        assert_eq!(enrolled.file.security_level, "synced_passkey");

        // A device-bound credential stays unsynced even when --allow-synced is passed.
        let bound = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        let run = run_enroll("fido2-bound-allow", &bound, |keys_dir| {
            let mut args = device_and_out_dir(keys_dir);
            args.push("--allow-synced".to_owned());
            args
        })?;
        assert_eq!(run.exit, 0, "stderr={}", run.stderr);
        let kid = key_id(&bound.spki()?);
        let bytes = std::fs::read(run.keys_dir.join(format!("{kid}.json")))?;
        let enrolled = parse_key_file(&format!("{kid}.json"), &bytes).ok_or("key file rejected")?;
        assert!(!enrolled.file.synced);
        Ok(())
    }

    #[test]
    fn enroll_out_file_must_match_key_id_and_never_overwrites() -> TestResult {
        let mock = CredMock::new("-M -q -v /dev/hidraw0 es256")?;
        let kid = key_id(&mock.spki()?);

        // A keyId-shaped name for a different key is rejected after enrollment.
        let other_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let run = run_enroll("fido2-out-name", &mock, |keys_dir| {
            vec![
                "--device".to_owned(),
                LINUX_DEVICE.to_owned(),
                "--out".to_owned(),
                keys_dir
                    .join(format!("{other_id}.json"))
                    .display()
                    .to_string(),
            ]
        })?;
        assert_eq!(run.exit, 1);
        assert!(
            run.stderr.contains(&format!("must be named `{kid}.json`")),
            "{}",
            run.stderr
        );
        assert!(dir_entries(&run.keys_dir)?.is_empty());

        // Any other file name is rejected before the token is touched.
        let run = run_enroll("fido2-out-shape", &mock, |keys_dir| {
            vec![
                "--device".to_owned(),
                LINUX_DEVICE.to_owned(),
                "--out".to_owned(),
                keys_dir.join("desk.json").display().to_string(),
            ]
        })?;
        assert_eq!(run.exit, 2);
        assert!(run.stderr.contains("<keyId>.json"), "{}", run.stderr);

        // The exact file name works, and a second enrollment never replaces it.
        let run = run_enroll("fido2-out-exact", &mock, |keys_dir| {
            vec![
                "--device".to_owned(),
                LINUX_DEVICE.to_owned(),
                "--out".to_owned(),
                keys_dir.join(format!("{kid}.json")).display().to_string(),
            ]
        })?;
        assert_eq!(run.exit, 0, "stderr={}", run.stderr);
        let path = run.keys_dir.join(format!("{kid}.json"));
        std::fs::write(&path, b"sentinel")?;
        let cred_bin = run.dir.path().join("mock-fido2-cred");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_fido2_cli(
            &cli(&[
                "enroll",
                "--label=Desk key",
                "--rp-id=approve.example",
                "--device",
                LINUX_DEVICE,
                "--out",
                path_str(&run.keys_dir)?,
                "--fido2-cred-bin",
                path_str(&cred_bin)?,
            ]),
            &b""[..],
            &mut stdout,
            &mut stderr,
            NOW,
        );
        let stderr = String::from_utf8(stderr)?;
        assert_eq!(exit, 1);
        assert!(stderr.contains("already exists"), "{stderr}");
        assert_eq!(std::fs::read(&path)?, b"sentinel");
        assert_eq!(dir_entries(&run.keys_dir)?, vec![format!("{kid}.json")]);
        Ok(())
    }

    #[test]
    fn enroll_pin_required_suggests_pin_mode_even_when_tool_skips_stdin() -> TestResult {
        let dir = TestTempDir::new("fido2-enroll-pinreq")?;
        let cred_bin = dir.path().join("mock-fido2-cred");
        write_executable_script(
            &cred_bin,
            "#!/bin/sh\nexec 0<&-\necho 'fido2-cred: fido_dev_make_cred: FIDO_ERR_PIN_REQUIRED' >&2\nexit 1\n",
        )?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_fido2_cli(
            &cli(&[
                "enroll",
                "--label=k",
                "--device",
                LINUX_DEVICE,
                "--fido2-cred-bin",
                path_str(&cred_bin)?,
            ]),
            &b""[..],
            &mut stdout,
            &mut stderr,
            NOW,
        );
        let stderr = String::from_utf8(stderr)?;
        assert_eq!(exit, 1);
        assert!(
            stderr.contains(&format!(
                "re-run `latch-approve-fido2 enroll --label k --device {LINUX_DEVICE} \
                 --fido2-cred-bin {} --pin` in a terminal",
                shell_quote(path_str(&cred_bin)?)
            )),
            "{stderr}"
        );
        assert!(stderr.contains("FIDO_ERR_PIN_REQUIRED"), "{stderr}");
        assert!(
            !stderr.to_ascii_lowercase().contains("broken pipe"),
            "{stderr}"
        );
        Ok(())
    }

    #[test]
    fn verified_credential_output_requires_id_and_complete_pem() -> TestResult {
        let mock = CredMock::new("-M")?;
        let id = STANDARD.encode(&mock.credential_id);
        let good = format!("{id}\n{}", mock.pem()?);
        let (cred, spki) = parse_verified_credential(good.as_bytes())?;
        assert_eq!(cred, mock.credential_id);
        assert_eq!(spki, mock.spki()?);

        let truncated = format!("{id}\n-----BEGIN PUBLIC KEY-----\nAAAA\n");
        for bad in [
            String::new(),
            format!("{id}\n"),
            format!("\n{}", mock.pem()?),
            truncated,
            format!("{good}trailing\n"),
            format!("{id}\n-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----\n"),
        ] {
            assert!(
                parse_verified_credential(bad.as_bytes()).is_err(),
                "{bad:?}"
            );
        }
        Ok(())
    }
}
