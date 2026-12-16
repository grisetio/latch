//! `latch approve`: a human approves a pending capability request from a terminal with a
//! hardware-backed signature, delivered over `admin.sock` (`deliver_approval`).
//!
//! Two kinds of signer, both producing exactly what `latchd` verifies for any other approver:
//! - an enrolled `webauthn-es256` security key through `fido2-assert` (libfido2), with
//!   user verification and the canonical `latch-capability-v1` challenge;
//! - a line-protocol approver on stdin/stdout: the local Secure Enclave helper
//!   (`latch-se-approver approve --key-file ...`) or a configured `exec` approver.
//!
//! With no flags, the pending payload comes from `latchd` (`get_pending_approval`) and the
//! signer from the profile's `latch.toml` approvers and enrolled keys.
//!
//! There is no unsigned yes/no path: without a valid signature nothing is delivered.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use latch_daemon::{ApproverConfig, DaemonConfig, ElevationSocketMessage, ElevationSocketRequest};
use latch_protocol::{
    AdminRequest, ApprovalResponse, CapabilityApprovalPayload, EnrolledKey,
    LATCH_CAPABILITY_CONTEXT, WebauthnAssertion, b64, decode_ndjson_line, encode_ndjson_line,
    load_keys_dir, parse_key_file, webauthn_challenge,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Parsed `latch approve` arguments.
pub struct ApproveArgs {
    pub request_id: String,
    pub payload_b64url: Option<String>,
    pub key_file: Option<PathBuf>,
    pub fido2_device: Option<String>,
    pub fido2_cred: Option<String>,
    pub rp_id: Option<String>,
    pub approver_bin: Option<PathBuf>,
}

/// `clientDataJSON` for a WebAuthn `get` ceremony. Field order is the serialization order.
#[derive(Serialize)]
pub struct ClientData<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub challenge: String,
    pub origin: &'a str,
    #[serde(rename = "crossOrigin")]
    pub cross_origin: bool,
}

/// The exact `clientDataJSON` bytes `latch approve` asks the authenticator to sign.
pub fn client_data_json(payload: &[u8], origin: &str) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&ClientData {
        kind: "webauthn.get",
        challenge: b64::encode(&webauthn_challenge(LATCH_CAPABILITY_CONTEXT, payload)),
        origin,
        cross_origin: false,
    })
    .map_err(|e| e.to_string())
}

/// The payload passed with `--payload-b64url` (`-` reads one line from stdin).
pub fn read_payload(arg: &str) -> Result<String, String> {
    let raw = if arg == "-" {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("cannot read payload from stdin: {e}"))?;
        line
    } else {
        arg.to_owned()
    };
    Ok(raw.trim().to_owned())
}

fn load_key(path: &Path) -> Result<EnrolledKey, String> {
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

/// Human summary of what is being approved, shown before any signature is requested.
fn describe(payload: &CapabilityApprovalPayload) -> String {
    let cap = &payload.capability;
    let methods = if cap.methods.is_empty() {
        "-".to_owned()
    } else {
        cap.methods.join(",")
    };
    format!(
        "approve {} {} target={} methods={} ttl={}s max_uses={} session={} host={} user={} expires_at={}",
        cap.verb,
        cap.id,
        crate::terminal_safe(&cap.target),
        methods,
        cap.lease_ttl_secs,
        cap.max_uses,
        crate::terminal_safe(&payload.session_id),
        crate::terminal_safe(&payload.host.name),
        crate::terminal_safe(&payload.user),
        payload.expires_at,
    )
}

/// How the approval is signed.
enum Signer {
    /// An enrolled `webauthn-es256` key through `fido2-assert`.
    Fido2 {
        key: Box<EnrolledKey>,
        device: Option<String>,
    },
    /// A line-protocol approver: one request line on stdin, one reply line on stdout.
    Line(Command),
}

fn se_command(binary: &Path, key_file: &Path) -> Command {
    let mut command = Command::new(binary);
    command.args(["approve", "--key-file"]).arg(key_file);
    command
}

/// The enrolled `webauthn-es256` key for one of `key_ids`, from the keys directories.
/// Unreadable directories are skipped; the caller reports that no key was found.
fn enrolled_webauthn_key(keys_dirs: &[PathBuf], key_ids: &[String]) -> Option<EnrolledKey> {
    keys_dirs
        .iter()
        .filter_map(|dir| load_keys_dir(dir).ok())
        .flatten()
        .find(|key| key.file.webauthn.is_some() && key_ids.contains(&key.key_id))
}

/// Picks the signer: an explicit `--key-file` as given, otherwise the profile's configured
/// approvers. On macOS, a `local_secure_enclave` approver wins unless FIDO2 flags were passed;
/// on Linux/other platforms, FIDO2 is preferred over macOS Secure Enclave and non-WebAuthn ES256
/// keys require an explicit `--approver-bin` instead of blindly invoking `latch-se-approver`.
fn select_signer(
    args: &ApproveArgs,
    key_ids: &[String],
    config: impl FnOnce() -> Result<(PathBuf, DaemonConfig), String>,
) -> Result<Signer, String> {
    select_signer_for_platform(args, key_ids, config, cfg!(target_os = "macos"))
}

fn select_signer_for_platform(
    args: &ApproveArgs,
    key_ids: &[String],
    config: impl FnOnce() -> Result<(PathBuf, DaemonConfig), String>,
    is_macos: bool,
) -> Result<Signer, String> {
    let fido2_flags =
        args.fido2_device.is_some() || args.fido2_cred.is_some() || args.rp_id.is_some();
    if let Some(path) = &args.key_file {
        let enrolled = if path.extension().is_some_and(|e| e == "json") {
            Some(load_key(path)?)
        } else {
            None
        };
        if fido2_flags || enrolled.as_ref().is_some_and(|k| k.file.webauthn.is_some()) {
            let key = enrolled.ok_or(
                "a FIDO2 approval needs `--key-file <keyId>.json` (the enrolled webauthn-es256 key)",
            )?;
            return Ok(Signer::Fido2 {
                key: Box::new(key),
                device: args.fido2_device.clone(),
            });
        }
        if let Some(binary) = args.approver_bin.as_deref() {
            return Ok(Signer::Line(se_command(binary, path)));
        }
        if is_macos {
            return Ok(Signer::Line(se_command(
                Path::new("latch-se-approver"),
                path,
            )));
        }
        if enrolled.is_some() {
            return Err(format!(
                "`{}` is a non-WebAuthn ES256 key; macOS Secure Enclave (`latch-se-approver`) is only available on macOS. Use an enrolled FIDO2 (`webauthn-es256`) key on this platform, or pass `--approver-bin <path>` explicitly",
                path.display()
            ));
        }
        return Err(format!(
            "`{}` cannot be signed by macOS Secure Enclave (`latch-se-approver`) on this platform; pass an enrolled FIDO2 key file (`<keyId>.json`) or `--approver-bin <path>`",
            path.display()
        ));
    }

    let (config_path, cfg) = config()
        .map_err(|e| format!("{e}; or pass `--key-file` (and `--payload-b64url`) explicitly"))?;
    let approvers = cfg.effective_approvers();
    let mut secure_enclave = None;
    let mut fido2 = None;
    let mut exec = None;
    for approver in &approvers {
        match approver {
            ApproverConfig::LocalSecureEnclave {
                binary, key_file, ..
            } => {
                secure_enclave.get_or_insert((binary, key_file));
            }
            ApproverConfig::LocalFido2 { device, .. } => {
                fido2.get_or_insert(device.as_ref());
            }
            ApproverConfig::Exec { command, args, .. } => {
                exec.get_or_insert((command, args));
            }
            ApproverConfig::RelaySocket { .. } => {}
        }
    }
    if is_macos
        && !fido2_flags
        && let Some((binary, key_file)) = secure_enclave
    {
        let binary = args.approver_bin.as_deref().unwrap_or(binary);
        return Ok(Signer::Line(se_command(binary, key_file)));
    }
    if let Some(binary) = args.approver_bin.as_deref() {
        if !fido2_flags && let Some((_, key_file)) = secure_enclave {
            return Ok(Signer::Line(se_command(binary, key_file)));
        }
        return Err(format!(
            "`--approver-bin` needs `--key-file` or a `local_secure_enclave` approver in `{}`",
            config_path.display()
        ));
    }
    let wants_fido2 = fido2_flags || fido2.is_some();
    let check_fido2 = wants_fido2
        || (is_macos && secure_enclave.is_none() && exec.is_none())
        || (!is_macos && exec.is_none());
    if check_fido2 {
        if let Some(key) = enrolled_webauthn_key(&cfg.daemon.effective_keys_dirs(), key_ids) {
            let device = args
                .fido2_device
                .clone()
                .or_else(|| fido2.flatten().map(|device| device.display().to_string()));
            return Ok(Signer::Fido2 {
                key: Box::new(key),
                device,
            });
        }
        if wants_fido2 {
            return Err(
                "no enrolled webauthn-es256 key file for this request in the keys dirs; pass `--key-file <keyId>.json`"
                    .to_owned(),
            );
        }
    }
    if let Some((command, exec_args)) = exec {
        let mut command = Command::new(command);
        command.args(exec_args);
        return Ok(Signer::Line(command));
    }
    if !is_macos && secure_enclave.is_some() {
        return Err(format!(
            "`{}` only configures a macOS `local_secure_enclave` approver, which is unavailable on this platform; configure `local_fido2` or `exec`, or pass `--key-file <keyId>.json`",
            config_path.display()
        ));
    }
    Err(format!(
        "no local approver for this request: configure a `local_secure_enclave`, `local_fido2`, or `exec` approver in `{}`, or pass `--key-file`",
        config_path.display()
    ))
}

/// Signs the pending approval `payload_b64url` for `args.request_id` and returns the
/// `deliver_approval` request. `config` loads the profile's `latch.toml`; it is only read
/// when no `--key-file` was given.
pub fn build_delivery(
    args: &ApproveArgs,
    payload_b64url: String,
    config: impl FnOnce() -> Result<(PathBuf, DaemonConfig), String>,
) -> Result<AdminRequest, String> {
    let payload =
        b64::decode(&payload_b64url).ok_or("approval payload is not unpadded base64url")?;
    let parsed = CapabilityApprovalPayload::from_canonical_bytes(&payload)
        .map_err(|e| format!("refusing to sign a non-canonical approval payload: {e}"))?;
    if parsed.expires_at <= now_unix() {
        return Err("approval payload has already expired".to_owned());
    }
    eprintln!("latch: {}", describe(&parsed));

    let response = match select_signer(args, &parsed.key_ids, config)? {
        Signer::Fido2 { key, device } => fido2_sign(args, &key, device, &payload)?,
        Signer::Line(command) => line_sign(command, &payload_b64url)?,
    };
    if !parsed.key_ids.contains(&response.key_id) {
        return Err(format!(
            "key `{}` is not enrolled for this request",
            response.key_id
        ));
    }
    Ok(AdminRequest::DeliverApproval {
        request_id: args.request_id.clone(),
        payload_b64url,
        response,
    })
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Decodes a CBOR byte string (`fido2-assert` prints CBOR-wrapped authenticator data);
/// raw authenticator data passes through.
fn unwrap_cbor_bytes(data: &[u8]) -> &[u8] {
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

fn first_fido2_device() -> Result<String, String> {
    let out = Command::new("fido2-token")
        .arg("-L")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run `fido2-token -L` (install libfido2): {e}"))?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| {
            line.split_once(": ")
                .map(|(dev, _)| dev.trim().to_owned())
                .filter(|d| !d.is_empty())
        })
        .ok_or_else(|| "no FIDO2 device found; pass `--fido2-device`".to_owned())
}

fn fido2_sign(
    args: &ApproveArgs,
    key: &EnrolledKey,
    device: Option<String>,
    payload: &[u8],
) -> Result<ApprovalResponse, String> {
    let binding = key
        .file
        .webauthn
        .as_ref()
        .ok_or("key file is not a webauthn-es256 key")?;
    let rp_id = args.rp_id.as_deref().unwrap_or(&binding.rp_id);
    let cred_b64url = args.fido2_cred.as_deref().unwrap_or(&binding.credential_id);
    let cred = b64::decode(cred_b64url).ok_or("credential ID is not unpadded base64url")?;
    let device = match device {
        Some(d) => d,
        None => first_fido2_device()?,
    };
    let client_data = client_data_json(payload, &binding.origin)?;
    let input = format!(
        "{}\n{rp_id}\n{}\n",
        STANDARD.encode(Sha256::digest(&client_data)),
        STANDARD.encode(&cred)
    );
    eprintln!("latch: touch the security key to approve (PIN or built-in verification required)");
    let mut child = Command::new("fido2-assert")
        .args(["-G", "-v", "-t", "up=true", "-t", "uv=true"])
        .arg(&device)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot run `fido2-assert` (install libfido2): {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("cannot write to `fido2-assert`: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("`fido2-assert` failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("`fido2-assert` exited with {}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let (Some(auth_data_b64), Some(sig_b64)) = (lines.get(2), lines.get(3)) else {
        return Err("unexpected `fido2-assert` output".to_owned());
    };
    let auth_data = STANDARD
        .decode(auth_data_b64)
        .map_err(|_| "`fido2-assert` authenticator data is not base64")?;
    let signature = STANDARD
        .decode(sig_b64)
        .map_err(|_| "`fido2-assert` signature is not base64")?;
    Ok(ApprovalResponse {
        key_id: key.key_id.clone(),
        alg: "webauthn-es256".to_owned(),
        signature: b64::encode(&signature),
        webauthn: Some(WebauthnAssertion {
            authenticator_data: b64::encode(unwrap_cbor_bytes(&auth_data)),
            client_data_json: b64::encode(&client_data),
        }),
    })
}

/// Runs a line-protocol approver: writes one request line, reads one reply line.
fn line_sign(mut command: Command, payload_b64url: &str) -> Result<ApprovalResponse, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot run `{program}`: {e}"))?;
    let reply = exchange_line(&mut child, payload_b64url);
    if reply.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    let message: ElevationSocketMessage =
        decode_ndjson_line(&reply?).map_err(|e| format!("invalid approver reply: {e}"))?;
    match message {
        ElevationSocketMessage::Response {
            decision,
            key_id,
            alg,
            signature,
            webauthn,
        } => match (decision.as_str(), key_id, alg, signature) {
            ("approve", Some(key_id), Some(alg), Some(signature)) => Ok(ApprovalResponse {
                key_id,
                alg,
                signature,
                webauthn,
            }),
            ("deny", ..) => Err("approval denied".to_owned()),
            _ => Err("approver returned an incomplete response".to_owned()),
        },
        ElevationSocketMessage::Cancel { reason } => Err(format!(
            "approval cancelled{}",
            reason.map(|r| format!(": {r}")).unwrap_or_default()
        )),
    }
}

/// Sends the request line and reads the reply. The approver reads stdin EOF as
/// cancellation (`latch-se-approver` dismisses Touch ID on it), so stdin stays open until
/// the reply is in and only closes afterwards.
fn exchange_line(child: &mut Child, payload_b64url: &str) -> Result<String, String> {
    let line = encode_ndjson_line(&ElevationSocketRequest::new(payload_b64url.to_owned()))
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().ok_or("approver has no stdin")?;
    stdin
        .write_all(line.as_bytes())
        .and_then(|()| stdin.flush())
        .map_err(|e| format!("cannot write to approver: {e}"))?;
    let stdout = child.stdout.take().ok_or("approver has no stdout")?;
    let mut reply = String::new();
    BufReader::new(stdout)
        .take(64 * 1024)
        .read_line(&mut reply)
        .map_err(|e| format!("cannot read approver reply: {e}"))?;
    drop(stdin);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_byte_strings_unwrap_and_raw_passes_through() {
        let raw: Vec<u8> = (0..37u8).collect();
        let mut wrapped = vec![0x58, 37];
        wrapped.extend_from_slice(&raw);
        assert_eq!(unwrap_cbor_bytes(&wrapped), raw.as_slice());
        assert_eq!(unwrap_cbor_bytes(&raw), raw.as_slice());
        assert_eq!(unwrap_cbor_bytes(&[0x43, 1, 2, 3]), &[1, 2, 3]);
        assert_eq!(unwrap_cbor_bytes(&[0x58, 5, 1]), &[0x58, 5, 1]);
    }

    #[test]
    fn client_data_is_canonical_webauthn_get() -> Result<(), String> {
        let json = client_data_json(b"payload", "https://approve.example")?;
        let text = String::from_utf8(json).map_err(|e| e.to_string())?;
        let challenge = b64::encode(&webauthn_challenge(LATCH_CAPABILITY_CONTEXT, b"payload"));
        assert_eq!(
            text,
            format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://approve.example","crossOrigin":false}}"#
            )
        );
        Ok(())
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn args(key_file: Option<&str>) -> ApproveArgs {
        ApproveArgs {
            request_id: "req-1".to_owned(),
            payload_b64url: None,
            key_file: key_file.map(PathBuf::from),
            fido2_device: None,
            fido2_cred: None,
            rp_id: None,
            approver_bin: None,
        }
    }

    fn config(keys_dir: &Path, approvers: &str) -> Result<(PathBuf, DaemonConfig), String> {
        let raw = format!(
            r#"
[daemon]
agent_socket = "/t/agent.sock"
admin_socket = "/t/admin.sock"
vault_db_path = "/t/vault.db"
audit_log_path = "/t/audit.jsonl"
audit_head_path = "/t/audit.head"
keys_dirs = ["{}"]
{approvers}
"#,
            keys_dir.display()
        );
        let cfg = toml::from_str(&raw).map_err(|e| e.to_string())?;
        Ok((PathBuf::from("/t/latch.toml"), cfg))
    }

    /// Enrolls a `webauthn-es256` key file in `dir` and returns its key ID.
    fn enroll_webauthn(dir: &Path) -> Result<String, Box<dyn std::error::Error>> {
        use p256::pkcs8::EncodePublicKey as _;
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let spki = key.verifying_key().to_public_key_der()?;
        let id = latch_protocol::key_id(spki.as_bytes());
        let file = latch_protocol::KeyFile {
            version: 1,
            key_id: id.clone(),
            alg: "webauthn-es256".to_owned(),
            public_key: b64::encode(spki.as_bytes()),
            label: "Security key".to_owned(),
            security_level: "security_key".to_owned(),
            enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
            attestation_summary: None,
            webauthn: Some(latch_protocol::WebauthnBinding {
                rp_id: "approve.example".to_owned(),
                origin: "https://approve.example".to_owned(),
                credential_id: b64::encode(b"cred"),
            }),
            synced: false,
            aaguid: None,
        };
        std::fs::write(dir.join(format!("{id}.json")), serde_json::to_vec(&file)?)?;
        Ok(id)
    }

    fn line_command(signer: Signer) -> Result<(String, Vec<String>), String> {
        let Signer::Line(command) = signer else {
            return Err("expected a line-protocol approver".to_owned());
        };
        Ok((
            command.get_program().to_string_lossy().into_owned(),
            command
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
        ))
    }

    const SE: &str = r#"
[[approvers]]
kind = "local_secure_enclave"
name = "se"
binary = "/opt/latch-se-approver"
key_file = "/t/se.key"
"#;
    const EXEC: &str = r#"
[[approvers]]
kind = "exec"
name = "phone"
command = "/opt/approve-on-phone"
args = ["--quiet"]
"#;
    const FIDO2: &str = r#"
[[approvers]]
kind = "local_fido2"
name = "yubikey"
device = "/dev/hidraw7"
"#;

    /// Enrolls a non-WebAuthn `es256-der` key file in `dir` and returns its path.
    fn enroll_es256(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
        use p256::pkcs8::EncodePublicKey as _;
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let spki = key.verifying_key().to_public_key_der()?;
        let id = latch_protocol::key_id(spki.as_bytes());
        let file = latch_protocol::KeyFile {
            version: 1,
            key_id: id.clone(),
            alg: "es256".to_owned(),
            public_key: b64::encode(spki.as_bytes()),
            label: "Touch ID".to_owned(),
            security_level: "secure_enclave".to_owned(),
            enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
            attestation_summary: None,
            webauthn: None,
            synced: false,
            aaguid: None,
        };
        let path = dir.join(format!("{id}.json"));
        std::fs::write(&path, serde_json::to_vec(&file)?)?;
        Ok(path)
    }

    #[test]
    fn signer_follows_flags_then_configured_approvers() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let keys = tmp.path();
        let no_config = || Err::<(PathBuf, DaemonConfig), _>("config must not be read".to_owned());

        // On macOS, an explicit SE key file is honored as given without reading the config.
        let (program, argv) = line_command(select_signer_for_platform(
            &args(Some("/k/se.key")),
            &[],
            no_config,
            true,
        )?)?;
        assert_eq!(program, "latch-se-approver");
        assert_eq!(argv, ["approve", "--key-file", "/k/se.key"]);

        // On macOS, a configured Secure Enclave approver wins over exec and FIDO2.
        let all = format!("{EXEC}{FIDO2}{SE}");
        let (program, argv) = line_command(select_signer_for_platform(
            &args(None),
            &[],
            || config(keys, &all),
            true,
        )?)?;
        assert_eq!(program, "/opt/latch-se-approver");
        assert_eq!(argv, ["approve", "--key-file", "/t/se.key"]);
        let mut custom = args(None);
        custom.approver_bin = Some(PathBuf::from("/bin/custom-se"));
        let (program, _) = line_command(select_signer_for_platform(
            &custom,
            &[],
            || config(keys, SE),
            true,
        )?)?;
        assert_eq!(program, "/bin/custom-se");

        // An exec approver runs as configured.
        let (program, argv) =
            line_command(select_signer(&args(None), &[], || config(keys, EXEC))?)?;
        assert_eq!(program, "/opt/approve-on-phone");
        assert_eq!(argv, ["--quiet"]);

        // `local_fido2` picks the enrolled security key the request names, on its device.
        let id = enroll_webauthn(keys)?;
        let both = format!("{EXEC}{FIDO2}");
        match select_signer(&args(None), std::slice::from_ref(&id), || {
            config(keys, &both)
        })? {
            Signer::Fido2 { key, device } => {
                assert_eq!(key.key_id, id);
                assert_eq!(device.as_deref(), Some("/dev/hidraw7"));
            }
            Signer::Line(_) => return Err("expected FIDO2".into()),
        }
        // With no local approver, an enrolled security key for the request is used.
        assert!(matches!(
            select_signer(&args(None), std::slice::from_ref(&id), || config(keys, ""))?,
            Signer::Fido2 { .. }
        ));
        // On macOS, FIDO2 flags skip the Secure Enclave approver.
        let mut flagged = args(None);
        flagged.fido2_device = Some("/dev/hidraw9".to_owned());
        match select_signer_for_platform(
            &flagged,
            std::slice::from_ref(&id),
            || config(keys, SE),
            true,
        )? {
            Signer::Fido2 { device, .. } => assert_eq!(device.as_deref(), Some("/dev/hidraw9")),
            Signer::Line(_) => return Err("expected FIDO2".into()),
        }

        // On Linux (non-macOS), FIDO2 wins over macOS Secure Enclave.
        match select_signer_for_platform(
            &args(None),
            std::slice::from_ref(&id),
            || config(keys, &all),
            false,
        )? {
            Signer::Fido2 { key, device } => {
                assert_eq!(key.key_id, id);
                assert_eq!(device.as_deref(), Some("/dev/hidraw7"));
            }
            Signer::Line(_) => return Err("expected FIDO2 on Linux".into()),
        }
        // On Linux with only `local_secure_enclave` and no FIDO2 key, emit a clear error.
        let linux_se_only = select_signer_for_platform(
            &args(None),
            &["other".to_owned()],
            || config(keys, SE),
            false,
        );
        assert!(
            linux_se_only
                .as_ref()
                .is_err_and(|e| e.contains("macOS") && e.contains("local_fido2")),
            "unexpected result: {:?}",
            linux_se_only.err()
        );
        // On Linux, a non-WebAuthn ES256 key file emits a clear platform-aware message instead of
        // blindly trying macOS `latch-se-approver`.
        let es256_path = enroll_es256(keys)?;
        let es256_arg = es256_path.display().to_string();
        let linux_es256 =
            select_signer_for_platform(&args(Some(&es256_arg)), &[], no_config, false);
        assert!(
            linux_es256
                .as_ref()
                .is_err_and(|e| e.contains("non-WebAuthn ES256") && e.contains("macOS")),
            "unexpected result: {:?}",
            linux_es256.err()
        );
        let linux_raw_se =
            select_signer_for_platform(&args(Some("/k/se.key")), &[], no_config, false);
        assert!(
            linux_raw_se
                .as_ref()
                .is_err_and(|e| e.contains("macOS") && e.contains("--approver-bin")),
            "unexpected result: {:?}",
            linux_raw_se.err()
        );
        // Explicit `--approver-bin` still works on Linux.
        let mut linux_explicit_bin = args(Some("/k/se.key"));
        linux_explicit_bin.approver_bin = Some(PathBuf::from("/bin/custom-approver"));
        let (program, argv) = line_command(select_signer_for_platform(
            &linux_explicit_bin,
            &[],
            no_config,
            false,
        )?)?;
        assert_eq!(program, "/bin/custom-approver");
        assert_eq!(argv, ["approve", "--key-file", "/k/se.key"]);

        // Nothing usable: say what to configure.
        let none = select_signer(&args(None), &["other".to_owned()], || config(keys, ""));
        assert!(none.is_err_and(|e| e.contains("/t/latch.toml")));
        assert!(select_signer(&args(None), &["other".to_owned()], || config(keys, FIDO2)).is_err());
        assert!(select_signer(&custom, &[], || config(keys, EXEC)).is_err());
        Ok(())
    }

    /// `latch-se-approver` treats stdin EOF as cancellation and dismisses Touch ID, so the
    /// request pipe must stay open until the reply is read. This approver only approves if
    /// its stdin is still open after it read the request.
    #[test]
    fn line_approver_stdin_stays_open_until_reply_is_read() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let eof = tmp.path().join("stdin-eof");
        let script = r#"
IFS= read -r request || exit 1
exec 3<&0
( cat <&3 >/dev/null; : > "$1" ) >/dev/null 2>&1 &
sleep 0.3
if [ -e "$1" ]; then
  printf '%s\n' '{"type":"cancel","reason":"stdin closed before reply"}'
else
  printf '%s\n' '{"type":"response","decision":"approve","keyId":"k1","alg":"es256-der","signature":"c2ln"}'
fi
"#;
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(script).arg("sh").arg(&eof);
        let response = line_sign(command, "cGF5bG9hZA")?;
        assert_eq!(response.key_id, "k1");
        assert_eq!(response.signature, "c2ln");
        // Once the reply is in, stdin closes and the approver sees EOF.
        for _ in 0..100 {
            if eof.exists() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Err("approver stdin never closed after the reply".into())
    }

    #[test]
    fn line_approver_cancel_and_deny_deliver_nothing() {
        let reply = |line: &str| {
            let mut command = Command::new("/bin/sh");
            command
                .arg("-c")
                .arg("IFS= read -r request; printf '%s\\n' \"$1\"")
                .arg("sh")
                .arg(line);
            line_sign(command, "cGF5bG9hZA")
        };
        assert!(
            reply(r#"{"type":"cancel","reason":"user"}"#)
                .is_err_and(|e| e == "approval cancelled: user")
        );
        assert!(
            reply(r#"{"type":"response","decision":"deny"}"#)
                .is_err_and(|e| e == "approval denied")
        );
        assert!(reply("not json").is_err_and(|e| e.starts_with("invalid approver reply")));
    }
}
