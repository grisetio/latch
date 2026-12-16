//! Hardware approval transports and local signature verification.
//! Sockets and local helpers use the relay approver protocol (STANDARD §7).
//! The daemon sends a request, receives a response or cancellation, and reports
//! the verification outcome only after a response.

use crate::DaemonError;
use crate::config::{ApproverConfig, DaemonConfig};
use crate::state::{DaemonState, PendingResolution};
use chrono::Utc;
use latch_crypto::random_bytes;
use latch_platform::verify_root_owned_dir;
use latch_protocol::{
    ApprovalResponse, CapabilityApprovalPayload, CapabilityApprovalSpec, EnrolledKey, HostInfo,
    VerifyError, b64, decode_ndjson_line_with_limit, encode_ndjson_line, is_key_id, parse_key_file,
    verify_capability,
};
pub use latch_protocol::{
    ApproverTransportMessage as ElevationSocketMessage,
    ApproverTransportRequest as ElevationSocketRequest,
    ApproverTransportResult as ElevationSocketResult,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

const ELEVATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Loads enrolled hardware/passkey public keys from `keys_dirs` after verifying directory
/// ownership and permissions (`verify_root_owned_dir`).
pub fn load_verified_enrolled_keys(cfg: &DaemonConfig) -> Result<Vec<EnrolledKey>, DaemonError> {
    let dirs = cfg.daemon.effective_keys_dirs();
    let mut keys = std::collections::BTreeMap::<String, EnrolledKey>::new();
    for dir in &dirs {
        // verify_root_owned_dir deliberately classifies all stat errors as insecure.
        if dirs.len() > 1
            && std::fs::symlink_metadata(dir)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        verify_root_owned_dir(dir, cfg.daemon.allow_non_root_keys_dir)?;
        // A permissive loader would silently drop a conflicting key when its
        // SPKI no longer hashes to the ID in the filename.
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.strip_suffix(".json").is_some_and(is_key_id) {
                continue;
            }
            if !entry.file_type()?.is_file() || entry.metadata()?.len() > 64 * 1024 {
                return Err(DaemonError::Approval(format!("invalid key file {name}")));
            }
            let key = parse_key_file(name, &std::fs::read(entry.path())?)
                .ok_or_else(|| DaemonError::Approval(format!("invalid enrolled key {name}")))?;
            if let Some(old) = keys.get(&key.key_id) {
                if old.verifying_key != key.verifying_key
                    || old.file.webauthn != key.file.webauthn
                    || old.file.synced != key.file.synced
                {
                    return Err(DaemonError::Approval(format!(
                        "conflicting enrolled key {}",
                        key.key_id
                    )));
                }
            } else {
                keys.insert(key.key_id.clone(), key);
            }
        }
    }
    Ok(keys.into_values().collect())
}

/// Builds a canonical `kind: "capability"` approval payload and its exact canonical bytes.
pub fn build_capability_approval_payload(
    cfg: &DaemonConfig,
    broker_key_id: &str,
    caller_uid: u32,
    session_id: &str,
    spec: CapabilityApprovalSpec,
    enrolled_key_ids: Vec<String>,
    approval_window_secs: i64,
) -> Result<(CapabilityApprovalPayload, Vec<u8>), DaemonError> {
    let nonce_bytes = random_bytes::<32>()?;
    let now = Utc::now().timestamp();
    let mut key_ids = enrolled_key_ids;
    key_ids.sort();
    key_ids.dedup();
    if key_ids.is_empty() {
        return Err(DaemonError::Approval(
            "no enrolled hardware keys found in keys_dir".to_owned(),
        ));
    }

    let window = approval_window_secs.clamp(10, 300);
    let profile = cfg.effective_profile();
    let host_name = if profile == latch_platform::paths::PERSONAL_PROFILE_NAME {
        cfg.daemon.hostname.clone()
    } else {
        format!("{} [{profile}]", cfg.daemon.hostname)
    };
    let payload = CapabilityApprovalPayload {
        v: 1,
        kind: "capability".to_owned(),
        nonce: b64::encode(&nonce_bytes),
        issued_at: now,
        expires_at: now.saturating_add(window),
        host: HostInfo {
            name: host_name,
            machine_id: cfg.daemon.machine_id.clone(),
        },
        broker_key_id: broker_key_id.to_owned(),
        user: cfg.daemon.user.clone(),
        caller_uid,
        session_id: session_id.to_owned(),
        capability: spec,
        key_ids,
    };

    let canonical_bytes = payload
        .to_canonical_bytes()
        .map_err(|e| DaemonError::Approval(format!("canonical payload encoding failed: {e}")))?;
    Ok((payload, canonical_bytes))
}

/// Verifies an `ApprovalResponse` locally against `keys_dirs` under the `latch-capability-v1\0`
/// domain context with `allow_synced_passkeys` enforced (`false` by default).
pub fn verify_capability_approval_locally(
    cfg: &DaemonConfig,
    expected_canonical_bytes: &[u8],
    expires_at: i64,
    response: &ApprovalResponse,
) -> Result<String, VerifyError> {
    let Ok(keys) = load_verified_enrolled_keys(cfg) else {
        return Err(VerifyError::UnknownKey);
    };
    let now = Utc::now().timestamp();
    verify_capability(
        expected_canonical_bytes,
        expires_at,
        response,
        &keys,
        now,
        cfg.daemon.allow_synced_passkeys,
    )
}

/// Outcome of a single `elevation.sock` relay exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationRelayOutcome {
    Approved,
    Denied(String),
    Cancelled(String),
    Expired(String),
    BadSignature(String),
}

const RELAY_LINE_LIMIT: usize = 262_144;

struct Reply {
    message: ElevationSocketMessage,
    socket: Option<tokio::net::unix::OwnedWriteHalf>,
}

async fn send_result(socket: Option<tokio::net::unix::OwnedWriteHalf>, outcome: Option<&str>) {
    if let (Some(mut socket), Some(outcome)) = (socket, outcome)
        && let Ok(line) = encode_ndjson_line(&ElevationSocketResult::new(outcome))
    {
        let _ = tokio::time::timeout(ELEVATION_CONNECT_TIMEOUT, socket.write_all(line.as_bytes()))
            .await;
    }
}

async fn exchange(
    reader: impl tokio::io::AsyncRead + Unpin,
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    payload: &str,
) -> Result<ElevationSocketMessage, DaemonError> {
    let line = encode_ndjson_line(&ElevationSocketRequest::new(payload.to_owned()))?;
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    let mut buf = Vec::new();
    BufReader::new(reader)
        .take((RELAY_LINE_LIMIT + 2) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if !buf.ends_with(b"\n") {
        return Err(DaemonError::Approval(
            "incomplete or oversized response".into(),
        ));
    }
    let line =
        std::str::from_utf8(&buf).map_err(|_| DaemonError::Approval("invalid UTF-8".into()))?;
    Ok(decode_ndjson_line_with_limit(line, RELAY_LINE_LIMIT)?)
}

async fn relay(socket: &Path, payload: &str) -> Result<Reply, DaemonError> {
    let stream = tokio::time::timeout(ELEVATION_CONNECT_TIMEOUT, UnixStream::connect(socket))
        .await
        .map_err(|_| DaemonError::Approval("relay connection timed out".into()))??;
    let (reader, mut writer) = stream.into_split();
    Ok(Reply {
        message: exchange(reader, &mut writer, payload).await?,
        socket: Some(writer),
    })
}

fn fido2_command(exe: Option<&Path>, device: Option<PathBuf>, keys_dirs: Vec<PathBuf>) -> Command {
    let helper = "latch-approve-fido2";
    let binary = exe
        .map(|path| path.with_file_name(helper))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(helper));
    let mut cmd = Command::new(binary);
    cmd.arg("approve");
    for dir in keys_dirs {
        cmd.arg("--keys-dir").arg(dir);
    }
    if let Some(path) = device {
        cmd.arg("--device").arg(path);
    }
    cmd
}

async fn dispatch(
    approver: ApproverConfig,
    payload: &str,
    keys_dirs: Vec<PathBuf>,
) -> Result<Reply, DaemonError> {
    let mut cmd = match approver {
        ApproverConfig::RelaySocket { socket, .. } => {
            return relay(&socket, payload).await;
        }
        ApproverConfig::Exec { command, args, .. } => {
            let mut cmd = Command::new(command);
            cmd.args(args);
            cmd
        }
        ApproverConfig::LocalSecureEnclave {
            binary, key_file, ..
        } => {
            let mut cmd = Command::new(binary);
            cmd.args(["approve", "--key-file"]).arg(key_file);
            cmd
        }
        ApproverConfig::LocalFido2 { device, .. } => {
            fido2_command(std::env::current_exe().ok().as_deref(), device, keys_dirs)
        }
    };
    use std::process::Stdio;
    // Dropping the exchange closes stdin. Dropping Child kills a still-running helper.
    let mut child = cmd
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| DaemonError::Approval("no approver stdin".into()))?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| DaemonError::Approval("no approver stdout".into()))?;
    Ok(Reply {
        message: exchange(output, &mut input, payload).await?,
        socket: None,
    })
}

fn candidate(message: ElevationSocketMessage) -> Result<ApprovalResponse, ElevationRelayOutcome> {
    use ElevationRelayOutcome as Outcome;
    match message {
        ElevationSocketMessage::Cancel { reason } => {
            Err(Outcome::Cancelled(reason.unwrap_or_default()))
        }
        ElevationSocketMessage::Response {
            decision,
            key_id,
            alg,
            signature,
            webauthn,
        } => match decision.as_str() {
            "deny" => Err(Outcome::Denied("denied by approver".into())),
            "approve" => match (key_id, alg, signature) {
                (Some(key_id), Some(alg), Some(signature)) => Ok(ApprovalResponse {
                    key_id,
                    alg,
                    signature,
                    webauthn,
                }),
                _ => Err(Outcome::BadSignature("incomplete response".into())),
            },
            _ => Err(Outcome::Expired("approver unavailable".into())),
        },
    }
}

/// All transports share the pending entry's completion notification, including when
/// an administrator delivers a signature over the control socket.
pub(crate) fn fan_out(
    state: &Arc<DaemonState>,
    cfg: &DaemonConfig,
    id: &str,
    bytes: &[u8],
    expires: i64,
) {
    let approvers = cfg.effective_approvers();
    // With no transport, leave the challenge available for out-of-band delivery.
    if approvers.is_empty() {
        return;
    }
    // A transport finishing does not resolve the challenge. The pending
    // entry owns its deadline and remains available to terminal approvers.
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(expires.saturating_sub(Utc::now().timestamp()).max(0) as u64);
    for approver in approvers {
        let Some(mut done) = state.pending_approvals.lock().ok().and_then(|g| {
            g.get(id)
                .filter(|p| matches!(p.resolution, PendingResolution::Pending))
                .map(|p| p.done.subscribe())
        }) else {
            break;
        };
        let st = Arc::clone(state);
        let id = id.to_owned();
        let payload = b64::encode(bytes);
        let keys_dirs = cfg.daemon.effective_keys_dirs();
        tokio::spawn(async move {
            use ElevationRelayOutcome as Outcome;
            let response = tokio::select! {
                biased;
                _ = done.wait_for(|&value| value) => return,
                _ = tokio::time::sleep_until(deadline) => return,
                result = dispatch(approver, &payload, keys_dirs) => result,
            };
            let reply = match response {
                Ok(reply) => reply,
                Err(err) => {
                    tracing::warn!("approver unavailable: {err}");
                    return;
                }
            };
            // Only the transport waiting for a candidate is cancellable. Committing
            // a winner wakes all peers, including its own cancellation signal.
            let outcome = match candidate(reply.message) {
                Ok(resp) => match st.deliver_signed_approval_with_outcome(&id, &payload, &resp) {
                    Ok(_) => Some("approved"),
                    Err((tag, _)) => Some(tag),
                },
                Err(Outcome::Denied(reason)) => Some(if st.deny_pending_approval(&id, &reason) {
                    "denied"
                } else {
                    "expired"
                }),
                Err(Outcome::BadSignature(_)) => Some("bad_signature"),
                Err(Outcome::Cancelled(reason)) => {
                    st.record_approval_guidance(&id, &reason);
                    None
                }
                Err(Outcome::Expired(_) | Outcome::Approved) => None,
            };
            send_result(reply.socket, outcome).await;
        });
    }
}

/// Single-relay client for callers that manage their own pending request.
pub async fn exchange_elevation_relay<F>(
    socket_path: &Path,
    payload_b64url: &str,
    read_timeout: Duration,
    on_signed_approve: F,
) -> ElevationRelayOutcome
where
    F: FnOnce(ApprovalResponse) -> Result<(), (&'static str, String)>,
{
    use ElevationRelayOutcome as Outcome;
    let Ok(Ok(reply)) =
        tokio::time::timeout(read_timeout, relay(socket_path, payload_b64url)).await
    else {
        return Outcome::Expired("relay unavailable".into());
    };
    let outcome = match candidate(reply.message) {
        Ok(resp) => match on_signed_approve(resp) {
            Ok(()) => Outcome::Approved,
            Err(("expired", msg)) => Outcome::Expired(msg),
            Err(("bad_signature", msg)) => Outcome::BadSignature(msg),
            Err((_, msg)) => Outcome::Denied(msg),
        },
        Err(outcome) => outcome,
    };
    let result = match &outcome {
        Outcome::Approved => Some("approved"),
        Outcome::Denied(_) => Some("denied"),
        Outcome::BadSignature(_) => Some("bad_signature"),
        Outcome::Expired(_) => Some("expired"),
        Outcome::Cancelled(_) => None,
    };
    send_result(reply.socket, result).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fido2_prefers_sibling_and_passes_every_enrollment_directory() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let exe = temp.path().join("latchd");
        let binary = temp.path().join("latch-approve-fido2");
        let fallback = fido2_command(Some(&exe), None, vec![]);
        assert_eq!(fallback.as_std().get_program(), "latch-approve-fido2");
        assert_eq!(
            fallback.as_std().get_args().collect::<Vec<_>>(),
            ["approve"]
        );
        std::fs::write(&binary, [])?;
        let command = fido2_command(
            Some(&exe),
            Some("/dev/test".into()),
            vec!["/one".into(), "/two keys".into()],
        );
        assert_eq!(command.as_std().get_program(), binary.as_os_str());
        assert_eq!(
            command.as_std().get_args().collect::<Vec<_>>(),
            [
                "approve",
                "--keys-dir",
                "/one",
                "--keys-dir",
                "/two keys",
                "--device",
                "/dev/test"
            ]
        );
        Ok(())
    }
}
