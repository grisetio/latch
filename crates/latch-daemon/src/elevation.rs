//! `t3-elevation` compatible signed capability approval relay client and local hardware
//! signature verifier (`/etc/t3-elevation/keys/<user>`).
//!
//! Speaks T3 Code's exact `elevation.sock` capability wire protocol
//! (`docs/internals/device-approval.md`, "Capability approvals"):
//! 1. `latchd -> T3`: `{"type":"request","payload":"<b64url>"}`
//! 2. `T3 -> latchd`: `{"type":"response","decision":"approve","keyId":...,"alg":...,"signature":...,"webauthn"?:...}`
//!    or `{"type":"response","decision":"deny"}`
//!    or `{"type":"cancel","reason":"shutdown"|"interrupted"}`
//! 3. `latchd -> T3` (after `response`, never after `cancel`):
//!    `{"type":"result","outcome":"approved"|"denied"|"expired"|"bad_signature"|"too_large"|"invalid_encoding"}`

use crate::DaemonError;
use crate::config::DaemonConfig;
use chrono::Utc;
use latch_crypto::random_bytes;
use latch_platform::verify_root_owned_dir;
use latch_protocol::{
    ApprovalResponse, CapabilityApprovalPayload, CapabilityApprovalSpec, EnrolledKey, HostInfo,
    MAX_NDJSON_LINE_BYTES, VerifyError, WebauthnAssertion, b64, decode_ndjson_line,
    encode_ndjson_line, load_keys_dir, verify_capability,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

const ELEVATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Outbound `latchd -> T3` capability approval request line on `elevation.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationSocketRequest {
    pub r#type: String,
    pub payload: String,
}

impl ElevationSocketRequest {
    pub fn new(payload_b64url: String) -> Self {
        Self {
            r#type: "request".to_owned(),
            payload: payload_b64url,
        }
    }
}

/// Inbound `T3 -> latchd` message on `elevation.sock`. Unknown fields are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ElevationSocketMessage {
    Response {
        decision: String,
        #[serde(default, rename = "keyId")]
        key_id: Option<String>,
        #[serde(default)]
        alg: Option<String>,
        #[serde(default)]
        signature: Option<String>,
        #[serde(default)]
        webauthn: Option<WebauthnAssertion>,
    },
    Cancel {
        #[serde(default)]
        reason: Option<String>,
    },
}

/// Outbound `latchd -> T3` verification outcome line on `elevation.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationSocketResult {
    pub r#type: String,
    pub outcome: String,
}

impl ElevationSocketResult {
    pub fn new(outcome: &str) -> Self {
        Self {
            r#type: "result".to_owned(),
            outcome: outcome.to_owned(),
        }
    }
}

/// Loads enrolled hardware/passkey public keys from `keys_dir` after verifying directory
/// ownership and permissions (`verify_root_owned_dir`).
pub fn load_verified_enrolled_keys(cfg: &DaemonConfig) -> Result<Vec<EnrolledKey>, DaemonError> {
    verify_root_owned_dir(&cfg.daemon.keys_dir, cfg.daemon.allow_non_root_keys_dir)?;
    let keys = load_keys_dir(&cfg.daemon.keys_dir)
        .map_err(|e| DaemonError::Approval(format!("failed loading enrolled keys: {e}")))?;
    Ok(keys)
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
    let host_name = if profile == "personal" {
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

/// Verifies an `ApprovalResponse` locally against `keys_dir` under the `latch-capability-v1\0`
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

async fn read_bounded_relay_line(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
) -> Result<Option<String>, std::io::Error> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_NDJSON_LINE_BYTES + 2) as u64);
    let n = limited.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_NDJSON_LINE_BYTES + 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "elevation relay line exceeded 65536 byte limit",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8"))
}

/// Speaks T3's exact `elevation.sock` capability protocol (`request` -> `response`/`cancel` -> `result`)
/// with a strict read timeout and 64 KiB line limit.
///
/// `on_signed_approve` verifies the signature locally and mints the lease, returning either
/// `Ok(())` (`"approved"`) or `Err((outcome_str, reason))` (`"expired"` / `"bad_signature"` / `"denied"`).
pub async fn exchange_elevation_relay<F>(
    socket_path: &Path,
    payload_b64url: &str,
    read_timeout: Duration,
    on_signed_approve: F,
) -> ElevationRelayOutcome
where
    F: FnOnce(ApprovalResponse) -> Result<(), (&'static str, String)>,
{
    let stream =
        match tokio::time::timeout(ELEVATION_CONNECT_TIMEOUT, UnixStream::connect(socket_path))
            .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return ElevationRelayOutcome::Expired(format!(
                    "elevation relay connect failed: {e}"
                ));
            }
            Err(_) => {
                return ElevationRelayOutcome::Expired(
                    "elevation relay connect timed out".to_owned(),
                );
            }
        };

    let (read_half, mut write_half) = stream.into_split();
    let req_msg = ElevationSocketRequest::new(payload_b64url.to_owned());
    let Ok(req_line) = encode_ndjson_line(&req_msg) else {
        return ElevationRelayOutcome::Expired("failed encoding elevation request".to_owned());
    };
    if write_half.write_all(req_line.as_bytes()).await.is_err() || write_half.flush().await.is_err()
    {
        return ElevationRelayOutcome::Expired(
            "failed writing request to elevation relay".to_owned(),
        );
    }

    let mut reader = BufReader::new(read_half);
    let line_opt =
        match tokio::time::timeout(read_timeout, read_bounded_relay_line(&mut reader)).await {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                return ElevationRelayOutcome::Expired(format!("elevation relay read error: {e}"));
            }
            Err(_) => {
                return ElevationRelayOutcome::Expired("elevation approval timed out".to_owned());
            }
        };

    let Some(resp_line) = line_opt else {
        return ElevationRelayOutcome::Expired(
            "elevation relay closed socket without response".to_owned(),
        );
    };

    let incoming: ElevationSocketMessage = match decode_ndjson_line(&resp_line) {
        Ok(msg) => msg,
        Err(e) => {
            return ElevationRelayOutcome::Expired(format!("invalid elevation relay message: {e}"));
        }
    };

    match incoming {
        ElevationSocketMessage::Cancel { reason } => {
            // Per device-approval.md: on `cancel`, close without sending `result`.
            ElevationRelayOutcome::Cancelled(reason.unwrap_or_else(|| "cancelled by T3".to_owned()))
        }
        ElevationSocketMessage::Response {
            decision,
            key_id,
            alg,
            signature,
            webauthn,
        } => {
            let (outcome_str, relay_outcome) = if decision == "approve" {
                match (key_id, alg, signature) {
                    (Some(kid), Some(a), Some(sig)) => {
                        let resp = ApprovalResponse {
                            key_id: kid,
                            alg: a,
                            signature: sig,
                            webauthn,
                        };
                        match on_signed_approve(resp) {
                            Ok(()) => ("approved", ElevationRelayOutcome::Approved),
                            Err((code, msg)) => {
                                let out = match code {
                                    "expired" => ElevationRelayOutcome::Expired(msg),
                                    "bad_signature" => ElevationRelayOutcome::BadSignature(msg),
                                    _ => ElevationRelayOutcome::Denied(msg),
                                };
                                (code, out)
                            }
                        }
                    }
                    _ => (
                        "bad_signature",
                        ElevationRelayOutcome::BadSignature(
                            "relay approve missing keyId/alg/signature".to_owned(),
                        ),
                    ),
                }
            } else if decision == "deny" {
                (
                    "denied",
                    ElevationRelayOutcome::Denied("denied by approver".to_owned()),
                )
            } else {
                // Unknown decision is a protocol violation -> fail closed without sending bogus approval.
                return ElevationRelayOutcome::Expired(format!(
                    "unknown elevation relay decision `{decision}`"
                ));
            };

            if let Ok(result_line) = encode_ndjson_line(&ElevationSocketResult::new(outcome_str)) {
                let _ = write_half.write_all(result_line.as_bytes()).await;
                let _ = write_half.flush().await;
            }
            relay_outcome
        }
    }
}
