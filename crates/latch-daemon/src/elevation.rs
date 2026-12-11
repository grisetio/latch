//! `t3-elevation` compatible signed capability approval relay client and local hardware
//! signature verifier (`/etc/t3-elevation/keys/<user>`).

use crate::DaemonError;
use crate::config::DaemonConfig;
use chrono::Utc;
use latch_crypto::random_bytes;
use latch_platform::verify_root_owned_dir;
use latch_protocol::{
    ApprovalResponse, CapabilityApprovalPayload, CapabilityApprovalSpec, EnrolledKey, HostInfo,
    b64, decode_ndjson_line, encode_ndjson_line, load_keys_dir, verify_capability,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

/// NDJSON approval request sent from `latchd` to `T3_ELEVATION_SOCKET`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayRequest {
    pub v: u32,
    pub request_id: String,
    pub payload_b64url: String,
    pub payload: CapabilityApprovalPayload,
}

/// NDJSON reply received from `T3_ELEVATION_SOCKET`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayReply {
    pub v: u32,
    pub request_id: String,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ApprovalResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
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

    let payload = CapabilityApprovalPayload {
        v: 1,
        kind: "capability".to_owned(),
        nonce: b64::encode(&nonce_bytes),
        issued_at: now,
        expires_at: now.saturating_add(approval_window_secs.max(30)),
        host: HostInfo {
            name: cfg.daemon.hostname.clone(),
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
) -> Result<String, DaemonError> {
    let keys = load_verified_enrolled_keys(cfg)?;
    let now = Utc::now().timestamp();
    let verified_key_id = verify_capability(
        expected_canonical_bytes,
        expires_at,
        response,
        &keys,
        now,
        cfg.daemon.allow_synced_passkeys,
    )
    .map_err(|e| DaemonError::Approval(format!("signature verification failed: {}", e.as_str())))?;
    Ok(verified_key_id)
}

/// Dispatches an approval request over `T3_ELEVATION_SOCKET` (NDJSON) and awaits the signed reply.
pub async fn send_elevation_relay_request(
    socket_path: &Path,
    req: &RelayRequest,
) -> Result<RelayReply, DaemonError> {
    let stream = UnixStream::connect(socket_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let line = encode_ndjson_line(req)?;
    write_half.write_all(line.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await?;
    if n == 0 {
        return Err(DaemonError::Approval(
            "elevation relay closed socket without response".to_owned(),
        ));
    }
    let reply: RelayReply = decode_ndjson_line(&resp_line)?;
    Ok(reply)
}
