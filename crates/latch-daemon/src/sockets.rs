//! Three isolated Unix domain NDJSON socket servers (`agent.sock`, `betake.sock`, `admin.sock`)
//! with OS peer credential enforcement via `latch-platform`.

use crate::DaemonError;
use crate::state::{DaemonState, PendingResolution, RequestOutcome};
use chrono::Utc;
use latch_platform::{PeerIdentity, bind_unix_socket_secure, current_uid, peer_identity};
use latch_policy::{AuditEvent, PolicyError};
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, AgentEnvelope, AgentRequest,
    AgentResponse, AgentResponsePayload, BetakeRequest, DecisionCode, FillFailureCode,
    FillFailureResponse, MAX_NDJSON_LINE_BYTES, MAX_RPC_RESPONSE_BYTES, RedactedExecEnv,
    decode_ndjson_line, encode_ndjson_line, encode_ndjson_line_with_limit,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

#[derive(Clone, Copy, Debug)]
pub enum SocketKind {
    Agent,
    Betake,
    Admin,
}

pub struct RunningSocket {
    pub path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl RunningSocket {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
        let _ = std::fs::remove_file(&self.path);
    }
}

pub async fn start_socket(
    kind: SocketKind,
    path: PathBuf,
    mode: u32,
    group_gid: Option<u32>,
    state: Arc<DaemonState>,
) -> Result<RunningSocket, DaemonError> {
    let std_listener = bind_unix_socket_secure(&path, mode, group_gid)?;
    let listener = UnixListener::from_std(std_listener)?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept_res = listener.accept() => {
                    let Ok((stream, _addr)) = accept_res else {
                        continue;
                    };
                    let peer = match peer_identity(&stream) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    if !is_peer_allowed(kind, &peer, &state) {
                        continue;
                    }
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _ = serve_ndjson_connection(kind, stream, peer, st).await;
                    });
                }
            }
        }
    });

    Ok(RunningSocket {
        path,
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

fn is_peer_allowed(kind: SocketKind, peer: &PeerIdentity, state: &DaemonState) -> bool {
    let Ok(cfg) = state.config.read() else {
        return false;
    };
    let my_uid = current_uid();
    let allowlist = match kind {
        SocketKind::Agent => &cfg.daemon.agent_allowed_uids,
        SocketKind::Betake => &cfg.daemon.betake_allowed_uids,
        SocketKind::Admin => &cfg.daemon.admin_allowed_uids,
    };
    if allowlist.is_empty() {
        peer.uid == my_uid
    } else {
        allowlist.contains(&peer.uid) || peer.uid == my_uid
    }
}

async fn read_bounded_line(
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
            "NDJSON line exceeded 65536 byte limit",
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8"))?;
    Ok(Some(text))
}

async fn serve_ndjson_connection(
    kind: SocketKind,
    stream: UnixStream,
    peer: PeerIdentity,
    state: Arc<DaemonState>,
) -> Result<(), DaemonError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    while let Some(line) = read_bounded_line(&mut reader).await? {
        if line.trim().is_empty() {
            continue;
        }
        let reply_line = match kind {
            SocketKind::Agent => handle_agent_line(&line, &peer, &state).await,
            SocketKind::Betake => handle_betake_line(&line, &peer, &state).await,
            SocketKind::Admin => handle_admin_line(&line, &peer, &state).await,
        };
        write_half.write_all(reply_line.as_bytes()).await?;
        write_half.flush().await?;
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct AgentRevokeThreadEnvelope {
    v: u32,
    id: String,
    op: String,
    thread_id: String,
}

#[derive(serde::Serialize)]
struct RevokeThreadReply {
    v: u32,
    id: String,
    ok: bool,
    revoked: usize,
}

async fn handle_agent_line(line: &str, peer: &PeerIdentity, state: &Arc<DaemonState>) -> String {
    if let Ok(rev) = decode_ndjson_line::<AgentRevokeThreadEnvelope>(line)
        && rev.v == 1
        && rev.op == "revoke_thread"
    {
        let revoked = state
            .cap_table
            .lock()
            .map(|mut t| t.revoke_thread(&rev.thread_id))
            .unwrap_or(0);
        state.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: rev.thread_id.clone(),
            caller_uid: peer.uid,
            session_id: rev.thread_id,
            cap_id: "agent.revoke_thread".to_owned(),
            dest_host: None,
            method: Some("revoke_thread".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::LeaseRevoked,
            lease_id: None,
            approving_key_id: None,
        });
        let reply = RevokeThreadReply {
            v: 1,
            id: rev.id,
            ok: true,
            revoked,
        };
        return encode_ndjson_line(&reply).unwrap_or_else(|_| "{}\n".to_owned());
    }

    let env: AgentEnvelope = match decode_ndjson_line(line) {
        Ok(e) => e,
        Err(e) => {
            let resp = AgentResponse {
                v: 1,
                id: "err".to_owned(),
                code: DecisionCode::Denied,
                request_id: None,
                message: Some(format!("malformed agent request: {e}")),
                payload: None,
            };
            return encode_ndjson_line(&resp).unwrap_or_else(|_| "{}\n".to_owned());
        }
    };

    let resp = match env.request {
        AgentRequest::Catalog => AgentResponse {
            v: 1,
            id: env.id,
            code: DecisionCode::Ok,
            request_id: None,
            message: None,
            payload: Some(AgentResponsePayload::Catalog {
                entries: state.catalog(),
            }),
        },
        AgentRequest::Status => {
            let locked = state.is_locked();
            let active_leases = state.active_leases().len();
            let reverse_proxy_addr = state
                .bound_reverse_addr
                .read()
                .ok()
                .and_then(|g| g.map(|a| a.to_string()));
            let forward_proxy_addr = state
                .bound_forward_addr
                .read()
                .ok()
                .and_then(|g| g.map(|a| a.to_string()));
            let ssh_agent_socket = state
                .config
                .read()
                .ok()
                .map(|c| c.daemon.ssh_agent_socket.display().to_string());
            AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Ok,
                request_id: None,
                message: None,
                payload: Some(AgentResponsePayload::Status {
                    locked,
                    active_leases,
                    reverse_proxy_addr,
                    forward_proxy_addr,
                    ssh_agent_socket,
                    ca_cert_pem: Some(state.session_ca.ca_cert_pem().to_owned()),
                }),
            }
        }
        AgentRequest::RequestApproval {
            cap_id,
            verb,
            purpose: _,
            host,
            methods,
            ttl_secs,
            max_uses,
        } => {
            if state.is_locked() {
                AgentResponse {
                    v: 1,
                    id: env.id,
                    code: DecisionCode::BrokerDown,
                    request_id: None,
                    message: Some("vault is locked; run `latch vault unlock`".to_owned()),
                    payload: None,
                }
            } else {
                match state.request_capability(
                    peer.uid,
                    &env.session_id,
                    cap_id,
                    verb,
                    host,
                    methods,
                    ttl_secs,
                    max_uses,
                    None,
                ) {
                    Ok(RequestOutcome::Granted { lease, lease_token }) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: DecisionCode::Ok,
                        request_id: None,
                        message: None,
                        payload: Some(AgentResponsePayload::LeaseGranted {
                            lease,
                            lease_token: Some(lease_token),
                        }),
                    },
                    Ok(RequestOutcome::Pending {
                        request_id,
                        expires_at,
                    }) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: DecisionCode::NeedsApproval,
                        request_id: Some(request_id.clone()),
                        message: Some(format!(
                            "hardware approval required; run `latch wait {request_id}`"
                        )),
                        payload: Some(AgentResponsePayload::ApprovalPending {
                            request_id,
                            expires_at,
                        }),
                    },
                    Ok(RequestOutcome::Cooldown { remaining_secs }) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: DecisionCode::Denied,
                        request_id: None,
                        message: Some(format!(
                            "recent denial cooldown active ({remaining_secs}s remaining)"
                        )),
                        payload: None,
                    },
                    Err(PolicyError::PendingOnboarding(cid)) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: DecisionCode::NoCapability,
                        request_id: None,
                        message: Some(format!(
                            "pending_onboarding: capability `{cid}` requires human secret onboarding"
                        )),
                        payload: None,
                    },
                    Err(e) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: e.decision_code(),
                        request_id: None,
                        message: Some(e.to_string()),
                        payload: None,
                    },
                }
            }
        }
        AgentRequest::WaitApproval {
            request_id,
            timeout_secs,
        } => match state.wait_for_approval(&request_id, timeout_secs).await {
            PendingResolution::Approved { lease, lease_token } => AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Ok,
                request_id: Some(request_id),
                message: None,
                payload: Some(AgentResponsePayload::LeaseGranted { lease, lease_token }),
            },
            PendingResolution::AdminApproved { .. } => AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Denied,
                request_id: Some(request_id),
                message: Some("admin approval must be waited on via admin.sock".to_owned()),
                payload: None,
            },
            PendingResolution::Denied(reason) => AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Denied,
                request_id: Some(request_id),
                message: Some(reason),
                payload: None,
            },
            PendingResolution::Expired
            | PendingResolution::Pending
            | PendingResolution::InFlight => AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Expired,
                request_id: Some(request_id),
                message: Some("approval request timed out or expired".to_owned()),
                payload: None,
            },
        },
        AgentRequest::LeaseStatus { lease_id } => {
            let mut leases = state.active_leases();
            if let Some(lid) = lease_id {
                leases.retain(|l| l.lease_id == lid);
            }
            AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Ok,
                request_id: None,
                message: None,
                payload: Some(AgentResponsePayload::Leases { leases }),
            }
        }
        AgentRequest::ExecEnv {
            cap_ids,
            command: _,
            lease_token,
        } => {
            if state.is_locked() {
                AgentResponse {
                    v: 1,
                    id: env.id,
                    code: DecisionCode::BrokerDown,
                    request_id: None,
                    message: Some("vault is locked".to_owned()),
                    payload: None,
                }
            } else {
                match state.resolve_exec_env(
                    peer.uid,
                    &env.session_id,
                    &cap_ids,
                    lease_token.as_deref(),
                ) {
                    Ok((env_map, scrub_values)) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: DecisionCode::Ok,
                        request_id: None,
                        message: None,
                        payload: Some(AgentResponsePayload::ExecEnv(RedactedExecEnv {
                            env: env_map,
                            scrub_values,
                        })),
                    },
                    Err(e) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: e.decision_code(),
                        request_id: None,
                        message: Some(e.to_string()),
                        payload: None,
                    },
                }
            }
        }
        AgentRequest::Reauth { cap_id } => {
            if state.is_locked() {
                AgentResponse {
                    v: 1,
                    id: env.id,
                    code: DecisionCode::BrokerDown,
                    request_id: None,
                    message: Some("vault is locked".to_owned()),
                    payload: None,
                }
            } else {
                match state
                    .reauth_capability(peer.uid, &env.session_id, &cap_id)
                    .await
                {
                    Ok(expires_at) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code: DecisionCode::Ok,
                        request_id: None,
                        message: Some("reauth cookies brokered from betake".to_owned()),
                        payload: Some(AgentResponsePayload::ReauthStarted { cap_id, expires_at }),
                    },
                    Err((code, msg)) => AgentResponse {
                        v: 1,
                        id: env.id,
                        code,
                        request_id: None,
                        message: Some(msg),
                        payload: None,
                    },
                }
            }
        }
    };

    encode_agent_response(&resp)
}

fn encode_agent_response(resp: &AgentResponse) -> String {
    match encode_ndjson_line_with_limit(resp, MAX_RPC_RESPONSE_BYTES) {
        Ok(line) => line,
        Err(e) => {
            let fallback = AgentResponse {
                v: 1,
                id: resp.id.clone(),
                code: DecisionCode::BrokerDown,
                request_id: None,
                message: Some(format!("response encoding failed: {e}")),
                payload: None,
            };
            encode_ndjson_line(&fallback).unwrap_or_else(|_| {
                "{\"v\":1,\"id\":\"err\",\"code\":\"broker_down\",\"message\":\"response encoding failed\"}\n".to_owned()
            })
        }
    }
}

async fn handle_betake_line(line: &str, peer: &PeerIdentity, state: &Arc<DaemonState>) -> String {
    let req: BetakeRequest = match decode_ndjson_line(line) {
        Ok(r) => r,
        Err(e) => {
            let err = FillFailureResponse {
                v: 1,
                id: "err".to_owned(),
                ok: false,
                code: FillFailureCode::BrokerError,
                request_id: None,
                message: format!("malformed betake request: {e}"),
                candidates: Vec::new(),
            };
            return encode_ndjson_line(&err).unwrap_or_else(|_| "{}\n".to_owned());
        }
    };

    match req {
        BetakeRequest::ListForOrigin(r) => match state.betake_list_for_origin(&r).await {
            Ok(resp) => encode_ndjson_line(&resp).unwrap_or_else(|_| "{}\n".to_owned()),
            Err(err) => encode_ndjson_line(&err).unwrap_or_else(|_| "{}\n".to_owned()),
        },
        BetakeRequest::ResolveFill(r) => {
            let resp = state.betake_resolve_fill(peer.uid, &r);
            encode_ndjson_line(&resp).unwrap_or_else(|_| "{}\n".to_owned())
        }
        BetakeRequest::ResolvePasskey(r) => {
            let resp = state.betake_resolve_passkey(peer.uid, &r);
            encode_ndjson_line(&resp).unwrap_or_else(|_| "{}\n".to_owned())
        }
        BetakeRequest::ReadDomainCookies(r) => {
            let err = FillFailureResponse {
                v: 1,
                id: r.id,
                ok: false,
                code: FillFailureCode::Forbidden,
                request_id: None,
                message: "read_domain_cookies is served by betake-broker, not latchd".to_owned(),
                candidates: Vec::new(),
            };
            encode_ndjson_line(&err).unwrap_or_else(|_| "{}\n".to_owned())
        }
    }
}

async fn handle_admin_line(line: &str, peer: &PeerIdentity, state: &Arc<DaemonState>) -> String {
    let env: AdminEnvelope = match decode_ndjson_line(line) {
        Ok(e) => e,
        Err(e) => {
            let resp = AdminResponse {
                v: 1,
                id: "err".to_owned(),
                ok: false,
                code: DecisionCode::Denied,
                message: Some(format!("malformed admin request: {e}")),
                details: BTreeMap::new(),
                payload: None,
            };
            return encode_ndjson_line(&resp).unwrap_or_else(|_| "{}\n".to_owned());
        }
    };

    let resp = match env.request {
        AdminRequest::Unlock { material } => {
            match state.unlock_with_passphrase(&material.passphrase) {
                Ok(()) => ok_admin(env.id, "vault unlocked", BTreeMap::new()),
                Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
            }
        }
        AdminRequest::Lock => {
            let wiped = state.lock_vault();
            let mut details = BTreeMap::new();
            details.insert("leases_wiped".to_owned(), serde_json::json!(wiped));
            ok_admin(env.id, "vault locked and leases wiped", details)
        }
        AdminRequest::Sync {
            credentials,
            save_credentials,
        } => match state.sync_bitwarden(credentials, save_credentials).await {
            Ok(report) => {
                let mut details = BTreeMap::new();
                details.insert("user_id".to_owned(), serde_json::json!(report.user_id));
                details.insert(
                    "items_synced".to_owned(),
                    serde_json::json!(report.items_synced),
                );
                details.insert(
                    "items_skipped_out_of_scope".to_owned(),
                    serde_json::json!(report.items_skipped_out_of_scope),
                );
                details.insert(
                    "items_pruned".to_owned(),
                    serde_json::json!(report.items_pruned),
                );
                ok_admin(env.id, "bitwarden vault synced", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::BrokerDown, e.to_string()),
        },
        AdminRequest::ForgetSyncCredentials => match state.forget_sync_credentials() {
            Ok(removed) => {
                let mut details = BTreeMap::new();
                details.insert("removed".to_owned(), serde_json::json!(removed));
                ok_admin(env.id, "stored bitwarden sync credentials cleared", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
        },
        AdminRequest::Backup {
            output_path,
            material,
        } => match state.export_backup(Path::new(&output_path), &material) {
            Ok(bytes) => {
                let mut details = BTreeMap::new();
                details.insert("bytes_written".to_owned(), serde_json::json!(bytes));
                ok_admin(env.id, "encrypted backup exported", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
        },
        AdminRequest::ImportBackup {
            input_path,
            material,
        } => match state.import_backup(Path::new(&input_path), &material) {
            Ok(count) => {
                let mut details = BTreeMap::new();
                details.insert("items_imported".to_owned(), serde_json::json!(count));
                ok_admin(env.id, "encrypted backup imported", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
        },
        AdminRequest::ListLeases => {
            let leases = state.active_leases();
            let mut details = BTreeMap::new();
            details.insert("leases".to_owned(), serde_json::json!(leases));
            ok_admin(env.id, "active leases", details)
        }
        AdminRequest::RevokeLease { lease_id } => {
            let revoked = state
                .cap_table
                .lock()
                .map(|mut t| t.revoke_lease(&lease_id))
                .unwrap_or(0);
            state.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: "admin".to_owned(),
                caller_uid: peer.uid,
                session_id: "admin".to_owned(),
                cap_id: "admin.revoke_lease".to_owned(),
                dest_host: None,
                method: Some("revoke_lease".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::LeaseRevoked,
                lease_id: Some(lease_id),
                approving_key_id: None,
            });
            let mut details = BTreeMap::new();
            details.insert("revoked_count".to_owned(), serde_json::json!(revoked));
            ok_admin(env.id, "lease revoked", details)
        }
        AdminRequest::RevokeThread { thread_id } => {
            // Unsigned revocation is always permitted immediately on thread settle!
            let revoked = state
                .cap_table
                .lock()
                .map(|mut t| t.revoke_thread(&thread_id))
                .unwrap_or(0);
            state.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: thread_id.clone(),
                caller_uid: peer.uid,
                session_id: thread_id,
                cap_id: "admin.revoke_thread".to_owned(),
                dest_host: None,
                method: Some("revoke_thread".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::LeaseRevoked,
                lease_id: None,
                approving_key_id: None,
            });
            let mut details = BTreeMap::new();
            details.insert("revoked_count".to_owned(), serde_json::json!(revoked));
            ok_admin(env.id, "thread leases revoked", details)
        }
        AdminRequest::PolicyReload => match state.reload_policy() {
            Ok(count) => {
                let mut details = BTreeMap::new();
                details.insert("rules_loaded".to_owned(), serde_json::json!(count));
                ok_admin(env.id, "policy reloaded live", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
        },
        AdminRequest::MarkOnboarded { cap_id } => match state.mark_capability_onboarded(&cap_id) {
            Ok(()) => ok_admin(env.id, "capability activated live", BTreeMap::new()),
            Err(e) => err_admin(env.id, DecisionCode::NoCapability, e.to_string()),
        },
        AdminRequest::AuditVerify => match state.audit_verify() {
            Ok(summary) => {
                let mut details = BTreeMap::new();
                details.insert(
                    "entries_verified".to_owned(),
                    serde_json::json!(summary.entries_verified),
                );
                details.insert("head_hash".to_owned(), serde_json::json!(summary.head_hash));
                ok_admin(env.id, "audit chain verified", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
        },
        AdminRequest::Doctor => {
            let mut details = BTreeMap::new();
            details.insert("locked".to_owned(), serde_json::json!(state.is_locked()));
            details.insert(
                "active_leases".to_owned(),
                serde_json::json!(state.active_leases().len()),
            );
            details.insert(
                "catalog_rules".to_owned(),
                serde_json::json!(state.catalog().len()),
            );
            let audit_ok = state.audit_verify().is_ok();
            details.insert("audit_chain_ok".to_owned(), serde_json::json!(audit_ok));
            if let Ok(cfg) = state.config.read() {
                let keys_ok = crate::elevation::load_verified_enrolled_keys(&cfg)
                    .map(|k| k.len())
                    .ok();
                details.insert("enrolled_keys".to_owned(), serde_json::json!(keys_ok));
            }
            ok_admin(env.id, "doctor check complete", details)
        }
        AdminRequest::DeliverApproval {
            request_id,
            payload_b64url,
            response,
        } => match state.deliver_signed_approval(&request_id, &payload_b64url, &response) {
            Ok(lease) => {
                let mut details = BTreeMap::new();
                details.insert("lease".to_owned(), serde_json::json!(lease));
                ok_admin(env.id, "approval verified and lease granted", details)
            }
            Err(e) => err_admin(env.id, DecisionCode::Denied, e.to_string()),
        },
        AdminRequest::SecretSet {
            name,
            kind,
            uris,
            username,
            password,
            totp,
            secret_value,
            fields,
            browser_fillable,
            replace,
        } => match state.secret_set(
            peer.uid,
            name,
            kind,
            uris,
            username,
            password,
            totp,
            secret_value,
            fields,
            browser_fillable,
            replace,
        ) {
            Ok(item) => {
                let mut details = BTreeMap::new();
                details.insert("item_id".to_owned(), serde_json::json!(item.id));
                ok_admin_payload(
                    env.id,
                    "secret saved",
                    details,
                    AdminResponsePayload::SecretSaved { item },
                )
            }
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::SecretList => match state.secret_list() {
            Ok(items) => {
                let mut details = BTreeMap::new();
                details.insert("count".to_owned(), serde_json::json!(items.len()));
                ok_admin_payload(
                    env.id,
                    "vault items",
                    details,
                    AdminResponsePayload::SecretList { items },
                )
            }
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::SecretDelete { id_or_name } => {
            match state.secret_delete(peer.uid, &id_or_name) {
                Ok(item_id) => {
                    let mut details = BTreeMap::new();
                    details.insert("item_id".to_owned(), serde_json::json!(item_id));
                    ok_admin_payload(
                        env.id,
                        "secret deleted",
                        details,
                        AdminResponsePayload::SecretDeleted { item_id },
                    )
                }
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
        }
        AdminRequest::MigrateCollectionsToFolder { folder_name } => {
            match state
                .migrate_collections_to_folder(peer.uid, &folder_name)
                .await
            {
                Ok((folder_id, items)) => {
                    let created = items.iter().filter(|i| i.created).count();
                    let mut details = BTreeMap::new();
                    details.insert("folder_id".to_owned(), serde_json::json!(folder_id));
                    details.insert("created_count".to_owned(), serde_json::json!(created));
                    details.insert(
                        "reused_count".to_owned(),
                        serde_json::json!(items.len() - created),
                    );
                    ok_admin_payload(
                        env.id,
                        "collection items copied into personal folder",
                        details,
                        AdminResponsePayload::MigratedToFolder {
                            folder_id,
                            folder_name: folder_name.trim().to_owned(),
                            items,
                        },
                    )
                }
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
        }
        AdminRequest::HandoverManifest => match state.handover_manifest() {
            Ok(manifest) => ok_admin_payload(
                env.id,
                "handover manifest",
                BTreeMap::new(),
                AdminResponsePayload::HandoverManifest(manifest),
            ),
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::RequestAdminApproval { action, target } => {
            match state.request_admin_approval(peer.uid, action, target) {
                Ok((request_id, expires_at)) => {
                    let mut details = BTreeMap::new();
                    details.insert("request_id".to_owned(), serde_json::json!(request_id));
                    details.insert("expires_at".to_owned(), serde_json::json!(expires_at));
                    AdminResponse {
                        v: 1,
                        id: env.id,
                        ok: true,
                        code: DecisionCode::NeedsApproval,
                        message: Some(format!(
                            "hardware approval required for `{}`",
                            action.cap_id_str()
                        )),
                        details,
                        payload: Some(AdminResponsePayload::AdminApprovalPending {
                            request_id,
                            expires_at,
                        }),
                    }
                }
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
        }
        AdminRequest::WaitAdminApproval {
            request_id,
            timeout_secs,
        } => match state
            .wait_for_admin_approval(&request_id, timeout_secs)
            .await
        {
            Ok((approval_token, approving_key_id)) => {
                let mut details = BTreeMap::new();
                details.insert(
                    "approving_key_id".to_owned(),
                    serde_json::json!(approving_key_id),
                );
                ok_admin_payload(
                    env.id,
                    "admin approval granted",
                    details,
                    AdminResponsePayload::AdminApprovalGranted {
                        approval_token,
                        approving_key_id,
                    },
                )
            }
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::ConsumeAdminApproval {
            approval_token,
            expected_action,
            expected_target,
        } => match state.consume_admin_approval(
            peer.uid,
            &approval_token,
            expected_action,
            &expected_target,
        ) {
            Ok(approving_key_id) => {
                let mut details = BTreeMap::new();
                details.insert(
                    "approving_key_id".to_owned(),
                    serde_json::json!(approving_key_id),
                );
                ok_admin_payload(
                    env.id,
                    "admin approval verified and consumed",
                    details,
                    AdminResponsePayload::AdminApprovalConsumed {
                        action: expected_action,
                        target: expected_target,
                        approving_key_id,
                    },
                )
            }
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::HandoverExport {
            approval_token,
            recipient_age_pubkey,
            output_path,
            allow_classical_recipient,
        } => match state
            .handover_export(
                peer.uid,
                &approval_token,
                &recipient_age_pubkey,
                Path::new(&output_path),
                allow_classical_recipient,
            )
            .await
        {
            Ok((items_exported, bytes_written)) => {
                let mut details = BTreeMap::new();
                details.insert(
                    "items_exported".to_owned(),
                    serde_json::json!(items_exported),
                );
                details.insert("bytes_written".to_owned(), serde_json::json!(bytes_written));
                ok_admin_payload(
                    env.id,
                    "handover bundle exported",
                    details,
                    AdminResponsePayload::HandoverExported {
                        output_path,
                        items_exported,
                        bytes_written,
                    },
                )
            }
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::Shutdown => {
            state.trigger_shutdown();
            ok_admin(env.id, "shutdown initiated", BTreeMap::new())
        }
    };

    encode_admin_response(&resp)
}

fn encode_admin_response(resp: &AdminResponse) -> String {
    match encode_ndjson_line_with_limit(resp, MAX_RPC_RESPONSE_BYTES) {
        Ok(line) => line,
        Err(e) => {
            let fallback = err_admin(
                resp.id.clone(),
                DecisionCode::BrokerDown,
                format!("response encoding failed: {e}"),
            );
            encode_ndjson_line(&fallback).unwrap_or_else(|_| {
                "{\"v\":1,\"id\":\"err\",\"ok\":false,\"code\":\"broker_down\",\"message\":\"response encoding failed\"}\n".to_owned()
            })
        }
    }
}

fn ok_admin(id: String, msg: &str, details: BTreeMap<String, serde_json::Value>) -> AdminResponse {
    AdminResponse {
        v: 1,
        id,
        ok: true,
        code: DecisionCode::Ok,
        message: Some(msg.to_owned()),
        details,
        payload: None,
    }
}

fn ok_admin_payload(
    id: String,
    msg: &str,
    details: BTreeMap<String, serde_json::Value>,
    payload: AdminResponsePayload,
) -> AdminResponse {
    AdminResponse {
        v: 1,
        id,
        ok: true,
        code: DecisionCode::Ok,
        message: Some(msg.to_owned()),
        details,
        payload: Some(payload),
    }
}

fn err_admin(id: String, code: DecisionCode, msg: String) -> AdminResponse {
    AdminResponse {
        v: 1,
        id,
        ok: false,
        code,
        message: Some(msg),
        details: BTreeMap::new(),
        payload: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latch_protocol::{VaultItemKind, VaultItemSummary, decode_ndjson_line_with_limit};

    #[test]
    fn admin_response_allows_large_secret_lists_above_64k() -> Result<(), Box<dyn std::error::Error>>
    {
        let items: Vec<VaultItemSummary> = (0..500)
            .map(|i| VaultItemSummary {
                id: format!("item-uuid-{i:04}-0000-0000-0000-000000000000"),
                name: format!("example-service-account-{i:04}.example.com"),
                kind: VaultItemKind::Login,
                uris: vec![format!("https://service-{i:04}.example.com/login")],
                field_names: Vec::new(),
                browser_fillable: true,
            })
            .collect();
        let resp = ok_admin_payload(
            "adm-large".to_owned(),
            "vault items",
            BTreeMap::new(),
            AdminResponsePayload::SecretList { items },
        );
        let wire = encode_admin_response(&resp);
        assert!(
            wire.len() > MAX_NDJSON_LINE_BYTES,
            "test fixture must exceed 64 KiB, got {} bytes",
            wire.len()
        );
        let decoded: AdminResponse = decode_ndjson_line_with_limit(&wire, MAX_RPC_RESPONSE_BYTES)?;
        assert!(decoded.ok);
        assert!(matches!(
            decoded.payload,
            Some(AdminResponsePayload::SecretList { ref items }) if items.len() == 500
        ));
        Ok(())
    }

    #[test]
    fn oversized_admin_response_returns_structured_error_not_empty_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let resp = ok_admin(
            "adm-huge".to_owned(),
            &"x".repeat(MAX_RPC_RESPONSE_BYTES + 128),
            BTreeMap::new(),
        );
        let wire = encode_admin_response(&resp);
        let decoded: AdminResponse = decode_ndjson_line(&wire)?;
        assert!(!decoded.ok);
        assert_eq!(decoded.id, "adm-huge");
        assert_eq!(decoded.code, DecisionCode::BrokerDown);
        assert!(
            decoded
                .message
                .as_deref()
                .is_some_and(|m| m.contains("response encoding failed")),
            "unexpected message: {:?}",
            decoded.message
        );
        Ok(())
    }
}
