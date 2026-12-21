use crate::DaemonError;
use crate::config::DYNAMIC_BROWSER_PREFIX;
use crate::scope::ListenerScope;
use crate::state::{
    ApprovalPlane, DaemonState, GenerationCaller, LoginOptions, PendingResolution, RequestOutcome,
    origin_matcher,
};
use chrono::Utc;
use latch_platform::{PeerIdentity, bind_unix_socket_secure, current_uid, peer_identity};
use latch_policy::{AuditEvent, LISTENER_SCOPE_PREFIX, PolicyError, thread_in_listener_scope};
use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, AgentEnvelope, AgentRequest,
    AgentResponse, AgentResponsePayload, BrowserRequest, CapVerb, DecisionCode, FillFailureCode,
    FillFailureResponse, MAX_NDJSON_LINE_BYTES, MAX_RPC_RESPONSE_BYTES, decode_ndjson_line,
    encode_ndjson_line, encode_ndjson_line_with_limit,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use zeroize::{Zeroize as _, Zeroizing};

#[derive(Clone, Debug)]
pub enum SocketKind {
    Agent,
    Browser,
    Admin,
    Scoped(Arc<ListenerScope>),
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
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => {},
                accept_res = listener.accept() => {
                    let Ok((stream, _addr)) = accept_res else {
                        continue;
                    };
                    let peer = match peer_identity(&stream) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    if !is_peer_allowed(&kind, &peer, &state) {
                        continue;
                    }
                    let st = Arc::clone(&state);
                    let kind = kind.clone();
                    connections.spawn(async move {
                        let _ = serve_ndjson_connection(kind, stream, peer, st).await;
                    });
                }
            }
        }
        connections.shutdown().await;
    });

    Ok(RunningSocket {
        path,
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

#[derive(Clone, Copy)]
enum ScopedProxyKind {
    Reverse,
    Forward,
}

async fn start_scoped_proxy_socket(
    proxy_kind: ScopedProxyKind,
    path: PathBuf,
    mode: u32,
    group_gid: Option<u32>,
    scope: Arc<ListenerScope>,
    state: Arc<DaemonState>,
    proxy: Arc<latch_proxy::ProxySharedState>,
) -> Result<RunningSocket, DaemonError> {
    let std_listener = bind_unix_socket_secure(&path, mode, group_gid)?;
    let listener = UnixListener::from_std(std_listener)?;
    let kind = SocketKind::Scoped(scope);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => {},
                accept_res = listener.accept() => {
                    let Ok((stream, _addr)) = accept_res else {
                        continue;
                    };
                    let Ok(peer) = peer_identity(&stream) else {
                        continue;
                    };
                    if !is_peer_allowed(&kind, &peer, &state) {
                        continue;
                    }
                    let proxy = Arc::clone(&proxy);
                    match proxy_kind {
                        ScopedProxyKind::Reverse => {
                            connections.spawn(latch_proxy::serve_reverse_connection(proxy, stream));
                        }
                        ScopedProxyKind::Forward => {
                            connections.spawn(latch_proxy::serve_forward_connection(proxy, stream));
                        }
                    }
                }
            }
        }
        connections.shutdown().await;
    });
    Ok(RunningSocket {
        path,
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

pub async fn start_reverse_proxy_socket(
    path: PathBuf,
    mode: u32,
    group_gid: Option<u32>,
    scope: Arc<ListenerScope>,
    state: Arc<DaemonState>,
    proxy: Arc<latch_proxy::ProxySharedState>,
) -> Result<RunningSocket, DaemonError> {
    start_scoped_proxy_socket(
        ScopedProxyKind::Reverse,
        path,
        mode,
        group_gid,
        scope,
        state,
        proxy,
    )
    .await
}

pub async fn start_forward_proxy_socket(
    path: PathBuf,
    mode: u32,
    group_gid: Option<u32>,
    scope: Arc<ListenerScope>,
    state: Arc<DaemonState>,
    proxy: Arc<latch_proxy::ProxySharedState>,
) -> Result<RunningSocket, DaemonError> {
    start_scoped_proxy_socket(
        ScopedProxyKind::Forward,
        path,
        mode,
        group_gid,
        scope,
        state,
        proxy,
    )
    .await
}

fn is_peer_allowed(kind: &SocketKind, peer: &PeerIdentity, state: &DaemonState) -> bool {
    let Ok(cfg) = state.config.read() else {
        return false;
    };
    let my_uid = current_uid();
    let allowlist = match kind {
        SocketKind::Agent => &cfg.daemon.agent_allowed_uids,
        SocketKind::Browser => &cfg.daemon.browser_allowed_uids,
        SocketKind::Admin => &cfg.daemon.admin_allowed_uids,
        SocketKind::Scoped(scope) => return scope.peer_allowed(peer, &cfg),
    };
    if allowlist.is_empty() {
        peer.uid == my_uid
    } else {
        allowlist.contains(&peer.uid) || peer.uid == my_uid
    }
}

pub(crate) async fn read_bounded_line(
    reader: &mut tokio::net::unix::OwnedReadHalf,
    buf: &mut Zeroizing<Vec<u8>>,
) -> Result<Option<Zeroizing<String>>, std::io::Error> {
    let mut scanned = 0;
    let n = loop {
        if let Some(pos) = buf[scanned..].iter().position(|&b| b == b'\n') {
            break scanned + pos + 1;
        }
        scanned = buf.len();
        let limit = MAX_NDJSON_LINE_BYTES + 2 - scanned;
        if limit == 0 || reader.take(limit as u64).read_buf(&mut **buf).await? == 0 {
            break scanned;
        }
    };
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_NDJSON_LINE_BYTES + 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "NDJSON line exceeded 65536 byte limit",
        ));
    }
    let text = std::str::from_utf8(&buf[..n])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8"))?;
    let line = Zeroizing::new(text.to_owned());
    let remaining = buf.len() - n;
    buf.copy_within(n.., 0);
    buf[remaining..].zeroize();
    buf.truncate(remaining);
    Ok(Some(line))
}

async fn serve_ndjson_connection(
    kind: SocketKind,
    stream: UnixStream,
    peer: PeerIdentity,
    state: Arc<DaemonState>,
) -> Result<(), DaemonError> {
    if matches!(kind, SocketKind::Browser) {
        return crate::browser::serve(stream, peer, state).await;
    }
    let mut control = crate::state::access::Control::new(&state);
    let (mut reader, mut write_half) = stream.into_split();
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_NDJSON_LINE_BYTES + 2));

    while let Some(line) = read_bounded_line(&mut reader, &mut buf).await? {
        if line.trim().is_empty() {
            continue;
        }
        if matches!(&kind, SocketKind::Scoped(_)) && !is_peer_allowed(&kind, &peer, &state) {
            let reply_id = serde_json::from_str::<serde_json::Value>(&line)
                .ok()
                .and_then(|v| v.get("id")?.as_str().map(str::to_owned))
                .unwrap_or_else(|| "err".to_owned());
            let reply_line = forbidden_line(
                reply_id,
                format!(
                    "caller uid {} is not permitted on this scoped listener",
                    peer.uid
                ),
            );
            let _ = write_half.write_all(reply_line.as_bytes()).await;
            let _ = write_half.flush().await;
            break;
        }
        let reply_line = Zeroizing::new(match &kind {
            SocketKind::Agent => handle_agent_line(&line, &peer, &state, &mut control, None).await,
            SocketKind::Scoped(scope) => {
                handle_agent_line(&line, &peer, &state, &mut control, Some(scope)).await
            }
            SocketKind::Browser => break,
            SocketKind::Admin => handle_admin_line(&line, &peer, &state).await,
        });
        drop(line);
        write_half.write_all(reply_line.as_bytes()).await?;
        write_half.flush().await?;
    }
    Ok(())
}

fn scoped_request_allowed(request: &AgentRequest) -> bool {
    match request {
        AgentRequest::Status
        | AgentRequest::Catalog
        | AgentRequest::LeaseStatus { .. }
        | AgentRequest::SessionRevoke
        | AgentRequest::RunBegin { .. }
        | AgentRequest::RunClose { .. }
        | AgentRequest::RunOpen { .. }
        | AgentRequest::RequestApproval { .. }
        | AgentRequest::WaitApproval { .. } => true,
        AgentRequest::BrowserFill { .. }
        | AgentRequest::ListOriginLogins { .. }
        | AgentRequest::Reauth { .. }
        | AgentRequest::ListVaultItems { .. }
        | AgentRequest::InjectPrepare { .. }
        | AgentRequest::CredentialHelper { .. }
        | AgentRequest::CaptureList
        | AgentRequest::CaptureDrop { .. }
        | AgentRequest::CaptureSave { .. }
        | AgentRequest::CaptureSaveWithMeta { .. }
        | AgentRequest::GenerateLogin { .. }
        | AgentRequest::GenerateSecret { .. }
        | AgentRequest::GenerateAlias { .. }
        | AgentRequest::ListGenerateProviders => false,
    }
}

fn scoped_static_rule(
    state: &DaemonState,
    scope: &ListenerScope,
    cap_id: &latch_protocol::CapId,
) -> Result<latch_policy::CatalogRule, String> {
    let table = state
        .cap_table
        .lock()
        .map_err(|_| "capability table unavailable".to_owned())?;
    if table.is_dynamic_rule(cap_id) {
        return Err(format!(
            "dynamic capability `{cap_id}` is not served on scoped listeners"
        ));
    }
    let rule = table
        .get_rule(cap_id)
        .filter(|_| scope.allows_cap(cap_id))
        .ok_or_else(|| {
            format!(
                "capability `{cap_id}` is outside the `{}` listener scope",
                scope.name
            )
        })?
        .clone();
    scope.permits_rule(&rule)?;
    Ok(rule)
}

fn scoped_precheck(
    state: &DaemonState,
    scope: &ListenerScope,
    request: &AgentRequest,
) -> Result<(), String> {
    match request {
        AgentRequest::RunOpen {
            vault_id,
            cap_ids,
            adhoc_routes,
            mode,
            env_refs,
            capture_id,
            item_id,
            field,
            ..
        } => {
            if !adhoc_routes.is_empty()
                || !env_refs.is_empty()
                || vault_id.is_some()
                || capture_id.is_some()
                || item_id.is_some()
                || field.is_some()
            {
                return Err(
                    "run_open on a scoped listener accepts only static capability ids".to_owned(),
                );
            }
            if cap_ids.is_empty() {
                return Err("run_open on a scoped listener requires cap_ids".to_owned());
            }
            let mut has_http = false;
            let mut all_reverse_ready = true;
            for cap_id in cap_ids {
                let rule = scoped_static_rule(state, scope, cap_id)?;
                match rule.verb {
                    CapVerb::Http => {
                        has_http = true;
                        let reverse_ready = state.config.read().is_ok_and(|cfg| {
                            cfg.capabilities.iter().any(|cap| {
                                cap.id == cap_id.as_str()
                                    && cap.service_prefix.is_some()
                                    && cap.base_url_env.is_some()
                            })
                        });
                        all_reverse_ready &= reverse_ready;
                    }
                    CapVerb::Exec => {}
                    CapVerb::Ssh
                    | CapVerb::Discover
                    | CapVerb::BrowserFill
                    | CapVerb::BrowserPasskey
                    | CapVerb::BrowserCapture
                    | CapVerb::BrowserSession
                    | CapVerb::Generate
                    | CapVerb::Reveal => {
                        return Err(format!("capability `{cap_id}` cannot be opened as a run"));
                    }
                }
            }
            if has_http {
                let wants_reverse = match mode {
                    latch_protocol::HttpRunMode::Auto => all_reverse_ready,
                    latch_protocol::HttpRunMode::BaseUrl => true,
                    latch_protocol::HttpRunMode::ForwardProxy => false,
                };
                if wants_reverse {
                    if !all_reverse_ready {
                        return Err(
                            "base URL mode requires capabilities with service_prefix and base_url_env"
                                .to_owned(),
                        );
                    }
                    if scope.advertised_reverse_addr().is_none() {
                        return Err("scoped listener does not configure a reverse proxy".to_owned());
                    }
                } else if scope.advertised_forward_addr().is_none() {
                    return Err(
                        "forward proxy mode requires a scoped forward proxy listener".to_owned(),
                    );
                }
            }
            Ok(())
        }
        AgentRequest::RequestApproval { cap_id, verb, .. } => {
            let rule = scoped_static_rule(state, scope, cap_id)?;
            if rule.verb != *verb || *verb == CapVerb::BrowserFill {
                return Err(format!(
                    "capability `{cap_id}` does not grant verb `{}`",
                    verb.as_str()
                ));
            }
            Ok(())
        }
        AgentRequest::Status
        | AgentRequest::Catalog
        | AgentRequest::LeaseStatus { .. }
        | AgentRequest::SessionRevoke
        | AgentRequest::RunBegin { .. }
        | AgentRequest::RunClose { .. }
        | AgentRequest::WaitApproval { .. } => Ok(()),
        AgentRequest::BrowserFill { .. }
        | AgentRequest::ListOriginLogins { .. }
        | AgentRequest::Reauth { .. }
        | AgentRequest::ListVaultItems { .. }
        | AgentRequest::InjectPrepare { .. }
        | AgentRequest::CredentialHelper { .. }
        | AgentRequest::CaptureList
        | AgentRequest::CaptureDrop { .. }
        | AgentRequest::CaptureSave { .. }
        | AgentRequest::CaptureSaveWithMeta { .. }
        | AgentRequest::GenerateLogin { .. }
        | AgentRequest::GenerateSecret { .. }
        | AgentRequest::GenerateAlias { .. }
        | AgentRequest::ListGenerateProviders => {
            Err("operation is not available on scoped listeners".to_owned())
        }
    }
}

fn forbidden_line(id: String, message: String) -> String {
    encode_agent_response(&action_response(
        id,
        Err((DecisionCode::Forbidden, message)),
    ))
}

async fn handle_agent_line(
    line: &str,
    peer: &PeerIdentity,
    state: &Arc<DaemonState>,
    control: &mut crate::state::access::Control<'_>,
    scope: Option<&Arc<ListenerScope>>,
) -> String {
    let mut env: AgentEnvelope = match decode_ndjson_line(line) {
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

    match scope {
        None if env.session_id.starts_with(LISTENER_SCOPE_PREFIX) => {
            return forbidden_line(
                env.id,
                format!(
                    "session ids beginning with `{LISTENER_SCOPE_PREFIX}` are reserved for scoped listeners"
                ),
            );
        }
        None => {}
        Some(scope) => {
            if !scoped_request_allowed(&env.request) {
                return forbidden_line(
                    env.id,
                    format!(
                        "operation is not available on scoped listener `{}`",
                        scope.name
                    ),
                );
            }
            match scope.session(&env.session_id) {
                Ok(qualified) => env.session_id = qualified,
                Err(message) => return forbidden_line(env.id, message),
            }
            if let Err(message) = scoped_precheck(state, scope, &env.request) {
                return forbidden_line(env.id, message);
            }
        }
    }
    let tainted = state.is_caller_tainted(peer)
        || (scope.is_some() && state.is_session_tainted(&env.session_id));
    if env.v != 1
        || (tainted
            && !matches!(&env.request, AgentRequest::Status)
            && !matches!(&env.request, AgentRequest::RunClose { run_id } if control.owns(run_id, &env.session_id)))
    {
        return encode_agent_response(&action_response(
            env.id,
            Err((DecisionCode::Forbidden, "caller forbidden".into())),
        ));
    }
    let caller = |lease_token, wait_timeout_secs| GenerationCaller {
        uid: peer.uid,
        session: &env.session_id,
        lease_token,
        wait_timeout_secs,
    };
    let mut resp = match env.request {
        AgentRequest::SessionRevoke => {
            let revoked = state.revoke_thread(&env.session_id);
            state.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: env.session_id.clone(),
                caller_uid: peer.uid,
                session_id: env.session_id,
                cap_id: "agent.revoke_thread".into(),
                dest_host: None,
                method: Some("revoke_thread".into()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::LeaseRevoked,
                lease_id: None,
                approving_key_id: None,
            });
            action_response(env.id, Ok(AgentResponsePayload::SessionRevoked { revoked }))
        }
        AgentRequest::RunBegin { run_id } => action_response(
            env.id,
            control.begin(peer, &env.session_id, run_id, scope.is_some()),
        ),
        AgentRequest::RunClose { run_id } => {
            action_response(env.id, control.close(&env.session_id, run_id))
        }
        AgentRequest::RunOpen {
            vault_id,
            cap_ids,
            adhoc_routes,
            mode,
            env_refs,
            lease_token,
            wait_timeout_secs,
            capture_id,
            item_id,
            field,
            env_var,
            stdin,
            command,
        } => {
            let request = crate::state::access::Open {
                vault_id,
                cap_ids,
                adhoc_routes,
                mode,
                env_refs,
                capture_id,
                item_id,
                field,
                env_var,
                stdin,
                command,
            };
            action_response(
                env.id,
                control
                    .open(caller(lease_token, wait_timeout_secs), request)
                    .await,
            )
        }
        AgentRequest::InjectPrepare {
            refs,
            output_path: target,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .inject(caller(lease_token, wait_timeout_secs), refs, target)
                .await,
        ),
        AgentRequest::CredentialHelper {
            protocol,
            host,
            path,
            username,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .credential(
                    caller(lease_token, wait_timeout_secs),
                    protocol,
                    host,
                    path,
                    username,
                )
                .await,
        ),
        AgentRequest::BrowserFill {
            vault_id,
            origin,
            item,
            match_query,
            purpose,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .push_fill(
                    peer.uid,
                    &env.session_id,
                    crate::browser::Fill {
                        vault_id,
                        origin,
                        item,
                        query: match_query,
                        purpose,
                        wait: wait_timeout_secs,
                    },
                )
                .await,
        ),
        AgentRequest::ListGenerateProviders => {
            action_response(env.id, state.handle_list_generate_providers())
        }
        AgentRequest::GenerateSecret {
            label,
            origin,
            spec,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state.handle_generate_secret(
                caller(lease_token, wait_timeout_secs),
                label.as_deref(),
                origin.as_deref(),
                spec.as_ref(),
            ),
        ),
        AgentRequest::GenerateAlias {
            provider,
            origin,
            name,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .handle_generate_alias(
                    caller(lease_token, wait_timeout_secs),
                    provider.as_deref(),
                    origin.as_deref(),
                    name.as_deref(),
                )
                .await,
        ),
        AgentRequest::GenerateLogin {
            origin,
            name,
            username,
            email,
            login_with,
            password,
            capture,
            resume,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .handle_generate_login(
                    caller(lease_token, wait_timeout_secs),
                    &origin,
                    &name,
                    LoginOptions {
                        username,
                        email,
                        login_with,
                        password,
                        capture,
                    },
                    resume.as_deref(),
                )
                .await,
        ),
        AgentRequest::Catalog => AgentResponse {
            v: 1,
            id: env.id,
            code: DecisionCode::Ok,
            request_id: None,
            message: None,
            payload: Some(AgentResponsePayload::Catalog {
                entries: state
                    .catalog()
                    .into_iter()
                    .filter(|entry| scope.is_none_or(|scope| scope.allows_cap(&entry.id)))
                    .collect(),
            }),
        },
        AgentRequest::Status => {
            let locked = state.is_locked();
            let active_leases = visible_leases(state, scope).len();
            let (reverse_proxy_addr, forward_proxy_addr, ssh_agent_socket, ca_cert_pem) =
                match scope {
                    Some(scope) => {
                        let forward_proxy_addr =
                            scope.advertised_forward_addr().map(|a| a.to_string());
                        let ca_cert_pem = forward_proxy_addr
                            .as_ref()
                            .map(|_| state.session_ca.ca_cert_pem().to_owned());
                        (
                            scope.advertised_reverse_addr().map(|a| a.to_string()),
                            forward_proxy_addr,
                            scope
                                .ssh_agent_socket
                                .as_ref()
                                .map(|p| p.display().to_string()),
                            ca_cert_pem,
                        )
                    }
                    None => (
                        state
                            .bound_reverse_addr
                            .read()
                            .ok()
                            .and_then(|g| g.map(|a| a.to_string())),
                        state
                            .bound_forward_addr
                            .read()
                            .ok()
                            .and_then(|g| g.map(|a| a.to_string())),
                        state.config.read().ok().and_then(|c| {
                            c.daemon
                                .ssh_agent_socket
                                .as_ref()
                                .map(|p| p.display().to_string())
                        }),
                        Some(state.session_ca.ca_cert_pem().to_owned()),
                    ),
                };
            AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Ok,
                request_id: None,
                message: None,
                payload: Some(AgentResponsePayload::Status {
                    locked,
                    last_sync_unix: state.last_sync_unix(),
                    active_leases,
                    reverse_proxy_addr,
                    forward_proxy_addr,
                    ssh_agent_socket,
                    ca_cert_pem,
                }),
            }
        }
        AgentRequest::ListOriginLogins {
            origin,
            fields,
            refresh,
        } => {
            let parsed = state
                .config
                .read()
                .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned"))
                .and_then(|cfg| {
                    origin_matcher(&cfg).parse_origin(&origin).map_err(|_| {
                        (
                            DecisionCode::OriginMismatch,
                            "expected a strict page origin",
                        )
                    })
                });
            let canonical = parsed.map(|origin| origin.canonical());
            let (code, message, payload) = match &canonical {
                Ok(origin) => match state
                    .list_origin_logins(&env.id, origin, &fields, refresh, None)
                    .await
                {
                    Ok(items) => (
                        DecisionCode::Ok,
                        None,
                        Some(AgentResponsePayload::OriginLogins {
                            origin: origin.clone(),
                            items,
                        }),
                    ),
                    Err(err) => (DecisionCode::BrokerDown, Some(err.message), None),
                },
                Err((code, msg)) => (*code, Some((*msg).to_owned()), None),
            };
            state.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: env.session_id.clone(),
                caller_uid: peer.uid,
                session_id: env.session_id,
                cap_id: "agent.list_origin_logins".to_owned(),
                dest_host: canonical.ok(),
                method: Some("list_origin_logins".to_owned()),
                path_template: None,
                header_slot: None,
                decision: code,
                lease_id: None,
                approving_key_id: None,
            });
            AgentResponse {
                v: 1,
                id: env.id,
                code,
                request_id: None,
                message,
                payload,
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
            let browser_fill = verb == CapVerb::BrowserFill
                || cap_id.as_str().starts_with(DYNAMIC_BROWSER_PREFIX)
                || state.cap_table.lock().is_ok_and(|table| {
                    table
                        .get_rule(&cap_id)
                        .is_some_and(|rule| rule.verb == CapVerb::BrowserFill)
                });
            if browser_fill {
                AgentResponse {
                    v: 1,
                    id: env.id,
                    code: DecisionCode::Denied,
                    request_id: None,
                    message: Some(
                        "browser fills are authorized through the browser plane".to_owned(),
                    ),
                    payload: None,
                }
            } else if state.is_locked() {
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
                            lease: present_lease(scope, lease),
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
        } => match state
            .wait_for_approval(
                ApprovalPlane::Agent,
                peer.uid,
                scope.map(|scope| scope.name.as_str()),
                &request_id,
                timeout_secs,
            )
            .await
        {
            PendingResolution::Approved { lease, lease_token } => AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Ok,
                request_id: Some(request_id),
                message: None,
                payload: Some(AgentResponsePayload::LeaseGranted {
                    lease: present_lease(scope, lease),
                    lease_token,
                }),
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
            PendingResolution::Expired | PendingResolution::Pending => AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Expired,
                request_id: Some(request_id),
                message: Some("approval request timed out or expired".to_owned()),
                payload: None,
            },
        },
        AgentRequest::LeaseStatus { lease_id } => {
            let mut leases = visible_leases(state, scope);
            if let Some(lid) = lease_id {
                leases.retain(|l| l.lease_id == lid);
            }
            let leases = leases
                .into_iter()
                .map(|lease| present_lease(scope, lease))
                .collect();
            AgentResponse {
                v: 1,
                id: env.id,
                code: DecisionCode::Ok,
                request_id: None,
                message: None,
                payload: Some(AgentResponsePayload::Leases { leases }),
            }
        }
        AgentRequest::ListVaultItems { query, refresh } => action_response(
            env.id,
            state
                .handle_list_vault_items(peer.uid, &env.session_id, query.as_deref(), refresh)
                .await,
        ),
        AgentRequest::CaptureList => {
            action_response(env.id, state.capture_list(peer.uid, &env.session_id))
        }
        AgentRequest::CaptureDrop { capture_id } => action_response(
            env.id,
            state.capture_drop(peer.uid, &env.session_id, capture_id),
        ),
        AgentRequest::CaptureSave {
            capture_id,
            name,
            field_name,
            drop_after,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .save_capture(
                    caller(lease_token, wait_timeout_secs),
                    &capture_id,
                    &name,
                    field_name.as_deref().unwrap_or("value"),
                    &[],
                    drop_after,
                )
                .await,
        ),
        AgentRequest::CaptureSaveWithMeta {
            capture_id,
            name,
            field_name,
            meta,
            drop_after,
            lease_token,
            wait_timeout_secs,
        } => action_response(
            env.id,
            state
                .save_capture(
                    caller(lease_token, wait_timeout_secs),
                    &capture_id,
                    &name,
                    field_name.as_deref().unwrap_or("value"),
                    &meta,
                    drop_after,
                )
                .await,
        ),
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
                        message: Some("reauth cookies brokered from browser".to_owned()),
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

    if matches!(
        resp.code,
        DecisionCode::NeedsApproval | DecisionCode::Expired
    ) && let (Some(id), Some(message)) = (&resp.request_id, &mut resp.message)
    {
        *message = state.approval_message(id, message);
    }
    encode_agent_response(&resp)
}

fn visible_leases(
    state: &DaemonState,
    scope: Option<&Arc<ListenerScope>>,
) -> Vec<latch_protocol::LeaseSummary> {
    let mut leases = state.active_leases();
    match scope {
        Some(scope) => leases.retain(|lease| scope.visible_lease(lease)),
        None => leases.retain(|lease| thread_in_listener_scope(&lease.thread_id, None)),
    }
    leases
}

fn present_lease(
    scope: Option<&Arc<ListenerScope>>,
    lease: latch_protocol::LeaseSummary,
) -> latch_protocol::LeaseSummary {
    match scope {
        Some(scope) => scope.present_lease(lease),
        None => lease,
    }
}

fn action_response(
    id: String,
    result: Result<AgentResponsePayload, (DecisionCode, String)>,
) -> AgentResponse {
    let (code, request_id, message, payload) = match result {
        Ok(AgentResponsePayload::ApprovalPending {
            request_id,
            expires_at,
        }) => (
            DecisionCode::NeedsApproval,
            Some(request_id.clone()),
            Some("signed hardware approval required".to_owned()),
            Some(AgentResponsePayload::ApprovalPending {
                request_id,
                expires_at,
            }),
        ),
        Ok(payload) => (DecisionCode::Ok, None, None, Some(payload)),
        Err((code, message)) => (code, None, Some(message), None),
    };
    AgentResponse {
        v: 1,
        id,
        code,
        request_id,
        message,
        payload,
    }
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

pub(crate) fn encode_browser_reply<T: serde::Serialize>(req_id: &str, response: &T) -> String {
    encode_ndjson_line(response).unwrap_or_else(|e| {
        let fallback = FillFailureResponse {
            v: 1,
            id: req_id.to_owned(),
            ok: false,
            code: FillFailureCode::BrokerError,
            request_id: None,
            message: format!("response encoding failed: {e}"),
            candidates: Vec::new(),
        };
        encode_ndjson_line(&fallback).unwrap_or_else(|_| {
            "{\"v\":1,\"id\":\"err\",\"ok\":false,\"code\":\"broker_error\",\"message\":\"response encoding failed\",\"candidates\":[]}\n".to_owned()
        })
    })
}

fn browser_request_identity(req: &BrowserRequest) -> (&str, Option<&str>) {
    match req {
        BrowserRequest::ListForOrigin(r) => (&r.id, Some(&r.session_id)),
        BrowserRequest::ResolveFill(r) => (&r.id, Some(&r.session_id)),
        BrowserRequest::SignPasskey(r) => (&r.id, Some(&r.session_id)),
        BrowserRequest::CaptureCheck(r) => (&r.id, Some(&r.session_id)),
        BrowserRequest::CaptureSecret(r) => (&r.id, Some(&r.session_id)),
        BrowserRequest::ReadDomainCookies(latch_protocol::CookieReadRequest { id, .. })
        | BrowserRequest::HostHello(latch_protocol::BrowserHostHelloRequest { id, .. })
        | BrowserRequest::LoginReport(latch_protocol::BrowserLoginReportRequest { id, .. }) => {
            (id, None)
        }
    }
}

pub(crate) async fn handle_browser_line(
    req: BrowserRequest,
    peer: &PeerIdentity,
    state: &Arc<DaemonState>,
) -> String {
    if let (id, Some(session)) = browser_request_identity(&req)
        && session.starts_with(LISTENER_SCOPE_PREFIX)
    {
        let id = id.to_owned();
        return encode_browser_reply(
            &id,
            &FillFailureResponse {
                v: 1,
                id: id.clone(),
                ok: false,
                code: FillFailureCode::Forbidden,
                request_id: None,
                message: format!(
                    "session ids beginning with `{LISTENER_SCOPE_PREFIX}` are reserved for scoped listeners"
                ),
                candidates: Vec::new(),
            },
        );
    }
    match req {
        BrowserRequest::ListForOrigin(r) => match state.browser_list_for_origin(&r).await {
            Ok(resp) => encode_browser_reply(&r.id, &resp),
            Err(err) => encode_browser_reply(&r.id, &err),
        },
        BrowserRequest::ResolveFill(r) => {
            let resp = state.browser_resolve_fill(peer.uid, &r).await;
            encode_browser_reply(&r.id, &resp)
        }
        BrowserRequest::SignPasskey(r) => {
            let resp = state.browser_sign_passkey(peer.uid, &r).await;
            encode_browser_reply(&r.id, &resp)
        }
        BrowserRequest::CaptureCheck(r) => {
            encode_browser_reply(&r.id, &state.browser_capture_check(peer.uid, &r))
        }
        BrowserRequest::CaptureSecret(mut r) => {
            let response = state.browser_capture_secret(peer.uid, &mut r);
            encode_browser_reply(&r.id, &response)
        }
        BrowserRequest::ReadDomainCookies(latch_protocol::CookieReadRequest { id, .. })
        | BrowserRequest::HostHello(latch_protocol::BrowserHostHelloRequest { id, .. })
        | BrowserRequest::LoginReport(latch_protocol::BrowserLoginReportRequest { id, .. }) => {
            let req_id = id.clone();
            let err = FillFailureResponse {
                v: 1,
                id,
                ok: false,
                code: FillFailureCode::Forbidden,
                request_id: None,
                message: "operation unavailable on this connection".to_owned(),
                candidates: Vec::new(),
            };
            encode_browser_reply(&req_id, &err)
        }
    }
}

async fn migrate(state: &DaemonState, uid: u32, id: String, folder_name: String) -> AdminResponse {
    match state.migrate_collections_to_folder(uid, &folder_name).await {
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
                id,
                "collection items copied into personal folder",
                details,
                AdminResponsePayload::MigratedToFolder {
                    folder_id,
                    folder_name: folder_name.trim().to_owned(),
                    items,
                },
            )
        }
        Err((code, msg)) => err_admin(id, code, msg),
    }
}

async fn handle_admin_line(line: &str, peer: &PeerIdentity, state: &Arc<DaemonState>) -> String {
    let env: AdminEnvelope = match decode_ndjson_line(line) {
        Ok(e) => e,
        Err(_) => {
            let resp = AdminResponse {
                v: 1,
                id: "err".to_owned(),
                ok: false,
                code: DecisionCode::Denied,
                message: Some("malformed admin request".to_owned()),
                details: BTreeMap::new(),
                payload: None,
            };
            return encode_ndjson_line(&resp).unwrap_or_else(|_| "{}\n".to_owned());
        }
    };

    if env.v != 1 || state.is_caller_tainted(peer) {
        return encode_admin_response(&err_admin(
            env.id,
            DecisionCode::Forbidden,
            "caller forbidden".into(),
        ));
    }
    let resp = match env.request {
        AdminRequest::ProviderAction {
            provider,
            action,
            params,
        } => {
            match (
                provider.as_str(),
                action.as_str(),
                params
                    .get("folder_name")
                    .and_then(serde_json::Value::as_str),
            ) {
                ("bitwarden", "migrate_to_folder", Some(name)) => {
                    migrate(state, peer.uid, env.id, name.to_owned()).await
                }
                _ => err_admin(
                    env.id,
                    DecisionCode::Denied,
                    "unknown provider action or missing folder_name".into(),
                ),
            }
        }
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
            let revoked = state.revoke_lease(&lease_id);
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
        AdminRequest::SessionRevoke {
            session_id: thread_id,
        } => {
            let revoked = state.revoke_thread(&thread_id);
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
                details.insert(
                    "default_vault_exec_tier".to_owned(),
                    serde_json::json!(cfg.daemon.default_vault_exec_tier),
                );
                details.insert(
                    "generate_login_approval_tier".to_owned(),
                    serde_json::json!(cfg.daemon.generate_login_approval_tier),
                );
                details.insert(
                    "generate_alias_approval_tier".to_owned(),
                    serde_json::json!(cfg.daemon.generate_alias_approval_tier),
                );
            }
            ok_admin(env.id, "doctor check complete", details)
        }
        AdminRequest::GetPendingApproval { request_id } => {
            match state.pending_approval(&request_id) {
                Ok((bytes, expires_at)) => ok_admin_payload(
                    env.id,
                    "pending approval",
                    BTreeMap::new(),
                    AdminResponsePayload::PendingApprovalPayload {
                        request_id,
                        payload_b64url: latch_protocol::b64::encode(&bytes),
                        expires_at,
                    },
                ),
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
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
        AdminRequest::AliasProviderOnboard(mut req) => {
            if req.provider_kind != "duckduckgo" {
                err_admin(
                    env.id,
                    DecisionCode::Denied,
                    "unsupported alias provider".into(),
                )
            } else {
                let otp = req
                    .otp
                    .take()
                    .or_else(|| req.inputs.remove("otp"))
                    .map(Zeroizing::new);
                let username = req
                    .username
                    .as_ref()
                    .or_else(|| req.inputs.get("username"))
                    .map_or("", String::as_str);
                match state
                    .onboard_duckduckgo(
                        peer.uid,
                        username,
                        otp,
                        req.item_name.as_deref(),
                        req.field_name.as_deref(),
                    )
                    .await
                {
                    Ok(details) => ok_admin(env.id, "DuckDuckGo Email Protection", details),
                    Err((code, msg)) => err_admin(env.id, code, msg),
                }
            }
        }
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
        } => {
            let _write = state.vault_writes.lock().await;
            match state.secret_set(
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
            }
        }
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
            let _write_guard = state.vault_writes.lock().await;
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
        AdminRequest::VaultDelete {
            vault_id,
            item_id,
            permanent,
            dry_run,
            retire_denied,
            approval_token,
            wait_timeout_secs,
        } => {
            let request = crate::state::vault_delete::DeleteRequest {
                vault_id,
                item_id,
                permanent,
                retire_denied,
            };
            let action = request.action();
            match state
                .vault_delete(
                    peer.uid,
                    request,
                    dry_run,
                    approval_token,
                    wait_timeout_secs,
                )
                .await
            {
                Ok(AdminResponsePayload::AdminApprovalPending {
                    request_id,
                    expires_at,
                }) => pending_admin(state, env.id, action, request_id, expires_at),
                Ok(payload) => ok_admin_payload(
                    env.id,
                    if dry_run {
                        "vault deletion plan"
                    } else {
                        "vault deletion complete"
                    },
                    BTreeMap::new(),
                    payload,
                ),
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
        }
        AdminRequest::MigrateCollectionsToFolder { folder_name } => {
            migrate(state, peer.uid, env.id, folder_name).await
        }
        AdminRequest::HandoverManifest => match state.handover_manifest().await {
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
                    pending_admin(state, env.id, action, request_id, expires_at)
                }
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
        }
        AdminRequest::WaitAdminApproval {
            request_id,
            timeout_secs,
        } => match state
            .wait_for_admin_approval(peer.uid, &request_id, timeout_secs)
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
            expected_action, ..
        } if expected_action.requires_daemon_target() => err_admin(
            env.id,
            DecisionCode::Denied,
            match expected_action {
                latch_protocol::DestructiveAction::PropagateSlice => {
                    "use AdminRequest::PropagateSlice for this action".into()
                }
                latch_protocol::DestructiveAction::TrashVaultItem
                | latch_protocol::DestructiveAction::PurgeVaultItem
                | latch_protocol::DestructiveAction::DestroyProfile
                | latch_protocol::DestructiveAction::PurgeBackups
                | latch_protocol::DestructiveAction::PruneBackups
                | latch_protocol::DestructiveAction::HandoverExport => {
                    "use AdminRequest::VaultDelete for this action".into()
                }
            },
        ),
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
        AdminRequest::SliceRequirements => match state.slice_requirements() {
            Ok(payload) => {
                ok_admin_payload(env.id, "fleet slice requirements", BTreeMap::new(), payload)
            }
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::BeginSliceReceive { ttl_secs } => match state.begin_slice_receive(ttl_secs) {
            Ok(payload) => ok_admin_payload(
                env.id,
                "fleet receive session prepared",
                BTreeMap::new(),
                payload,
            ),
            Err((code, msg)) => err_admin(env.id, code, msg),
        },
        AdminRequest::PropagateSlice {
            target_host,
            target_name,
            remote_profile,
            receive_id,
            recipient_pubkey_b64,
            cap_ids,
            prune,
            allow_shared_items,
            output_path,
            dry_run,
            wait_secs,
            request_id,
            approval_token,
        } => {
            let req = crate::state::fleet::PropagateRequest {
                target_host,
                target_name,
                remote_profile,
                receive_id,
                recipient_pubkey_b64,
                cap_ids,
                prune,
                allow_shared_items,
                output_path,
                dry_run,
                wait_secs,
                request_id,
                approval_token,
            };
            match state.propagate_slice(peer.uid, req).await {
                Ok(AdminResponsePayload::PropagateSliceApprovalPending {
                    request_id,
                    receive_id,
                    target,
                    plan_digest,
                    expires_at,
                }) => {
                    let mut details = BTreeMap::new();
                    details.insert("request_id".to_owned(), serde_json::json!(request_id));
                    details.insert("receive_id".to_owned(), serde_json::json!(receive_id));
                    details.insert("expires_at".to_owned(), serde_json::json!(expires_at));
                    details.insert("plan_digest".to_owned(), serde_json::json!(plan_digest));
                    AdminResponse {
                        v: 1,
                        id: env.id,
                        ok: true,
                        code: DecisionCode::NeedsApproval,
                        message: Some(state.approval_message(
                            &request_id,
                            &format!(
                                "hardware approval required for `{}`",
                                latch_protocol::DestructiveAction::PropagateSlice.cap_id_str()
                            ),
                        )),
                        details,
                        payload: Some(AdminResponsePayload::PropagateSliceApprovalPending {
                            request_id,
                            receive_id,
                            target,
                            plan_digest,
                            expires_at,
                        }),
                    }
                }
                Ok(payload) => ok_admin_payload(
                    env.id,
                    if dry_run {
                        "fleet propagation plan"
                    } else {
                        "fleet slice sealed"
                    },
                    BTreeMap::new(),
                    payload,
                ),
                Err((code, msg)) => err_admin(env.id, code, msg),
            }
        }
        AdminRequest::ImportSlice {
            receive_id,
            input_path,
            prune,
            allow_ephemeral_unseal,
        } => match state
            .import_slice(
                peer.uid,
                &receive_id,
                Path::new(&input_path),
                prune,
                allow_ephemeral_unseal,
            )
            .await
        {
            Ok(payload) => {
                ok_admin_payload(env.id, "fleet slice imported", BTreeMap::new(), payload)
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

fn pending_admin(
    state: &DaemonState,
    id: String,
    action: latch_protocol::DestructiveAction,
    request_id: String,
    expires_at: i64,
) -> AdminResponse {
    let mut details = BTreeMap::new();
    details.insert("request_id".to_owned(), serde_json::json!(request_id));
    details.insert("expires_at".to_owned(), serde_json::json!(expires_at));
    AdminResponse {
        v: 1,
        id,
        ok: true,
        code: DecisionCode::NeedsApproval,
        message: Some(state.approval_message(
            &request_id,
            &format!("hardware approval required for `{}`", action.cap_id_str()),
        )),
        details,
        payload: Some(AdminResponsePayload::AdminApprovalPending {
            request_id,
            expires_at,
        }),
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
    fn oversized_browser_reply_returns_structured_failure() -> Result<(), Box<dyn std::error::Error>>
    {
        let wire = encode_browser_reply("req-oversized", &"x".repeat(MAX_NDJSON_LINE_BYTES));
        let failure: FillFailureResponse = decode_ndjson_line(&wire)?;
        assert_eq!(failure.id, "req-oversized");
        assert!(!failure.ok);
        assert_eq!(failure.code, FillFailureCode::BrokerError);
        assert!(failure.message.starts_with("response encoding failed:"));
        assert!(failure.candidates.is_empty());
        Ok(())
    }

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
