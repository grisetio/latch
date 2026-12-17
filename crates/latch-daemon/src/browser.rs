//! Connection-local browser calls. No host may reply to another host's ceremony.
use crate::sockets::{encode_browser_reply, handle_browser_line, read_bounded_line};
use crate::{DaemonError, DaemonState};
use latch_platform::PeerIdentity;
use latch_protocol::{
    AgentResponsePayload, BrowserAckSuccess, BrowserFillState as State, BrowserHostHelloSuccess,
    BrowserLoginReportRequest, BrowserRequest, BrowserServerMessage as Message,
    BrowserTabCandidate, CookieReadRequest, CookieReadResponse, DecisionCode, FillFailureCode,
    FillFailureResponse, MAX_NDJSON_LINE_BYTES, ResolveFillRequest, ResolveFillResponse, b64,
    decode_ndjson_line, encode_ndjson_line,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

type Frame = Zeroizing<String>;
type Reports = mpsc::Sender<BrowserLoginReportRequest>;
struct Host {
    peer: PeerIdentity,
    capabilities: Vec<String>,
    writer: mpsc::WeakSender<Frame>,
    pending_server_calls: Mutex<HashMap<String, oneshot::Sender<Frame>>>,
    reports: Mutex<HashMap<String, Reports>>,
}

#[derive(Default)]
pub(crate) struct Hosts(Mutex<HashMap<String, Arc<Host>>>);

fn identifier() -> Result<String, DaemonError> {
    Ok(b64::encode(&latch_crypto::random_bytes::<24>()?))
}

struct Registration<'a> {
    id: String,
    hosts: &'a Hosts,
    host: Arc<Host>,
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Ok(mut hosts) = self.hosts.0.lock() {
            hosts.remove(&self.id);
        }
        if let Ok(mut calls) = self.host.pending_server_calls.lock() {
            calls.clear();
        }
        if let Ok(mut reports) = self.host.reports.lock() {
            reports.clear();
        }
    }
}

fn failure(id: String, code: FillFailureCode) -> String {
    encode_browser_reply(
        &id,
        &FillFailureResponse {
            v: 1,
            id: id.clone(),
            ok: false,
            code,
            request_id: None,
            message: "browser request rejected".into(),
            candidates: vec![],
        },
    )
}

#[derive(serde::Deserialize)]
struct Header {
    v: u32,
    id: String,
    #[serde(default)]
    op: Option<String>,
}

pub(crate) async fn serve(
    stream: UnixStream,
    peer: PeerIdentity,
    state: Arc<DaemonState>,
) -> Result<(), DaemonError> {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Frame>(32);
    let write = async {
        while let Some(frame) = rx.recv().await {
            writer.write_all(frame.as_bytes()).await?;
        }
        Ok(())
    };
    let read = async move {
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_NDJSON_LINE_BYTES + 2));
        let mut registration: Option<Registration<'_>> = None;
        let mut pulls = tokio::task::JoinSet::new();
        while let Some(line) = read_bounded_line(&mut reader, &mut buf).await? {
            if line.trim().is_empty() {
                continue;
            }
            while pulls.try_join_next().is_some() {}
            let header = decode_ndjson_line::<Header>(&line);
            let reply = if state.is_caller_tainted(&peer) {
                failure(
                    header.map_or_else(|_| "err".into(), |h| h.id),
                    FillFailureCode::Forbidden,
                )
            } else if let Ok(h) = header {
                if h.v != 1 {
                    if tx
                        .send(Zeroizing::new(failure(h.id, FillFailureCode::Forbidden)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                if h.op.is_none() {
                    if let Some(reg) = &registration
                        && let Ok(mut pending) = reg.host.pending_server_calls.lock()
                        && let Some(reply) = pending.remove(&h.id)
                    {
                        let _ = reply.send(line);
                    }
                    continue;
                }
                match decode_ndjson_line::<BrowserRequest>(&line) {
                    Ok(BrowserRequest::HostHello(hello)) if registration.is_none() => {
                        let id = identifier()?;
                        let host = Arc::new(Host {
                            peer: peer.clone(),
                            capabilities: hello.capabilities,
                            writer: tx.downgrade(),
                            pending_server_calls: Mutex::default(),
                            reports: Mutex::default(),
                        });
                        state
                            .browser_hosts
                            .0
                            .lock()
                            .map_err(|_| DaemonError::Config("host lock poisoned".into()))?
                            .insert(id.clone(), Arc::clone(&host));
                        registration = Some(Registration {
                            id: id.clone(),
                            hosts: &state.browser_hosts,
                            host,
                        });
                        encode_browser_reply(
                            &h.id,
                            &BrowserHostHelloSuccess {
                                v: 1,
                                id: h.id.clone(),
                                ok: true,
                                host_id: id,
                            },
                        )
                    }
                    Ok(BrowserRequest::LoginReport(report)) => {
                        let sender = registration.as_ref().and_then(|r| {
                            r.host.reports.lock().ok()?.get(&report.request_id).cloned()
                        });
                        if sender.is_some_and(|s| s.try_send(report).is_ok()) {
                            encode_browser_reply(
                                &h.id,
                                &BrowserAckSuccess {
                                    v: 1,
                                    id: h.id.clone(),
                                    ok: true,
                                },
                            )
                        } else {
                            failure(h.id, FillFailureCode::Forbidden)
                        }
                    }
                    Ok(req) if pulls.len() < 16 => {
                        let st = Arc::clone(&state);
                        let caller = peer.clone();
                        let out = tx.clone();
                        pulls.spawn(async move {
                            let reply = handle_browser_line(req, &caller, &st).await;
                            let _ = out.send(Zeroizing::new(reply)).await;
                        });
                        continue;
                    }
                    Ok(_) => failure(h.id, FillFailureCode::Forbidden),
                    Err(_) => failure(h.id, FillFailureCode::BrokerError),
                }
            } else {
                failure("err".into(), FillFailureCode::BrokerError)
            };
            if tx.send(Zeroizing::new(reply)).await.is_err() {
                break;
            }
        }
        // EOF only closes the client's write half. Finish accepted requests while
        // the writer continues draining the bounded queue.
        drop(registration);
        while pulls.join_next().await.is_some() {}
        drop(tx);
        Ok::<_, DaemonError>(())
    };
    tokio::try_join!(read, write)?;
    Ok(())
}

impl Host {
    fn send(&self, msg: &Message) -> Option<()> {
        self.writer
            .upgrade()?
            .try_send(Zeroizing::new(encode_ndjson_line(msg).ok()?))
            .ok()
    }
    fn call(&self, id: &str, msg: &Message) -> Option<Call<'_>> {
        let (tx, rx) = oneshot::channel();
        self.pending_server_calls
            .lock()
            .ok()?
            .insert(id.to_owned(), tx);
        let call = Call {
            host: self,
            id: id.to_owned(),
            rx,
        };
        self.send(msg)?;
        Some(call)
    }
}
struct Call<'a> {
    host: &'a Host,
    id: String,
    rx: oneshot::Receiver<Frame>,
}
impl Drop for Call<'_> {
    fn drop(&mut self) {
        if let Ok(mut p) = self.host.pending_server_calls.lock() {
            p.remove(&self.id);
        }
    }
}

impl Hosts {
    fn eligible(&self, state: &DaemonState, cap: &str) -> Vec<Arc<Host>> {
        self.0
            .lock()
            .map(|hosts| {
                hosts
                    .values()
                    .filter(|h| {
                        h.capabilities
                            .iter()
                            .any(|c| c == cap || (cap == "push_fill" && c == "browser_fill"))
                            && !state.is_caller_tainted(&h.peer)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn has_session(&self, state: &DaemonState) -> bool {
        !self.eligible(state, "browser_session").is_empty()
    }

    pub(crate) async fn cookies(
        &self,
        state: &DaemonState,
        req: &CookieReadRequest,
    ) -> Option<Result<CookieReadResponse, String>> {
        let hosts = self.eligible(state, "browser_session");
        if hosts.is_empty() {
            return None;
        }
        let [host] = hosts.as_slice() else {
            return Some(Err("ambiguous browser session".into()));
        };
        let mut call = host.call(&req.id, &Message::ReadDomainCookies(req.clone()))?;
        let response = tokio::time::timeout(Duration::from_secs(5), &mut call.rx)
            .await
            .ok()?
            .ok()?;
        Some(decode_ndjson_line(&response).map_err(|_| "invalid session response".to_owned()))
    }
}

struct Ceremony {
    host: Arc<Host>,
    id: String,
    rx: mpsc::Receiver<BrowserLoginReportRequest>,
    finished: bool,
}
impl Drop for Ceremony {
    fn drop(&mut self) {
        if let Ok(mut reports) = self.host.reports.lock() {
            reports.remove(&self.id);
        }
        if !self.finished
            && let Ok(id) = identifier()
        {
            self.host.send(&Message::Cancel {
                v: 1,
                id,
                request_id: self.id.clone(),
                reason: "cancelled".into(),
            });
        }
    }
}

#[derive(serde::Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    candidates: Option<Vec<BrowserTabCandidate>>,
    #[serde(default)]
    state: Option<State>,
    #[serde(default)]
    reason: Option<String>,
}

impl Ceremony {
    async fn report(
        &mut self,
        msg: Message,
        id: &str,
        deadline: Instant,
        preflight: bool,
    ) -> Option<BrowserLoginReportRequest> {
        let mut call = self.host.call(id, &msg)?;
        drop(msg);
        let mut replied = false;
        loop {
            let frame = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return None,
                report = self.rx.recv() => return report,
                result = &mut call.rx, if !replied => result.ok()?,
            };
            replied = true;
            let response = decode_ndjson_line::<Reply>(&frame).ok()?;
            if !response.ok {
                return None;
            }
            if response.candidates.is_some()
                || response
                    .state
                    .is_some_and(|s| !preflight || s.is_terminal())
            {
                return Some(BrowserLoginReportRequest {
                    v: 1,
                    id: id.to_owned(),
                    request_id: self.id.clone(),
                    state: response.state.unwrap_or(State::Pending),
                    reason: response.reason,
                    candidates: response.candidates.unwrap_or_default(),
                });
            }
        }
    }
}

fn public_reason(reason: &str) -> bool {
    matches!(
        reason,
        "delivered_code"
            | "app_push"
            | "passkey"
            | "totp_missing"
            | "locked"
            | "denied"
            | "expired"
            | "no_login"
            | "ambiguous_login"
            | "no_tab"
            | "tab_hidden"
            | "ambiguous_tab"
            | "already_signed_in"
            | "origin_mismatch"
            | "not_sign_in"
            | "sign_in_off"
            | "failed"
    )
}

pub(crate) struct Fill {
    pub vault_id: Option<String>,
    pub origin: String,
    pub item: Option<String>,
    pub query: Option<String>,
    pub purpose: String,
    pub wait: Option<u64>,
}

impl DaemonState {
    pub(crate) async fn push_fill(
        self: &Arc<Self>,
        uid: u32,
        session: &str,
        req: Fill,
    ) -> Result<AgentResponsePayload, (DecisionCode, String)> {
        let random = || {
            identifier().map_err(|_| (DecisionCode::BrokerDown, "randomness unavailable".into()))
        };
        let request_id = random()?;
        let refused = |reason: &str| {
            Ok(AgentResponsePayload::BrowserFillStatus {
                request_id: request_id.clone(),
                state: State::Refused,
                reason: Some(reason.into()),
            })
        };
        if self.is_locked() {
            return refused("locked");
        }
        if !self.config.read().is_ok_and(|cfg| {
            crate::state::origin_matcher(&cfg)
                .parse_origin(&req.origin)
                .is_ok_and(|p| p.canonical() == req.origin)
        }) {
            return refused("origin_mismatch");
        }
        let deadline = Instant::now() + Duration::from_secs(req.wait.unwrap_or(30).clamp(1, 300));
        let preflight_deadline = deadline.min(Instant::now() + Duration::from_secs(3));
        let mut tasks = tokio::task::JoinSet::new();
        for host in self.browser_hosts.eligible(self, "push_fill") {
            let (tx, rx) = mpsc::channel(16);
            if let Ok(mut reports) = host.reports.lock() {
                reports.insert(request_id.clone(), tx);
            }
            let mut ceremony = Ceremony {
                host,
                id: request_id.clone(),
                rx,
                finished: false,
            };
            let id = random()?;
            let msg = Message::Preflight {
                v: 1,
                id: id.clone(),
                request_id: request_id.clone(),
                origin: req.origin.clone(),
            };
            tasks.spawn(async move {
                let report = ceremony.report(msg, &id, preflight_deadline, true).await;
                (ceremony, report)
            });
        }
        let mut selected = None;
        let mut reason = "no_tab";
        while let Some(result) = tasks.join_next().await {
            let Ok((ceremony, Some(report))) = result else {
                continue;
            };
            let mut ready = None;
            if report.state == State::SignedIn {
                reason = "already_signed_in"
            }
            for tab in report.candidates {
                if tab.origin != req.origin {
                    reason = "origin_mismatch";
                    continue;
                }
                match tab.status.as_str() {
                    "ready" if !tab.tab_id.is_empty() => {
                        if ready.replace(tab.tab_id).is_some() || selected.is_some() {
                            return refused("ambiguous_tab");
                        }
                    }
                    "hidden" => reason = "tab_hidden",
                    "signed_in" => reason = "already_signed_in",
                    "no_sign_in" => reason = "not_sign_in",
                    _ => {}
                }
            }
            if let Some(tab) = ready {
                selected = Some((ceremony, tab));
            }
        }
        let Some((mut ceremony, tab_id)) = selected else {
            return refused(reason);
        };
        let Ok(items) = self
            .list_origin_logins(
                &request_id,
                &req.origin,
                &["password".into()],
                false,
                req.vault_id.as_deref(),
            )
            .await
        else {
            return refused("locked");
        };
        let Ok(default_vault) = self
            .config
            .read()
            .map(|cfg| crate::state::default_vault_id(&cfg).to_owned())
        else {
            return refused("locked");
        };
        let default_match = req.vault_id.is_none()
            && items.iter().any(|i| {
                req.item.as_ref() == Some(&i.item_id) && i.vault_id.as_ref() == Some(&default_vault)
            });
        let mut candidates = items.into_iter().filter(|i| {
            if default_match && i.vault_id.as_ref() != Some(&default_vault) {
                return false;
            }
            req.item
                .as_ref()
                .is_none_or(|v| v == &i.item_id || v == &i.name)
                && req
                    .query
                    .as_ref()
                    .is_none_or(|q| i.name.to_lowercase().contains(&q.to_lowercase()))
        });
        let Some(item) = candidates.next() else {
            return refused("no_login");
        };
        if candidates.next().is_some() {
            return refused("ambiguous_login");
        }
        let mut fields = vec!["username".into(), "password".into()];
        if item.fields.iter().any(|f| f == "totp") {
            fields.push("totp".into());
        }
        let fill = ResolveFillRequest {
            vault_id: item.vault_id.clone().or(req.vault_id),
            v: 1,
            id: request_id.clone(),
            origin: req.origin.clone(),
            frame_origin: req.origin.clone(),
            form_action_origin: req.origin.clone(),
            item_id: item.item_id.clone(),
            fields,
            purpose: req.purpose,
            session_id: session.to_owned(),
            tab_id: tab_id.clone(),
            nonce: random()?,
            wait_timeout_secs: Some(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1),
            ),
        };
        let mut revoked = self.watch_fill(fill.vault_id.as_deref(), &item.item_id)?;
        let resolution = tokio::select! {
            biased;
            _ = revoked.changed() => return refused("denied"),
            result = timeout_at(deadline, self.browser_resolve_fill(uid, &fill)) => result,
        };
        let mut resolved = match resolution {
            Ok(ResolveFillResponse::Ok(r)) => r,
            Ok(ResolveFillResponse::Err(e)) if e.code == FillFailureCode::NeedsApproval => {
                if let Some(id) = e.request_id {
                    self.expire_pending_approval(&id, "browser ceremony expired");
                }
                return refused("expired");
            }
            Ok(ResolveFillResponse::Err(_)) => return refused("denied"),
            Err(_) => return refused("expired"),
        };
        if self.is_caller_tainted(&ceremony.host.peer)
            || self.is_locked()
            || resolved.values.password.is_none()
        {
            return refused("denied");
        }
        let id = random()?;
        let go = Message::Go {
            v: 1,
            id: id.clone(),
            request_id: request_id.clone(),
            origin: req.origin,
            tab_id,
            item_id: item.item_id,
            values: resolved.values.clone(),
            scrub_values: std::mem::take(&mut resolved.scrub_values),
        };
        let first = tokio::select! {
            biased;
            _ = revoked.changed() => return refused("denied"),
            result = ceremony.report(go, &id, deadline, false) => result,
        };
        let Some(mut report) = first else {
            return refused("expired");
        };
        while !report.state.is_terminal() {
            if req.wait.is_none() && report.state != State::Pending {
                break;
            }
            tokio::select! {
                biased;
                _ = revoked.changed() => return refused("denied"),
                _ = tokio::time::sleep_until(deadline) => break,
                next = ceremony.rx.recv() => match next {
                    Some(next) => report = next,
                    None => break,
                },
            }
        }
        ceremony.finished = report.state.is_terminal();
        Ok(AgentResponsePayload::BrowserFillStatus {
            request_id,
            state: report.state,
            reason: report.reason.filter(|s| public_reason(s)),
        })
    }
}
