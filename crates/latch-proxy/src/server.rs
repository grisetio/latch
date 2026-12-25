mod placeholder;
mod routing;

use self::routing::{Dispatch, Route};
use crate::ca::SessionCa;
use crate::error::ProxyError;
use crate::redactor::{SecretRegistry, StreamingRedactor, scan_outbound_for_leaks};
use crate::run::{EphemeralPlaceholder, RunBoundRoute, RunProxyGrant, RunProxyRegistry};
use crate::signers::aws::{AwsSignerConfig, sign_aws_request};
use crate::signers::github_app::GitHubAppMinter;
use crate::signers::oauth_capture::{CapturedOAuthTokens, inspect_and_capture};
use crate::signers::oauth2::{OAuth2AuthorizationCodeExchanger, OAuth2ClientCredentialsExchanger};
use crate::signers::oci::{OciSignerConfig, sign_oci_request};
use crate::signers::tailscale::TailscaleOAuthExchanger;
use crate::ssrf::{SsrfPolicy, resolve_and_connect};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::stream;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
    COOKIE, HOST, HeaderName, HeaderValue, ORIGIN, PROXY_AUTHORIZATION, SET_COOKIE, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use latch_crypto::secret::SecretString;
use latch_policy::{
    HttpPolicyRule, HttpRequestTarget, InjectionSlot, match_http_request, scoped_thread_id,
    thread_in_listener_scope,
};
use latch_protocol::{CapId, CapVerb, DecisionCode};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock, Weak};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use zeroize::Zeroizing;

pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CONFIGURABLE_REQUEST_BODY_BYTES: usize = 512 * 1024 * 1024;
const MAX_OAUTH_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub session_id: String,
    pub lease_token: Option<String>,
    pub caller_uid: Option<u32>,
    pub dest_host: String,
    pub canonical_url: String,
    pub method: String,
    pub path: String,
    pub header_slot: Option<String>,
    pub listener_scope: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AuthDecision {
    pub allowed: bool,
    pub decision: DecisionCode,
    pub lease_id: Option<String>,
    pub caller_uid: Option<u32>,
    pub session_id: Option<String>,
    pub message: Option<String>,
}

pub trait ProxyAuthorizer: Send + Sync {
    fn authorize(&self, ctx: &AuthContext) -> AuthDecision;
    fn record_event(&self, ctx: &AuthContext, decision: DecisionCode, lease_id: Option<String>);
}

#[derive(Default)]
pub struct AllowAllAuthorizer;

impl ProxyAuthorizer for AllowAllAuthorizer {
    fn authorize(&self, _ctx: &AuthContext) -> AuthDecision {
        AuthDecision {
            allowed: true,
            decision: DecisionCode::Ok,
            lease_id: None,
            caller_uid: None,
            session_id: None,
            message: None,
        }
    }

    fn record_event(&self, _ctx: &AuthContext, _decision: DecisionCode, _lease_id: Option<String>) {
    }
}

#[derive(Clone, Debug)]
pub enum OAuthCaptureAction {
    Captured(CapturedOAuthTokens),
}

pub type OAuthCaptureCallback = Arc<dyn Fn(&CapId, &CapturedOAuthTokens) + Send + Sync>;

#[derive(Clone)]
pub enum CredentialInjection {
    PlaceholderSwap {
        secret_id: String,
        placeholder: String,
        slot: InjectionSlot,
        secret: SecretString,
    },
    InjectHeader {
        secret_id: String,
        header_name: String,
        prefix: String,
        secret: SecretString,
    },
    SignOci(OciSignerConfig),
    SignAws(AwsSignerConfig),
    GitHubApp(Arc<GitHubAppMinter>),
    TailscaleOAuth(Arc<TailscaleOAuthExchanger>),
    OAuth2ClientCredentials(Arc<OAuth2ClientCredentialsExchanger>),
    OAuth2AuthorizationCode(Arc<OAuth2AuthorizationCodeExchanger>),
    Mtls {
        tls_config: Arc<ClientConfig>,
        cert_subject_hint: String,
    },
    None,
}

impl std::fmt::Debug for CredentialInjection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PlaceholderSwap {
                secret_id,
                placeholder,
                slot,
                ..
            } => f
                .debug_struct("PlaceholderSwap")
                .field("secret_id", secret_id)
                .field("placeholder", placeholder)
                .field("slot", slot)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::InjectHeader {
                secret_id,
                header_name,
                prefix,
                ..
            } => f
                .debug_struct("InjectHeader")
                .field("secret_id", secret_id)
                .field("header_name", header_name)
                .field("prefix", prefix)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::SignOci(cfg) => f.debug_tuple("SignOci").field(cfg).finish(),
            Self::SignAws(cfg) => f.debug_tuple("SignAws").field(cfg).finish(),
            Self::GitHubApp(m) => f.debug_tuple("GitHubApp").field(m).finish(),
            Self::TailscaleOAuth(t) => f.debug_tuple("TailscaleOAuth").field(t).finish(),
            Self::OAuth2ClientCredentials(_) => f.write_str("OAuth2ClientCredentials(..)"),
            Self::OAuth2AuthorizationCode(_) => f.write_str("OAuth2AuthorizationCode(..)"),
            Self::Mtls { .. } => f.write_str("Mtls(..)"),
            Self::None => f.write_str("None"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ReverseRoute {
    pub service_prefix: String,
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub policy: HttpPolicyRule,
    pub injection: CredentialInjection,
    pub oauth_capture: bool,
    pub block_redirects: bool,
    pub upstream_base_path: String,
    pub allow_private_ip: bool,
    pub max_request_body_bytes: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct ForwardRoute {
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub policy: HttpPolicyRule,
    pub injection: CredentialInjection,
    pub oauth_capture: bool,
    pub block_redirects: bool,
    pub allow_private_ip: bool,
    pub max_request_body_bytes: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyKind {
    Reverse,
    Forward,
}

fn request_body_limit(route_max_body_bytes: Option<usize>) -> usize {
    route_max_body_bytes
        .unwrap_or(DEFAULT_MAX_REQUEST_BODY_BYTES)
        .min(MAX_CONFIGURABLE_REQUEST_BODY_BYTES)
}

#[derive(Clone, Debug, Default)]
pub struct ProxyRoutingTable {
    pub reverse_routes: HashMap<String, ReverseRoute>,
    pub forward_routes: Vec<ForwardRoute>,
    pub allowlisted_tunnel_hosts: HashSet<String>,
    pub strict_mode: bool,
    pub global_oauth_capture_guard: bool,
}

impl ProxyRoutingTable {
    pub fn has_forward_mitm_host(&self, host: &str, port: u16) -> bool {
        self.forward_routes
            .iter()
            .any(|r| r.policy.host.eq_ignore_ascii_case(host) && r.policy.port == port)
    }

    pub fn is_tunnel_allowlisted(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        self.allowlisted_tunnel_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&lower))
    }
}

pub struct CapturedOAuthEntry {
    pub cap_id: String,
    pub host_lower: String,
    pub secret: SecretString,
}

pub type OAuthTokenMap = HashMap<String, CapturedOAuthEntry>;

pub struct ProxySharedState {
    pub run_registry: Arc<RunProxyRegistry>,
    pub routing: Arc<RwLock<ProxyRoutingTable>>,
    pub secret_registry: Arc<RwLock<SecretRegistry>>,
    pub oauth_tokens: Arc<RwLock<OAuthTokenMap>>,
    pub ssrf_policy: SsrfPolicy,
    pub upstream_tls: Arc<ClientConfig>,
    pub session_ca: Arc<SessionCa>,
    pub authorizer: Arc<dyn ProxyAuthorizer>,
    pub oauth_capture_cb: Option<OAuthCaptureCallback>,
    pub listener_scope: Option<String>,
    pub allowed_caps: Option<Arc<RwLock<BTreeSet<CapId>>>>,
    pub scope_revocation: Option<Arc<tokio::sync::watch::Sender<u64>>>,
    pub connection_drain: Option<tokio::sync::mpsc::Sender<()>>,
}

impl ProxySharedState {
    pub fn grant_in_scope(&self, grant: &RunProxyGrant) -> bool {
        thread_in_listener_scope(&grant.session_id, self.listener_scope.as_deref())
    }

    pub fn cap_in_scope(&self, cap_id: &CapId) -> bool {
        match (&self.listener_scope, &self.allowed_caps) {
            (None, None) => true,
            (_, Some(caps)) => caps.read().is_ok_and(|allowed| allowed.contains(cap_id)),
            (Some(_), None) => false,
        }
    }
}

type ProxyBody = BoxBody<Bytes, std::io::Error>;

fn full_body(data: impl Into<Bytes>) -> ProxyBody {
    Full::new(data.into())
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn error_response(status: StatusCode, msg: impl Into<String>) -> Response<ProxyBody> {
    let body = msg.into();
    let mut resp = Response::new(full_body(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

pub struct RunningProxy {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl RunningProxy {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

pub struct ReverseProxyServer;

impl ReverseProxyServer {
    pub async fn bind(
        addr: SocketAddr,
        state: Arc<ProxySharedState>,
    ) -> Result<RunningProxy, ProxyError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let join = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    accept_res = listener.accept() => {
                        let Ok((stream, _peer)) = accept_res else {
                            continue;
                        };
                        if state.listener_scope.is_some() {
                            connections.spawn(serve_reverse_connection(Arc::clone(&state), stream));
                        } else {
                            tokio::spawn(serve_reverse_connection(Arc::clone(&state), stream));
                        }
                    }
                }
            }
            connections.shutdown().await;
        });

        Ok(RunningProxy {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            join,
        })
    }
}

pub struct ForwardProxyServer;

impl ForwardProxyServer {
    pub async fn bind(
        addr: SocketAddr,
        state: Arc<ProxySharedState>,
    ) -> Result<RunningProxy, ProxyError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let join = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    accept_res = listener.accept() => {
                        let Ok((stream, _peer)) = accept_res else {
                            continue;
                        };
                        if state.listener_scope.is_some() {
                            connections.spawn(serve_forward_connection(Arc::clone(&state), stream));
                        } else {
                            tokio::spawn(serve_forward_connection(Arc::clone(&state), stream));
                        }
                    }
                }
            }
            connections.shutdown().await;
        });

        Ok(RunningProxy {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            join,
        })
    }
}

async fn wait_revocation(
    run_lifetime: Option<tokio::sync::watch::Receiver<()>>,
    scope_rev: Option<tokio::sync::watch::Receiver<u64>>,
) {
    match (run_lifetime, scope_rev) {
        (Some(mut run), Some(mut scope)) => {
            tokio::select! {
                _ = run.changed() => {}
                _ = scope.changed() => {}
            }
        }
        (Some(mut run), None) => {
            let _ = run.changed().await;
        }
        (None, Some(mut scope)) => {
            let _ = scope.changed().await;
        }
        (None, None) => std::future::pending::<()>().await,
    }
}

pub async fn serve_forward_connection<IO>(state: Arc<ProxySharedState>, stream: IO)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let scope_rev = state.scope_revocation.as_ref().map(|tx| tx.subscribe());
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_forward_request(st, req).await) }
    });
    let conn = server_http1::Builder::new()
        .preserve_header_case(false)
        .serve_connection(io, svc)
        .with_upgrades();
    tokio::select! {
        _ = wait_revocation(None, scope_rev) => {}
        _ = conn => {}
    }
}

pub async fn serve_reverse_connection<IO>(state: Arc<ProxySharedState>, stream: IO)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let scope_rev = state.scope_revocation.as_ref().map(|tx| tx.subscribe());
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_reverse_request(st, req).await) }
    });
    let conn = server_http1::Builder::new()
        .preserve_header_case(false)
        .serve_connection(io, svc);
    tokio::select! {
        _ = wait_revocation(None, scope_rev) => {}
        _ = conn => {}
    }
}

async fn handle_reverse_request(
    state: Arc<ProxySharedState>,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    if req.headers().contains_key(ORIGIN) {
        return error_response(
            StatusCode::FORBIDDEN,
            "latch: denied: browser Origin header rejected on reverse proxy",
        );
    }
    let Some(host_val) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return error_response(
            StatusCode::FORBIDDEN,
            "latch: denied: missing Host header on reverse proxy",
        );
    };
    let (host_only, _) = split_host_port(host_val);
    if !is_loopback_host(host_only) {
        return error_response(
            StatusCode::FORBIDDEN,
            format!("latch: denied: non-loopback Host `{host_only}` rejected on reverse proxy"),
        );
    }

    let raw_path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    let path = req.uri().path().to_owned();
    let (run, service_name, rest) = if path == "/_run" || path.starts_with("/_run/") {
        let Some((grant, prefix, rest)) = state
            .run_registry
            .lookup_reverse(&path)
            .filter(|(grant, _, _)| state.grant_in_scope(grant))
        else {
            return forbidden_run();
        };
        (Some(grant), prefix, rest)
    } else {
        let trimmed = path.strip_prefix('/').unwrap_or(&path);
        let prefix = trimmed.split('/').next().unwrap_or_default();
        let rest = trimmed
            .strip_prefix(prefix)
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        (None, prefix, rest)
    };
    let rest_with_query = req
        .uri()
        .query()
        .map_or_else(|| rest.to_owned(), |q| format!("{rest}?{q}"));

    let (global_route, global_oauth_guard) = {
        let Ok(guard) = state.routing.read() else {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "latch: proxy routing lock poisoned",
            );
        };
        (
            guard.reverse_routes.get(service_name).cloned(),
            guard.global_oauth_capture_guard,
        )
    };
    let route = match &run {
        Some(grant) => grant
            .reverse_routes
            .get(service_name)
            .map(Route::from_run_reverse),
        None => global_route.as_ref().map(Route::from),
    };

    let Some(route) = route else {
        let headers_vec = headers_to_vec(req.headers());
        let body = match collect_bounded_body(req.into_body(), DEFAULT_MAX_REQUEST_BODY_BYTES).await
        {
            Ok(b) => b,
            Err(e) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
        };
        if let Ok(reg) = state.secret_registry.read()
            && let Err(err @ ProxyError::SecretLeakBlocked(_)) = scan_outbound_for_leaks(
                &reg,
                service_name,
                &raw_path_and_query,
                &headers_vec,
                &body,
                &HashSet::new(),
                None,
            )
        {
            return error_response(StatusCode::FORBIDDEN, format!("latch: {err}"));
        }
        return error_response(
            StatusCode::NOT_FOUND,
            format!("latch: unknown proxy service `{service_name}`"),
        );
    };
    if !state.cap_in_scope(route.cap_id) {
        return forbidden_scope();
    }

    execute_guarded_proxy(
        state,
        req,
        &rest_with_query,
        Dispatch {
            routes: vec![route],
            run: run.as_ref(),
            reverse_prefix: Some(service_name),
            connect_lease: None,
            global_oauth_guard,
        },
    )
    .await
}

fn forbidden_run() -> Response<ProxyBody> {
    error_response(StatusCode::FORBIDDEN, "latch: invalid or revoked run grant")
}

fn forbidden_scope() -> Response<ProxyBody> {
    error_response(
        StatusCode::FORBIDDEN,
        "latch: forbidden: capability outside this listener's scope",
    )
}

fn covers(policy: &HttpPolicyRule, host: &str, port: u16) -> bool {
    policy.host.eq_ignore_ascii_case(host) && policy.port == port
}

async fn handle_forward_request(
    state: Arc<ProxySharedState>,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    if req.headers().contains_key(ORIGIN) {
        return error_response(
            StatusCode::FORBIDDEN,
            "latch: denied: browser Origin header rejected on forward proxy",
        );
    }

    if req.method() == Method::CONNECT {
        return handle_connect_tunnel(state, req).await;
    }

    let uri_str = req.uri().to_string();
    let Ok(parsed_url) = url::Url::parse(&uri_str) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "latch: forward proxy requires absolute URI or CONNECT",
        );
    };
    let Some(host) = parsed_url.host_str().map(str::to_owned) else {
        return error_response(StatusCode::BAD_REQUEST, "latch: missing target host");
    };
    let port = parsed_url.port_or_known_default().unwrap_or(80);
    let scheme = parsed_url.scheme().to_ascii_lowercase();
    let path_and_query = match parsed_url.query() {
        Some(q) => format!("{}?{q}", parsed_url.path()),
        None => parsed_url.path().to_owned(),
    };

    dispatch_forward(
        state,
        req,
        &host,
        port,
        &path_and_query,
        ForwardSource::Plain(&scheme),
    )
    .await
}

enum TunnelAuth {
    Run(Weak<RunProxyGrant>),
    Lease(Option<String>),
}

enum ForwardSource<'a> {
    Plain(&'a str),
    Tunnel(&'a TunnelAuth),
}

async fn dispatch_forward(
    state: Arc<ProxySharedState>,
    req: Request<Incoming>,
    host: &str,
    port: u16,
    path_and_query: &str,
    source: ForwardSource<'_>,
) -> Response<ProxyBody> {
    let (run, scheme, connect_lease) = match source {
        ForwardSource::Plain(scheme) => {
            let Ok(run) = state.run_registry.lookup_proxy_authorization(req.headers()) else {
                return forbidden_run();
            };
            if run
                .as_ref()
                .is_some_and(|grant| !state.grant_in_scope(grant))
            {
                return forbidden_run();
            }
            (run, Some(scheme), None)
        }
        ForwardSource::Tunnel(TunnelAuth::Run(weak)) => {
            let Some(grant) = weak
                .upgrade()
                .filter(|g| state.run_registry.is_active(g) && state.grant_in_scope(g))
            else {
                return forbidden_run();
            };
            (Some(grant), None, None)
        }
        ForwardSource::Tunnel(TunnelAuth::Lease(token)) => (None, None, token.as_deref()),
    };
    let matches = |p: &HttpPolicyRule| {
        covers(p, host, port) && scheme.is_none_or(|s| p.scheme.eq_ignore_ascii_case(s))
    };
    let mut routes: Vec<_> = run
        .iter()
        .flat_map(|g| &g.forward_routes)
        .filter(|r| state.cap_in_scope(&r.cap_id) && matches(&r.policy))
        .map(Route::from_run_forward)
        .collect();
    let (global, strict_mode, tunnel_allowed, global_oauth_guard) = {
        let Ok(guard) = state.routing.read() else {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "latch: routing lock poisoned",
            );
        };
        let global: Vec<_> = guard
            .forward_routes
            .iter()
            .filter(|r| {
                routes.is_empty()
                    && state.cap_in_scope(&r.cap_id)
                    && (state.listener_scope.is_none() || run.is_none())
                    && matches(&r.policy)
            })
            .cloned()
            .collect();
        (
            global,
            guard.strict_mode,
            guard.is_tunnel_allowlisted(host),
            guard.global_oauth_capture_guard,
        )
    };
    routes.extend(global.iter().map(Route::from));
    if !routes.is_empty() {
        return execute_guarded_proxy(
            state,
            req,
            path_and_query,
            Dispatch {
                routes,
                run: run.as_ref(),
                reverse_prefix: None,
                connect_lease,
                global_oauth_guard,
            },
        )
        .await;
    }
    if state.listener_scope.is_some() {
        return error_response(
            StatusCode::FORBIDDEN,
            format!("latch: forbidden: target `{host}:{port}` outside this listener's scope"),
        );
    }
    let Some(scheme) = scheme.filter(|_| run.is_none()) else {
        return error_response(StatusCode::FORBIDDEN, "latch: no matching forward route");
    };

    let uri_str = req.uri().to_string();
    let method = req.method().clone();
    let headers_vec = headers_to_vec(req.headers());
    let mut headers = req.headers().clone();
    let body = match collect_bounded_body(req.into_body(), DEFAULT_MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
    };

    if let Ok(reg) = state.secret_registry.read()
        && let Err(err @ ProxyError::SecretLeakBlocked(_)) = scan_outbound_for_leaks(
            &reg,
            host,
            &uri_str,
            &headers_vec,
            &body,
            &HashSet::new(),
            None,
        )
    {
        return error_response(StatusCode::FORBIDDEN, format!("latch: {err}"));
    }

    if strict_mode && !tunnel_allowed {
        return error_response(
            StatusCode::FORBIDDEN,
            format!("latch: forward proxy strict mode denies host `{host}:{port}`"),
        );
    }

    strip_hop_by_hop_headers(&mut headers);
    forward_single_http_request(
        &state,
        &state.ssrf_policy,
        scheme,
        host,
        port,
        &method,
        path_and_query,
        headers,
        body,
        UpstreamPolicy {
            global_oauth_guard,
            route: None,
            tls_config: &state.upstream_tls,
            runtime_token: None,
        },
    )
    .await
}

async fn handle_connect_tunnel(
    state: Arc<ProxySharedState>,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let Some(authority) = req.uri().authority() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "latch: CONNECT requires host:port authority",
        );
    };
    let connect_host = authority.host().to_ascii_lowercase();
    let connect_port = authority.port_u16().unwrap_or(443);

    let scope_rev = state.scope_revocation.as_ref().map(|tx| tx.subscribe());

    let (is_mitm, is_allowlisted, strict_mode) = {
        let Ok(guard) = state.routing.read() else {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "latch: routing lock poisoned",
            );
        };
        let is_mitm = if state.listener_scope.is_some() || state.allowed_caps.is_some() {
            guard.forward_routes.iter().any(|r| {
                state.cap_in_scope(&r.cap_id) && covers(&r.policy, &connect_host, connect_port)
            })
        } else {
            guard.has_forward_mitm_host(&connect_host, connect_port)
        };
        (
            is_mitm,
            guard.is_tunnel_allowlisted(&connect_host),
            guard.strict_mode,
        )
    };

    let Ok(run) = state.run_registry.lookup_proxy_authorization(req.headers()) else {
        return forbidden_run();
    };
    if run
        .as_ref()
        .is_some_and(|grant| !state.grant_in_scope(grant))
    {
        return forbidden_run();
    }
    let run_host = run.as_ref().is_some_and(|g| {
        g.forward_routes.iter().any(|r| {
            state.cap_in_scope(&r.cap_id) && covers(&r.policy, &connect_host, connect_port)
        })
    });
    let mitm_allowed = if state.listener_scope.is_some() {
        if run.is_some() { run_host } else { is_mitm }
    } else {
        run_host || is_mitm
    };
    if mitm_allowed {
        let (auth, run_lifetime) = match &run {
            Some(grant) => {
                let lifetime = if state.listener_scope.is_some() {
                    let Some(lifetime) = state.run_registry.tunnel_lifetime(grant) else {
                        return forbidden_run();
                    };
                    Some(lifetime)
                } else {
                    None
                };
                (TunnelAuth::Run(Arc::downgrade(grant)), lifetime)
            }
            None => (
                TunnelAuth::Lease(extract_lease_token(req.headers(), ProxyKind::Forward)),
                None,
            ),
        };
        let st = Arc::clone(&state);
        let host_clone = connect_host.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = wait_revocation(run_lifetime, scope_rev) => {}
                _ = async move {
                    let Ok(upgraded) = hyper::upgrade::on(req).await else {
                        return;
                    };
                    let _ = serve_mitm_connection(
                        st,
                        TokioIo::new(upgraded),
                        host_clone,
                        connect_port,
                        auth,
                    )
                    .await;
                } => {}
            }
        });
        let mut resp = Response::new(full_body(Bytes::new()));
        *resp.status_mut() = StatusCode::OK;
        return resp;
    }

    if state.listener_scope.is_some() {
        return error_response(
            StatusCode::FORBIDDEN,
            format!(
                "latch: forbidden: CONNECT to `{connect_host}:{connect_port}` outside this listener's scope"
            ),
        );
    }

    if (strict_mode || run.is_some()) && !is_allowlisted {
        return error_response(
            StatusCode::FORBIDDEN,
            format!("latch: CONNECT to `{connect_host}:{connect_port}` denied in strict mode"),
        );
    }

    let upstream_stream =
        match resolve_and_connect(&connect_host, connect_port, &state.ssrf_policy).await {
            Ok(s) => s,
            Err(ProxyError::SsrfBlocked { ip, reason }) => {
                return error_response(
                    StatusCode::FORBIDDEN,
                    format!("latch: SSRF blocked `{connect_host}` ({ip}: {reason})"),
                );
            }
            Err(e) => {
                return error_response(StatusCode::BAD_GATEWAY, format!("latch: {e}"));
            }
        };

    let lifetime = match run {
        Some(grant) => {
            let Some(lifetime) = state.run_registry.tunnel_lifetime(&grant) else {
                return forbidden_run();
            };
            Some(lifetime)
        }
        None => None,
    };
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut client_io = TokioIo::new(upgraded);
        let mut upstream_io = upstream_stream;
        let copy = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io);
        if let Some(mut lifetime) = lifetime {
            tokio::select! {
                _ = lifetime.changed() => (),
                _ = copy => (),
            }
        } else {
            let _ = copy.await;
        }
    });

    let mut resp = Response::new(full_body(Bytes::new()));
    *resp.status_mut() = StatusCode::OK;
    resp
}

async fn serve_mitm_connection<IO>(
    state: Arc<ProxySharedState>,
    io: IO,
    connect_host: String,
    connect_port: u16,
    auth: TunnelAuth,
) -> Result<(), ProxyError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
    let start_handshake = acceptor
        .await
        .map_err(|e| ProxyError::Tls(format!("MITM TLS ClientHello failed: {e}")))?;

    let sni_host = start_handshake
        .client_hello()
        .server_name()
        .map(str::to_ascii_lowercase);

    let connect_is_ip = connect_host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok();
    match (&sni_host, connect_is_ip) {
        (Some(sni), _) if sni.eq_ignore_ascii_case(&connect_host) => {}
        (None, true) => {}
        (other, _) => {
            return Err(ProxyError::SniHostMismatch(format!(
                "TLS SNI `{other:?}` does not match CONNECT host `{connect_host}`"
            )));
        }
    }

    let server_cfg = state.session_ca.server_config_for_host(&connect_host)?;
    let tls_stream = start_handshake
        .into_stream(server_cfg)
        .await
        .map_err(|e| ProxyError::Tls(format!("MITM TLS handshake failed: {e}")))?;

    let bound_host = Arc::new(connect_host);
    let auth = Arc::new(auth);
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        let expected_host = Arc::clone(&bound_host);
        let auth = Arc::clone(&auth);
        async move {
            Ok::<_, Infallible>(
                handle_mitm_inner_request(st, req, &expected_host, connect_port, &auth).await,
            )
        }
    });

    let _ = server_http1::Builder::new()
        .preserve_header_case(false)
        .serve_connection(TokioIo::new(tls_stream), svc)
        .await;
    Ok(())
}

async fn handle_mitm_inner_request(
    state: Arc<ProxySharedState>,
    req: Request<Incoming>,
    bound_host: &str,
    bound_port: u16,
    auth: &TunnelAuth,
) -> Response<ProxyBody> {
    if req.headers().contains_key(ORIGIN) {
        return error_response(
            StatusCode::FORBIDDEN,
            "latch: denied: browser Origin header rejected on forward MITM proxy",
        );
    }
    let mut hosts = req.headers().get_all(HOST).iter();
    let host = hosts.next().map(|value| value.to_str().unwrap_or_default());
    let authority = req.uri().authority().map(http::uri::Authority::as_str);
    if host.is_none() && authority.is_none() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "latch: missing Host header in MITM request",
        );
    }
    if hosts.next().is_some()
        || [host, authority].into_iter().flatten().any(|raw| {
            let (host, port) = split_host_port(raw);
            !host.eq_ignore_ascii_case(bound_host.trim_matches(['[', ']']))
                || port.is_some_and(|p| p != bound_port)
        })
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "latch: request authority does not match CONNECT destination",
        );
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    dispatch_forward(
        state,
        req,
        bound_host,
        bound_port,
        &path_and_query,
        ForwardSource::Tunnel(auth),
    )
    .await
}

async fn execute_guarded_proxy(
    state: Arc<ProxySharedState>,
    req: Request<Incoming>,
    path_and_query: &str,
    dispatch: Dispatch<'_>,
) -> Response<ProxyBody> {
    let (parts, incoming) = req.into_parts();
    let method = parts.method;
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    let limit = dispatch
        .routes
        .iter()
        .filter(|route| dispatch.routes.len() == 1 || route.matches_target(&method, path))
        .map(|r| request_body_limit(r.max_request_body_bytes))
        .max();
    let Some(limit) = limit else {
        return error_response(StatusCode::FORBIDDEN, "latch: method or path denied");
    };
    let body = match collect_bounded_body(incoming, limit).await {
        Ok(b) => b,
        Err(e) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
    };
    let Ok((route, placeholder)) = dispatch.select(&method, path_and_query, &parts.headers, &body)
    else {
        return error_response(
            StatusCode::FORBIDDEN,
            "latch: missing, ambiguous or misplaced credential",
        );
    };
    if dispatch
        .run
        .is_some_and(|grant| !state.grant_in_scope(grant))
    {
        return forbidden_run();
    }
    if !state.cap_in_scope(route.cap_id) {
        return forbidden_scope();
    }
    let limit = request_body_limit(route.max_request_body_bytes);
    if body.len() > limit {
        return error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("body exceeds maximum size of {limit} bytes"),
        );
    }
    let effective_path = route.path(path_and_query);
    let path_and_query = effective_path.as_str();
    let Route {
        cap_id,
        verb,
        policy,
        injection,
        allow_private_ip,
        ..
    } = route;
    let global_oauth_guard = dispatch.global_oauth_guard;
    let kind = if dispatch.reverse_prefix.is_some() {
        ProxyKind::Reverse
    } else {
        ProxyKind::Forward
    };
    let (session_id, lease_token, caller_uid) = match dispatch.run {
        Some(grant) => {
            let lease = route
                .lease
                .map(str::to_owned)
                .or_else(|| extract_lease_token(&parts.headers, ProxyKind::Reverse));
            if lease.is_none() {
                return forbidden_run();
            }
            (grant.session_id.clone(), lease, Some(grant.caller_uid))
        }
        None => {
            let raw_session = parts
                .headers
                .get("x-latch-session")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            let session_id = match state.listener_scope.as_deref() {
                Some(scope) => scoped_thread_id(scope, raw_session),
                None => raw_session.to_owned(),
            };
            let lease = extract_lease_token(&parts.headers, kind)
                .or_else(|| dispatch.connect_lease.map(str::to_owned))
                .or_else(|| match kind {
                    ProxyKind::Reverse => {
                        extract_slot_header_lease_token(&parts.headers, injection)
                    }
                    ProxyKind::Forward => None,
                });
            (session_id, lease, None)
        }
    };

    let canonical_url =
        build_canonical_url(&policy.scheme, &policy.host, policy.port, path_and_query);
    let headers_vec = headers_to_vec(&parts.headers);
    let mut headers = parts.headers;
    headers.remove("x-latch-session");
    headers.remove("x-latch-lease");
    headers.remove(PROXY_AUTHORIZATION);

    let action_hints = extract_action_hints(&headers, &body);
    let slot_label = match &policy.slot {
        InjectionSlot::Header(h) => Some(h.clone()),
        InjectionSlot::BodyField(b) => Some(b.clone()),
    };

    let mut auth_ctx = AuthContext {
        cap_id: cap_id.clone(),
        verb,
        session_id,
        lease_token,
        caller_uid,
        dest_host: policy.host.clone(),
        canonical_url: canonical_url.clone(),
        method: method.as_str().to_owned(),
        path: path_and_query
            .split_once('?')
            .map_or(path_and_query, |(p, _)| p)
            .to_owned(),
        header_slot: slot_label,
        listener_scope: state.listener_scope.clone(),
    };

    if let Ok(reg) = state.secret_registry.read()
        && let Err(err @ ProxyError::SecretLeakBlocked(_)) = scan_outbound_for_leaks(
            &reg,
            &policy.host,
            &canonical_url,
            &headers_vec,
            &body,
            &HashSet::new(),
            None,
        )
    {
        state
            .authorizer
            .record_event(&auth_ctx, DecisionCode::Denied, None);
        return error_response(StatusCode::FORBIDDEN, format!("latch: {err}"));
    }

    let target = HttpRequestTarget {
        raw_url: canonical_url,
        method: method.as_str().to_owned(),
        headers: headers_vec,
        slot: policy.slot.clone(),
        action_hints,
    };
    if let Err(err) = match_http_request(policy, &target) {
        let code = err.decision_code();
        state.authorizer.record_event(&auth_ctx, code, None);
        return error_response(StatusCode::FORBIDDEN, format!("latch: {code}: {err}"));
    }

    strip_hop_by_hop_headers(&mut headers);
    if matches!(injection, CredentialInjection::Mtls { .. })
        && !policy.scheme.eq_ignore_ascii_case("https")
    {
        return error_response(StatusCode::FORBIDDEN, "latch: mTLS requires HTTPS");
    }
    if let Some(marker) = placeholder {
        let invalid = match marker.slot {
            InjectionSlot::Header(h) => {
                h.eq_ignore_ascii_case("host") || headers.get(h).is_none_or(|v| v.to_str().is_err())
            }
            InjectionSlot::BodyField(_) => !headers.contains_key(CONTENT_TYPE),
        };
        if invalid || matches!(injection, CredentialInjection::None) {
            return error_response(StatusCode::FORBIDDEN, "latch: invalid credential slot");
        }
    }

    if dispatch
        .run
        .is_some_and(|grant| !state.run_registry.is_active(grant))
    {
        return forbidden_run();
    }
    let auth_decision = state.authorizer.authorize(&auth_ctx);
    if let Some(uid) = auth_decision.caller_uid {
        auth_ctx.caller_uid = Some(uid);
    }
    if let Some(sess) = auth_decision.session_id {
        auth_ctx.session_id = sess;
    }
    if !auth_decision.allowed {
        state
            .authorizer
            .record_event(&auth_ctx, auth_decision.decision, auth_decision.lease_id);
        let msg = auth_decision
            .message
            .unwrap_or_else(|| auth_decision.decision.default_guidance().to_owned());
        return error_response(
            StatusCode::FORBIDDEN,
            format!("latch: {}: {msg}", auth_decision.decision),
        );
    }

    let mut dial_scheme = policy.scheme.clone();
    let mut dial_host = policy.host.clone();
    let mut dial_port = policy.port;
    let default_port = if dial_scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let host_header_val = if dial_port == default_port {
        dial_host.clone()
    } else {
        format!("{dial_host}:{dial_port}")
    };
    if let Ok(hv) = HeaderValue::from_str(&host_header_val) {
        headers.insert(HOST, hv);
    }

    let mut body_out = body;
    let mut injected_credential = !matches!(injection, CredentialInjection::None);
    let mut upstream = UpstreamPolicy {
        global_oauth_guard,
        route: Some(route),
        tls_config: &state.upstream_tls,
        runtime_token: None,
    };

    if let Some(marker) = placeholder {
        let replacement = match injection {
            CredentialInjection::PlaceholderSwap { secret, .. } => Some(secret.as_str()),
            CredentialInjection::InjectHeader { .. }
            | CredentialInjection::SignOci(_)
            | CredentialInjection::SignAws(_)
            | CredentialInjection::GitHubApp(_)
            | CredentialInjection::TailscaleOAuth(_)
            | CredentialInjection::OAuth2ClientCredentials(_)
            | CredentialInjection::OAuth2AuthorizationCode(_)
            | CredentialInjection::Mtls { .. }
            | CredentialInjection::None => None,
        };
        match marker.slot {
            InjectionSlot::Header(name) => {
                let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
                    return error_response(
                        StatusCode::FORBIDDEN,
                        "latch: invalid credential header",
                    );
                };
                if let Some(secret) = replacement {
                    let Some(original) = headers.get(&name).and_then(|v| v.to_str().ok()) else {
                        return error_response(StatusCode::FORBIDDEN, "latch: missing placeholder");
                    };
                    let Ok(value) = marker.replace(original, secret).and_then(|v| {
                        HeaderValue::from_str(&v).map_err(|_| placeholder::Misplaced)
                    }) else {
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "latch: invalid injected header",
                        );
                    };
                    headers.insert(name, value);
                } else if !(matches!(injection, CredentialInjection::SignAws(_))
                    && name == AUTHORIZATION)
                {
                    headers.remove(name);
                }
            }
            InjectionSlot::BodyField(_) => {
                let Ok(updated) =
                    marker.replace_body(&mut headers, &body_out, replacement.unwrap_or(""))
                else {
                    state.authorizer.record_event(
                        &auth_ctx,
                        DecisionCode::PathDenied,
                        auth_decision.lease_id,
                    );
                    return error_response(StatusCode::FORBIDDEN, "latch: invalid body credential");
                };
                body_out = updated;
            }
        }
    }

    let mut runtime_header = None;
    match injection {
        CredentialInjection::PlaceholderSwap { .. } | CredentialInjection::None => {}
        CredentialInjection::Mtls { tls_config, .. } => upstream.tls_config = tls_config,
        CredentialInjection::InjectHeader {
            header_name,
            prefix,
            secret,
            ..
        } => {
            if let Err(resp) = set_secret_header(&mut headers, header_name, prefix, secret) {
                return resp;
            }
        }
        CredentialInjection::SignOci(oci_cfg) => {
            if let Err(e) = sign_oci_request(
                oci_cfg,
                &method,
                path_and_query,
                &host_header_val,
                &mut headers,
                &body_out,
            ) {
                return error_response(StatusCode::BAD_GATEWAY, format!("latch: {e}"));
            }
        }
        CredentialInjection::SignAws(aws_cfg) => {
            let (raw_path, raw_query) = match path_and_query.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (path_and_query, None),
            };
            match sign_aws_request(
                aws_cfg,
                &method,
                raw_path,
                raw_query,
                &mut headers,
                &body_out,
            ) {
                Ok((scope, derived_aws_host)) => {
                    let service_ok = scope.service.eq_ignore_ascii_case(&aws_cfg.default_service);
                    let region_ok = aws_cfg.allowed_regions.is_empty()
                        || aws_cfg
                            .allowed_regions
                            .iter()
                            .any(|r| r.eq_ignore_ascii_case(&scope.region));
                    let host_pinned = aws_cfg.endpoint_override.is_none()
                        || policy.host.to_ascii_lowercase().ends_with(".amazonaws.com");
                    let host_ok =
                        !host_pinned || derived_aws_host.eq_ignore_ascii_case(&policy.host);

                    if !service_ok || !region_ok || !host_ok {
                        state.authorizer.record_event(
                            &auth_ctx,
                            DecisionCode::PathDenied,
                            auth_decision.lease_id,
                        );
                        return error_response(
                            StatusCode::FORBIDDEN,
                            format!(
                                "latch: path_denied: AWS SigV4 derived host `{derived_aws_host}` (service=`{}`, region=`{}`) does not match policy host `{}` / service `{}`",
                                scope.service, scope.region, policy.host, aws_cfg.default_service
                            ),
                        );
                    }

                    if let Some(override_url) = &aws_cfg.endpoint_override {
                        if let Ok(u) = url::Url::parse(override_url)
                            && let Some(h) = u.host_str()
                        {
                            dial_scheme = u.scheme().to_owned();
                            dial_host = h.to_owned();
                            dial_port = u.port_or_known_default().unwrap_or(443);
                        }
                    } else {
                        dial_scheme = "https".to_owned();
                        dial_host = derived_aws_host;
                        dial_port = 443;
                    }
                }
                Err(e) => {
                    return error_response(StatusCode::BAD_GATEWAY, format!("latch: {e}"));
                }
            }
        }
        CredentialInjection::GitHubApp(minter) => {
            runtime_header = Some((
                "gh-app",
                "authorization",
                "Bearer ",
                minter.get_installation_token().await,
            ));
        }
        CredentialInjection::TailscaleOAuth(exchanger) => {
            runtime_header = Some((
                "ts-oauth",
                "authorization",
                "Bearer ",
                exchanger.get_access_token().await,
            ));
        }
        CredentialInjection::OAuth2ClientCredentials(exchanger) => {
            runtime_header = Some((
                "oauth2",
                exchanger.header_name.as_str(),
                exchanger.prefix.as_str(),
                exchanger.get_access_token().await,
            ));
        }
        CredentialInjection::OAuth2AuthorizationCode(exchanger) => {
            runtime_header = Some((
                "oauth2",
                exchanger.header_name.as_str(),
                exchanger.prefix.as_str(),
                exchanger.get_access_token().await,
            ));
        }
    }
    if let Some((source, header_name, prefix, result)) = runtime_header {
        let token = match result {
            Ok(token) => token,
            Err(e) => return error_response(StatusCode::BAD_GATEWAY, format!("latch: {e}")),
        };
        if let Err(resp) = set_secret_header(&mut headers, header_name, prefix, &token) {
            return resp;
        }
        let Ok(mut registry) = state.secret_registry.write() else {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "latch: secret registry unavailable",
            );
        };
        registry.register_runtime(format!("{source}-{}", cap_id.as_str()), &token);
        upstream.runtime_token = Some(token);
    }

    let host_key = policy.host.to_ascii_lowercase();
    let captured_for_cap: Vec<(String, SecretString)> = state
        .oauth_tokens
        .read()
        .map(|m| {
            m.iter()
                .filter(|(_, entry)| {
                    entry.cap_id == cap_id.as_str() && entry.host_lower == host_key
                })
                .map(|(ph, entry)| (ph.clone(), entry.secret.clone()))
                .collect()
        })
        .unwrap_or_default();
    if !captured_for_cap.is_empty() {
        match &policy.slot {
            InjectionSlot::Header(hdr_name) => {
                if let Ok(name) = HeaderName::from_bytes(hdr_name.as_bytes())
                    && let Some(existing) = headers.get(&name).and_then(|v| v.to_str().ok())
                {
                    let mut updated = existing.to_owned();
                    let mut swapped = false;
                    for (ph, sec) in &captured_for_cap {
                        if updated.contains(ph.as_str()) {
                            updated = updated.replace(ph.as_str(), sec.as_str());
                            swapped = true;
                        }
                    }
                    if swapped {
                        injected_credential = true;
                        match HeaderValue::from_str(&updated) {
                            Ok(hv) => {
                                headers.insert(name, hv);
                            }
                            Err(_) => {
                                return error_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "latch: invalid captured OAuth header value",
                                );
                            }
                        }
                    }
                }
            }
            InjectionSlot::BodyField(field_name) => {
                for (ph, sec) in &captured_for_cap {
                    if body_out.windows(ph.len()).any(|w| w == ph.as_bytes()) {
                        match substitute_body_field(
                            &mut headers,
                            &body_out,
                            field_name,
                            ph,
                            sec.as_str(),
                        ) {
                            Ok(updated) => {
                                body_out = updated;
                                injected_credential = true;
                            }
                            Err(resp) => {
                                state.authorizer.record_event(
                                    &auth_ctx,
                                    DecisionCode::PathDenied,
                                    auth_decision.lease_id,
                                );
                                return resp;
                            }
                        }
                    }
                }
            }
        }
    }

    if injected_credential {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }

    state
        .authorizer
        .record_event(&auth_ctx, DecisionCode::Ok, auth_decision.lease_id);

    let route_ssrf_policy = state.ssrf_policy.for_route(allow_private_ip);
    forward_single_http_request(
        &state,
        &route_ssrf_policy,
        &dial_scheme,
        &dial_host,
        dial_port,
        &method,
        path_and_query,
        headers,
        body_out,
        upstream,
    )
    .await
}

fn set_secret_header(
    headers: &mut HeaderMap,
    header_name: &str,
    prefix: &str,
    secret: &SecretString,
) -> Result<(), Response<ProxyBody>> {
    let name = HeaderName::from_bytes(header_name.as_bytes()).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "latch: invalid header name in policy",
        )
    })?;
    let value = Zeroizing::new(format!("{prefix}{}", secret.as_str()));
    let mut header = HeaderValue::from_str(&value).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "latch: invalid injected header value",
        )
    })?;
    header.set_sensitive(true);
    headers.insert(name, header);
    Ok(())
}

struct UpstreamPolicy<'a> {
    global_oauth_guard: bool,
    route: Option<Route<'a>>,
    tls_config: &'a Arc<ClientConfig>,
    runtime_token: Option<SecretString>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "single upstream forwarder shared by reverse and forward proxies"
)]
async fn forward_single_http_request(
    state: &Arc<ProxySharedState>,
    ssrf_policy: &SsrfPolicy,
    scheme: &str,
    host: &str,
    port: u16,
    method: &Method,
    path_and_query: &str,
    mut headers: HeaderMap,
    body: Bytes,
    upstream: UpstreamPolicy<'_>,
) -> Response<ProxyBody> {
    let UpstreamPolicy {
        global_oauth_guard,
        route,
        tls_config,
        runtime_token,
    } = upstream;
    let cap_id = route.map(|r| r.cap_id);
    let oauth_capture_matched = route.is_some_and(|r| r.oauth_capture);
    let block_redirects = route.is_some_and(|r| r.block_redirects);
    if !body.is_empty()
        && !headers.contains_key(CONTENT_LENGTH)
        && let Ok(hv) = HeaderValue::from_str(&body.len().to_string())
    {
        headers.insert(CONTENT_LENGTH, hv);
    }

    let tcp = match resolve_and_connect(host, port, ssrf_policy).await {
        Ok(s) => s,
        Err(ProxyError::SsrfBlocked { ip, reason }) => {
            return error_response(
                StatusCode::FORBIDDEN,
                format!("latch: SSRF blocked `{host}` ({ip}: {reason})"),
            );
        }
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("latch: upstream dial failed: {e}"),
            );
        }
    };

    let Ok(uri) = path_and_query.parse::<Uri>() else {
        return error_response(StatusCode::BAD_REQUEST, "latch: invalid upstream URI");
    };
    let mut req_builder = Request::builder().method(method.clone()).uri(uri);
    for (k, v) in &headers {
        req_builder = req_builder.header(k, v);
    }
    let Ok(out_req) = req_builder.body(Full::new(body)) else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "latch: failed to construct upstream request",
        );
    };

    let upstream_resp = if scheme.eq_ignore_ascii_case("https") {
        let server_name = match ServerName::try_from(host.to_owned()) {
            Ok(sn) => sn,
            Err(_) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: invalid TLS server name `{host}`"),
                );
            }
        };
        let connector = TlsConnector::from(Arc::clone(tls_config));
        let tls_stream = match connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: upstream TLS handshake failed: {e}"),
                );
            }
        };
        let (mut sender, conn) = match client_http1::handshake(TokioIo::new(tls_stream)).await {
            Ok(pair) => pair,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: upstream HTTP/1 handshake failed: {e}"),
                );
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(out_req).await {
            Ok(r) => r,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: upstream request failed: {e}"),
                );
            }
        }
    } else {
        let (mut sender, conn) = match client_http1::handshake(TokioIo::new(tcp)).await {
            Ok(pair) => pair,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: upstream HTTP/1 handshake failed: {e}"),
                );
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(out_req).await {
            Ok(r) => r,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: upstream request failed: {e}"),
                );
            }
        }
    };

    let status = upstream_resp.status();
    if status == StatusCode::PARTIAL_CONTENT {
        return error_response(
            StatusCode::BAD_GATEWAY,
            "latch: upstream returned 206 Partial Content; rejected to protect secret redaction",
        );
    }

    for ce in upstream_resp.headers().get_all(CONTENT_ENCODING) {
        let Ok(raw_ce) = ce.to_str() else {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "latch: non-ASCII upstream Content-Encoding header; rejected",
            );
        };
        for token in raw_ce.split(',') {
            let enc_str = token.trim().to_ascii_lowercase();
            if !enc_str.is_empty() && enc_str != "identity" {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("latch: unrecognized upstream Content-Encoding `{enc_str}`; rejected"),
                );
            }
        }
    }

    let mut resp_headers = upstream_resp.headers().clone();
    if status.is_redirection() {
        if block_redirects {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "latch: upstream redirect blocked by policy",
            );
        }
        resp_headers.remove(AUTHORIZATION);
        resp_headers.remove(COOKIE);
        resp_headers.remove(SET_COOKIE);
    }

    strip_hop_by_hop_headers(&mut resp_headers);
    let Ok(mut needles) = state.secret_registry.read().map(|reg| reg.all_needles()) else {
        return error_response(
            StatusCode::BAD_GATEWAY,
            "latch: secret registry unavailable",
        );
    };
    if let Some(secret) = route.and_then(|r| r.run_secret()) {
        needles.extend(crate::redactor::compute_secret_variants(secret.as_str()));
    }
    if let Some(token) = runtime_token
        && !needles.iter().any(|needle| needle == token.as_bytes())
    {
        needles.extend(crate::redactor::compute_secret_variants(token.as_str()));
        needles.push(token.as_bytes().to_vec());
    }
    redact_response_headers(&mut resp_headers, &needles);

    if oauth_capture_matched || global_oauth_guard {
        let body_bytes =
            match collect_bounded_body(upstream_resp.into_body(), MAX_OAUTH_RESPONSE_BYTES).await {
                Ok(b) => b,
                Err(e) => return error_response(StatusCode::BAD_GATEWAY, e.to_string()),
            };
        let scope_name = cap_id.map_or("unmatched", CapId::as_str);
        match inspect_and_capture(scope_name, &body_bytes, oauth_capture_matched) {
            Ok(captured) => {
                if let Ok(mut reg) = state.secret_registry.write() {
                    if let Some((ph, tok)) = &captured.captured.access_token {
                        reg.register_runtime(ph.clone(), tok);
                    }
                    if let Some((ph, tok)) = &captured.captured.refresh_token {
                        reg.register_runtime(ph.clone(), tok);
                    }
                    if let Some((ph, tok)) = &captured.captured.id_token {
                        reg.register_runtime(ph.clone(), tok);
                    }
                }
                if let Some(cid) = cap_id
                    && let Ok(mut map) = state.oauth_tokens.write()
                {
                    let cid_str = cid.as_str().to_owned();
                    let host_lower = host.to_ascii_lowercase();
                    for entry in [
                        &captured.captured.access_token,
                        &captured.captured.refresh_token,
                        &captured.captured.id_token,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        map.insert(
                            entry.0.clone(),
                            CapturedOAuthEntry {
                                cap_id: cid_str.clone(),
                                host_lower: host_lower.clone(),
                                secret: entry.1.clone(),
                            },
                        );
                    }
                }
                if let (Some(cb), Some(cid)) = (&state.oauth_capture_cb, cap_id)
                    && !captured.captured.is_empty()
                {
                    cb(cid, &captured.captured);
                }

                for (_, token) in [
                    &captured.captured.access_token,
                    &captured.captured.refresh_token,
                    &captured.captured.id_token,
                ]
                .into_iter()
                .flatten()
                {
                    needles.extend(crate::redactor::compute_secret_variants(token.as_str()));
                }
                let mut redactor = StreamingRedactor::new(needles);
                let mut final_bytes = redactor.push_chunk(&captured.rewritten_body);
                final_bytes.extend_from_slice(&redactor.finish());

                resp_headers.remove(CONTENT_LENGTH);
                if let Ok(hv) = HeaderValue::from_str(&final_bytes.len().to_string()) {
                    resp_headers.insert(CONTENT_LENGTH, hv);
                }
                let mut resp = Response::new(full_body(final_bytes));
                *resp.status_mut() = status;
                *resp.headers_mut() = resp_headers;
                return resp;
            }
            Err(ProxyError::BadGateway(msg)) => {
                return error_response(StatusCode::BAD_GATEWAY, format!("latch: {msg}"));
            }
            Err(e) => {
                return error_response(StatusCode::BAD_GATEWAY, format!("latch: {e}"));
            }
        }
    }

    let redactor = StreamingRedactor::new(needles);
    resp_headers.remove(CONTENT_LENGTH);

    let incoming_body = upstream_resp.into_body();
    let redacted_stream = stream::unfold(
        (incoming_body, redactor, false),
        |(mut body, mut redactor, finished)| async move {
            if finished {
                return None;
            }
            loop {
                match body.frame().await {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            let emitted = redactor.push_chunk(&data);
                            if !emitted.is_empty() {
                                return Some((
                                    Ok::<Frame<Bytes>, std::io::Error>(Frame::data(Bytes::from(
                                        emitted,
                                    ))),
                                    (body, redactor, false),
                                ));
                            }
                        }
                    }
                    Some(Err(e)) => {
                        return Some((
                            Err(std::io::Error::other(e.to_string())),
                            (body, redactor, true),
                        ));
                    }
                    None => {
                        let tail = redactor.finish();
                        if !tail.is_empty() {
                            return Some((
                                Ok(Frame::data(Bytes::from(tail))),
                                (body, redactor, true),
                            ));
                        }
                        return None;
                    }
                }
            }
        },
    );

    let boxed_body: ProxyBody = StreamBody::new(redacted_stream).boxed();
    let mut resp = Response::new(boxed_body);
    *resp.status_mut() = status;
    *resp.headers_mut() = resp_headers;
    resp
}

fn redact_response_headers(headers: &mut HeaderMap, needles: &[Vec<u8>]) {
    if needles.is_empty() {
        return;
    }
    let keys: Vec<HeaderName> = headers.keys().cloned().collect();
    for key in keys {
        let mut updated = Vec::new();
        let mut changed = false;
        for val in headers.get_all(&key) {
            let raw = val.as_bytes();
            let mut red = StreamingRedactor::new(needles.to_vec());
            let mut out = red.push_chunk(raw);
            out.extend_from_slice(&red.finish());
            if out != raw {
                changed = true;
            }
            if let Ok(hv) = HeaderValue::from_bytes(&out) {
                updated.push(hv);
            }
        }
        if changed {
            headers.remove(&key);
            for hv in updated {
                headers.append(&key, hv);
            }
        }
    }
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let extra_names: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim().as_bytes()).ok())
        .collect();

    for name in [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        PROXY_AUTHORIZATION,
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-connection"),
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    for name in extra_names {
        headers.remove(name);
    }
}

async fn collect_bounded_body(body: Incoming, limit: usize) -> Result<Bytes, ProxyError> {
    let mut out = Vec::new();
    let mut body = body;
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| ProxyError::Http(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > limit {
                return Err(ProxyError::Http(format!(
                    "body exceeds maximum size of {limit} bytes"
                )));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

fn headers_to_vec(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect()
}

fn build_canonical_url(scheme: &str, host: &str, port: u16, path_and_query: &str) -> String {
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let path_norm = if path_and_query.starts_with('/') {
        path_and_query.to_owned()
    } else {
        format!("/{path_and_query}")
    };
    if port == default_port {
        format!("{scheme}://{host}{path_norm}")
    } else {
        format!("{scheme}://{host}:{port}{path_norm}")
    }
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(bracket_rest) = authority.strip_prefix('[')
        && let Some((ipv6, after)) = bracket_rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (ipv6, port);
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, Some(port)),
            Err(_) => (authority, None),
        },
        None => (authority, None),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(['[', ']']);
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn extract_lease_token(headers: &HeaderMap, kind: ProxyKind) -> Option<String> {
    if let Some(raw) = headers.get("x-latch-lease").and_then(|v| v.to_str().ok()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if kind == ProxyKind::Forward
        && let Some(raw) = headers
            .get(PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
    {
        let trimmed = raw.trim();
        if let Some(bearer) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let tok = bearer.trim();
            if !tok.is_empty() {
                return Some(tok.to_owned());
            }
        } else if let Some(basic) = trimmed
            .strip_prefix("Basic ")
            .or_else(|| trimmed.strip_prefix("basic "))
            && let Ok(decoded_bytes) = STANDARD.decode(basic.trim())
            && let Ok(decoded) = String::from_utf8(decoded_bytes)
        {
            let tok = match decoded.split_once(':') {
                Some((_, pass)) if !pass.is_empty() => pass,
                Some((user, _)) => user,
                None => decoded.as_str(),
            };
            if !tok.is_empty() {
                return Some(tok.to_owned());
            }
        }
    }
    None
}

fn extract_slot_header_lease_token(
    headers: &HeaderMap,
    injection: &CredentialInjection,
) -> Option<String> {
    let CredentialInjection::InjectHeader {
        header_name,
        prefix,
        ..
    } = injection
    else {
        return None;
    };
    let raw = headers.get(header_name.as_str())?.to_str().ok()?.trim();
    let candidate = if prefix.trim().is_empty() {
        raw
    } else {
        let head = raw.get(..prefix.len())?;
        if !head.eq_ignore_ascii_case(prefix) {
            return None;
        }
        raw.get(prefix.len()..)?
    };
    let tok = candidate.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_owned())
    }
}

fn substitute_body_field(
    headers: &mut HeaderMap,
    body: &[u8],
    field_name: &str,
    placeholder: &str,
    secret: &str,
) -> Result<Bytes, Response<ProxyBody>> {
    let slot = InjectionSlot::BodyField(field_name.to_owned());
    let marker = placeholder::Placeholder {
        slot: &slot,
        raw: placeholder,
    };
    marker
        .check(headers, "", body)
        .and_then(|found| found.ok_or(placeholder::Misplaced))
        .and_then(|found| found.replace_body(headers, body, secret))
        .map_err(|_| {
            error_response(
                StatusCode::FORBIDDEN,
                "latch: missing or misplaced body placeholder",
            )
        })
}

fn extract_action_hints(headers: &HeaderMap, body: &[u8]) -> Vec<String> {
    let mut hints = Vec::new();
    for val in headers.get_all("x-amz-target") {
        if let Ok(s) = val.to_str() {
            hints.push(s.to_owned());
        }
    }
    if !body.is_empty() {
        for (k, v) in url::form_urlencoded::parse(body) {
            if k.eq_ignore_ascii_case("action") {
                hints.push(v.into_owned());
            }
        }
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    mod run;

    #[test]
    fn body_field_substitution_is_surgical_and_recomputes_content_length()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("999"));

        let placeholder = "ph_short";
        let secret = "much-longer-real-secret-value-1234567890";
        let body = br#"{"api_key":"ph_short","other":"keep-me"}"#;

        let out = substitute_body_field(&mut headers, body, "api_key", placeholder, secret)
            .map_err(|_| "expected surgical substitution to succeed")?;
        let parsed: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(parsed["api_key"], secret);
        assert_eq!(parsed["other"], "keep-me");
        assert_eq!(
            headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some(out.len().to_string().as_str())
        );

        let exfil_body = br#"{"api_key":"ph_short","leak":"ph_short"}"#;
        let exfil_res =
            substitute_body_field(&mut headers, exfil_body, "api_key", placeholder, secret);
        assert!(exfil_res.is_err());

        let mut form_headers = HeaderMap::new();
        form_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let form_out = substitute_body_field(
            &mut form_headers,
            b"client_secret=ph_short&grant_type=client_credentials",
            "client_secret",
            placeholder,
            secret,
        )
        .map_err(|_| "expected form substitution to succeed")?;
        let form_str = String::from_utf8(form_out.to_vec())?;
        assert!(form_str.contains(secret));
        assert_eq!(
            form_headers
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(form_out.len().to_string().as_str())
        );

        let form_exfil = substitute_body_field(
            &mut form_headers,
            b"client_secret=ph_short&note=ph_short",
            "client_secret",
            placeholder,
            secret,
        );
        assert!(form_exfil.is_err());
        Ok(())
    }

    const REAL_UPSTREAM_SECRET: &str = "hf_real_upstream_secret_0123456789";
    const LEASE_HF: &str = "lease-token-for-hf-bearer-route";
    const LEASE_KEY: &str = "lease-token-for-x-api-key-route";

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type Headers<'a> = &'a [(&'a str, &'a str)];

    struct TokenAuthorizer {
        grants: Vec<(&'static str, &'static str)>,
        seen: std::sync::Mutex<Vec<AuthContext>>,
    }

    impl TokenAuthorizer {
        fn new(grants: Vec<(&'static str, &'static str)>) -> Arc<Self> {
            Arc::new(Self {
                grants,
                seen: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<(String, Option<String>)> {
            self.seen
                .lock()
                .map(|g| {
                    g.iter()
                        .map(|ctx| (ctx.cap_id.as_str().to_owned(), ctx.lease_token.clone()))
                        .collect()
                })
                .unwrap_or_default()
        }
    }

    impl ProxyAuthorizer for TokenAuthorizer {
        fn authorize(&self, ctx: &AuthContext) -> AuthDecision {
            if let Ok(mut g) = self.seen.lock() {
                g.push(ctx.clone());
            }
            let allowed = ctx.lease_token.as_deref().is_some_and(|tok| {
                self.grants
                    .iter()
                    .any(|(cap, t)| *cap == ctx.cap_id.as_str() && *t == tok)
            });
            AuthDecision {
                allowed,
                decision: if allowed {
                    DecisionCode::Ok
                } else {
                    DecisionCode::LeaseRevoked
                },
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: None,
            }
        }

        fn record_event(
            &self,
            _ctx: &AuthContext,
            _decision: DecisionCode,
            _lease_id: Option<String>,
        ) {
        }
    }

    fn http_rule(host: &str, port: u16, slot_header: &str) -> HttpPolicyRule {
        HttpPolicyRule {
            scheme: "http".to_owned(),
            host: host.to_owned(),
            port,
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            path_glob: "/**".to_owned(),
            slot: InjectionSlot::Header(slot_header.to_owned()),
            allow_credential_minting: false,
        }
    }

    fn reverse_route(
        prefix: &str,
        cap: &str,
        policy: HttpPolicyRule,
        injection: CredentialInjection,
        allow_private_ip: bool,
    ) -> Result<ReverseRoute, Box<dyn std::error::Error>> {
        Ok(ReverseRoute {
            service_prefix: prefix.to_owned(),
            cap_id: CapId::new(cap)?,
            verb: CapVerb::Http,
            policy,
            injection,
            oauth_capture: false,
            block_redirects: false,
            upstream_base_path: String::new(),
            allow_private_ip,
            max_request_body_bytes: None,
        })
    }

    fn inject_header(header_name: &str, prefix: &str) -> CredentialInjection {
        CredentialInjection::InjectHeader {
            secret_id: format!("test:{header_name}"),
            header_name: header_name.to_owned(),
            prefix: prefix.to_owned(),
            secret: SecretString::from(REAL_UPSTREAM_SECRET.to_owned()),
        }
    }

    fn shared_state(
        routing: ProxyRoutingTable,
        ssrf_policy: SsrfPolicy,
        authorizer: Arc<dyn ProxyAuthorizer>,
    ) -> Result<Arc<ProxySharedState>, Box<dyn std::error::Error>> {
        let mut registry = SecretRegistry::new();
        registry.register(
            "test:secret",
            &SecretString::from(REAL_UPSTREAM_SECRET.to_owned()),
        );
        Ok(Arc::new(ProxySharedState {
            run_registry: Arc::default(),
            routing: Arc::new(RwLock::new(routing)),
            secret_registry: Arc::new(RwLock::new(registry)),
            oauth_tokens: Arc::new(RwLock::new(HashMap::new())),
            ssrf_policy,
            upstream_tls: crate::ca::build_upstream_tls_config(&[])?,
            session_ca: Arc::new(SessionCa::generate()?),
            authorizer,
            oauth_capture_cb: None,
            listener_scope: None,
            allowed_caps: None,
            scope_revocation: None,
            connection_drain: None,
        }))
    }

    async fn send(
        proxy: SocketAddr,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> Result<(u16, String), Box<dyn std::error::Error>> {
        send_body(proxy, method, uri, headers, Bytes::new()).await
    }

    async fn send_body(
        proxy: SocketAddr,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<(u16, String), Box<dyn std::error::Error>> {
        let tcp = tokio::net::TcpStream::connect(proxy).await?;
        let (mut sender, conn) = client_http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let resp = sender.send_request(builder.body(Full::new(body))?).await?;
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await?.to_bytes();
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    async fn assert_passes_ssrf(
        proxy: SocketAddr,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> TestResult {
        let outcome = tokio::time::timeout(
            std::time::Duration::from_millis(1500),
            send(proxy, method, uri, headers),
        )
        .await;
        if let Ok(res) = outcome {
            let (status, body) = res?;
            assert!(
                !body.contains("SSRF blocked"),
                "expected {uri} to pass the SSRF guard, got {status}: {body}"
            );
            assert_eq!(status, 502, "unexpected response for {uri}: {body}");
        }
        Ok(())
    }

    async fn spawn_echo_upstream() -> Result<SocketAddr, Box<dyn std::error::Error>> {
        async fn echo(
            headers: axum::http::HeaderMap,
            body: axum::body::Bytes,
        ) -> axum::Json<serde_json::Value> {
            let get = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned()
            };
            let all: Vec<String> = headers
                .iter()
                .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())))
                .collect();
            axum::Json(serde_json::json!({
                "bearer_is_real": get("authorization") == format!("Bearer {REAL_UPSTREAM_SECRET}"),
                "api_key_is_real": get("x-api-key") == REAL_UPSTREAM_SECRET,
                "has_latch_lease": headers.contains_key("x-latch-lease"),
                "body_len": body.len(),
                "all_headers": all,
            }))
        }
        let app = axum::Router::new()
            .route("/echo", axum::routing::any(echo))
            .route("/", axum::routing::any(echo))
            .layer(axum::extract::DefaultBodyLimit::disable());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn private_ip_opt_in_is_scoped_to_its_configured_route() -> TestResult {
        let mut routing = ProxyRoutingTable::default();
        let routes = [
            ("tail-ok", "10.255.255.1", true),
            ("tail-strict", "100.89.213.27", false),
            ("tail-imds", "169.254.169.254", true),
            ("tail-alibaba", "100.100.100.200", true),
            ("tail-loop", "127.0.0.1", true),
            ("tail-linklocal", "169.254.10.10", true),
            ("tail-zero", "0.0.0.1", true),
        ];
        for (prefix, host, allow) in routes {
            routing.reverse_routes.insert(
                prefix.to_owned(),
                reverse_route(
                    prefix,
                    &format!("sparks.{prefix}"),
                    http_rule(host, 9, "Authorization"),
                    CredentialInjection::None,
                    allow,
                )?,
            );
        }
        routing.forward_routes.push(ForwardRoute {
            cap_id: CapId::new("sparks.forward")?,
            verb: CapVerb::Http,
            policy: http_rule("10.255.255.1", 9, "Authorization"),
            injection: CredentialInjection::None,
            oauth_capture: false,
            block_redirects: false,
            allow_private_ip: true,
            max_request_body_bytes: None,
        });
        let state = shared_state(routing, SsrfPolicy::default(), Arc::new(AllowAllAuthorizer))?;
        assert!(!state.ssrf_policy.allow_private_ips);
        let rev = ReverseProxyServer::bind("127.0.0.1:0".parse()?, Arc::clone(&state)).await?;
        let fwd = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state).await?;
        let host = [("Host", "127.0.0.1")];

        assert_passes_ssrf(rev.local_addr, "GET", "/tail-ok/echo", &host).await?;

        for (prefix, reason) in [
            ("tail-strict", "private RFC1918/CGNAT address"),
            ("tail-imds", "cloud metadata endpoint"),
            ("tail-alibaba", "cloud metadata endpoint"),
            ("tail-loop", "loopback address"),
            ("tail-linklocal", "link-local address"),
            ("tail-zero", "0.0.0.0/8"),
        ] {
            let (status, body) =
                send(rev.local_addr, "GET", &format!("/{prefix}/echo"), &host).await?;
            assert_eq!(status, 403, "{prefix}: {body}");
            assert!(body.contains("SSRF blocked"), "{prefix}: {body}");
            assert!(body.contains(reason), "{prefix}: {body}");
        }

        assert_passes_ssrf(
            fwd.local_addr,
            "GET",
            "http://10.255.255.1:9/echo",
            &[("Host", "10.255.255.1:9")],
        )
        .await?;
        let (status, body) = send(
            fwd.local_addr,
            "GET",
            "http://10.255.255.2:9/echo",
            &[("Host", "10.255.255.2:9")],
        )
        .await?;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("private RFC1918/CGNAT address"), "{body}");
        let (status, body) = send(
            fwd.local_addr,
            "CONNECT",
            "100.89.213.27:443",
            &[("Host", "100.89.213.27:443")],
        )
        .await?;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("private RFC1918/CGNAT address"), "{body}");

        rev.shutdown().await;
        fwd.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn reverse_proxy_reads_lease_from_inject_header_slot_and_overwrites_it() -> TestResult {
        let upstream = spawn_echo_upstream().await?;
        let mut routing = ProxyRoutingTable::default();
        routing.reverse_routes.insert(
            "hf".to_owned(),
            reverse_route(
                "hf",
                "hf.api",
                http_rule("127.0.0.1", upstream.port(), "Authorization"),
                inject_header("Authorization", "Bearer "),
                false,
            )?,
        );
        routing.reverse_routes.insert(
            "key".to_owned(),
            reverse_route(
                "key",
                "key.api",
                http_rule("127.0.0.1", upstream.port(), "x-api-key"),
                inject_header("x-api-key", ""),
                false,
            )?,
        );
        let authorizer = TokenAuthorizer::new(vec![("hf.api", LEASE_HF), ("key.api", LEASE_KEY)]);
        let state = shared_state(
            routing,
            SsrfPolicy {
                allow_loopback: true,
                allow_private_ips: false,
                allowed_ips: Vec::new(),
            },
            Arc::clone(&authorizer) as Arc<dyn ProxyAuthorizer>,
        )?;
        let rev = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state).await?;
        let addr = rev.local_addr;
        let bearer_hf = format!("Bearer {LEASE_HF}");

        let (status, body) = send(
            addr,
            "GET",
            "/hf/echo",
            &[("Host", "127.0.0.1"), ("Authorization", &bearer_hf)],
        )
        .await?;
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(json["bearer_is_real"], true, "{body}");
        assert_eq!(json["has_latch_lease"], false, "{body}");
        assert!(!body.contains(LEASE_HF), "{body}");

        let (status, body) = send(
            addr,
            "GET",
            "/hf/echo",
            &[
                ("Host", "localhost"),
                ("Authorization", &format!("bearer   {LEASE_HF}  ")),
            ],
        )
        .await?;
        assert_eq!(status, 200, "{body}");

        let (status, body) = send(
            addr,
            "GET",
            "/key/echo",
            &[("Host", "127.0.0.1"), ("x-api-key", LEASE_KEY)],
        )
        .await?;
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(json["api_key_is_real"], true, "{body}");
        assert!(!body.contains(LEASE_KEY), "{body}");

        let (status, body) = send(
            addr,
            "GET",
            "/hf/echo",
            &[
                ("Host", "127.0.0.1"),
                ("x-latch-lease", LEASE_HF),
                ("Authorization", "Bearer some-unrelated-junk"),
            ],
        )
        .await?;
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(json["bearer_is_real"], true, "{body}");
        assert_eq!(json["has_latch_lease"], false, "{body}");

        let denied: [(&str, Vec<(&str, String)>); 8] = [
            (
                "/hf/echo",
                vec![("Authorization", "Bearer bogus-token".to_owned())],
            ),
            (
                "/hf/echo",
                vec![("Authorization", format!("Bearer {LEASE_KEY}"))],
            ),
            ("/key/echo", vec![("x-api-key", LEASE_HF.to_owned())]),
            (
                "/hf/echo",
                vec![("Authorization", format!("Bearer{LEASE_HF}"))],
            ),
            (
                "/hf/echo",
                vec![("Authorization", format!("Token {LEASE_HF}"))],
            ),
            ("/hf/echo", vec![("Authorization", "Bearer ".to_owned())]),
            (
                "/hf/echo",
                vec![
                    ("x-latch-lease", "stale-lease".to_owned()),
                    ("Authorization", bearer_hf.clone()),
                ],
            ),
            ("/hf/echo", vec![("x-api-key", LEASE_HF.to_owned())]),
        ];
        for (path, extra) in &denied {
            let mut headers: Vec<(&str, &str)> = vec![("Host", "127.0.0.1")];
            headers.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
            let (status, body) = send(addr, "GET", path, &headers).await?;
            assert_eq!(status, 403, "{path} {extra:?}: {body}");
        }

        let seen = authorizer.seen();
        assert!(seen.contains(&("hf.api".to_owned(), Some("stale-lease".to_owned()))));
        assert!(seen.contains(&("hf.api".to_owned(), None)));

        let leaked = format!("Bearer {REAL_UPSTREAM_SECRET}");
        let before = authorizer.seen().len();
        let (status, body) = send(
            addr,
            "GET",
            "/hf/echo",
            &[("Host", "127.0.0.1"), ("Authorization", &leaked)],
        )
        .await?;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("exfiltration blocked"), "{body}");
        assert_eq!(authorizer.seen().len(), before);

        for headers in [
            vec![
                ("Host", "127.0.0.1"),
                ("Origin", "https://evil.example"),
                ("Authorization", bearer_hf.as_str()),
            ],
            vec![
                ("Host", "evil.attacker.example"),
                ("Authorization", bearer_hf.as_str()),
            ],
        ] {
            let (status, body) = send(addr, "GET", "/hf/echo", &headers).await?;
            assert_eq!(status, 403, "{body}");
        }
        assert_eq!(authorizer.seen().len(), before);

        rev.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn forward_proxy_never_reads_lease_from_slot_header() -> TestResult {
        let upstream = spawn_echo_upstream().await?;
        let mut routing = ProxyRoutingTable::default();
        routing.forward_routes.push(ForwardRoute {
            cap_id: CapId::new("hf.api")?,
            verb: CapVerb::Http,
            policy: http_rule("127.0.0.1", upstream.port(), "Authorization"),
            injection: inject_header("Authorization", "Bearer "),
            oauth_capture: false,
            block_redirects: false,
            allow_private_ip: false,
            max_request_body_bytes: None,
        });
        routing.strict_mode = true;
        let authorizer = TokenAuthorizer::new(vec![("hf.api", LEASE_HF)]);
        let state = shared_state(
            routing,
            SsrfPolicy {
                allow_loopback: true,
                allow_private_ips: false,
                allowed_ips: Vec::new(),
            },
            Arc::clone(&authorizer) as Arc<dyn ProxyAuthorizer>,
        )?;
        let fwd = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state).await?;
        let uri = format!("http://127.0.0.1:{}/echo", upstream.port());
        let host = format!("127.0.0.1:{}", upstream.port());
        let bearer_hf = format!("Bearer {LEASE_HF}");

        let (status, body) = send(
            fwd.local_addr,
            "GET",
            &uri,
            &[
                ("Host", host.as_str()),
                ("Authorization", bearer_hf.as_str()),
            ],
        )
        .await?;
        assert_eq!(status, 403, "{body}");
        assert_eq!(authorizer.seen(), vec![("hf.api".to_owned(), None)]);

        let (status, body) = send(
            fwd.local_addr,
            "GET",
            &uri,
            &[
                ("Host", host.as_str()),
                ("Proxy-Authorization", bearer_hf.as_str()),
                ("Authorization", "Bearer agent-placeholder"),
            ],
        )
        .await?;
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(json["bearer_is_real"], true, "{body}");

        fwd.shutdown().await;
        Ok(())
    }

    #[test]
    fn request_body_limit_defaults_and_clamps_to_ceiling() {
        assert_eq!(request_body_limit(None), DEFAULT_MAX_REQUEST_BODY_BYTES);
        assert_eq!(request_body_limit(Some(1024)), 1024);
        assert_eq!(
            request_body_limit(Some(MAX_CONFIGURABLE_REQUEST_BODY_BYTES)),
            MAX_CONFIGURABLE_REQUEST_BODY_BYTES
        );
        assert_eq!(
            request_body_limit(Some(usize::MAX)),
            MAX_CONFIGURABLE_REQUEST_BODY_BYTES
        );
    }

    #[tokio::test]
    async fn per_route_body_limit_applies_only_to_its_route() -> TestResult {
        const SMALL: usize = 1024;
        const LARGE: usize = DEFAULT_MAX_REQUEST_BODY_BYTES + 64 * 1024;
        let upstream = spawn_echo_upstream().await?;
        let policy = || http_rule("127.0.0.1", upstream.port(), "Authorization");
        let mut routing = ProxyRoutingTable::default();
        for (prefix, max) in [
            ("small", Some(SMALL)),
            ("blend", Some(LARGE)),
            ("plain", None),
        ] {
            let mut route = reverse_route(
                prefix,
                &format!("body.{prefix}"),
                policy(),
                CredentialInjection::None,
                false,
            )?;
            route.max_request_body_bytes = max;
            routing.reverse_routes.insert(prefix.to_owned(), route);
        }
        routing.forward_routes.push(ForwardRoute {
            cap_id: CapId::new("body.forward")?,
            verb: CapVerb::Http,
            policy: policy(),
            injection: CredentialInjection::None,
            oauth_capture: false,
            block_redirects: false,
            allow_private_ip: false,
            max_request_body_bytes: Some(SMALL),
        });
        let state = shared_state(
            routing,
            SsrfPolicy {
                allow_loopback: true,
                allow_private_ips: false,
                allowed_ips: Vec::new(),
            },
            Arc::new(AllowAllAuthorizer),
        )?;
        let rev = ReverseProxyServer::bind("127.0.0.1:0".parse()?, Arc::clone(&state)).await?;
        let fwd = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state).await?;
        let rev_host = [("Host", "127.0.0.1")];
        let fwd_uri = format!("http://127.0.0.1:{}/echo", upstream.port());
        let fwd_host_value = format!("127.0.0.1:{}", upstream.port());
        let fwd_host = [("Host", fwd_host_value.as_str())];
        let payload = Bytes::from(vec![b'a'; LARGE + 1]);

        let cases: [(SocketAddr, &str, Headers<'_>, usize, u16); 10] = [
            (rev.local_addr, "/small/echo", &rev_host, SMALL, 200),
            (rev.local_addr, "/small/echo", &rev_host, SMALL + 1, 413),
            (rev.local_addr, "/plain/echo", &rev_host, SMALL + 1, 200),
            (
                rev.local_addr,
                "/plain/echo",
                &rev_host,
                DEFAULT_MAX_REQUEST_BODY_BYTES,
                200,
            ),
            (
                rev.local_addr,
                "/plain/echo",
                &rev_host,
                DEFAULT_MAX_REQUEST_BODY_BYTES + 1,
                413,
            ),
            (
                rev.local_addr,
                "/blend/echo",
                &rev_host,
                DEFAULT_MAX_REQUEST_BODY_BYTES + 1,
                200,
            ),
            (rev.local_addr, "/blend/echo", &rev_host, LARGE + 1, 413),
            (
                rev.local_addr,
                "/missing/echo",
                &rev_host,
                DEFAULT_MAX_REQUEST_BODY_BYTES + 1,
                413,
            ),
            (fwd.local_addr, &fwd_uri, &fwd_host, SMALL, 200),
            (fwd.local_addr, &fwd_uri, &fwd_host, SMALL + 1, 413),
        ];
        for (proxy, uri, headers, len, expected) in cases {
            let (status, body) =
                send_body(proxy, "POST", uri, headers, payload.slice(..len)).await?;
            assert_eq!(status, expected, "{uri} len={len}: {body}");
            if expected == 200 {
                let json: serde_json::Value = serde_json::from_str(&body)?;
                assert_eq!(json["body_len"], len, "{uri}: {body}");
            } else {
                assert!(body.contains("body exceeds maximum size"), "{uri}: {body}");
            }
        }

        rev.shutdown().await;
        fwd.shutdown().await;
        Ok(())
    }

    #[test]
    fn slot_header_lease_extraction_requires_inject_header_and_exact_prefix() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer  tok-123 "));
        headers.insert("x-api-key", HeaderValue::from_static("  key-tok "));
        let bearer = inject_header("Authorization", "Bearer ");
        let api_key = inject_header("x-api-key", "");
        assert_eq!(
            extract_slot_header_lease_token(&headers, &bearer).as_deref(),
            Some("tok-123")
        );
        assert_eq!(
            extract_slot_header_lease_token(&headers, &api_key).as_deref(),
            Some("key-tok")
        );
        assert_eq!(
            extract_slot_header_lease_token(&headers, &CredentialInjection::None),
            None
        );
        let swap = CredentialInjection::PlaceholderSwap {
            secret_id: "swap".to_owned(),
            placeholder: "ph".to_owned(),
            slot: InjectionSlot::Header("Authorization".to_owned()),
            secret: SecretString::from("s".to_owned()),
        };
        assert_eq!(extract_slot_header_lease_token(&headers, &swap), None);

        for raw in ["Bearertok-123", "Basic tok-123", "Bearer", "Bearer    "] {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, HeaderValue::from_static(raw));
            assert_eq!(extract_slot_header_lease_token(&h, &bearer), None, "{raw}");
        }
        let mut h = HeaderMap::new();
        h.insert("x-api-key", HeaderValue::from_static("   "));
        assert_eq!(extract_slot_header_lease_token(&h, &api_key), None);
        assert_eq!(
            extract_slot_header_lease_token(&HeaderMap::new(), &api_key),
            None
        );
    }
}
