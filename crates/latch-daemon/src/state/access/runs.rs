use super::*;
use latch_platform::process_info;
use latch_policy::{
    HttpPolicyRule, HttpRequestTarget, InjectionSlot, match_http_request,
    matcher::path_glob_matches,
};
use latch_protocol::{AdhocRouteSpec, EnvRefSpec, HttpRunMode, RunOpenedPayload};
use latch_proxy::{
    EphemeralPlaceholder, MAX_CONFIGURABLE_REQUEST_BODY_BYTES, RunBoundRoute, RunProxyGrant,
    SsrfPolicy, check_ip_allowed,
};
use url::Url;

#[derive(Default)]
pub(crate) struct Open {
    pub cap_ids: Vec<CapId>,
    pub adhoc_routes: Vec<AdhocRouteSpec>,
    pub mode: HttpRunMode,
    pub env_refs: Vec<EnvRefSpec>,
    pub capture_id: Option<String>,
    pub item_id: Option<String>,
    pub vault_id: Option<String>,
    pub field: Option<String>,
    pub env_var: Option<String>,
    pub stdin: bool,
    pub command: Vec<String>,
}

/// A run source whose secret latchd releases into the child's env or stdin instead of
/// brokering it through a route: a blind capture, one vault item field, or one `exec`
/// capability on stdin.
enum Release {
    Capture(String),
    Item(String),
    CapStdin,
}

impl Open {
    /// Picks the released-secret source, if any, and refuses combinations that would mix it
    /// with routes, env refs, a proxy facade, or another source.
    fn release(&self) -> CaptureResult<Option<Release>> {
        let conflict = |reason: &str| Err(capture_denied(reason));
        let brokered = !self.adhoc_routes.is_empty()
            || !self.env_refs.is_empty()
            || self.mode != HttpRunMode::Auto;
        if (self.vault_id.is_some() || self.field.is_some()) && self.item_id.is_none() {
            return conflict("run field or vault requires a vault item");
        }
        let source = match (self.capture_id.clone(), self.item_id.clone()) {
            (Some(_), Some(_)) => return conflict("run takes a capture or a vault item, not both"),
            (Some(id), None) => Release::Capture(id),
            (None, Some(id)) => Release::Item(id),
            (None, None) => {
                if self.env_var.is_some() {
                    return conflict("run env_var requires a capture or a vault item");
                }
                if !self.stdin {
                    return Ok(None);
                }
                if brokered {
                    return conflict("stdin delivery takes exactly one exec capability");
                }
                return Ok(Some(Release::CapStdin));
            }
        };
        if brokered || !self.cap_ids.is_empty() {
            return conflict(
                "a capture or vault item run takes no capabilities, routes, or env refs",
            );
        }
        Ok(Some(source))
    }
}

// Run authority belongs to this connection, not to the session string or the PID.
pub(crate) struct Control<'a> {
    state: &'a Arc<DaemonState>,
    run: Option<(String, String, Zeroizing<String>)>,
}
impl Drop for Control<'_> {
    fn drop(&mut self) {
        self.release();
    }
}
impl<'a> Control<'a> {
    pub(crate) fn new(state: &'a Arc<DaemonState>) -> Self {
        Self { state, run: None }
    }
    pub(crate) fn owns(&self, id: &str, session: &str) -> bool {
        self.run
            .as_ref()
            .is_some_and(|(r, s, _)| r == id && s == session)
    }
    fn release(&mut self) {
        if let Some((id, _, _)) = self.run.take() {
            if let Ok(mut applied) = self.state.applied_policy.lock() {
                applied.runs.remove(&id);
            }
            self.state.run_registry.revoke_run(&id);
            self.state.taint_table.unregister(&id);
            if let Ok(mut scopes) = self.state.route_scopes.lock() {
                scopes.retain(|_, s| s.run != id);
            }
        }
    }
    pub(crate) fn close(&mut self, session: &str, run_id: String) -> ResultPayload {
        if !self.owns(&run_id, session) {
            return Err((DecisionCode::Forbidden, "not the run owner".into()));
        }
        self.release();
        Ok(AgentResponsePayload::RunClosed { run_id })
    }
    pub(crate) fn begin(
        &self,
        peer: &PeerIdentity,
        session: &str,
        run_id: String,
    ) -> ResultPayload {
        let refused = || {
            (
                DecisionCode::Forbidden,
                "cannot verify run owner".to_owned(),
            )
        };
        let (_, _, token) = self.run.as_ref().ok_or_else(refused)?;
        if !self.owns(&run_id, session) || self.state.run_registry.lookup_token(token).is_none() {
            return Err(refused());
        }
        let pid = peer.pid.ok_or_else(refused)?;
        let identity = process_info(pid).map_err(|_| refused())?.identity;
        self.state
            .taint_table
            .register(peer.uid, run_id.clone(), identity);
        Ok(AgentResponsePayload::RunActive {
            run_id,
            tainted_pid: pid,
        })
    }
    pub(crate) async fn open(&mut self, caller: Caller<'_>, request: Open) -> ResultPayload {
        if self.run.is_some() {
            return Err(capture_denied("connection already owns a run"));
        }
        if let Some(source) = request.release()? {
            return self.open_released(caller, request, source).await;
        }
        response(
            async {
                let session = caller.session.to_owned();
                let (opened, token) = Access::new(self.state, caller)?
                    .open(request, unix_seconds)
                    .await?;
                self.run = Some((opened.run_id.clone(), session, token));
                Ok(AgentResponsePayload::RunOpened(opened))
            }
            .await,
        )
    }

    /// Authorizes a released-secret source (a blind capture, one vault item field, or one
    /// `exec` capability on stdin), then binds the released env to a run grant on this
    /// connection. A pending approval passes through unchanged and opens no run.
    async fn open_released(
        &mut self,
        caller: Caller<'_>,
        request: Open,
        source: Release,
    ) -> ResultPayload {
        let (uid, session) = (caller.uid, caller.session);
        let generation = self
            .state
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let released = match source {
            Release::Capture(id) => {
                self.state
                    .exec_capture(
                        caller,
                        &id,
                        request.env_var.as_deref(),
                        request.stdin,
                        &request.command,
                    )
                    .await?
            }
            Release::Item(id) => {
                self.state
                    .release_vault_item(
                        uid,
                        session,
                        VaultExecRequest {
                            item_id: &id,
                            vault_id: request.vault_id,
                            field: request.field.as_deref(),
                            env_var: request.env_var.as_deref(),
                            stdin: request.stdin,
                            command: &request.command,
                            wait_timeout_secs: caller.wait_timeout_secs,
                            lease_token: caller.lease_token,
                        },
                    )
                    .await?
            }
            Release::CapStdin => {
                if self.state.is_locked() {
                    return Err((DecisionCode::BrokerDown, "vault is locked".to_owned()));
                }
                ExecRelease::Ready(
                    self.state
                        .resolve_exec_env(
                            uid,
                            session,
                            &request.cap_ids,
                            caller.lease_token.as_deref(),
                            true,
                        )
                        .map_err(|e| (e.decision_code(), e.to_string()))?,
                    None,
                )
            }
        };
        let (exec_env, cap_id) = match released {
            ExecRelease::Ready(exec_env, cap_id) => (exec_env, cap_id),
            ExecRelease::Pending {
                request_id,
                expires_at,
            } => {
                return Ok(AgentResponsePayload::ApprovalPending {
                    request_id,
                    expires_at,
                });
            }
        };
        let broker_down = |_| capture_error("broker unavailable");
        let run_id = hex::encode(random_bytes::<16>().map_err(broker_down)?);
        let token = Zeroizing::new(hex::encode(random_bytes::<32>().map_err(broker_down)?));
        let table = self
            .state
            .cap_table
            .lock()
            .map_err(|_| capture_error("capability table poisoned"))?;
        if generation
            != self
                .state
                .access_generation
                .load(std::sync::atomic::Ordering::Acquire)
            || cap_id.as_ref().is_some_and(|id| !table.is_dynamic_rule(id))
        {
            return Err(capture_denied("run revoked during release"));
        }
        if let Some(id) = cap_id {
            self.state
                .applied_policy
                .lock()
                .map_err(|_| capture_error("policy lock poisoned"))?
                .runs
                .insert(run_id.clone(), HashSet::from([id]));
        }
        self.state.run_registry.register_run(RunProxyGrant {
            run_id: run_id.clone(),
            run_token_sha256: Sha256::digest(token.as_bytes()).into(),
            session_id: session.into(),
            caller_uid: uid,
            reverse_routes: HashMap::new(),
            forward_routes: vec![],
            placeholders: vec![],
        });
        self.run = Some((run_id.clone(), session.to_owned(), token));
        Ok(AgentResponsePayload::RunOpened(RunOpenedPayload {
            run_id,
            mode: HttpRunMode::Auto,
            env: BTreeMap::new(),
            proxy_url: None,
            ca_cert_pem: None,
            exec_env: Some(exec_env),
            lease_ids: Vec::new(),
        }))
    }
}

pub(in crate::state) struct RouteScope {
    run: String,
    session: String,
    uid: u32,
    lease_id: String,
    binding: HttpRouteBinding,
    supplied: Option<SecretString>,
    patterns: Vec<String>,
}

impl DaemonState {
    // All publication and revocation runs under the capability table lock.
    pub(in crate::state) fn revoke_affected_runs(
        &self,
        policy: &mut AppliedDynamicPolicy,
        removed: &HashSet<CapId>,
        revoked: &HashSet<CapId>,
    ) {
        let mut scopes = self.route_scopes.lock().unwrap_or_else(|e| e.into_inner());
        policy.runs.retain(|run, caps| {
            if caps.is_disjoint(removed) && caps.is_disjoint(revoked) {
                return true;
            }
            self.run_registry.revoke_run(run);
            scopes.retain(|_, scope| scope.run != *run);
            false
        });
    }

    pub(in crate::state) fn authorize_route(
        &self,
        table: &mut CapTable,
        ctx: &AuthContext,
        raw: &str,
    ) -> Result<AuthorizedLease, PolicyError> {
        let scopes = self.route_scopes.lock().map_err(|_| PolicyError::Rng)?;
        let scope = scopes.get(raw).ok_or(PolicyError::InvalidToken)?;
        if ctx.caller_uid != Some(scope.uid)
            || ctx.session_id != scope.session
            || !scope
                .patterns
                .iter()
                .any(|pattern| path_glob_matches(pattern, &ctx.path))
        {
            return Err(PolicyError::Denied(ctx.cap_id.clone()));
        }
        if scope.supplied.is_none() {
            let current = table
                .find_reusable_http_route(&ctx.session_id, &ctx.cap_id, &scope.binding)?
                .ok_or(PolicyError::InvalidToken)?;
            if current.caller_uid != scope.uid || current.summary.lease_id != scope.lease_id {
                return Err(PolicyError::InvalidToken);
            }
        }
        table.authorize_http_route(
            &ctx.session_id,
            &ctx.cap_id,
            &scope.binding,
            scope.supplied.as_ref().map(SecretString::as_str),
            Some(&ctx.method),
            Some(&ctx.canonical_url),
        )
    }
}

struct Plan {
    route: RunBoundRoute,
    key: String,
    env: Option<String>,
    base: Option<String>,
    prefix: String,
    lease_id: String,
    dynamic: Option<DynamicRoute>,
}

enum RouteSource<'a> {
    Capability(&'a str),
    Adhoc(Box<PreparedRoute>),
}

struct PreparedRoute {
    binding: HttpRouteBinding,
    dest: Destination,
    auth: AdhocAuth,
    fields: Vec<PreparedField>,
    rule: CatalogRule,
}

struct DynamicRoute {
    scope: RouteScope,
    auth: AdhocAuth,
    fields: Vec<PreparedField>,
}

enum ExecProof {
    Static(LeaseToken),
    Reference {
        binding: VaultExecBinding,
        token: Option<SecretString>,
    },
}

struct ExecGrant {
    id: CapId,
    lease_id: String,
    proof: ExecProof,
}

fn segment(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn canonical_path(path: &str, glob: bool) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.split('/').all(|s| {
            !matches!(s, "." | "..")
                && ((glob && matches!(s, "*" | "**"))
                    || s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~')
                    }))
        })
}

struct Destination {
    policy: HttpPolicyRule,
    origin: String,
    base: String,
    patterns: Vec<String>,
}

impl Destination {
    async fn validate(spec: &AdhocRouteSpec, loopback: bool) -> AccessResult<Self> {
        let invalid = || deny("invalid ad-hoc HTTP route");
        if !segment(&spec.alias)
            || spec
                .max_body_bytes
                .is_some_and(|n| n == 0 || n > MAX_CONFIGURABLE_REQUEST_BODY_BYTES)
        {
            return Err(invalid());
        }
        let url = Url::parse(&spec.upstream_url).map_err(|_| invalid())?;
        let origin = url.origin().ascii_serialization();
        let base = url.path().trim_end_matches('/').to_owned();
        if !matches!(url.scheme(), "https" | "http")
            || !canonical_path(url.path(), false)
            || !(spec.upstream_url == format!("{origin}{base}")
                || spec.upstream_url == format!("{origin}{base}/"))
        {
            return Err(invalid());
        }
        let host = url.host_str().ok_or_else(invalid)?.to_owned();
        if url.scheme() == "http"
            && (!loopback
                || !(host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())))
        {
            return Err(invalid());
        }
        let port = url
            .port_or_known_default()
            .filter(|p| *p > 0)
            .ok_or_else(invalid)?;
        let policy = SsrfPolicy {
            allow_loopback: loopback,
            allow_private_ips: false,
            allowed_ips: vec![],
        };
        let ips = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host.trim_matches(['[', ']']), port)),
        )
        .await
        .map_err(|_| invalid())?
        .map_err(|_| invalid())?;
        let mut found = false;
        for addr in ips {
            check_ip_allowed(addr.ip(), &policy).map_err(|_| invalid())?;
            if url.scheme() == "http" && !(loopback && addr.ip().is_loopback()) {
                return Err(invalid());
            }
            found = true;
        }
        if !found {
            return Err(invalid());
        }
        let mut methods = spec
            .methods
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect::<Vec<_>>();
        if methods.is_empty() {
            methods = vec!["GET".into(), "POST".into()]
        }
        if methods.iter().any(|m| {
            !matches!(
                m.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            )
        }) {
            return Err(invalid());
        }
        let header = spec.header_name.as_deref().unwrap_or("Authorization");
        let name = http::HeaderName::from_bytes(header.as_bytes()).map_err(|_| invalid())?;
        if matches!(
            name.as_str(),
            "host"
                | "proxy-authorization"
                | "proxy-connection"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "trailer"
        ) || name.as_str().starts_with("x-latch-")
        {
            return Err(invalid());
        }
        let mut patterns = Vec::new();
        for path in &spec.path_prefixes {
            if !canonical_path(path, false) {
                return Err(invalid());
            }
            patterns.push(format!("{base}{}/**", path.trim_end_matches('/')));
        }
        for path in &spec.path_globs {
            if !canonical_path(path, true) {
                return Err(invalid());
            }
            patterns.push(format!("{base}{path}"));
        }
        if patterns.is_empty() {
            patterns.push(format!("{base}/**"))
        }
        let policy = HttpPolicyRule {
            scheme: url.scheme().into(),
            host,
            port,
            methods,
            path_glob: format!("{base}/**"),
            slot: InjectionSlot::Header(header.into()),
            allow_credential_minting: false,
        };
        // Check the literal part at configuration time and the concrete path again at use.
        for pattern in &patterns {
            let literal = pattern
                .split('*')
                .next()
                .unwrap_or("/")
                .trim_end_matches('/');
            for method in &policy.methods {
                match_http_request(
                    &policy,
                    &HttpRequestTarget {
                        raw_url: format!("{origin}{literal}"),
                        method: method.clone(),
                        headers: vec![],
                        slot: policy.slot.clone(),
                        action_hints: vec![],
                    },
                )
                .map_err(|_| invalid())?;
            }
        }
        Ok(Self {
            policy,
            origin,
            base,
            patterns,
        })
    }
}

fn variable(cfg: &DaemonConfig, used: &mut HashSet<String>, name: &str) -> AccessResult<()> {
    if !allowed_capture_env(name, &cfg.daemon.blocked_env_prefixes)
        || !used.insert(name.to_ascii_uppercase())
    {
        return Err(deny("invalid, reserved or duplicate environment name"));
    }
    Ok(())
}

impl Access<'_> {
    // Validate the supplied token once before requesting or spending any other grants.
    fn supplied_grant(
        &mut self,
        req: &Open,
        dynamic: &HashSet<CapId>,
    ) -> AccessResult<Option<(LeaseSummary, String)>> {
        let Some(raw) = self.caller.lease_token.take() else {
            return Ok(None);
        };
        let token = LeaseToken::from_b64url(&raw).ok_or_else(|| deny("invalid lease"))?;
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let table = self.state.cap_table.lock().map_err(unavailable)?;
        let index = self.state.issued.lock().map_err(unavailable)?;
        let lease = table
            .active_leases()
            .into_iter()
            .find(|l| {
                l.thread_id == self.caller.session
                    && index.get(&l.lease_id).is_some_and(|entry| {
                        entry.uid == self.caller.uid && bool::from(entry.token_hash.ct_eq(&hash))
                    })
            })
            .ok_or_else(|| deny("lease outside run scope"))?;
        let requested = if table.is_dynamic_rule(&lease.cap_id) {
            dynamic.contains(&lease.cap_id)
        } else {
            req.cap_ids.contains(&lease.cap_id)
                || req.adhoc_routes.iter().any(|route| {
                    route.secret_ref.strip_prefix("cap:") == Some(lease.cap_id.as_str())
                })
        };
        if !requested {
            return Err(deny("lease outside run scope"));
        }
        let rule = table.check_rule(&lease.cap_id, lease.verb)?;
        if rule.approval_tier == ApprovalTier::SignedApproval && lease.approved_by_key_id.is_none()
        {
            return Err(deny("unsigned run lease"));
        }
        Ok(Some((lease, raw)))
    }

    // active_leases excludes expired, exhausted and revoked rows. Reference
    // IDs also bind the provider, item, selector, caller and destination.
    fn reusable_grant(
        &self,
        id: &CapId,
        verb: CapVerb,
    ) -> AccessResult<Option<(String, Option<LeaseToken>)>> {
        let table = self.state.cap_table.lock().map_err(unavailable)?;
        let rule = table.check_rule(id, verb)?;
        let index = self.state.issued.lock().map_err(unavailable)?;
        Ok(table.active_leases().into_iter().rev().find_map(|lease| {
            let entry = index.get(&lease.lease_id)?;
            (entry.uid == self.caller.uid
                && lease.thread_id == self.caller.session
                && lease.cap_id == *id
                && lease.verb == verb
                && (rule.approval_tier != ApprovalTier::SignedApproval
                    || lease.approved_by_key_id.is_some()))
            .then(|| (lease.lease_id, entry.static_token.clone()))
        }))
    }

    async fn static_grant(
        &self,
        id: &CapId,
        verb: CapVerb,
        supplied: Option<&(LeaseSummary, String)>,
    ) -> AccessResult<(String, String)> {
        if let Some((lease, token)) =
            supplied.filter(|(lease, _)| &lease.cap_id == id && lease.verb == verb)
        {
            return Ok((lease.lease_id.clone(), token.clone()));
        }
        if let Some((lease_id, Some(token))) = self.reusable_grant(id, verb)? {
            return Ok((lease_id, token.to_b64url()));
        }
        let (lease, token) = self.request(id, verb, None, None).await?;
        Ok((lease.lease_id, token))
    }

    fn capability(&self, id: &str) -> AccessResult<&CapabilityConfig> {
        self.cfg
            .capabilities
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| {
                Failure::Denied(
                    DecisionCode::NoCapability,
                    "not_found: unknown capability".into(),
                )
            })
    }

    async fn static_route(
        &self,
        cap: &CapabilityConfig,
        id: CapId,
        supplied: Option<&(LeaseSummary, String)>,
    ) -> AccessResult<Plan> {
        let policy = cap
            .to_http_policy_rule()
            .ok_or_else(|| deny("missing HTTP policy"))?;
        let (lease_id, token) = self.static_grant(&id, CapVerb::Http, supplied).await?;
        let injection = {
            let store = self.store.lock().map_err(unavailable)?;
            let item = cap
                .vault_item_id
                .as_deref()
                .map(|id| {
                    static_item(
                        &store,
                        binding_vault(&self.cfg, cap.vault_id.as_deref()),
                        id,
                    )
                })
                .transpose()
                .map_err(|(code, msg)| Failure::Denied(code, msg))?
                .flatten();
            let mut registry = self.state.secret_registry.write().map_err(unavailable)?;
            self.live()?;
            build_injection_for_cap(
                self.state,
                Some(&self.store),
                cap,
                item.as_ref().map(|(vault, item)| (vault.as_str(), item)),
                &mut registry,
            )
        };
        if matches!(injection, CredentialInjection::None) && cap.auth_scheme != AuthScheme::None {
            return Err(deny("HTTP credential unavailable"));
        }
        Ok(Plan {
            key: cap.service_prefix.clone().unwrap_or_else(|| cap.id.clone()),
            env: cap.env_var.clone(),
            base: cap.base_url_env.clone(),
            prefix: cap
                .placeholder_prefix
                .clone()
                .unwrap_or_else(|| "sk-latch-".into()),
            lease_id,
            dynamic: None,
            route: RunBoundRoute {
                cap_id: id,
                lease_token: token,
                policy,
                injection,
                oauth_capture: cap.oauth_capture,
                block_redirects: cap.block_redirects,
                allow_private_ip: cap.allow_private_ip,
                max_request_body_bytes: cap.max_request_body_bytes,
                upstream_base_path: cap.upstream_base_path.clone(),
            },
        })
    }

    async fn referenced_route(
        &self,
        id: &str,
        spec: &AdhocRouteSpec,
        supplied: Option<&(LeaseSummary, String)>,
    ) -> AccessResult<Plan> {
        let cap = self.capability(id)?;
        if cap.verb != CapVerb::Http
            || !segment(&spec.alias)
            || spec.secondary_secret_ref.is_some()
            || spec.session_token_ref.is_some()
        {
            return Err(deny("expected a single HTTP capability"));
        }
        // Only the local alias and environment names are caller-controlled. Never
        // bind a configured credential to an alternate origin or ad-hoc policy.
        let upstream = Url::parse(&spec.upstream_url).map_err(|_| deny("invalid route URL"))?;
        if !cap.to_http_policy_rule().is_some_and(|rule| {
            upstream.scheme() == rule.scheme
                && upstream
                    .host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&rule.host))
                && upstream.port_or_known_default() == Some(rule.port)
        }) {
            return Err(deny("route origin does not match capability"));
        }
        let mut plan = self
            .static_route(cap, CapId::new(id).map_err(unavailable)?, supplied)
            .await?;
        plan.key.clone_from(&spec.alias);
        if spec.env_var.is_some() {
            plan.env.clone_from(&spec.env_var);
        }
        if spec.base_url_env.is_some() {
            plan.base.clone_from(&spec.base_url_env);
        }
        Ok(plan)
    }

    async fn prepare_route(
        &self,
        registry: &VaultRegistry,
        spec: &AdhocRouteSpec,
    ) -> AccessResult<PreparedRoute> {
        let dest =
            Destination::validate(spec, self.cfg.daemon.allow_loopback_proxy_targets).await?;
        let auth = AdhocAuth::validate(spec, &dest.policy)?;
        let mut fields = Vec::new();
        for reference in std::iter::once(&spec.secret_ref)
            .chain(&spec.secondary_secret_ref)
            .chain(&spec.session_token_ref)
        {
            fields.push(PreparedField::prepare(&self.cfg, registry, reference).await?);
        }
        let first = fields
            .first()
            .ok_or_else(|| deny("missing route credential"))?;
        let mut tier = self.cfg.daemon.default_adhoc_route_tier;
        for field in &fields {
            tier = field.tier(tier, Some(&dest.origin));
        }
        let identities = fields
            .iter()
            .map(PreparedField::identity)
            .collect::<Vec<_>>();
        let route_digest = digest((self.caller.uid, spec, &identities))?;
        let id = CapId::new(format!("latch.route.{route_digest}")).map_err(unavailable)?;
        let binding = HttpRouteBinding {
            route_digest,
            upstream_origin: dest.origin.clone(),
            methods: dest.policy.methods.clone(),
            item_id: first.item_id.clone(),
            field: first.field.clone(),
        };
        let mut rule = self.dynamic(id, CapVerb::Http, tier, None)?;
        rule.auth_scheme = Some(spec.auth_scheme.clone());
        rule.methods.clone_from(&binding.methods);
        rule.target = Some(format!("{}/**", dest.origin));
        Ok(PreparedRoute {
            binding,
            dest,
            auth,
            fields,
            rule,
        })
    }

    async fn adhoc(
        &self,
        prepared: PreparedRoute,
        spec: &AdhocRouteSpec,
        run: &str,
        supplied: Option<&(LeaseSummary, String)>,
    ) -> AccessResult<Plan> {
        let PreparedRoute {
            binding,
            dest,
            auth,
            fields,
            rule,
        } = prepared;
        let id = rule.id.clone();
        let signed = rule.approval_tier == ApprovalTier::SignedApproval;
        let supplied = supplied.filter(|(lease, _)| lease.cap_id == id);
        self.register(rule, ReferencePolicy::run(&fields, Some(&dest.origin)))?;
        // A supplied token pins the exact lease. A session lookup otherwise
        // selects the newest matching binding without spending a request.
        let existing = if let Some((lease, _)) = supplied {
            if signed && lease.approved_by_key_id.is_none() {
                return Err(deny("unsigned route lease"));
            }
            Some(lease.lease_id.clone())
        } else {
            self.state
                .cap_table
                .lock()
                .map_err(unavailable)?
                .find_reusable_http_route(self.caller.session, &id, &binding)?
                .filter(|auth| {
                    auth.caller_uid == self.caller.uid
                        && (!signed || auth.summary.approved_by_key_id.is_some())
                })
                .map(|auth| auth.summary.lease_id)
        };
        let lease_id = if let Some(id) = existing {
            id
        } else {
            let identities = fields
                .iter()
                .map(PreparedField::identity)
                .collect::<Vec<_>>();
            let display = format!(
                "{} {:?} {} {:?}",
                dest.origin, dest.patterns, spec.auth_scheme, identities
            );
            self.request(
                &id,
                CapVerb::Http,
                Some(Binding::Route(binding.clone())),
                Some(display),
            )
            .await?
            .0
            .lease_id
        };
        let scope = RouteScope {
            run: run.into(),
            session: self.caller.session.into(),
            uid: self.caller.uid,
            lease_id: lease_id.clone(),
            binding,
            supplied: supplied.map(|(_, raw)| SecretString::from(raw.as_str())),
            patterns: dest.patterns,
        };
        Ok(Plan {
            key: spec.alias.clone(),
            env: spec.env_var.clone(),
            base: spec.base_url_env.clone(),
            prefix: "sk-latch-".into(),
            lease_id,
            dynamic: Some(DynamicRoute {
                scope,
                auth,
                fields,
            }),
            route: RunBoundRoute {
                cap_id: id,
                lease_token: b64::encode(&random_bytes::<32>().map_err(unavailable)?),
                policy: dest.policy,
                injection: CredentialInjection::None,
                oauth_capture: false,
                block_redirects: true,
                allow_private_ip: false,
                max_request_body_bytes: spec.max_body_bytes,
                upstream_base_path: dest.base,
            },
        })
    }

    async fn env_ref(
        &self,
        id: CapId,
        field: &PreparedField,
        name: &str,
        supplied: Option<&(LeaseSummary, String)>,
    ) -> AccessResult<ExecGrant> {
        let tier = field.tier(self.cfg.daemon.default_vault_exec_tier, None);
        let binding = VaultExecBinding {
            item_id: field.item_id.clone(),
            field: field.field.clone(),
        };
        self.register(
            self.dynamic(id.clone(), CapVerb::Exec, tier, None)?,
            ReferencePolicy::run(std::slice::from_ref(field), None),
        )?;
        let (lease_id, token) =
            if let Some((lease, raw)) = supplied.filter(|(lease, _)| lease.cap_id == id) {
                (
                    lease.lease_id.clone(),
                    Some(SecretString::from(raw.as_str())),
                )
            } else if let Some((lease_id, _)) = self.reusable_grant(&id, CapVerb::Exec)? {
                (lease_id, None)
            } else {
                let display = format!(
                    "{} {:?} {} to env:{}",
                    field.vault_id, field.item_id, field.field, name
                );
                let (lease, token) = self
                    .request(
                        &id,
                        CapVerb::Exec,
                        Some(Binding::Exec(binding.clone())),
                        Some(display),
                    )
                    .await?;
                (lease.lease_id, Some(SecretString::from(token)))
            };
        Ok(ExecGrant {
            id,
            lease_id,
            proof: ExecProof::Reference { binding, token },
        })
    }

    async fn open(
        mut self,
        req: Open,
        clock: impl FnOnce() -> u64,
    ) -> AccessResult<(RunOpenedPayload, Zeroizing<String>)> {
        let run_id = hex::encode(random_bytes::<16>().map_err(unavailable)?);
        let token = Zeroizing::new(hex::encode(random_bytes::<32>().map_err(unavailable)?));
        let mut grant = RunProxyGrant {
            run_id: run_id.clone(),
            run_token_sha256: Sha256::digest(token.as_bytes()).into(),
            session_id: self.caller.session.into(),
            caller_uid: self.caller.uid,
            reverse_routes: HashMap::new(),
            forward_routes: vec![],
            placeholders: vec![],
        };
        let mut payload = RunOpenedPayload {
            run_id,
            mode: req.mode,
            env: BTreeMap::new(),
            exec_env: None,
            lease_ids: vec![],
            proxy_url: None,
            ca_cert_pem: None,
        };
        let mut used = HashSet::new();
        let mut plans = vec![];
        let mut exec_fields = vec![];
        let mut auto_base = true;
        // Resolve identities once. Their digests bind the complete destination,
        // selector and provider before any unrelated grant is requested or spent.
        let mut dynamic = HashSet::new();
        let mut env_refs = Vec::new();
        let mut routes = Vec::new();
        let registry = (!req.env_refs.is_empty()
            || req
                .adhoc_routes
                .iter()
                .any(|s| !s.secret_ref.starts_with("cap:")))
        .then(|| registry(&self.cfg, &self.store))
        .transpose()?;
        if let Some(registry) = &registry {
            for spec in &req.env_refs {
                variable(&self.cfg, &mut used, &spec.env_var)?;
                let field = PreparedField::prepare(&self.cfg, registry, &spec.secret_ref).await?;
                let id = CapId::new(format!(
                    "latch.vault_exec.ref.{}",
                    digest((self.caller.uid, field.identity(), &spec.env_var))?
                ))
                .map_err(unavailable)?;
                dynamic.insert(id.clone());
                env_refs.push((spec.env_var.clone(), id, field));
            }
        }
        for spec in &req.adhoc_routes {
            let source = if let Some(id) = spec.secret_ref.strip_prefix("cap:") {
                RouteSource::Capability(id)
            } else {
                let registry = registry
                    .as_ref()
                    .ok_or_else(|| deny("missing vault registry"))?;
                let route = self.prepare_route(registry, spec).await?;
                dynamic.insert(route.rule.id.clone());
                RouteSource::Adhoc(Box::new(route))
            };
            routes.push((spec, source));
        }
        let supplied = self.supplied_grant(&req, &dynamic)?;
        for id in req.cap_ids {
            let cap = self.capability(id.as_str())?;
            match cap.verb {
                CapVerb::Http => {
                    let base = cap.base_url_env.is_some() && cap.service_prefix.is_some();
                    if req.mode == HttpRunMode::BaseUrl && !base {
                        return Err(deny("base URL requires a service prefix and variable"));
                    }
                    auto_base &= base;
                    plans.push(self.static_route(cap, id, supplied.as_ref()).await?);
                }
                CapVerb::Exec => {
                    let name = cap
                        .env_var
                        .as_deref()
                        .ok_or_else(|| deny("exec capability needs env_var"))?;
                    variable(&self.cfg, &mut used, name)?;
                    let item_id = cap
                        .vault_item_id
                        .as_deref()
                        .ok_or_else(|| deny("exec item missing"))?;
                    let (vault, item) = static_item(
                        &*self.store.lock().map_err(unavailable)?,
                        binding_vault(&self.cfg, cap.vault_id.as_deref()),
                        item_id,
                    )
                    .map_err(|(code, msg)| Failure::Denied(code, msg))?
                    .ok_or_else(|| deny("exec item missing"))?;
                    let field =
                        PreparedField::static_exec(&vault, &item, cap.vault_field.as_deref())?;
                    drop(item);
                    let (lease_id, raw) = self
                        .static_grant(&id, CapVerb::Exec, supplied.as_ref())
                        .await?;
                    let token =
                        LeaseToken::from_b64url(&raw).ok_or_else(|| deny("invalid lease"))?;
                    let exec = ExecGrant {
                        id,
                        lease_id,
                        proof: ExecProof::Static(token),
                    };
                    exec_fields.push((name.to_owned(), exec, field));
                }
                CapVerb::Discover
                | CapVerb::Ssh
                | CapVerb::BrowserFill
                | CapVerb::BrowserPasskey
                | CapVerb::BrowserCapture
                | CapVerb::BrowserSession
                | CapVerb::Generate
                | CapVerb::Reveal => return Err(deny("run requires http or exec capabilities")),
            }
        }
        for (name, id, field) in env_refs {
            let lease = self.env_ref(id, &field, &name, supplied.as_ref()).await?;
            exec_fields.push((name, lease, field));
        }
        for (spec, source) in routes {
            let plan = match source {
                RouteSource::Capability(id) => {
                    self.referenced_route(id, spec, supplied.as_ref()).await?
                }
                RouteSource::Adhoc(route) => {
                    self.adhoc(*route, spec, &payload.run_id, supplied.as_ref())
                        .await?
                }
            };
            auto_base &= plan.base.is_some();
            plans.push(plan);
        }
        if let Some(registry) = &registry {
            // Finish every prompt and provider round trip before sampling the clock.
            for (_, _, field) in &mut exec_fields {
                field.fetch_live(registry, ResolvePurpose::Run).await?;
            }
            for route in plans.iter_mut().filter_map(|p| p.dynamic.as_mut()) {
                for field in &mut route.fields {
                    field.fetch_live(registry, ResolvePurpose::Run).await?;
                }
            }
        }
        self.live()?;
        let now = clock();
        let mut debits = Vec::with_capacity(exec_fields.len());
        for (name, lease, field) in exec_fields {
            let value = field.deliver(&self, "exec", now)?;
            add_exec(
                &mut payload,
                &name,
                lease.lease_id.clone(),
                value.as_str().into(),
            );
            debits.push(lease);
        }
        let mut scopes = vec![];
        if !plans.is_empty() {
            let reverse = match req.mode {
                HttpRunMode::Auto => auto_base,
                HttpRunMode::ForwardProxy => false,
                HttpRunMode::BaseUrl => true,
            };
            let addr = if reverse {
                &self.state.bound_reverse_addr
            } else {
                &self.state.bound_forward_addr
            };
            let addr = addr
                .read()
                .map_err(unavailable)?
                .ok_or_else(|| deny("requested proxy is disabled"))?;
            if reverse {
                payload.mode = HttpRunMode::BaseUrl;
                payload
                    .env
                    .insert("NO_PROXY".into(), "127.0.0.1,localhost,::1".into());
            } else {
                payload.mode = HttpRunMode::ForwardProxy;
                payload.proxy_url = Some(format!("http://latch:{}@{addr}", token.as_str()));
                payload.ca_cert_pem = Some(self.state.session_ca.ca_cert_pem().into());
            }
            for plan in plans {
                let mut route = plan.route;
                if let Some(dynamic) = plan.dynamic {
                    let secrets = dynamic
                        .fields
                        .into_iter()
                        .map(|field| field.deliver(&self, "route", now))
                        .collect::<AccessResult<Vec<_>>>()?;
                    route.injection =
                        dynamic
                            .auth
                            .build(&self, &secrets, &route.cap_id, &route.policy)?;
                    scopes.push((route.lease_token.clone(), dynamic.scope));
                }
                if let Some(name) = plan.env {
                    variable(&self.cfg, &mut used, &name)?;
                    let marker = format!(
                        "{}{}",
                        plan.prefix,
                        hex::encode(random_bytes::<16>().map_err(unavailable)?)
                    );
                    grant.placeholders.push(EphemeralPlaceholder {
                        placeholder_sha256: Sha256::digest(marker.as_bytes()).into(),
                        placeholder_raw: SecretString::from(marker.as_str()),
                        cap_id: route.cap_id.clone(),
                        route_key: plan.key.clone(),
                        slot: route.policy.slot.clone(),
                        lease_token: route.lease_token.clone(),
                    });
                    payload.env.insert(name, marker);
                } else if matches!(route.injection, CredentialInjection::PlaceholderSwap { .. }) {
                    return Err(deny("placeholder needs env_var"));
                }
                payload.lease_ids.push(plan.lease_id);
                if reverse {
                    let base = plan.base.ok_or_else(|| deny("missing base URL variable"))?;
                    variable(&self.cfg, &mut used, &base)?;
                    let key = plan.key;
                    if !segment(&key) || grant.reverse_routes.contains_key(&key) {
                        return Err(deny("invalid or duplicate route prefix"));
                    }
                    payload
                        .env
                        .insert(base, format!("http://{addr}/_run/{}/{key}", token.as_str()));
                    grant.reverse_routes.insert(key, route);
                } else {
                    // Forward clients already supply the full upstream path.
                    grant.forward_routes.push(RunBoundRoute {
                        upstream_base_path: String::new(),
                        ..route
                    });
                }
            }
        }

        self.commit(&payload.lease_ids, debits, scopes, grant)?;
        Ok((payload, token))
    }

    // All prompts, provider calls and fallible route construction are done.
    // Recheck the whole plan before spending the first use under this lock.
    fn commit(
        &self,
        lease_ids: &[String],
        debits: Vec<ExecGrant>,
        scopes: Vec<(String, RouteScope)>,
        grant: RunProxyGrant,
    ) -> AccessResult<()> {
        let mut table = self.state.cap_table.lock().map_err(unavailable)?;
        self.live()?;
        let active = table.active_leases();
        let mut run_caps = HashSet::new();
        for id in lease_ids {
            let lease = active
                .iter()
                .find(|l| &l.lease_id == id)
                .ok_or_else(|| deny("run lease revoked"))?;
            run_caps.insert(lease.cap_id.clone());
            let rule = table.check_rule(&lease.cap_id, lease.verb)?;
            if lease.thread_id != self.caller.session
                || (rule.approval_tier == ApprovalTier::SignedApproval
                    && lease.approved_by_key_id.is_none())
            {
                return Err(deny("run lease revoked"));
            }
        }
        // Without a supplied token authorize_vault_exec selects the newest
        // matching session lease. Do not spend a grant minted during a wait.
        for debit in &debits {
            if matches!(debit.proof, ExecProof::Reference { token: None, .. })
                && active
                    .iter()
                    .rev()
                    .find(|l| {
                        l.thread_id == self.caller.session
                            && l.cap_id == debit.id
                            && l.verb == CapVerb::Exec
                    })
                    .is_none_or(|l| l.lease_id != debit.lease_id)
            {
                return Err(deny("environment lease changed during approval"));
            }
        }
        let mut policy = self.state.applied_policy.lock().map_err(unavailable)?;
        let mut route_scopes = self.state.route_scopes.lock().map_err(unavailable)?;
        let mut authorized = Vec::with_capacity(debits.len());
        for debit in debits {
            let auth = match debit.proof {
                ExecProof::Static(token) => {
                    table.authorize_use(&token, &debit.id, CapVerb::Exec, None, None)?
                }
                ExecProof::Reference { binding, token } => table.authorize_vault_exec(
                    self.caller.session,
                    &debit.id,
                    &binding,
                    token.as_ref().map(SecretString::as_str),
                )?,
            };
            if auth.caller_uid != self.caller.uid || auth.summary.lease_id != debit.lease_id {
                return Err(deny("invalid environment lease"));
            }
            authorized.push(auth);
        }
        policy.runs.insert(grant.run_id.clone(), run_caps);
        route_scopes.extend(scopes);
        self.state.run_registry.register_run(grant);
        drop(route_scopes);
        drop(policy);
        drop(table);
        for auth in authorized {
            self.audit(&auth, "exec", None);
        }
        Ok(())
    }
}

fn add_exec(payload: &mut RunOpenedPayload, name: &str, id: String, value: String) {
    let exec = payload.exec_env.get_or_insert_with(|| RedactedExecEnv {
        env: BTreeMap::new(),
        scrub_values: vec![],
        stdin_secret: None,
    });
    exec.scrub_values.push(value.clone());
    exec.env.insert(name.into(), value);
    payload.lease_ids.push(id);
}

// Reject invalid credential combinations before consulting a provider or
// prompting. Only the approved plan may turn delivered fields into credentials.
enum AdhocAuth {
    Placeholder,
    Header { name: String, prefix: String },
    Basic { name: String },
    Aws { region: String, service: String },
}

impl AdhocAuth {
    fn validate(spec: &AdhocRouteSpec, policy: &HttpPolicyRule) -> AccessResult<Self> {
        let unsupported = || deny("unsupported route scheme or credential combination");
        let single = spec.secondary_secret_ref.is_none() && spec.session_token_ref.is_none();
        let name = spec
            .header_name
            .clone()
            .unwrap_or_else(|| "Authorization".into());
        match spec.auth_scheme {
            AuthScheme::PlaceholderSwap if single => Ok(Self::Placeholder),
            AuthScheme::Bearer | AuthScheme::Header if single => Ok(Self::Header {
                name,
                prefix: if spec.auth_scheme == AuthScheme::Bearer {
                    "Bearer ".into()
                } else {
                    String::new()
                },
            }),
            AuthScheme::Basic if spec.session_token_ref.is_none() => Ok(Self::Basic { name }),
            AuthScheme::AwsSigV4 if spec.secondary_secret_ref.is_some() => {
                let region = spec.aws_region.clone().ok_or_else(unsupported)?;
                let service = spec.aws_service.clone().ok_or_else(unsupported)?;
                if policy.host != format!("{service}.{region}.amazonaws.com") {
                    return Err(unsupported());
                }
                Ok(Self::Aws { region, service })
            }
            AuthScheme::None
            | AuthScheme::Bearer
            | AuthScheme::Header
            | AuthScheme::Basic
            | AuthScheme::PlaceholderSwap
            | AuthScheme::AwsSigV4
            | AuthScheme::OciRsaSha256
            | AuthScheme::GitHubApp
            | AuthScheme::OAuth2ClientCredentials
            | AuthScheme::OAuth2AuthorizationCode
            | AuthScheme::TailscaleOAuth
            | AuthScheme::Mtls
            | AuthScheme::Custom(_) => Err(unsupported()),
        }
    }

    fn build(
        self,
        access: &Access<'_>,
        fields: &[SecretString],
        id: &CapId,
        policy: &HttpPolicyRule,
    ) -> AccessResult<CredentialInjection> {
        let missing = || deny("missing route credential");
        let primary = fields.first().ok_or_else(missing)?;
        let secret_id = id.to_string();
        Ok(match self {
            Self::Placeholder => CredentialInjection::PlaceholderSwap {
                secret_id,
                placeholder: String::new(),
                slot: policy.slot.clone(),
                secret: primary.clone(),
            },
            Self::Header { name, prefix } => CredentialInjection::InjectHeader {
                secret_id,
                header_name: name,
                prefix,
                secret: primary.clone(),
            },
            Self::Basic { name } => {
                let secret =
                    basic_credential(primary.as_str(), fields.get(1).map(SecretString::as_str));
                access.remember(&secret_id, &secret)?;
                if fields.len() == 1
                    && let Some((_, password)) = primary.as_str().split_once(':')
                {
                    access.remember(
                        &format!("{secret_id}:password"),
                        &SecretString::from(password),
                    )?;
                }
                CredentialInjection::InjectHeader {
                    secret_id,
                    header_name: name,
                    prefix: "Basic ".into(),
                    secret,
                }
            }
            Self::Aws { region, service } => CredentialInjection::SignAws(AwsSignerConfig {
                access_key_id: primary.as_str().into(),
                secret_access_key: fields.get(1).ok_or_else(missing)?.clone(),
                session_token: fields.get(2).cloned(),
                default_region: region,
                default_service: service,
                allowed_regions: vec![],
                endpoint_override: None,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt as _;
    use latch_protocol::{KeyFile, LATCH_CAPABILITY_CONTEXT, signed_message};
    use p256::ecdsa::{DerSignature, signature::Signer as _};
    use std::cell::Cell;

    #[tokio::test]
    async fn concurrent_session_grant_cannot_be_charged_for_an_earlier_plan()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state = crate::state::tests::test_state(tmp.path())?;
        state
            .config
            .write()
            .map_err(|_| "config")?
            .daemon
            .default_vault_exec_tier = ApprovalTier::Auto;
        let mut item = secure_note("test", "token", "value".into(), None, String::new());
        item.id = "note".into();
        state.store_vault_item(&item)?;
        let access = || {
            Access::new(
                &state,
                Caller {
                    uid: 42,
                    session: "race",
                    lease_token: None,
                    wait_timeout_secs: None,
                },
            )
            .map_err(|_| "access")
        };
        let request = || Open {
            env_refs: vec![EnvRefSpec {
                env_var: "VALUE".into(),
                secret_ref: "latch://note/field:token".into(),
            }],
            ..Open::default()
        };
        access()?
            .open(request(), unix_seconds)
            .await
            .map_err(|_| "initial run")?;
        let id = state.active_leases()[0].cap_id.clone();
        // Simulate a second caller finishing approval between planning and commit.
        let result = access()?
            .open(request(), || {
                let grant = state.request_capability_with_target_display(
                    42,
                    "race",
                    id,
                    CapVerb::Exec,
                    None,
                    None,
                    None,
                    Some(1),
                    Some(Binding::Exec(VaultExecBinding {
                        item_id: "note".into(),
                        field: "field:token".into(),
                    })),
                    None,
                );
                assert!(matches!(grant, Ok(RequestOutcome::Granted { .. })));
                unix_seconds()
            })
            .await;
        assert!(result.is_err());
        let active = state.active_leases();
        assert_eq!(active.len(), 2);
        assert_eq!(active[1].remaining_uses, Some(1));
        Ok(())
    }

    #[tokio::test]
    async fn run_and_inject_sample_totp_after_signed_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state = crate::state::tests::test_state(tmp.path())?;
        let keys = tmp.path().join("keys");
        std::fs::create_dir(&keys)?;
        state
            .config
            .write()
            .map_err(|_| "poison")?
            .daemon
            .allow_non_root_keys_dir = true;
        let key = SigningKey::random(&mut OsRng);
        let spki = key.verifying_key().to_public_key_der()?;
        let id = key_id(spki.as_bytes());
        let file = KeyFile {
            version: 1,
            key_id: id.clone(),
            alg: "es256".into(),
            public_key: b64::encode(spki.as_bytes()),
            label: "Test key".into(),
            security_level: "strongbox".into(),
            enrolled_at: "2026-12-11T00:00:00Z".into(),
            attestation_summary: None,
            webauthn: None,
            synced: false,
            aaguid: None,
        };
        std::fs::write(keys.join(format!("{id}.json")), serde_json::to_vec(&file)?)?;
        let seed = "JBSWY3DPEHPK3PXP";
        let config = TotpConfig::parse(seed)?;
        let uri = format!("otpauth://totp/test?secret={seed}");
        let mut item = secure_note("test", "otp", uri, None, String::new());
        item.id = "login".into();
        item.cipher_type = 1;
        item.login = Some(DecryptedLogin {
            username: None,
            password: None,
            uris: vec![],
            passkeys: vec![],
            totp: Some(seed.into()),
        });
        state.store_vault_item(&item)?;
        let output = InjectTarget::new(tmp.path().join("config").to_string_lossy())?;
        for inject in [false, true] {
            let session = if inject { "inject" } else { "run" };
            let access = Access::new(
                &state,
                Caller {
                    uid: 42,
                    session,
                    wait_timeout_secs: Some(300),
                    lease_token: None,
                },
            )
            .map_err(|_| "access")?;
            let time = Cell::new(29);
            let request = async {
                if inject {
                    access
                        .inject(
                            vec!["latch://login/field:otp".into()],
                            output.clone(),
                            || time.get(),
                        )
                        .await
                } else {
                    let req = Open {
                        cap_ids: vec![],
                        adhoc_routes: vec![],
                        mode: HttpRunMode::Auto,
                        env_refs: vec![EnvRefSpec {
                            env_var: "LOGIN_CODE".into(),
                            secret_ref: "latch://login/totp".into(),
                        }],
                        ..Open::default()
                    };
                    let (opened, _) = access.open(req, || time.get()).await?;
                    Ok(AgentResponsePayload::RunOpened(opened))
                }
            };
            tokio::pin!(request);
            assert!(request.as_mut().now_or_never().is_none());
            let (request_id, bytes, mut done) = {
                let pending = state.pending_approvals.lock().map_err(|_| "poison")?;
                let p = pending
                    .values()
                    .find(|p| p.session_id == session)
                    .ok_or("no pending approval")?;
                (
                    p.request_id.clone(),
                    p.canonical_payload.clone(),
                    p.done.subscribe(),
                )
            };
            let sig: DerSignature = key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &bytes));
            time.set(30);
            state.deliver_signed_approval(
                &request_id,
                &b64::encode(&bytes),
                &ApprovalResponse {
                    key_id: id.clone(),
                    alg: "es256-der".into(),
                    signature: b64::encode(sig.as_bytes()),
                    webauthn: None,
                },
            )?;
            // This subscriber has not been polled once since it left the lock.
            assert!(matches!(done.wait_for(|&v| v).now_or_never(), Some(Ok(_))));
            let result = request
                .now_or_never()
                .ok_or("approval signal lost")?
                .map_err(|_| "delivery")?;
            let expected = config.generate_at(30)?;
            assert_ne!(expected, config.generate_at(29)?);
            if let AgentResponsePayload::InjectResolved(values) = result {
                assert!(inject);
                assert_eq!(values.values["latch://login/field:otp"], expected);
                assert_eq!(values.scrub_values, [expected]);
            } else if let AgentResponsePayload::RunOpened(opened) = result {
                assert!(!inject);
                let exec = opened.exec_env.as_ref().ok_or("no env")?;
                assert_eq!(exec.env["LOGIN_CODE"], expected);
                assert_eq!(exec.scrub_values, [expected]);
            } else {
                return Err("wrong response type".into());
            }
        }
        Ok(())
    }

    #[test]
    fn released_sources_refuse_mixed_or_orphaned_delivery_fields() {
        let source = |open: Open| match open.release() {
            Ok(None) => "brokered",
            Ok(Some(Release::Capture(_))) => "capture",
            Ok(Some(Release::Item(_))) => "item",
            Ok(Some(Release::CapStdin)) => "cap_stdin",
            Err(_) => "refused",
        };
        let cap = || vec![CapId::new("demo.exec").unwrap_or_else(|_| unreachable!())];
        let capture = || Some("cap-1".to_owned());
        let item = || Some("item-1".to_owned());
        assert_eq!(
            source(Open {
                cap_ids: cap(),
                ..Open::default()
            }),
            "brokered"
        );
        assert_eq!(
            source(Open {
                capture_id: capture(),
                ..Open::default()
            }),
            "capture"
        );
        assert_eq!(
            source(Open {
                item_id: item(),
                field: Some("totp".into()),
                stdin: true,
                ..Open::default()
            }),
            "item"
        );
        assert_eq!(
            source(Open {
                cap_ids: cap(),
                stdin: true,
                ..Open::default()
            }),
            "cap_stdin"
        );
        for refused in [
            Open {
                capture_id: capture(),
                item_id: item(),
                ..Open::default()
            },
            Open {
                capture_id: capture(),
                cap_ids: cap(),
                ..Open::default()
            },
            Open {
                item_id: item(),
                mode: HttpRunMode::ForwardProxy,
                ..Open::default()
            },
            Open {
                item_id: item(),
                env_refs: vec![EnvRefSpec {
                    env_var: "A".into(),
                    secret_ref: "latch://x/y".into(),
                }],
                ..Open::default()
            },
            Open {
                field: Some("password".into()),
                cap_ids: cap(),
                ..Open::default()
            },
            Open {
                env_var: Some("TOKEN".into()),
                cap_ids: cap(),
                ..Open::default()
            },
            Open {
                cap_ids: cap(),
                stdin: true,
                mode: HttpRunMode::ForwardProxy,
                ..Open::default()
            },
        ] {
            assert_eq!(source(refused), "refused");
        }
    }
}
