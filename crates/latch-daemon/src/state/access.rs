//! URI resolution, disclosure policy and run grants.
mod fields;
mod inventory;
mod runs;
use super::*;
use crate::config::VaultProviderConfig as Provider;
use fields::PreparedField;

pub(super) use inventory::{LiveInventory, Selected, in_scope};
use latch_protocol::{InjectTarget, RedactedCredential, RedactedInjectValues};
use latch_vault::{
    BitwardenProviderConfig, BitwardenVaultProvider, DeadboltProviderConfig, DeadboltVaultProvider,
    ExecProviderConfig, ExecVaultProvider, LocalVaultProvider, ResolvePurpose, SharedVaultStore,
    VaultError, VaultRegistry,
};
pub(super) use runs::RouteScope;
pub(crate) use runs::{Control, Open};

type Caller<'a> = GenerationCaller<'a>;
type ResultPayload = CaptureResult<AgentResponsePayload>;

pub(super) fn static_exec_value(
    vault: &str,
    item: &VaultItem,
    field: Option<&str>,
) -> Option<SecretString> {
    PreparedField::static_exec(vault, item, field)
        .ok()?
        .materialize(unix_seconds())
        .ok()
}

enum Failure {
    Pending(String, i64),
    Denied(DecisionCode, String),
}

impl From<PolicyError> for Failure {
    fn from(e: PolicyError) -> Self {
        Self::Denied(e.decision_code(), e.to_string())
    }
}

impl From<VaultError> for Failure {
    fn from(_: VaultError) -> Self {
        deny("vault reference unavailable or forbidden")
    }
}

fn deny(reason: &str) -> Failure {
    Failure::Denied(DecisionCode::Denied, reason.into())
}
fn unavailable<T>(_: T) -> Failure {
    Failure::Denied(DecisionCode::BrokerDown, "broker unavailable".into())
}
type AccessResult<T> = Result<T, Failure>;

fn response(result: AccessResult<AgentResponsePayload>) -> ResultPayload {
    match result {
        Ok(p) => Ok(p),
        Err(Failure::Pending(request_id, expires_at)) => {
            Ok(AgentResponsePayload::ApprovalPending {
                request_id,
                expires_at,
            })
        }
        Err(Failure::Denied(code, msg)) => Err((code, msg)),
    }
}

fn digest(value: impl serde::Serialize) -> AccessResult<String> {
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(&value).map_err(unavailable)?,
    )))
}

fn item_tier(item: &latch_vault::NeutralItem, mut tier: ApprovalTier) -> ApprovalTier {
    for field in item
        .fields
        .iter()
        .filter(|f| f.name.trim().eq_ignore_ascii_case("latch.approval_tier"))
    {
        let value = match field.value.as_str().trim().to_ascii_lowercase().as_str() {
            "auto" => ApprovalTier::Auto,
            "deny" => ApprovalTier::Deny,
            _ => ApprovalTier::SignedApproval,
        };
        if tier_rank(value) > tier_rank(tier) {
            tier = value
        }
    }
    tier
}

fn service(cfg: &DaemonConfig, vault_id: &str, id: &str) -> bool {
    let vault = canonical_store_vault(cfg, vault_id);
    !matches!(item_fill_binding(cfg, vault, id), ItemFillBinding::Dynamic)
}

// A digest identifies a binding but cannot tell us which items to recheck
// after sync. Keep only the policy inputs, never the resolved secrets.
pub(super) enum ReferencePolicy {
    Run {
        items: Vec<(String, String)>,
        origin: Option<String>,
    },
    Inject {
        items: Vec<(String, String)>,
    },
    Credential {
        items: Vec<(String, String)>,
    },
}

impl ReferencePolicy {
    fn run(fields: &[PreparedField], origin: Option<&str>) -> Self {
        Self::Run {
            items: fields
                .iter()
                .map(|f| (f.vault_id.clone(), f.item_id.clone()))
                .collect(),
            origin: origin.map(str::to_owned),
        }
    }

    fn floor(&self, cfg: &DaemonConfig) -> ApprovalTier {
        match self {
            Self::Run {
                origin: Some(_), ..
            } => cfg.daemon.default_adhoc_route_tier,
            Self::Run { origin: None, .. } => cfg.daemon.default_vault_exec_tier,
            Self::Inject { .. } => match cfg.daemon.default_inject_file_tier {
                ApprovalTier::Auto | ApprovalTier::SignedApproval => ApprovalTier::SignedApproval,
                ApprovalTier::Deny => ApprovalTier::Deny,
            },
            Self::Credential { .. } => cfg.daemon.default_credential_helper_tier,
        }
    }

    pub(super) fn current_tier(
        &self,
        cfg: &DaemonConfig,
        rows: &HashMap<(&str, &str), &VaultItem>,
    ) -> ApprovalTier {
        let mut tier = self.floor(cfg);
        if let Self::Inject { items } | Self::Credential { items } = self {
            if items
                .iter()
                .any(|(vault, id)| !rows.contains_key(&(vault.as_str(), id.as_str())))
            {
                return ApprovalTier::Deny;
            }
        } else if let Self::Run { items, origin } = self {
            for (vault, id) in items {
                if service(cfg, vault, id) {
                    return ApprovalTier::Deny;
                }
                let live = cfg.vaults.iter().any(|v| {
                    v.entry().0 == vault
                        && matches!(v, Provider::Exec { .. } | Provider::Deadbolt { .. })
                });
                let item = if live {
                    None
                } else {
                    let Some(item) = rows.get(&(canonical_store_vault(cfg, vault), id.as_str()))
                    else {
                        return ApprovalTier::Deny;
                    };
                    Some(*item)
                };
                let minimum = item.map_or(ApprovalTier::Auto, |item| {
                    dynamic_rule_tier(item, ApprovalTier::Auto)
                });
                let uris = item
                    .filter(|item| item.cipher_type == 1)
                    .and_then(|item| item.login.as_ref())
                    .into_iter()
                    .flat_map(|login| login.uris.iter().map(|uri| uri.uri.as_str()));
                tier = fields::field_tier(tier, minimum, origin.as_deref(), uris);
            }
        }
        tier
    }
}

// Direct item requests always qualify the provider before fetching a live
// value. Their inventory must not retain an unlocked store across approval.
fn live_registry(
    cfg: &DaemonConfig,
    default: &str,
    requested: Option<&str>,
) -> AccessResult<VaultRegistry> {
    let policy = cfg.clone();
    let mut registry = VaultRegistry::new(default, move |check| {
        service(&policy, check.vault_id, check.item_id)
    });
    for provider in &cfg.vaults {
        let (id, _) = provider.entry();
        if requested.is_some_and(|vault| vault != id) {
            continue;
        }
        let provider = match provider {
            Provider::Local { .. } | Provider::Bitwarden { .. } => continue,
            Provider::Deadbolt { socket_path, .. } => {
                let mut config = DeadboltProviderConfig::new(id);
                config.socket_path.clone_from(socket_path);
                DeadboltVaultProvider::new(config)?.into()
            }
            Provider::Exec { command, args, .. } => {
                let mut config = ExecProviderConfig::new(id, command);
                config.args.clone_from(args);
                ExecVaultProvider::new(config)?.into()
            }
        };
        registry.register(provider)?;
    }
    Ok(registry)
}

fn registry(cfg: &DaemonConfig, store: &SharedVaultStore) -> AccessResult<VaultRegistry> {
    let mut providers = cfg.vaults.clone();
    let backend = cfg.effective_vault_backend();
    let primary = logical_vault_id(cfg, LEGACY_STORE_VAULT);
    // Keep a single provider for the implicit backend and its legacy alias.
    providers.retain(|p| {
        let id = p.entry().0;
        id == primary || canonical_store_vault(cfg, id) != LEGACY_STORE_VAULT
    });
    if !providers.iter().any(|p| p.entry().0 == primary) {
        providers.push(match backend {
            VaultBackend::Local => Provider::Local {
                id: primary.to_owned(),
                default: false,
            },
            VaultBackend::Bitwarden => Provider::Bitwarden {
                id: primary.to_owned(),
                default: false,
            },
        });
    }
    let mut registry = live_registry(cfg, default_vault_id(cfg), None)?;
    for provider in providers {
        let (id, _) = provider.entry();
        let db = canonical_store_vault(cfg, id);
        let provider = match &provider {
            Provider::Local { .. } => {
                LocalVaultProvider::with_store_vault(id, db, store.clone())?.into()
            }
            Provider::Bitwarden { .. } => {
                let bw = cfg
                    .bitwarden
                    .as_ref()
                    .ok_or_else(|| deny("missing [bitwarden] configuration"))?;
                let mut client = ClientConfig::new(&bw.base_url, &bw.device_identifier);
                client.kdf_policy = bw.kdf_policy();
                let options = bw.sync_options();
                let config = BitwardenProviderConfig {
                    id: id.to_owned(),
                    store_vault_id: Some(db.to_owned()),
                    allowed_collection_ids: options.allowed_collection_ids,
                    allowed_folder_ids: options.allowed_folder_ids,
                    include_personal_logins: bw.include_personal_logins,
                    capture_folder_id: bw.capture_folder_id.clone(),
                    login_folder_id: bw.login_folder_id.clone(),
                };
                BitwardenVaultProvider::new(
                    config,
                    BitwardenClient::new(client).map_err(unavailable)?,
                    store.clone(),
                )?
                .into()
            }
            Provider::Deadbolt { .. } | Provider::Exec { .. } => continue,
        };
        registry.register(provider)?;
    }
    registry.validate()?;
    Ok(registry)
}

struct Access<'a> {
    state: &'a Arc<DaemonState>,
    caller: Caller<'a>,
    cfg: DaemonConfig,
    store: SharedVaultStore,
    generation: u64,
    revoked: Arc<std::sync::atomic::AtomicBool>,
}

impl<'a> Access<'a> {
    fn new(state: &'a Arc<DaemonState>, caller: Caller<'a>) -> AccessResult<Self> {
        if caller.session.trim().is_empty() {
            return Err(deny("missing session"));
        }
        let revoked = {
            let mut active = state.in_flight_access.lock().map_err(unavailable)?;
            active.retain(|_, entry| entry.strong_count() > 0);
            let entry = active.entry(caller.session.to_owned()).or_default();
            entry.upgrade().unwrap_or_else(|| {
                let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
                *entry = Arc::downgrade(&revoked);
                revoked
            })
        };
        let generation = state
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let cfg = state.config.read().map_err(unavailable)?.clone();
        let store = state
            .vault_store
            .lock()
            .map_err(unavailable)?
            .clone()
            .ok_or_else(|| deny("vault locked"))?;
        Ok(Self {
            state,
            caller,
            cfg,
            store,
            generation,
            revoked,
        })
    }

    fn live(&self) -> AccessResult<()> {
        if self.revoked.load(std::sync::atomic::Ordering::Acquire) {
            return Err(deny("session revoked during request"));
        }
        if self
            .state
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire)
            != self.generation
        {
            return Err(deny("vault or policy changed during request"));
        }
        Ok(())
    }

    fn dynamic(
        &self,
        id: CapId,
        verb: CapVerb,
        tier: ApprovalTier,
        max: Option<u32>,
    ) -> AccessResult<CatalogRule> {
        if tier == ApprovalTier::Deny {
            return Err(deny("operation denied by policy"));
        }
        Ok(CatalogRule {
            id,
            verb,
            approval_tier: tier,
            description: verb.as_str().to_owned(),
            target: None,
            methods: vec![],
            state: PendingState::Active,
            default_ttl_secs: 300,
            default_max_uses: max,
            auth_scheme: None,
        })
    }

    fn register(&self, rule: CatalogRule, policy: ReferencePolicy) -> AccessResult<()> {
        let mut table = self.state.cap_table.lock().map_err(unavailable)?;
        self.live()?;
        let mut applied = self.state.applied_policy.lock().map_err(unavailable)?;
        let id = rule.id.clone();
        table.register_dynamic_rule(rule)?;
        applied.references.insert(id, policy);
        Ok(())
    }

    async fn request(
        &self,
        id: &CapId,
        verb: CapVerb,
        binding: Option<Binding>,
        display: Option<String>,
    ) -> AccessResult<(LeaseSummary, String)> {
        self.live()?;
        let outcome = self.state.request_capability_with_target_display(
            self.caller.uid,
            self.caller.session,
            id.clone(),
            verb,
            None,
            None,
            None,
            None,
            binding,
            display,
        )?;
        let grant = match outcome {
            RequestOutcome::Granted { lease, lease_token } => (lease, lease_token),
            RequestOutcome::Cooldown { .. } => return Err(deny("approval cooldown")),
            RequestOutcome::Pending {
                request_id,
                expires_at,
            } => {
                let Some(wait) = self.caller.wait_timeout_secs else {
                    return Err(Failure::Pending(request_id, expires_at));
                };
                match self
                    .state
                    .wait_for_approval(ApprovalPlane::Agent, self.caller.uid, &request_id, wait)
                    .await
                {
                    PendingResolution::Approved {
                        lease,
                        lease_token: Some(token),
                    } => (lease, token),
                    PendingResolution::Pending => {
                        return Err(Failure::Pending(request_id, expires_at));
                    }
                    PendingResolution::Expired => {
                        return Err(Failure::Denied(
                            DecisionCode::Expired,
                            "approval expired".into(),
                        ));
                    }
                    PendingResolution::Denied(_)
                    | PendingResolution::Approved { .. }
                    | PendingResolution::AdminApproved { .. } => {
                        return Err(deny("approval unavailable"));
                    }
                }
            }
        };
        self.live()?;
        Ok(grant)
    }

    fn audit(&self, lease: &AuthorizedLease, operation: &str, target: Option<String>) {
        self.state.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: self.caller.session.to_owned(),
            caller_uid: self.caller.uid,
            session_id: self.caller.session.to_owned(),
            cap_id: lease.summary.cap_id.to_string(),
            dest_host: target,
            method: Some(operation.into()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: Some(lease.summary.lease_id.clone()),
            approving_key_id: lease.summary.approved_by_key_id.clone(),
        });
    }

    async fn reveal(
        &self,
        kind: &str,
        target: String,
        items: &[(String, String, String)],
        policy: ReferencePolicy,
    ) -> AccessResult<()> {
        let inject = matches!(policy, ReferencePolicy::Inject { .. });
        let tier = policy.floor(&self.cfg);
        let prefix = if inject {
            "latch.inject."
        } else {
            "latch.cred."
        };
        let id = CapId::new(format!(
            "{prefix}{}",
            digest((self.caller.uid, &target, items))?
        ))
        .map_err(unavailable)?;
        let binding = RevealBinding {
            kind: kind.into(),
            target: target.clone(),
        };
        self.register(
            self.dynamic(id.clone(), CapVerb::Reveal, tier, inject.then_some(1))?,
            policy,
        )?;
        let mut token = self.caller.lease_token.clone();
        if token.is_none()
            && self
                .state
                .cap_table
                .lock()
                .map_err(unavailable)?
                .find_reusable_reveal(self.caller.session, &id, &binding)?
                .is_none()
        {
            let display = format!(
                "{kind} {target} {}",
                serde_json::to_string(items).map_err(unavailable)?
            );
            token = Some(
                self.request(
                    &id,
                    CapVerb::Reveal,
                    Some(Binding::Reveal(binding.clone())),
                    Some(display),
                )
                .await?
                .1,
            );
        }
        let auth = self
            .state
            .cap_table
            .lock()
            .map_err(unavailable)?
            .authorize_reveal(self.caller.session, &id, &binding, token.as_deref())?;
        if auth.caller_uid != self.caller.uid
            || (tier == ApprovalTier::SignedApproval && auth.summary.approved_by_key_id.is_none())
        {
            return Err(deny("invalid reveal lease"));
        }
        self.audit(&auth, kind, Some(target));
        Ok(())
    }

    fn remember(&self, id: &str, secret: &SecretString) -> AccessResult<()> {
        let mut reg = self.state.secret_registry.write().map_err(unavailable)?;
        self.live()?;
        reg.register_runtime(id, secret);
        Ok(())
    }

    async fn inject(
        &self,
        refs: Vec<String>,
        output: InjectTarget,
        clock: impl FnOnce() -> u64,
    ) -> AccessResult<AgentResponsePayload> {
        if refs.is_empty() {
            return Err(deny("references required"));
        }
        let target = match output {
            InjectTarget::Stdout => output.display_target().to_owned(),
            InjectTarget::File(path) => {
                if !Path::new(&path).is_absolute() {
                    return Err(deny("absolute output path required"));
                }
                canonicalize_handover_output_path(Path::new(&path))
                    .map_err(|_| deny("invalid output path"))?
                    .into_os_string()
                    .into_string()
                    .map_err(|_| deny("invalid output path"))?
            }
        };
        let registry = registry(&self.cfg, &self.store)?;
        let mut fields = BTreeMap::new();
        for reference in refs {
            if let std::collections::btree_map::Entry::Vacant(slot) = fields.entry(reference) {
                let field = PreparedField::prepare(&self.cfg, &registry, slot.key()).await?;
                slot.insert(field);
            }
        }
        let mut items = fields
            .values()
            .map(PreparedField::identity)
            .collect::<Vec<_>>();
        items.sort();
        let mirrored = items
            .iter()
            .filter(|(vault, _, _)| {
                registry.get(vault).is_some_and(|provider| {
                    provider.capabilities().storage_mode == latch_vault::VaultStorageMode::Mirrored
                })
            })
            .map(|(vault, id, _)| {
                (
                    canonical_store_vault(&self.cfg, vault).to_owned(),
                    id.clone(),
                )
            })
            .collect();
        self.reveal(
            "inject",
            target,
            &items,
            ReferencePolicy::Inject { items: mirrored },
        )
        .await?;
        for field in fields.values_mut() {
            field.fetch_live(&registry, ResolvePurpose::Inject).await?;
        }
        self.live()?;
        let mut values = RedactedInjectValues {
            values: BTreeMap::new(),
            scrub_values: vec![],
        };
        let now = clock();
        for (reference, field) in fields {
            let value = field.deliver(self, "inject", now)?;
            values.values.insert(reference, value.as_str().into());
            values.scrub_values.push(value.as_str().into());
        }
        Ok(AgentResponsePayload::InjectResolved(values))
    }

    async fn credential(
        &self,
        protocol: String,
        host: String,
        path: Option<String>,
        username: Option<String>,
    ) -> AccessResult<AgentResponsePayload> {
        let origin = format!("{protocol}://{host}");
        let matcher = origin_matcher(&self.cfg);
        if !matcher
            .parse_origin(&origin)
            .is_ok_and(|parsed| parsed.canonical() == origin)
        {
            return Err(deny("invalid credential origin"));
        }
        let path = path.as_deref().unwrap_or("").trim_start_matches('/');
        let target = format!("{origin}/{path}");
        if !url::Url::parse(&target).is_ok_and(|url| {
            url.as_str() == target && url.query().is_none() && url.fragment().is_none()
        }) || path.contains('%')
        {
            return Err(deny("invalid credential path"));
        }
        let registry = registry(&self.cfg, &self.store)?;
        let mut selected = None;
        for provider in registry.providers() {
            if !matches!(
                provider,
                latch_vault::VaultProvider::Local(_) | latch_vault::VaultProvider::Bitwarden(_)
            ) {
                continue;
            }
            for item in provider.list_items().await? {
                if service(&self.cfg, &item.vault_id, &item.item_id) {
                    continue;
                }
                let Some(login) = &item.login else { continue };
                let Some(secret) = login.password.as_ref().filter(|s| !s.as_str().is_empty())
                else {
                    continue;
                };
                if username.is_some() && username != login.username {
                    continue;
                }
                if !login.uris.iter().any(|s| {
                    url::Url::parse(s).is_ok_and(|u| {
                        let base = u.path().trim_matches('/');
                        u.origin().ascii_serialization() == origin
                            && u.username().is_empty()
                            && u.password().is_none()
                            && (base.is_empty()
                                || base == path
                                || path
                                    .strip_prefix(base)
                                    .is_some_and(|tail| tail.starts_with('/')))
                    })
                }) {
                    continue;
                }
                let id = (
                    item.vault_id.clone(),
                    item.item_id.clone(),
                    "password".into(),
                );
                if selected
                    .replace((id, login.username.clone(), secret.clone()))
                    .is_some()
                {
                    return Err(deny("ambiguous credential"));
                }
            }
        }
        let (id, username, secret) = selected.ok_or_else(|| deny("no matching login"))?;
        if secret.as_str().contains(['\n', '\r', '\0'])
            || username
                .as_ref()
                .is_some_and(|s| s.contains(['\n', '\r', '\0']))
        {
            return Err(deny("invalid credential"));
        }
        let target = format!(
            "{target} username={:?}",
            username.as_deref().unwrap_or_default()
        );
        self.reveal(
            "credential_helper",
            target,
            std::slice::from_ref(&id),
            ReferencePolicy::Credential {
                items: vec![(
                    canonical_store_vault(&self.cfg, &id.0).to_owned(),
                    id.1.clone(),
                )],
            },
        )
        .await?;
        self.remember(&format!("credential:{}", id.1), &secret)?;
        Ok(AgentResponsePayload::CredentialResolved(
            RedactedCredential {
                username,
                secret: secret.as_str().into(),
            },
        ))
    }
}

impl DaemonState {
    pub(crate) async fn inject(
        self: &Arc<Self>,
        caller: Caller<'_>,
        refs: Vec<String>,
        output: InjectTarget,
    ) -> ResultPayload {
        response(
            async {
                Access::new(self, caller)?
                    .inject(refs, output, unix_seconds)
                    .await
            }
            .await,
        )
    }
    pub(crate) async fn credential(
        self: &Arc<Self>,
        caller: Caller<'_>,
        protocol: String,
        host: String,
        path: Option<String>,
        username: Option<String>,
    ) -> ResultPayload {
        response(
            async {
                Access::new(self, caller)?
                    .credential(protocol, host, path, username)
                    .await
            }
            .await,
        )
    }
}
