//! Capability lease table with parent-child attenuation, opaque 256-bit constant-time tokens,
//! monotonic TTLs, cascading revocation, anti-fatigue cooldowns, and live-activating pending rules.

use crate::error::PolicyError;
use crate::matcher::path_glob_matches;
use latch_protocol::{
    ApprovalTier, AuthScheme, CapId, CapVerb, CatalogEntry, LeaseSummary, PendingState, b64,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq as _;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Silent cooldown duration after a user denies an approval request.
pub const DENIAL_COOLDOWN_SECS: u64 = 60;
/// Number of repeated approvals for the same capability before emitting a promotion suggestion.
pub const PROMOTION_THRESHOLD: u32 = 3;

/// Monotonic clock returning nanoseconds elapsed since an arbitrary process-local epoch.
/// Immune to wall-clock adjustments or rollback.
pub trait MonotonicClock: Send + Sync {
    fn now_nanos(&self) -> u64;
}

pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_nanos(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// Deterministic monotonic clock for unit and integration tests.
#[derive(Clone)]
pub struct FakeMonotonicClock {
    nanos: Arc<AtomicU64>,
}

impl FakeMonotonicClock {
    pub fn new() -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn advance(&self, duration: Duration) {
        let delta = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(delta, Ordering::SeqCst);
    }

    pub fn advance_secs(&self, secs: u64) {
        self.advance(Duration::from_secs(secs));
    }
}

impl Default for FakeMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for FakeMonotonicClock {
    fn now_nanos(&self) -> u64 {
        self.nanos.load(Ordering::SeqCst)
    }
}

/// Opaque 256-bit random capability token. Redacted in `Debug` and zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LeaseToken([u8; 32]);

impl LeaseToken {
    pub fn generate() -> Result<Self, PolicyError> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|_| PolicyError::Rng)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_b64url(&self) -> String {
        b64::encode(&self.0)
    }

    pub fn from_b64url(raw: &str) -> Option<Self> {
        let bytes = b64::decode(raw)?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(arr))
    }

    fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }
}

impl PartialEq for LeaseToken {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for LeaseToken {}

impl fmt::Debug for LeaseToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LeaseToken([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogRule {
    pub id: CapId,
    pub verb: CapVerb,
    pub description: String,
    pub target: Option<String>,
    pub methods: Vec<String>,
    pub approval_tier: ApprovalTier,
    pub state: PendingState,
    pub default_ttl_secs: u64,
    pub default_max_uses: Option<u32>,
    /// Upstream authentication for `http` rules; `None` for other verbs.
    pub auth_scheme: Option<AuthScheme>,
}

impl CatalogRule {
    pub fn to_catalog_entry(&self) -> CatalogEntry {
        CatalogEntry {
            id: self.id.clone(),
            verb: self.verb,
            description: self.description.clone(),
            target: self.target.clone(),
            methods: self.methods.clone(),
            approval_tier: self.approval_tier,
            state: self.state,
            default_ttl_secs: self.default_ttl_secs,
            default_max_uses: self.default_max_uses,
            auth_scheme: self.auth_scheme.clone(),
        }
    }
}

/// Binds a `browser_fill` lease to one form fill of one item on one exact origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserFillBinding {
    pub origin: String,
    pub item_id: String,
    pub nonce: String,
}

/// Binds an `http` lease to one route of a run grant (static capability or ad-hoc route).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpRouteBinding {
    /// Digest of the full route definition, so any change to the route needs a new lease.
    pub route_digest: String,
    pub upstream_origin: String,
    pub methods: Vec<String>,
    pub item_id: String,
    pub field: String,
}

/// Binds a `browser_passkey` lease to exactly one WebAuthn assertion. Always single-use: a
/// signature over one challenge can never authorize a signature over another.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PasskeySignBinding {
    pub origin: String,
    pub rp_id: String,
    pub item_id: String,
    pub credential_id: String,
    /// Hash of the relying party challenge being signed.
    pub challenge_hash: String,
    pub nonce: String,
}

/// Binds a `reveal` lease to disclosing one target (for example `item:<id>/<field>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RevealBinding {
    pub kind: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CaptureBinding {
    pub capture_id: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GenerateBinding {
    pub operation: String,
    pub target: String,
}

/// Binds a lease to delivering one field of one vault item to a child process.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultExecBinding {
    pub item_id: String,
    pub field: String,
}

/// A lease request may set at most one binding; `mint_lease` rejects more than one.
#[derive(Clone, Debug)]
pub struct LeaseRequest {
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub caller_uid: u32,
    pub thread_id: String,
    pub session_id: String,
    pub target_scope: Option<String>,
    pub methods: Vec<String>,
    pub fill_binding: Option<BrowserFillBinding>,
    pub capture_binding: Option<CaptureBinding>,
    pub generate_binding: Option<GenerateBinding>,
    pub vault_exec_binding: Option<VaultExecBinding>,
    pub http_route_binding: Option<HttpRouteBinding>,
    pub passkey_binding: Option<PasskeySignBinding>,
    pub reveal_binding: Option<RevealBinding>,
    pub ttl_secs: u64,
    pub max_uses: Option<u32>,
    pub approved_by_key_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AuthorizedLease {
    pub summary: LeaseSummary,
    pub caller_uid: u32,
    pub session_id: String,
}

#[derive(Clone, Debug)]
pub struct LeaseGrant {
    pub lease_id: String,
    pub token: LeaseToken,
    pub summary: LeaseSummary,
    pub promotion_suggestion: Option<PolicyPromotionSuggestion>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPromotionSuggestion {
    pub session_id: String,
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub approval_count: u32,
    pub suggestion: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalPromptCheck {
    Allowed,
    SilentCooldown { remaining_secs: u64 },
}

/// The single binding a lease row may carry. Holding it as one enum (rather than one `Option`
/// per kind) makes "at most one binding" structural, so every unbound-only authorize path
/// rejects every bound lease, including kinds added later.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LeaseBinding {
    BrowserFill(BrowserFillBinding),
    Capture(CaptureBinding),
    Generate(GenerateBinding),
    VaultExec(VaultExecBinding),
    HttpRoute(HttpRouteBinding),
    PasskeySign(PasskeySignBinding),
    Reveal(RevealBinding),
}

impl LeaseBinding {
    /// Moves the request's per-kind binding fields into one, rejecting more than one.
    fn take_from_request(req: &mut LeaseRequest) -> Result<Option<Self>, PolicyError> {
        let mut bindings = req
            .fill_binding
            .take()
            .map(Self::BrowserFill)
            .into_iter()
            .chain(req.capture_binding.take().map(Self::Capture))
            .chain(req.generate_binding.take().map(Self::Generate))
            .chain(req.vault_exec_binding.take().map(Self::VaultExec))
            .chain(req.http_route_binding.take().map(Self::HttpRoute))
            .chain(req.passkey_binding.take().map(Self::PasskeySign))
            .chain(req.reveal_binding.take().map(Self::Reveal));
        let first = bindings.next();
        if bindings.next().is_some() {
            return Err(PolicyError::ScopeMismatch {
                expected: "at most one lease binding".to_owned(),
                actual: "multiple lease bindings".to_owned(),
            });
        }
        Ok(first)
    }

    const fn kind(&self) -> &'static str {
        match self {
            Self::BrowserFill(_) => "browser_fill",
            Self::Capture(_) => "capture",
            Self::Generate(_) => "generate",
            Self::VaultExec(_) => "vault_exec",
            Self::HttpRoute(_) => "http_route",
            Self::PasskeySign(_) => "passkey_sign",
            Self::Reveal(_) => "reveal",
        }
    }

    /// The only verb a lease carrying this binding may be minted for, if the binding is
    /// verb-specific. Capture, generate, and vault-exec bindings follow their rule's verb.
    const fn required_verb(&self) -> Option<CapVerb> {
        match self {
            Self::BrowserFill(_) => Some(CapVerb::BrowserFill),
            Self::HttpRoute(_) => Some(CapVerb::Http),
            Self::PasskeySign(_) => Some(CapVerb::BrowserPasskey),
            Self::Reveal(_) => Some(CapVerb::Reveal),
            Self::Capture(_) | Self::Generate(_) | Self::VaultExec(_) => None,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::BrowserFill(b) => format!("browser_fill:{}:{}", b.origin, b.item_id),
            Self::Capture(b) => format!("capture:{}:{}", b.capture_id, b.action),
            Self::Generate(b) => format!("generate:{}:{}", b.operation, b.target),
            Self::VaultExec(b) => format!("vault_exec:{}:{}", b.item_id, b.field),
            Self::HttpRoute(b) => format!("http_route:{}:{}", b.upstream_origin, b.route_digest),
            Self::PasskeySign(b) => format!("passkey_sign:{}:{}:{}", b.origin, b.rp_id, b.item_id),
            Self::Reveal(b) => format!("reveal:{}:{}", b.kind, b.target),
        }
    }
}

/// Checks the verb and use-count invariants a binding imposes on a new lease.
fn check_binding_invariants(
    verb: CapVerb,
    binding: Option<&LeaseBinding>,
    max_uses: Option<u32>,
) -> Result<(), PolicyError> {
    if let Some(binding) = binding
        && let Some(required) = binding.required_verb()
        && required != verb
    {
        return Err(PolicyError::VerbMismatch {
            granted: verb,
            requested: required,
        });
    }
    let passkey_bound = matches!(binding, Some(LeaseBinding::PasskeySign(_)));
    if verb == CapVerb::BrowserPasskey && !passkey_bound {
        return Err(PolicyError::ScopeMismatch {
            expected: "browser_passkey lease bound to one passkey_sign challenge".to_owned(),
            actual: binding.map_or_else(|| "unscoped".to_owned(), LeaseBinding::label),
        });
    }
    if passkey_bound && max_uses != Some(1) {
        return Err(PolicyError::ScopeMismatch {
            expected: "single-use passkey_sign lease (max_uses = 1)".to_owned(),
            actual: format!("max_uses = {max_uses:?}"),
        });
    }
    Ok(())
}

struct LeaseRow {
    lease_id: String,
    parent_lease_id: Option<String>,
    token_hash: [u8; 32],
    cap_id: CapId,
    verb: CapVerb,
    caller_uid: u32,
    thread_id: String,
    session_id: String,
    target_scope: Option<String>,
    methods: Vec<String>,
    binding: Option<LeaseBinding>,
    expires_at_nanos: u64,
    remaining_uses: Option<u32>,
    approved_by_key_id: Option<String>,
    revoked: bool,
}

pub struct CapTable<C: MonotonicClock = SystemMonotonicClock> {
    clock: C,
    static_rules: BTreeMap<CapId, CatalogRule>,
    dynamic_rules: BTreeMap<CapId, CatalogRule>,
    leases: Vec<LeaseRow>,
    next_lease_seq: u64,
    denial_cooldowns_nanos: HashMap<(u32, CapId), u64>,
    approval_counts: HashMap<(String, CapId), u32>,
}

impl CapTable<SystemMonotonicClock> {
    pub fn new() -> Self {
        Self::with_clock(SystemMonotonicClock::new())
    }
}

impl Default for CapTable<SystemMonotonicClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: MonotonicClock> CapTable<C> {
    pub fn with_clock(clock: C) -> Self {
        Self {
            clock,
            static_rules: BTreeMap::new(),
            dynamic_rules: BTreeMap::new(),
            leases: Vec::new(),
            next_lease_seq: 1,
            denial_cooldowns_nanos: HashMap::new(),
            approval_counts: HashMap::new(),
        }
    }

    pub fn register_rule(&mut self, rule: CatalogRule) {
        self.dynamic_rules.remove(&rule.id);
        self.static_rules.insert(rule.id.clone(), rule);
    }

    /// Registers an ephemeral dynamic browser-fill rule. Refuses to shadow or overwrite
    /// any existing static declarative rule.
    pub fn register_dynamic_rule(&mut self, rule: CatalogRule) -> Result<(), PolicyError> {
        if self.static_rules.contains_key(&rule.id) {
            return Err(PolicyError::Denied(rule.id));
        }
        self.dynamic_rules.insert(rule.id.clone(), rule);
        Ok(())
    }

    pub fn is_dynamic_rule(&self, cap_id: &CapId) -> bool {
        !self.static_rules.contains_key(cap_id) && self.dynamic_rules.contains_key(cap_id)
    }

    pub fn dynamic_rule_ids(&self) -> Vec<CapId> {
        self.dynamic_rules
            .keys()
            .filter(|id| !self.static_rules.contains_key(*id))
            .cloned()
            .collect()
    }

    /// Updates the `approval_tier` of an existing dynamic rule, returning its previous tier.
    /// Returns `None` if `cap_id` is not a dynamic rule (never modifies static rules).
    pub fn update_dynamic_rule_tier(
        &mut self,
        cap_id: &CapId,
        tier: ApprovalTier,
    ) -> Option<ApprovalTier> {
        if self.static_rules.contains_key(cap_id) {
            return None;
        }
        let rule = self.dynamic_rules.get_mut(cap_id)?;
        let previous = rule.approval_tier;
        rule.approval_tier = tier;
        Some(previous)
    }

    pub fn clear_dynamic_rules(&mut self) {
        self.dynamic_rules.clear();
    }

    pub fn retain_dynamic_rules<F: FnMut(&CapId, &CatalogRule) -> bool>(&mut self, mut keep: F) {
        self.dynamic_rules.retain(|id, rule| keep(id, rule));
    }

    pub fn get_rule(&self, cap_id: &CapId) -> Option<&CatalogRule> {
        self.static_rules
            .get(cap_id)
            .or_else(|| self.dynamic_rules.get(cap_id))
    }

    /// Replaces static declarative rules while preserving dynamic rules that do not collide
    /// with any newly loaded static rule.
    pub fn replace_rules(&mut self, rules: Vec<CatalogRule>) {
        self.static_rules.clear();
        for rule in rules {
            self.dynamic_rules.remove(&rule.id);
            self.static_rules.insert(rule.id.clone(), rule);
        }
    }

    /// Activates a previously `PendingOnboarding` rule live with zero restart.
    pub fn mark_onboarded(&mut self, cap_id: &CapId) -> Result<(), PolicyError> {
        let rule = self
            .static_rules
            .get_mut(cap_id)
            .or_else(|| self.dynamic_rules.get_mut(cap_id))
            .ok_or_else(|| PolicyError::UnknownCapability(cap_id.clone()))?;
        rule.state = PendingState::Active;
        Ok(())
    }

    /// Returns static declarative catalog entries only; ephemeral dynamic rules are excluded.
    pub fn catalog(&self) -> Vec<CatalogEntry> {
        self.static_rules
            .values()
            .map(CatalogRule::to_catalog_entry)
            .collect()
    }

    /// Checks whether a capability rule is currently callable (detects unknown, pending, or denied).
    pub fn check_rule(&self, cap_id: &CapId, verb: CapVerb) -> Result<&CatalogRule, PolicyError> {
        let rule = self
            .get_rule(cap_id)
            .ok_or_else(|| PolicyError::UnknownCapability(cap_id.clone()))?;
        if rule.verb != verb {
            return Err(PolicyError::VerbMismatch {
                granted: rule.verb,
                requested: verb,
            });
        }
        if rule.state == PendingState::PendingOnboarding {
            return Err(PolicyError::PendingOnboarding(cap_id.clone()));
        }
        if rule.approval_tier == ApprovalTier::Deny {
            return Err(PolicyError::Denied(cap_id.clone()));
        }
        Ok(rule)
    }

    /// Records a denial for `(caller_uid, cap_id)` and starts a 60-second monotonic cooldown.
    /// Keyed by OS-verified `caller_uid` so an agent cannot bypass cooldown by rotating `session_id`.
    pub fn record_denial(&mut self, caller_uid: u32, cap_id: &CapId) {
        let until = self
            .clock
            .now_nanos()
            .saturating_add(Duration::from_secs(DENIAL_COOLDOWN_SECS).as_nanos() as u64);
        self.denial_cooldowns_nanos
            .insert((caller_uid, cap_id.clone()), until);
    }

    /// Checks anti-fatigue cooldown state before prompting the human approver.
    pub fn check_approval_prompt(&self, caller_uid: u32, cap_id: &CapId) -> ApprovalPromptCheck {
        let now = self.clock.now_nanos();
        if let Some(&until) = self
            .denial_cooldowns_nanos
            .get(&(caller_uid, cap_id.clone()))
            && now < until
        {
            let rem_nanos = until.saturating_sub(now);
            let remaining_secs = rem_nanos.div_ceil(1_000_000_000);
            return ApprovalPromptCheck::SilentCooldown { remaining_secs };
        }
        ApprovalPromptCheck::Allowed
    }

    /// Mints a root capability lease after rule & approval validation.
    pub fn mint_lease(&mut self, mut req: LeaseRequest) -> Result<LeaseGrant, PolicyError> {
        let rule = self.check_rule(&req.cap_id, req.verb)?.clone();
        let binding = LeaseBinding::take_from_request(&mut req)?;
        check_binding_invariants(req.verb, binding.as_ref(), req.max_uses)?;
        // An HTTP route lease defaults to, and may only narrow, the route's own methods.
        if let Some(LeaseBinding::HttpRoute(route)) = &binding
            && !route.methods.is_empty()
        {
            if req.methods.is_empty() {
                req.methods.clone_from(&route.methods);
            } else if !are_methods_attenuation(&route.methods, &req.methods) {
                return Err(PolicyError::InvalidAttenuation(
                    "requested HTTP methods widen the bound route methods".to_owned(),
                ));
            }
        }
        if rule.approval_tier == ApprovalTier::SignedApproval && req.approved_by_key_id.is_none() {
            return Err(PolicyError::NeedsApproval(req.cap_id));
        }

        // Enforce that requested scope and methods never widen the declarative catalog rule.
        let effective_target = match (&rule.target, req.target_scope) {
            (Some(rule_target), Some(req_target)) => {
                if !is_scope_attenuation(rule_target, &req_target) {
                    return Err(PolicyError::InvalidAttenuation(
                        "requested target scope widens declarative rule target".to_owned(),
                    ));
                }
                Some(req_target)
            }
            (Some(rule_target), None) => Some(rule_target.clone()),
            (None, req_target) => req_target,
        };

        let effective_methods = if req.methods.is_empty() {
            rule.methods.clone()
        } else {
            if !rule.methods.is_empty() && !are_methods_attenuation(&rule.methods, &req.methods) {
                return Err(PolicyError::InvalidAttenuation(
                    "requested HTTP methods widen declarative rule methods".to_owned(),
                ));
            }
            req.methods
        };

        let token = LeaseToken::generate()?;
        let token_hash = token.digest();
        let lease_id = format!("lease_{:06}", self.next_lease_seq);
        self.next_lease_seq = self.next_lease_seq.saturating_add(1);

        let ttl_nanos =
            u64::try_from(Duration::from_secs(req.ttl_secs).as_nanos()).unwrap_or(u64::MAX);
        let now = self.clock.now_nanos();
        let expires_at_nanos = now.saturating_add(ttl_nanos);

        let promotion_suggestion = if req.approved_by_key_id.is_some() {
            let key = (req.session_id.clone(), req.cap_id.clone());
            let count = self.approval_counts.entry(key).or_insert(0);
            *count = count.saturating_add(1);
            if *count >= PROMOTION_THRESHOLD {
                Some(PolicyPromotionSuggestion {
                    session_id: req.session_id.clone(),
                    cap_id: req.cap_id.clone(),
                    verb: req.verb,
                    approval_count: *count,
                    suggestion: format!(
                        "capability `{}` ({}) was approved {} times in session `{}`; consider promoting to auto-approve or a longer scoped lease",
                        req.cap_id, req.verb, *count, req.session_id
                    ),
                })
            } else {
                None
            }
        } else {
            None
        };

        let row = LeaseRow {
            lease_id: lease_id.clone(),
            parent_lease_id: None,
            token_hash,
            cap_id: req.cap_id.clone(),
            verb: req.verb,
            caller_uid: req.caller_uid,
            thread_id: req.thread_id.clone(),
            session_id: req.session_id,
            target_scope: effective_target,
            methods: effective_methods,
            binding,
            expires_at_nanos,
            remaining_uses: req.max_uses,
            approved_by_key_id: req.approved_by_key_id.clone(),
            revoked: false,
        };
        let summary = Self::row_summary(&row, now);
        self.prune_dead_leases(now);
        self.leases.push(row);

        Ok(LeaseGrant {
            lease_id,
            token,
            summary,
            promotion_suggestion,
        })
    }

    /// Creates an attenuated child lease from a valid parent token.
    /// Child TTL, max_uses, and scope can only narrow (never widen) the parent.
    pub fn attenuate_lease(
        &mut self,
        parent_token: &LeaseToken,
        child_ttl_secs: u64,
        child_max_uses: Option<u32>,
        narrower_target_scope: Option<String>,
        child_thread_id: Option<String>,
    ) -> Result<LeaseGrant, PolicyError> {
        let now = self.clock.now_nanos();
        let parent_idx = self.find_lease_index_ct(parent_token)?;
        let parent = self
            .leases
            .get(parent_idx)
            .ok_or(PolicyError::InvalidToken)?;

        if parent.revoked {
            return Err(PolicyError::LeaseRevoked(parent.lease_id.clone()));
        }
        if now >= parent.expires_at_nanos {
            return Err(PolicyError::LeaseExpired(parent.lease_id.clone()));
        }
        if parent.remaining_uses == Some(0) {
            return Err(PolicyError::UsesExhausted(parent.lease_id.clone()));
        }
        if matches!(parent.binding, Some(LeaseBinding::PasskeySign(_))) {
            // A child would carry its own use budget for the same challenge.
            return Err(PolicyError::InvalidAttenuation(
                "single-use passkey_sign leases cannot be attenuated".to_owned(),
            ));
        }

        let requested_ttl_nanos =
            u64::try_from(Duration::from_secs(child_ttl_secs).as_nanos()).unwrap_or(u64::MAX);
        let parent_remaining_nanos = parent.expires_at_nanos.saturating_sub(now);
        if requested_ttl_nanos > parent_remaining_nanos {
            return Err(PolicyError::InvalidAttenuation(
                "child TTL exceeds parent remaining TTL".to_owned(),
            ));
        }

        let effective_uses = match (parent.remaining_uses, child_max_uses) {
            (Some(p_uses), Some(c_uses)) if c_uses > p_uses => {
                return Err(PolicyError::InvalidAttenuation(
                    "child max_uses exceeds parent remaining uses".to_owned(),
                ));
            }
            (Some(_), None) => {
                return Err(PolicyError::InvalidAttenuation(
                    "cannot remove use cap from bounded parent lease".to_owned(),
                ));
            }
            (_, c) => c,
        };

        let target_scope = match (&parent.target_scope, narrower_target_scope) {
            (Some(p_scope), Some(c_scope)) => {
                if !is_scope_attenuation(p_scope, &c_scope) {
                    return Err(PolicyError::InvalidAttenuation(
                        "child target scope widens parent scope".to_owned(),
                    ));
                }
                Some(c_scope)
            }
            (Some(p_scope), None) => Some(p_scope.clone()),
            (None, c) => c,
        };

        let parent_lease_id = parent.lease_id.clone();
        let cap_id = parent.cap_id.clone();
        let verb = parent.verb;
        let caller_uid = parent.caller_uid;
        let methods = parent.methods.clone();
        let binding = parent.binding.clone();
        let thread_id = child_thread_id.unwrap_or_else(|| parent.thread_id.clone());
        let session_id = parent.session_id.clone();
        let approved_by_key_id = parent.approved_by_key_id.clone();

        let token = LeaseToken::generate()?;
        let token_hash = token.digest();
        let lease_id = format!("lease_{:06}", self.next_lease_seq);
        self.next_lease_seq = self.next_lease_seq.saturating_add(1);

        let row = LeaseRow {
            lease_id: lease_id.clone(),
            parent_lease_id: Some(parent_lease_id),
            token_hash,
            cap_id,
            verb,
            caller_uid,
            thread_id,
            session_id,
            target_scope,
            methods,
            binding,
            expires_at_nanos: now.saturating_add(requested_ttl_nanos),
            remaining_uses: effective_uses,
            approved_by_key_id,
            revoked: false,
        };
        let summary = Self::row_summary(&row, now);
        self.prune_dead_leases(now);
        self.leases.push(row);

        Ok(LeaseGrant {
            lease_id,
            token,
            summary,
            promotion_suggestion: None,
        })
    }

    /// Looks up a token in constant time, verifies rule state, exact capability, exact non-implying
    /// verb, approved HTTP method, approved target scope, revocation, monotonic expiry, and
    /// decrements remaining uses.
    pub fn authorize_use(
        &mut self,
        token: &LeaseToken,
        expected_cap_id: &CapId,
        required_verb: CapVerb,
        method: Option<&str>,
        target_url: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let now = self.clock.now_nanos();
        let idx = self.find_lease_index_ct(token)?;

        let row_cap_id = self
            .leases
            .get(idx)
            .map(|r| r.cap_id.clone())
            .ok_or(PolicyError::InvalidToken)?;
        if row_cap_id != *expected_cap_id {
            return Err(PolicyError::CapabilityMismatch {
                granted: row_cap_id,
                requested: expected_cap_id.clone(),
            });
        }
        // Re-check live catalog rule (handles pending or denied transitions).
        self.check_rule(&row_cap_id, required_verb)?;

        let row = self.leases.get_mut(idx).ok_or(PolicyError::InvalidToken)?;
        if row.revoked {
            return Err(PolicyError::LeaseRevoked(row.lease_id.clone()));
        }
        if now >= row.expires_at_nanos {
            return Err(PolicyError::LeaseExpired(row.lease_id.clone()));
        }
        if row.verb != required_verb {
            return Err(PolicyError::VerbMismatch {
                granted: row.verb,
                requested: required_verb,
            });
        }
        if let Some(binding) = &row.binding {
            return Err(PolicyError::ScopeMismatch {
                expected: binding.label(),
                actual: "unscoped".to_owned(),
            });
        }
        enforce_lease_scope_and_method(row, method, target_url)?;

        if let Some(uses) = row.remaining_uses.as_mut() {
            if *uses == 0 {
                return Err(PolicyError::UsesExhausted(row.lease_id.clone()));
            }
            *uses -= 1;
        }
        Ok(AuthorizedLease {
            summary: Self::row_summary(row, now),
            caller_uid: row.caller_uid,
            session_id: row.session_id.clone(),
        })
    }

    /// Authorizes one use of `(session_id, cap_id, required_verb)` using an active lease bound
    /// strictly to `session_id` (empty `session_id` is ALWAYS rejected — no wildcard matching!).
    pub fn authorize_session_capability(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        required_verb: CapVerb,
        method: Option<&str>,
        target_url: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        if session_id.is_empty() {
            return Err(PolicyError::NeedsApproval(cap_id.clone()));
        }
        let now = self.clock.now_nanos();
        self.check_rule(cap_id, required_verb)?;

        let mut saw_revoked: Option<String> = None;
        let mut saw_expired: Option<String> = None;
        let mut saw_exhausted: Option<String> = None;
        let mut saw_scope_err: Option<PolicyError> = None;

        for row in self.leases.iter_mut().rev() {
            if row.cap_id != *cap_id || row.verb != required_verb {
                continue;
            }
            if row.session_id != session_id && row.thread_id != session_id {
                continue;
            }
            if row.binding.is_some() {
                continue;
            }
            if row.revoked {
                saw_revoked = Some(row.lease_id.clone());
                continue;
            }
            if now >= row.expires_at_nanos {
                saw_expired = Some(row.lease_id.clone());
                continue;
            }
            if let Err(scope_err) = enforce_lease_scope_and_method(row, method, target_url) {
                saw_scope_err = Some(scope_err);
                continue;
            }
            if let Some(uses) = row.remaining_uses.as_mut() {
                if *uses == 0 {
                    saw_exhausted = Some(row.lease_id.clone());
                    continue;
                }
                *uses -= 1;
            }
            return Ok(AuthorizedLease {
                summary: Self::row_summary(row, now),
                caller_uid: row.caller_uid,
                session_id: row.session_id.clone(),
            });
        }

        if let Some(err) = saw_scope_err {
            return Err(err);
        }
        if let Some(id) = saw_exhausted {
            return Err(PolicyError::UsesExhausted(id));
        }
        if let Some(id) = saw_expired {
            return Err(PolicyError::LeaseExpired(id));
        }
        if let Some(id) = saw_revoked {
            return Err(PolicyError::LeaseRevoked(id));
        }
        Err(PolicyError::NeedsApproval(cap_id.clone()))
    }

    /// Authorizes one `BrowserFill` use bound to the exact `(origin, item_id, nonce)` tuple.
    pub fn authorize_browser_fill(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &BrowserFillBinding,
    ) -> Result<AuthorizedLease, PolicyError> {
        if session_id.is_empty() {
            return Err(PolicyError::NeedsApproval(cap_id.clone()));
        }
        let now = self.clock.now_nanos();
        self.check_rule(cap_id, CapVerb::BrowserFill)?;

        let mut saw_revoked: Option<String> = None;
        let mut saw_expired: Option<String> = None;
        let mut saw_exhausted: Option<String> = None;

        for row in self.leases.iter_mut().rev() {
            if row.cap_id != *cap_id || row.verb != CapVerb::BrowserFill {
                continue;
            }
            if row.session_id != session_id && row.thread_id != session_id {
                continue;
            }
            if !matches!(&row.binding, Some(LeaseBinding::BrowserFill(b)) if b == binding) {
                continue;
            }
            if row.revoked {
                saw_revoked = Some(row.lease_id.clone());
                continue;
            }
            if now >= row.expires_at_nanos {
                saw_expired = Some(row.lease_id.clone());
                continue;
            }
            if let Some(uses) = row.remaining_uses.as_mut() {
                if *uses == 0 {
                    saw_exhausted = Some(row.lease_id.clone());
                    continue;
                }
                *uses -= 1;
            }
            return Ok(AuthorizedLease {
                summary: Self::row_summary(row, now),
                caller_uid: row.caller_uid,
                session_id: row.session_id.clone(),
            });
        }

        if let Some(id) = saw_exhausted {
            return Err(PolicyError::UsesExhausted(id));
        }
        if let Some(id) = saw_expired {
            return Err(PolicyError::LeaseExpired(id));
        }
        if let Some(id) = saw_revoked {
            return Err(PolicyError::LeaseRevoked(id));
        }
        Err(PolicyError::NeedsApproval(cap_id.clone()))
    }

    /// Authorizes one capture-bound use for `(session_id, cap_id, binding)`, either by explicit
    /// base64url `lease_token` (constant-time digest lookup) or by searching active leases for
    /// that exact `(session_id, cap_id, CaptureBinding)` tuple.
    pub fn authorize_capture(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &CaptureBinding,
        lease_token: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let wanted = LeaseBinding::Capture(binding.clone());
        self.authorize_bound(session_id, cap_id, &wanted, lease_token, None, None)
    }

    /// Authorizes one generate-bound use for `(session_id, cap_id, binding)`, either by explicit
    /// base64url `lease_token` (constant-time digest lookup) or by searching active leases for
    /// that exact `(session_id, cap_id, GenerateBinding)` tuple.
    pub fn authorize_generate(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &GenerateBinding,
        lease_token: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let wanted = LeaseBinding::Generate(binding.clone());
        self.authorize_bound(session_id, cap_id, &wanted, lease_token, None, None)
    }

    /// Authorizes one vault-exec use for `(session_id, cap_id, binding)`, either by explicit
    /// base64url `lease_token` (constant-time digest lookup) or by searching active leases for
    /// that exact `(session_id, cap_id, VaultExecBinding)` tuple.
    pub fn authorize_vault_exec(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &VaultExecBinding,
        lease_token: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let wanted = LeaseBinding::VaultExec(binding.clone());
        self.authorize_bound(session_id, cap_id, &wanted, lease_token, None, None)
    }

    /// Authorizes and debits one upstream HTTP request on a run-grant route. `method` and
    /// `target_url` are checked against the lease's methods and target scope.
    pub fn authorize_http_route(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &HttpRouteBinding,
        lease_token: Option<&str>,
        method: Option<&str>,
        target_url: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let wanted = LeaseBinding::HttpRoute(binding.clone());
        self.authorize_bound(session_id, cap_id, &wanted, lease_token, method, target_url)
    }

    /// Authorizes exactly one passkey assertion for the bound challenge. The lease is
    /// single-use, so a second call for the same binding fails with `UsesExhausted`.
    pub fn authorize_passkey_sign(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &PasskeySignBinding,
        lease_token: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let wanted = LeaseBinding::PasskeySign(binding.clone());
        self.authorize_bound(session_id, cap_id, &wanted, lease_token, None, None)
    }

    /// Authorizes one explicit disclosure of the bound reveal target.
    pub fn authorize_reveal(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        binding: &RevealBinding,
        lease_token: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let wanted = LeaseBinding::Reveal(binding.clone());
        self.authorize_bound(session_id, cap_id, &wanted, lease_token, None, None)
    }

    /// Finds a live, unexhausted lease of `session_id` for this exact route without spending
    /// a use, so `run_open` can reuse an approval and proxy `CONNECT` can validate a run grant.
    pub fn find_reusable_http_route(
        &self,
        session_id: &str,
        cap_id: &CapId,
        binding: &HttpRouteBinding,
    ) -> Result<Option<AuthorizedLease>, PolicyError> {
        let wanted = LeaseBinding::HttpRoute(binding.clone());
        self.find_live_bound(session_id, cap_id, &wanted)
    }

    /// Finds a live, unexhausted reveal lease of `session_id` for this exact target without
    /// spending a use. Passkey leases deliberately have no such lookup: they are never reused.
    pub fn find_reusable_reveal(
        &self,
        session_id: &str,
        cap_id: &CapId,
        binding: &RevealBinding,
    ) -> Result<Option<AuthorizedLease>, PolicyError> {
        let wanted = LeaseBinding::Reveal(binding.clone());
        self.find_live_bound(session_id, cap_id, &wanted)
    }

    /// Rule verb for `cap_id`, after checking the rule is callable and matches the binding.
    fn bound_rule_verb(
        &self,
        cap_id: &CapId,
        wanted: &LeaseBinding,
    ) -> Result<CapVerb, PolicyError> {
        let rule_verb = self
            .get_rule(cap_id)
            .ok_or_else(|| PolicyError::UnknownCapability(cap_id.clone()))?
            .verb;
        self.check_rule(cap_id, rule_verb)?;
        if let Some(required) = wanted.required_verb()
            && required != rule_verb
        {
            return Err(PolicyError::VerbMismatch {
                granted: rule_verb,
                requested: required,
            });
        }
        Ok(rule_verb)
    }

    fn find_live_bound(
        &self,
        session_id: &str,
        cap_id: &CapId,
        wanted: &LeaseBinding,
    ) -> Result<Option<AuthorizedLease>, PolicyError> {
        let rule_verb = self.bound_rule_verb(cap_id, wanted)?;
        if session_id.is_empty() {
            return Ok(None);
        }
        let now = self.clock.now_nanos();
        Ok(self
            .leases
            .iter()
            .rev()
            .find(|row| {
                row.cap_id == *cap_id
                    && row.verb == rule_verb
                    && row.session_id == session_id
                    && row.binding.as_ref() == Some(wanted)
                    && !row.revoked
                    && now < row.expires_at_nanos
                    && row.remaining_uses != Some(0)
            })
            .map(|row| AuthorizedLease {
                summary: Self::row_summary(row, now),
                caller_uid: row.caller_uid,
                session_id: row.session_id.clone(),
            }))
    }

    /// Shared token-or-session lookup for leases bound to exactly `wanted`. Leases with no
    /// binding or any other binding never match; uses are consumed only on success. `method`
    /// and `target_url` (HTTP routes only) are checked against the lease scope before debiting.
    fn authorize_bound(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        wanted: &LeaseBinding,
        lease_token: Option<&str>,
        method: Option<&str>,
        target_url: Option<&str>,
    ) -> Result<AuthorizedLease, PolicyError> {
        let rule_verb = self.bound_rule_verb(cap_id, wanted)?;
        if session_id.is_empty() {
            return Err(PolicyError::NeedsApproval(cap_id.clone()));
        }
        let now = self.clock.now_nanos();

        if let Some(raw_token) = lease_token {
            let token = LeaseToken::from_b64url(raw_token).ok_or(PolicyError::InvalidToken)?;
            let idx = self.find_lease_index_ct(&token)?;
            let row = self.leases.get_mut(idx).ok_or(PolicyError::InvalidToken)?;

            if row.cap_id != *cap_id {
                return Err(PolicyError::CapabilityMismatch {
                    granted: row.cap_id.clone(),
                    requested: cap_id.clone(),
                });
            }
            if row.verb != rule_verb {
                return Err(PolicyError::VerbMismatch {
                    granted: row.verb,
                    requested: rule_verb,
                });
            }
            if row.session_id != session_id {
                return Err(PolicyError::ScopeMismatch {
                    expected: format!("session:{}", row.session_id),
                    actual: format!("session:{session_id}"),
                });
            }
            match &row.binding {
                Some(granted) if granted == wanted => {}
                Some(granted) if granted.kind() != wanted.kind() => {
                    return Err(PolicyError::ScopeMismatch {
                        expected: wanted.label(),
                        actual: granted.kind().to_owned(),
                    });
                }
                granted => {
                    return Err(PolicyError::ScopeMismatch {
                        expected: granted
                            .as_ref()
                            .map_or_else(|| "unscoped".to_owned(), LeaseBinding::label),
                        actual: wanted.label(),
                    });
                }
            }
            if row.revoked {
                return Err(PolicyError::LeaseRevoked(row.lease_id.clone()));
            }
            if now >= row.expires_at_nanos {
                return Err(PolicyError::LeaseExpired(row.lease_id.clone()));
            }
            enforce_lease_scope_and_method(row, method, target_url)?;
            if let Some(uses) = row.remaining_uses.as_mut() {
                if *uses == 0 {
                    return Err(PolicyError::UsesExhausted(row.lease_id.clone()));
                }
                *uses -= 1;
            }
            return Ok(AuthorizedLease {
                summary: Self::row_summary(row, now),
                caller_uid: row.caller_uid,
                session_id: row.session_id.clone(),
            });
        }

        let mut saw_revoked: Option<String> = None;
        let mut saw_expired: Option<String> = None;
        let mut saw_exhausted: Option<String> = None;
        let mut saw_scope_err: Option<PolicyError> = None;

        for row in self.leases.iter_mut().rev() {
            if row.cap_id != *cap_id || row.verb != rule_verb {
                continue;
            }
            if row.session_id != session_id {
                continue;
            }
            if row.binding.as_ref() != Some(wanted) {
                continue;
            }
            if row.revoked {
                saw_revoked = Some(row.lease_id.clone());
                continue;
            }
            if now >= row.expires_at_nanos {
                saw_expired = Some(row.lease_id.clone());
                continue;
            }
            if let Err(scope_err) = enforce_lease_scope_and_method(row, method, target_url) {
                saw_scope_err = Some(scope_err);
                continue;
            }
            if let Some(uses) = row.remaining_uses.as_mut() {
                if *uses == 0 {
                    saw_exhausted = Some(row.lease_id.clone());
                    continue;
                }
                *uses -= 1;
            }
            return Ok(AuthorizedLease {
                summary: Self::row_summary(row, now),
                caller_uid: row.caller_uid,
                session_id: row.session_id.clone(),
            });
        }

        if let Some(err) = saw_scope_err {
            return Err(err);
        }
        if let Some(id) = saw_exhausted {
            return Err(PolicyError::UsesExhausted(id));
        }
        if let Some(id) = saw_expired {
            return Err(PolicyError::LeaseExpired(id));
        }
        if let Some(id) = saw_revoked {
            return Err(PolicyError::LeaseRevoked(id));
        }
        Err(PolicyError::NeedsApproval(cap_id.clone()))
    }

    /// Explicit SSH-only capability lookup (OpenSSH `ssh-agent` protocol carries no `session_id`
    /// header, so SSH leases are scoped to `CapVerb::Ssh` and OS-verified `caller_uid`).
    pub fn authorize_ssh_capability(
        &mut self,
        caller_uid: u32,
        cap_id: &CapId,
    ) -> Result<AuthorizedLease, PolicyError> {
        let now = self.clock.now_nanos();
        self.check_rule(cap_id, CapVerb::Ssh)?;

        let mut saw_revoked: Option<String> = None;
        let mut saw_expired: Option<String> = None;
        let mut saw_exhausted: Option<String> = None;

        for row in self.leases.iter_mut().rev() {
            if row.cap_id != *cap_id || row.verb != CapVerb::Ssh || row.caller_uid != caller_uid {
                continue;
            }
            if row.binding.is_some() {
                continue;
            }
            if row.revoked {
                saw_revoked = Some(row.lease_id.clone());
                continue;
            }
            if now >= row.expires_at_nanos {
                saw_expired = Some(row.lease_id.clone());
                continue;
            }
            if let Some(uses) = row.remaining_uses.as_mut() {
                if *uses == 0 {
                    saw_exhausted = Some(row.lease_id.clone());
                    continue;
                }
                *uses -= 1;
            }
            return Ok(AuthorizedLease {
                summary: Self::row_summary(row, now),
                caller_uid: row.caller_uid,
                session_id: row.session_id.clone(),
            });
        }

        if let Some(id) = saw_exhausted {
            return Err(PolicyError::UsesExhausted(id));
        }
        if let Some(id) = saw_expired {
            return Err(PolicyError::LeaseExpired(id));
        }
        if let Some(id) = saw_revoked {
            return Err(PolicyError::LeaseRevoked(id));
        }
        Err(PolicyError::NeedsApproval(cap_id.clone()))
    }

    /// Revokes a single lease AND cascades revocation to all child/descendant attenuations.
    pub fn revoke_lease(&mut self, lease_id: &str) -> usize {
        let mut to_revoke = HashSet::from([lease_id.to_owned()]);
        self.cascade_revoke(&mut to_revoke)
    }

    /// Instantly revokes every lease belonging to `thread_id` AND all descendant attenuations.
    pub fn revoke_thread(&mut self, thread_id: &str) -> usize {
        let mut to_revoke: HashSet<String> = self
            .leases
            .iter()
            .filter(|r| r.thread_id == thread_id)
            .map(|r| r.lease_id.clone())
            .collect();
        self.cascade_revoke(&mut to_revoke)
    }

    /// Revokes every lease whose capability matches `pred` AND all descendant attenuations.
    pub fn revoke_leases_for_caps<F: FnMut(&CapId) -> bool>(&mut self, mut pred: F) -> usize {
        let mut to_revoke: HashSet<String> = self
            .leases
            .iter()
            .filter(|r| pred(&r.cap_id))
            .map(|r| r.lease_id.clone())
            .collect();
        self.cascade_revoke(&mut to_revoke)
    }

    /// Revokes every lease for `cap_id` AND all descendant attenuations.
    pub fn revoke_leases_for_cap(&mut self, cap_id: &CapId) -> usize {
        self.revoke_leases_for_caps(|id| id == cap_id)
    }

    /// Revokes every lease bound to `capture_id` AND all descendant attenuations.
    pub fn revoke_leases_for_capture(&mut self, capture_id: &str) -> usize {
        let mut to_revoke: HashSet<String> = self
            .leases
            .iter()
            .filter(|r| {
                matches!(&r.binding, Some(LeaseBinding::Capture(b)) if b.capture_id == capture_id)
            })
            .map(|r| r.lease_id.clone())
            .collect();
        self.cascade_revoke(&mut to_revoke)
    }

    /// Revokes every lease currently backed by a dynamic rule AND all descendant attenuations.
    /// Call before `clear_dynamic_rules()` when tearing down dynamic fill rules.
    pub fn revoke_dynamic_leases(&mut self) -> usize {
        let dynamic_ids: HashSet<CapId> = self.dynamic_rules.keys().cloned().collect();
        self.revoke_leases_for_caps(|id| dynamic_ids.contains(id))
    }

    fn cascade_revoke(&mut self, to_revoke: &mut HashSet<String>) -> usize {
        // Fixed-point expansion over parent -> child edges.
        loop {
            let mut added = false;
            for row in &self.leases {
                if let Some(parent_id) = &row.parent_lease_id
                    && to_revoke.contains(parent_id)
                    && to_revoke.insert(row.lease_id.clone())
                {
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        let mut newly_revoked = 0usize;
        for row in &mut self.leases {
            if to_revoke.contains(&row.lease_id) && !row.revoked {
                row.revoked = true;
                newly_revoked += 1;
            }
        }
        newly_revoked
    }

    /// Drops revoked and expired rows immediately, and drops exhausted rows only once
    /// no remaining row references them as `parent_lease_id`, so cascading `revoke_thread`
    /// never orphans live descendants of an exhausted parent or root.
    fn prune_dead_leases(&mut self, now: u64) {
        self.leases
            .retain(|r| !r.revoked && now < r.expires_at_nanos);
        loop {
            let referenced_parents: HashSet<String> = self
                .leases
                .iter()
                .filter_map(|r| r.parent_lease_id.clone())
                .collect();
            let before = self.leases.len();
            self.leases.retain(|r| {
                r.remaining_uses != Some(0) || referenced_parents.contains(&r.lease_id)
            });
            if self.leases.len() == before {
                break;
            }
        }
    }

    /// Wipes all active leases, token digests, and ephemeral dynamic rules immediately
    /// when the vault locks.
    pub fn wipe_on_lock(&mut self) -> usize {
        let count = self.leases.len();
        for row in &mut self.leases {
            row.token_hash.zeroize();
            row.revoked = true;
        }
        self.leases.clear();
        self.dynamic_rules.clear();
        count
    }

    pub fn active_leases(&self) -> Vec<LeaseSummary> {
        let now = self.clock.now_nanos();
        self.leases
            .iter()
            .filter(|r| !r.revoked && now < r.expires_at_nanos && r.remaining_uses != Some(0))
            .map(|r| Self::row_summary(r, now))
            .collect()
    }

    /// Constant-time scan over all lease rows so lookup timing does not leak matching position.
    fn find_lease_index_ct(&self, token: &LeaseToken) -> Result<usize, PolicyError> {
        let target = token.digest();
        let mut matched: Option<usize> = None;
        for (idx, row) in self.leases.iter().enumerate() {
            let eq: bool = row.token_hash.ct_eq(&target).into();
            if eq {
                matched = Some(idx);
            }
        }
        matched.ok_or(PolicyError::InvalidToken)
    }

    fn row_summary(row: &LeaseRow, now_nanos: u64) -> LeaseSummary {
        let rem_nanos = row.expires_at_nanos.saturating_sub(now_nanos);
        LeaseSummary {
            lease_id: row.lease_id.clone(),
            cap_id: row.cap_id.clone(),
            verb: row.verb,
            thread_id: row.thread_id.clone(),
            remaining_ttl_secs: rem_nanos / 1_000_000_000,
            remaining_uses: row.remaining_uses,
            approved_by_key_id: row.approved_by_key_id.clone(),
        }
    }
}

fn enforce_lease_scope_and_method(
    row: &LeaseRow,
    method: Option<&str>,
    target_url: Option<&str>,
) -> Result<(), PolicyError> {
    if let Some(m) = method
        && !row.methods.is_empty()
        && !row
            .methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(m))
    {
        return Err(PolicyError::MethodNotAllowed(m.to_owned()));
    }
    if let (Some(scope), Some(url)) = (&row.target_scope, target_url)
        && !target_matches_scope(scope, url)
    {
        return Err(PolicyError::ScopeMismatch {
            expected: scope.clone(),
            actual: url.to_owned(),
        });
    }
    Ok(())
}

/// Checks that every method in `child_methods` is allowed by `parent_methods` (case-insensitive).
pub fn are_methods_attenuation(parent_methods: &[String], child_methods: &[String]) -> bool {
    if child_methods.is_empty() {
        return false;
    }
    child_methods
        .iter()
        .all(|cm| !cm.is_empty() && parent_methods.iter().any(|pm| pm.eq_ignore_ascii_case(cm)))
}

/// Checks whether a concrete `target_url` falls within an approved `scope` pattern.
pub fn target_matches_scope(scope: &str, target_url: &str) -> bool {
    if scope == target_url {
        return true;
    }
    if target_url.contains("..") {
        return false;
    }
    if let (Ok(scope_u), Ok(target_u)) = (Url::parse(scope), Url::parse(target_url)) {
        let same_origin = scope_u.scheme().eq_ignore_ascii_case(target_u.scheme())
            && scope_u
                .host_str()
                .zip(target_u.host_str())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            && scope_u.port_or_known_default() == target_u.port_or_known_default();
        if !same_origin {
            return false;
        }
        let scope_has_explicit_path = scope
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/'))
            .is_some();
        if !scope_has_explicit_path {
            return true;
        }
        return path_glob_matches(scope_u.path(), target_u.path());
    }
    // Bare hostname scope (no scheme, no slash)
    if !scope.contains("://")
        && !scope.contains('/')
        && let Ok(target_u) = Url::parse(target_url)
    {
        return target_u
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(scope));
    }
    is_scope_attenuation(scope, target_url)
}

/// Checks that `child_scope` is equal to or a strict narrowing of `parent_scope`.
pub fn is_scope_attenuation(parent_scope: &str, child_scope: &str) -> bool {
    if parent_scope == child_scope {
        return true;
    }
    if child_scope.contains("..") {
        return false;
    }
    if !parent_scope.contains("**") && child_scope.contains("**") {
        return false;
    }
    if let (Ok(p_u), Ok(c_u)) = (Url::parse(parent_scope), Url::parse(child_scope)) {
        let same_origin = p_u.scheme().eq_ignore_ascii_case(c_u.scheme())
            && p_u
                .host_str()
                .zip(c_u.host_str())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            && p_u.port_or_known_default() == c_u.port_or_known_default();
        if !same_origin {
            return false;
        }
        let parent_has_path = parent_scope
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/'))
            .is_some();
        if !parent_has_path {
            return true;
        }
        if let Some(prefix) = p_u.path().strip_suffix('*')
            && c_u.path().starts_with(prefix)
        {
            return true;
        }
        return path_glob_matches(p_u.path(), c_u.path());
    }
    if !parent_scope.contains("://") && !parent_scope.contains('/') {
        if let Ok(c_u) = Url::parse(child_scope) {
            return c_u
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(parent_scope));
        }
        return parent_scope.eq_ignore_ascii_case(child_scope);
    }
    if let Some(prefix) = parent_scope.strip_suffix('*') {
        return child_scope.starts_with(prefix) && !child_scope.contains("..");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_rule(
        id: &str,
        verb: CapVerb,
        state: PendingState,
        tier: ApprovalTier,
    ) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb,
            description: "sample".to_owned(),
            target: Some("https://api.cloudflare.com/client/v4/zones/*".to_owned()),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            approval_tier: tier,
            state,
            default_ttl_secs: 900,
            default_max_uses: Some(10),
            auth_scheme: None,
        })
    }

    #[test]
    fn non_implying_verbs_monotonic_ttl_and_max_uses() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock.clone());
        table.register_rule(sample_rule(
            "cf.dns.write",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::SignedApproval,
        )?);

        let cap_id = CapId::new("cf.dns.write")?;
        // Missing approval must fail with NeedsApproval
        let no_approval = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "t-1".to_owned(),
            session_id: "s-1".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: None,
        });
        assert!(matches!(no_approval, Err(PolicyError::NeedsApproval(_))));

        let grant = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "t-1".to_owned(),
            session_id: "s-1".to_owned(),
            target_scope: None,
            methods: vec!["GET".to_owned()],
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
        })?;
        assert!(!format!("{:?}", grant.token).contains("0x"));
        assert_eq!(
            LeaseToken::from_b64url(&grant.token.to_b64url()),
            Some(grant.token.clone())
        );

        // S3 regression: GET-only approved lease MUST be rejected on POST!
        assert!(matches!(
            table.authorize_use(
                &grant.token,
                &cap_id,
                CapVerb::Http,
                Some("POST"),
                Some("https://api.cloudflare.com/client/v4/zones/z1"),
            ),
            Err(PolicyError::MethodNotAllowed(_))
        ));

        // S3 regression: target outside approved scope MUST be rejected!
        assert!(matches!(
            table.authorize_use(
                &grant.token,
                &cap_id,
                CapVerb::Http,
                Some("GET"),
                Some("https://api.cloudflare.com/client/v4/user/tokens"),
            ),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // S1 regression: empty session_id wildcard MUST be rejected!
        assert!(matches!(
            table.authorize_session_capability("", &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::NeedsApproval(_))
        ));

        // Non-implying verb check: HttpProxy does NOT grant Reveal
        assert!(matches!(
            table.authorize_use(&grant.token, &cap_id, CapVerb::Reveal, None, None),
            Err(PolicyError::VerbMismatch { .. })
        ));

        // Use 1 & Use 2 succeed, Use 3 exhausts max_uses
        let u1 = table.authorize_use(
            &grant.token,
            &cap_id,
            CapVerb::Http,
            Some("GET"),
            Some("https://api.cloudflare.com/client/v4/zones/z1"),
        )?;
        assert_eq!(u1.summary.remaining_uses, Some(1));
        assert_eq!(u1.caller_uid, 502);
        let u2 = table.authorize_use(
            &grant.token,
            &cap_id,
            CapVerb::Http,
            Some("GET"),
            Some("https://api.cloudflare.com/client/v4/zones/z1"),
        )?;
        assert_eq!(u2.summary.remaining_uses, Some(0));
        assert!(matches!(
            table.authorize_use(
                &grant.token,
                &cap_id,
                CapVerb::Http,
                Some("GET"),
                Some("https://api.cloudflare.com/client/v4/zones/z1"),
            ),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Monotonic TTL expiration
        let grant2 = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "t-1".to_owned(),
            session_id: "s-1".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 30,
            max_uses: None,
            approved_by_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
        })?;
        clock.advance_secs(29);
        assert!(
            table
                .authorize_use(&grant2.token, &cap_id, CapVerb::Http, None, None)
                .is_ok()
        );
        clock.advance_secs(1);
        assert!(matches!(
            table.authorize_use(&grant2.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::LeaseExpired(_))
        ));
        Ok(())
    }

    #[test]
    fn attenuation_cascading_revocation_and_wipe_on_lock() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);
        let cap_id = CapId::new("cf.dns.write")?;
        table.register_rule(sample_rule(
            "cf.dns.write",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::Auto,
        )?);

        // Attempting to widen declarative rule methods or target fails at mint time
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                cap_id: cap_id.clone(),
                verb: CapVerb::Http,
                caller_uid: 502,
                thread_id: "t-widen".to_owned(),
                session_id: "s-widen".to_owned(),
                target_scope: None,
                methods: vec!["DELETE".to_owned()],
                fill_binding: None,
                capture_binding: None,
                generate_binding: None,
                vault_exec_binding: None,
                http_route_binding: None,
                passkey_binding: None,
                reveal_binding: None,
                ttl_secs: 60,
                max_uses: Some(1),
                approved_by_key_id: None,
            }),
            Err(PolicyError::InvalidAttenuation(_))
        ));

        let parent = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "thread-parent".to_owned(),
            session_id: "sess-1".to_owned(),
            target_scope: Some("https://api.cloudflare.com/client/v4/zones/*".to_owned()),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 300,
            max_uses: Some(10),
            approved_by_key_id: None,
        })?;

        // Attempting to widen TTL or uses or scope fails
        assert!(
            table
                .attenuate_lease(&parent.token, 600, Some(5), None, None)
                .is_err()
        );
        assert!(
            table
                .attenuate_lease(&parent.token, 60, Some(20), None, None)
                .is_err()
        );
        assert!(
            table
                .attenuate_lease(
                    &parent.token,
                    60,
                    Some(5),
                    Some("https://evil.example.com/*".to_owned()),
                    None
                )
                .is_err()
        );

        // Narrower child & grandchild succeed
        let child = table.attenuate_lease(
            &parent.token,
            120,
            Some(4),
            Some("https://api.cloudflare.com/client/v4/zones/zone123/dns_records".to_owned()),
            Some("thread-child".to_owned()),
        )?;
        let grandchild = table.attenuate_lease(
            &child.token,
            60,
            Some(2),
            None,
            Some("thread-grandchild".to_owned()),
        )?;

        // Revoking the parent thread cascades to child and grandchild even on different thread IDs!
        let revoked_count = table.revoke_thread("thread-parent");
        assert_eq!(revoked_count, 3);
        assert!(matches!(
            table.authorize_use(&parent.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_use(&child.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_use(&grandchild.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::LeaseRevoked(_))
        ));

        // Wipe on lock clears everything
        let fresh = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "t-new".to_owned(),
            session_id: "s-new".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 100,
            max_uses: None,
            approved_by_key_id: None,
        })?;
        assert_eq!(table.active_leases().len(), 1);
        assert!(table.wipe_on_lock() >= 1);
        assert!(table.active_leases().is_empty());
        assert!(matches!(
            table.authorize_use(&fresh.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::InvalidToken)
        ));
        Ok(())
    }

    #[test]
    fn pruning_preserves_exhausted_ancestors_for_cascading_thread_revocation() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);
        let cap_id = CapId::new("api.cascade")?;
        table.register_rule(sample_rule(
            "api.cascade",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::SignedApproval,
        )?);

        // Case 1: exhausted intermediate child with live grandchild on another thread
        let parent = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "thread-parent".to_owned(),
            session_id: "sess-1".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 600,
            max_uses: Some(5),
            approved_by_key_id: Some("k1".to_owned()),
        })?;
        let child = table.attenuate_lease(
            &parent.token,
            300,
            Some(2),
            None,
            Some("thread-child".to_owned()),
        )?;
        let grandchild = table.attenuate_lease(
            &child.token,
            120,
            Some(2),
            None,
            Some("thread-gc".to_owned()),
        )?;
        let _ = table.authorize_use(&child.token, &cap_id, CapVerb::Http, None, None)?;
        let _ = table.authorize_use(&child.token, &cap_id, CapVerb::Http, None, None)?;
        let _unrelated = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "thread-other".to_owned(),
            session_id: "sess-other".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("k1".to_owned()),
        })?;
        assert!(table.revoke_thread("thread-parent") >= 2);
        assert!(matches!(
            table.authorize_use(&grandchild.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::LeaseRevoked(_))
        ));

        // Case 2: exhausted root lease on thread-parent-2 with live child on thread-child-2
        let root = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "thread-parent-2".to_owned(),
            session_id: "sess-2".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 600,
            max_uses: Some(2),
            approved_by_key_id: Some("k1".to_owned()),
        })?;
        let child2 = table.attenuate_lease(
            &root.token,
            300,
            Some(2),
            None,
            Some("thread-child-2".to_owned()),
        )?;
        let _ = table.authorize_use(&root.token, &cap_id, CapVerb::Http, None, None)?;
        let _ = table.authorize_use(&root.token, &cap_id, CapVerb::Http, None, None)?;
        let _unrelated2 = table.mint_lease(LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "thread-other-2".to_owned(),
            session_id: "sess-other-2".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("k1".to_owned()),
        })?;
        assert!(table.revoke_thread("thread-parent-2") >= 1);
        assert!(matches!(
            table.authorize_use(&child2.token, &cap_id, CapVerb::Http, None, None),
            Err(PolicyError::LeaseRevoked(_))
        ));
        Ok(())
    }

    #[test]
    fn anti_fatigue_cooldown_promotion_suggestion_and_pending_live_activation() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock.clone());
        let cap = CapId::new("stripe.billing.read")?;

        // Pending rule returns PendingOnboarding until marked onboarded live
        table.register_rule(sample_rule(
            "stripe.billing.read",
            CapVerb::Http,
            PendingState::PendingOnboarding,
            ApprovalTier::SignedApproval,
        )?);
        assert!(matches!(
            table.check_rule(&cap, CapVerb::Http),
            Err(PolicyError::PendingOnboarding(_))
        ));
        table.mark_onboarded(&cap)?;
        assert!(table.check_rule(&cap, CapVerb::Http).is_ok());

        // 60-second silent cooldown after denial keyed by OS caller UID (S20)
        assert_eq!(
            table.check_approval_prompt(502, &cap),
            ApprovalPromptCheck::Allowed
        );
        table.record_denial(502, &cap);
        assert!(matches!(
            table.check_approval_prompt(502, &cap),
            ApprovalPromptCheck::SilentCooldown { remaining_secs: 60 }
        ));
        // Different UID is unaffected
        assert_eq!(
            table.check_approval_prompt(503, &cap),
            ApprovalPromptCheck::Allowed
        );
        clock.advance_secs(59);
        assert!(matches!(
            table.check_approval_prompt(502, &cap),
            ApprovalPromptCheck::SilentCooldown { remaining_secs: 1 }
        ));
        clock.advance_secs(1);
        assert_eq!(
            table.check_approval_prompt(502, &cap),
            ApprovalPromptCheck::Allowed
        );

        // 3x repeat approval emits PolicyPromotionSuggestion on the 3rd approval
        for i in 1..=3u32 {
            let grant = table.mint_lease(LeaseRequest {
                cap_id: cap.clone(),
                verb: CapVerb::Http,
                caller_uid: 502,
                thread_id: format!("t-{i}"),
                session_id: "sess-a".to_owned(),
                target_scope: None,
                methods: Vec::new(),
                fill_binding: None,
                capture_binding: None,
                generate_binding: None,
                vault_exec_binding: None,
                http_route_binding: None,
                passkey_binding: None,
                reveal_binding: None,
                ttl_secs: 60,
                max_uses: Some(1),
                approved_by_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
            })?;
            if i < 3 {
                assert!(grant.promotion_suggestion.is_none());
            } else {
                let suggestion = grant
                    .promotion_suggestion
                    .ok_or("expected promotion suggestion")?;
                assert_eq!(suggestion.approval_count, 3);
                assert_eq!(suggestion.cap_id, cap);
            }
        }
        Ok(())
    }

    #[test]
    fn browser_fill_binding_enforces_exact_origin_item_and_nonce() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);
        let cap = CapId::new("console.fill")?;
        table.register_rule(CatalogRule {
            id: cap.clone(),
            verb: CapVerb::BrowserFill,
            description: "console fill".to_owned(),
            target: Some("https://console.example.com".to_owned()),
            methods: Vec::new(),
            approval_tier: ApprovalTier::SignedApproval,
            state: PendingState::Active,
            default_ttl_secs: 120,
            default_max_uses: Some(1),
            auth_scheme: None,
        });

        let binding = BrowserFillBinding {
            origin: "https://console.example.com".to_owned(),
            item_id: "bw-console".to_owned(),
            nonce: "nonce-12345".to_owned(),
        };
        table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "sess-fill".to_owned(),
            session_id: "sess-fill".to_owned(),
            target_scope: Some("https://console.example.com".to_owned()),
            methods: Vec::new(),
            fill_binding: Some(binding.clone()),
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
        })?;

        // Wrong origin, wrong nonce, or wrong item_id must NOT consume the bound lease!
        let wrong_origin = BrowserFillBinding {
            origin: "https://evil.example.com".to_owned(),
            ..binding.clone()
        };
        assert!(matches!(
            table.authorize_browser_fill("sess-fill", &cap, &wrong_origin),
            Err(PolicyError::NeedsApproval(_))
        ));
        let wrong_nonce = BrowserFillBinding {
            nonce: "nonce-other".to_owned(),
            ..binding.clone()
        };
        assert!(matches!(
            table.authorize_browser_fill("sess-fill", &cap, &wrong_nonce),
            Err(PolicyError::NeedsApproval(_))
        ));
        let wrong_item = BrowserFillBinding {
            item_id: "bw-other".to_owned(),
            ..binding.clone()
        };
        assert!(matches!(
            table.authorize_browser_fill("sess-fill", &cap, &wrong_item),
            Err(PolicyError::NeedsApproval(_))
        ));

        // Exact binding succeeds once, then exhausts
        let ok = table.authorize_browser_fill("sess-fill", &cap, &binding)?;
        assert_eq!(ok.summary.remaining_uses, Some(0));
        assert!(matches!(
            table.authorize_browser_fill("sess-fill", &cap, &binding),
            Err(PolicyError::UsesExhausted(_))
        ));
        Ok(())
    }

    fn dynamic_fill_rule(
        id: &str,
        tier: ApprovalTier,
    ) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb: CapVerb::BrowserFill,
            description: "dynamic vault browser fill".to_owned(),
            target: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            approval_tier: tier,
            state: PendingState::Active,
            default_ttl_secs: 120,
            default_max_uses: Some(1),
            auth_scheme: None,
        })
    }

    #[test]
    fn dynamic_rules_excluded_from_catalog_and_survive_replace_rules() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let static_a = sample_rule(
            "cf.dns.read",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::Auto,
        )?;
        let dyn_keep = dynamic_fill_rule(
            "latch.browser_fill.cloudflare",
            ApprovalTier::SignedApproval,
        )?;
        let dyn_shadowed = dynamic_fill_rule("latch.browser_fill.shadowed", ApprovalTier::Auto)?;

        table.register_rule(static_a);
        table.register_dynamic_rule(dyn_keep.clone())?;
        table.register_dynamic_rule(dyn_shadowed.clone())?;

        // Dynamic rules are queryable and callable, but NEVER appear in catalog()
        assert!(table.is_dynamic_rule(&dyn_keep.id));
        assert!(table.is_dynamic_rule(&dyn_shadowed.id));
        assert!(!table.is_dynamic_rule(&CapId::new("cf.dns.read")?));
        assert_eq!(table.get_rule(&dyn_keep.id), Some(&dyn_keep));
        assert!(table.check_rule(&dyn_keep.id, CapVerb::BrowserFill).is_ok());

        let catalog_ids: Vec<String> = table
            .catalog()
            .into_iter()
            .map(|e| e.id.to_string())
            .collect();
        assert_eq!(catalog_ids, vec!["cf.dns.read".to_owned()]);

        // replace_rules replaces ONLY static rules, preserves non-colliding dynamic rules,
        // and drops any dynamic rule shadowed by a newly loaded static rule.
        let static_b = sample_rule(
            "gh.repo.read",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::Auto,
        )?;
        let static_shadow = dynamic_fill_rule("latch.browser_fill.shadowed", ApprovalTier::Deny)?;
        table.replace_rules(vec![static_b, static_shadow.clone()]);

        let catalog_ids_after: Vec<String> = table
            .catalog()
            .into_iter()
            .map(|e| e.id.to_string())
            .collect();
        assert_eq!(
            catalog_ids_after,
            vec![
                "gh.repo.read".to_owned(),
                "latch.browser_fill.shadowed".to_owned()
            ]
        );

        // Non-colliding dynamic rule survived reload and still stays out of catalog()
        assert!(table.is_dynamic_rule(&dyn_keep.id));
        assert_eq!(table.get_rule(&dyn_keep.id), Some(&dyn_keep));

        // Colliding dynamic rule was dropped in favor of the static rule
        assert!(!table.is_dynamic_rule(&static_shadow.id));
        assert_eq!(table.get_rule(&static_shadow.id), Some(&static_shadow));
        assert!(matches!(
            table.check_rule(&static_shadow.id, CapVerb::BrowserFill),
            Err(PolicyError::Denied(_))
        ));
        Ok(())
    }

    #[test]
    fn register_dynamic_rule_refuses_to_overwrite_static_rule() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let static_deny = dynamic_fill_rule("latch.browser_fill.blocked", ApprovalTier::Deny)?;
        table.register_rule(static_deny.clone());

        let attempted_dynamic =
            dynamic_fill_rule("latch.browser_fill.blocked", ApprovalTier::SignedApproval)?;
        let res = table.register_dynamic_rule(attempted_dynamic);
        assert_eq!(res, Err(PolicyError::Denied(static_deny.id.clone())));

        // Static Deny rule remains authoritative and is not dynamic
        assert!(!table.is_dynamic_rule(&static_deny.id));
        assert_eq!(table.get_rule(&static_deny.id), Some(&static_deny));
        assert!(matches!(
            table.check_rule(&static_deny.id, CapVerb::BrowserFill),
            Err(PolicyError::Denied(_))
        ));
        Ok(())
    }

    #[test]
    fn clear_dynamic_rules_revocation_and_wipe_on_lock() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let static_rule = sample_rule(
            "cf.dns.read",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::Auto,
        )?;
        let dyn_a = dynamic_fill_rule("latch.browser_fill.a", ApprovalTier::Auto)?;
        let dyn_b = dynamic_fill_rule("latch.browser_fill.b", ApprovalTier::Auto)?;
        table.register_rule(static_rule.clone());
        table.register_dynamic_rule(dyn_a.clone())?;
        table.register_dynamic_rule(dyn_b.clone())?;

        let static_grant = table.mint_lease(LeaseRequest {
            cap_id: static_rule.id.clone(),
            verb: CapVerb::Http,
            caller_uid: 502,
            thread_id: "t-static".to_owned(),
            session_id: "s-static".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(5),
            approved_by_key_id: None,
        })?;
        let binding_a = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "item-a".to_owned(),
            nonce: "nonce-a".to_owned(),
        };
        let dyn_a_grant = table.mint_lease(LeaseRequest {
            cap_id: dyn_a.id.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "t-a".to_owned(),
            session_id: "s-a".to_owned(),
            target_scope: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            fill_binding: Some(binding_a.clone()),
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(2),
            approved_by_key_id: None,
        })?;
        let _dyn_a_child = table.attenuate_lease(
            &dyn_a_grant.token,
            60,
            Some(1),
            None,
            Some("t-a-child".to_owned()),
        )?;
        let binding_b = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "item-b".to_owned(),
            nonce: "nonce-b".to_owned(),
        };
        let _dyn_b_grant = table.mint_lease(LeaseRequest {
            cap_id: dyn_b.id.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "t-b".to_owned(),
            session_id: "s-b".to_owned(),
            target_scope: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            fill_binding: Some(binding_b.clone()),
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(2),
            approved_by_key_id: None,
        })?;

        // Prune dyn_a and revoke its leases (parent + attenuated child)
        table.retain_dynamic_rules(|id, _| id != &dyn_a.id);
        assert!(!table.is_dynamic_rule(&dyn_a.id));
        assert!(table.is_dynamic_rule(&dyn_b.id));
        assert_eq!(table.revoke_leases_for_cap(&dyn_a.id), 2);
        assert!(matches!(
            table.authorize_browser_fill("s-a", &dyn_a.id, &binding_a),
            Err(PolicyError::UnknownCapability(_))
        ));

        // Revoke remaining dynamic leases and clear dynamic rules; static lease stays active
        assert_eq!(table.revoke_dynamic_leases(), 1);
        table.clear_dynamic_rules();
        assert!(!table.is_dynamic_rule(&dyn_b.id));
        assert!(matches!(
            table.authorize_browser_fill("s-b", &dyn_b.id, &binding_b),
            Err(PolicyError::UnknownCapability(_))
        ));
        assert!(
            table
                .authorize_use(
                    &static_grant.token,
                    &static_rule.id,
                    CapVerb::Http,
                    Some("GET"),
                    Some("https://api.cloudflare.com/client/v4/zones/z1"),
                )
                .is_ok()
        );

        // Re-registering dyn_b after revocation must NOT revive the previously revoked lease
        table.register_dynamic_rule(dyn_b.clone())?;
        assert!(matches!(
            table.authorize_browser_fill("s-b", &dyn_b.id, &binding_b),
            Err(PolicyError::LeaseRevoked(_))
        ));

        // wipe_on_lock wipes leases AND clears dynamic rules while keeping static rules
        assert!(table.wipe_on_lock() >= 1);
        assert!(!table.is_dynamic_rule(&dyn_b.id));
        assert!(table.get_rule(&dyn_b.id).is_none());
        assert_eq!(table.get_rule(&static_rule.id), Some(&static_rule));
        Ok(())
    }

    fn passkey_rule(id: &str) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb: CapVerb::BrowserPasskey,
            description: "vault passkey".to_owned(),
            target: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            approval_tier: ApprovalTier::SignedApproval,
            state: PendingState::Active,
            default_ttl_secs: 60,
            default_max_uses: Some(1),
            auth_scheme: None,
        })
    }

    fn passkey_binding(challenge_hash: &str) -> PasskeySignBinding {
        PasskeySignBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            rp_id: "cloudflare.com".to_owned(),
            item_id: "bw-item-1".to_owned(),
            credential_id: "Y3JlZC0x".to_owned(),
            challenge_hash: challenge_hash.to_owned(),
            nonce: "nonce-1".to_owned(),
        }
    }

    fn bare_request(cap_id: &CapId, verb: CapVerb, session_id: &str) -> LeaseRequest {
        LeaseRequest {
            cap_id: cap_id.clone(),
            verb,
            caller_uid: 502,
            thread_id: session_id.to_owned(),
            session_id: session_id.to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        }
    }

    #[test]
    fn browser_fill_and_passkey_verbs_are_isolated() -> TestResult {
        let mut table = CapTable::with_clock(FakeMonotonicClock::new());
        let fill_cap = CapId::new("latch.browser_fill.example")?;
        let passkey_cap = CapId::new("latch.browser_passkey.example")?;
        table.register_dynamic_rule(dynamic_fill_rule(
            "latch.browser_fill.example",
            ApprovalTier::SignedApproval,
        )?)?;
        table.register_dynamic_rule(passkey_rule("latch.browser_passkey.example")?)?;

        let fill_binding = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "bw-item-1".to_owned(),
            nonce: "nonce-1".to_owned(),
        };
        let pk_binding = passkey_binding("hash-a");

        // A passkey binding cannot ride on a browser_fill lease, nor a fill binding on a passkey one.
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                passkey_binding: Some(pk_binding.clone()),
                ..bare_request(&fill_cap, CapVerb::BrowserFill, "sess-1")
            }),
            Err(PolicyError::VerbMismatch { .. })
        ));
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                fill_binding: Some(fill_binding.clone()),
                ..bare_request(&passkey_cap, CapVerb::BrowserPasskey, "sess-1")
            }),
            Err(PolicyError::VerbMismatch { .. })
        ));
        // Holding browser_fill never implies browser_passkey on the same rule.
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                passkey_binding: Some(pk_binding.clone()),
                ..bare_request(&fill_cap, CapVerb::BrowserPasskey, "sess-1")
            }),
            Err(PolicyError::VerbMismatch { .. })
        ));

        table.mint_lease(LeaseRequest {
            fill_binding: Some(fill_binding.clone()),
            ..bare_request(&fill_cap, CapVerb::BrowserFill, "sess-1")
        })?;
        table.mint_lease(LeaseRequest {
            passkey_binding: Some(pk_binding.clone()),
            ..bare_request(&passkey_cap, CapVerb::BrowserPasskey, "sess-1")
        })?;

        // Cross-verb authorization fails without consuming either lease.
        assert!(matches!(
            table.authorize_browser_fill("sess-1", &passkey_cap, &fill_binding),
            Err(PolicyError::VerbMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_passkey_sign("sess-1", &fill_cap, &pk_binding, None),
            Err(PolicyError::VerbMismatch { .. })
        ));
        assert_eq!(
            table
                .authorize_browser_fill("sess-1", &fill_cap, &fill_binding)?
                .summary
                .remaining_uses,
            Some(0)
        );
        assert_eq!(
            table
                .authorize_passkey_sign("sess-1", &passkey_cap, &pk_binding, None)?
                .summary
                .verb,
            CapVerb::BrowserPasskey
        );
        Ok(())
    }

    #[test]
    fn passkey_sign_leases_are_single_use_and_challenge_bound() -> TestResult {
        let mut table = CapTable::with_clock(FakeMonotonicClock::new());
        let cap = CapId::new("latch.browser_passkey.example")?;
        table.register_dynamic_rule(passkey_rule("latch.browser_passkey.example")?)?;
        let binding = passkey_binding("hash-a");

        // Only max_uses = 1 is accepted, and an unbound passkey lease is never minted.
        for max_uses in [None, Some(0), Some(2)] {
            assert!(matches!(
                table.mint_lease(LeaseRequest {
                    passkey_binding: Some(binding.clone()),
                    max_uses,
                    ..bare_request(&cap, CapVerb::BrowserPasskey, "sess-1")
                }),
                Err(PolicyError::ScopeMismatch { .. })
            ));
        }
        assert!(matches!(
            table.mint_lease(bare_request(&cap, CapVerb::BrowserPasskey, "sess-1")),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        let grant = table.mint_lease(LeaseRequest {
            passkey_binding: Some(binding.clone()),
            ..bare_request(&cap, CapVerb::BrowserPasskey, "sess-1")
        })?;

        // Not attenuable: a child would get its own budget for the same challenge.
        assert!(matches!(
            table.attenuate_lease(&grant.token, 30, Some(1), None, None),
            Err(PolicyError::InvalidAttenuation(_))
        ));
        // Unbound authorize paths never accept it.
        assert!(matches!(
            table.authorize_use(&grant.token, &cap, CapVerb::BrowserPasskey, None, None),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_session_capability("sess-1", &cap, CapVerb::BrowserPasskey, None, None),
            Err(PolicyError::NeedsApproval(_))
        ));

        // Another challenge, origin, rp_id, credential, or session never matches.
        for other in [
            passkey_binding("hash-b"),
            PasskeySignBinding {
                origin: "https://evil.example.com".to_owned(),
                ..binding.clone()
            },
            PasskeySignBinding {
                rp_id: "example.com".to_owned(),
                ..binding.clone()
            },
            PasskeySignBinding {
                credential_id: "b3RoZXI".to_owned(),
                ..binding.clone()
            },
        ] {
            assert!(matches!(
                table.authorize_passkey_sign("sess-1", &cap, &other, None),
                Err(PolicyError::NeedsApproval(_))
            ));
        }
        let token = grant.token.to_b64url();
        assert!(matches!(
            table.authorize_passkey_sign("sess-1", &cap, &passkey_binding("hash-b"), Some(&token)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_passkey_sign("sess-2", &cap, &binding, Some(&token)),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // Exactly one signature, then the lease is spent.
        let ok = table.authorize_passkey_sign("sess-1", &cap, &binding, Some(&token))?;
        assert_eq!(ok.summary.remaining_uses, Some(0));
        assert!(matches!(
            table.authorize_passkey_sign("sess-1", &cap, &binding, Some(&token)),
            Err(PolicyError::UsesExhausted(_))
        ));
        assert!(matches!(
            table.authorize_passkey_sign("sess-1", &cap, &binding, None),
            Err(PolicyError::UsesExhausted(_))
        ));
        Ok(())
    }

    fn http_route_rule(id: &str) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb: CapVerb::Http,
            description: "run grant route".to_owned(),
            target: Some("https://api.openai.com/v1/**".to_owned()),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            approval_tier: ApprovalTier::Auto,
            state: PendingState::Active,
            default_ttl_secs: 900,
            default_max_uses: Some(3),
            auth_scheme: Some(AuthScheme::Bearer),
        })
    }

    fn route_binding() -> HttpRouteBinding {
        HttpRouteBinding {
            route_digest: "sha256:route-1".to_owned(),
            upstream_origin: "https://api.openai.com".to_owned(),
            methods: vec!["POST".to_owned()],
            item_id: "item-openai".to_owned(),
            field: "password".to_owned(),
        }
    }

    #[test]
    fn http_route_leases_bind_route_methods_and_reuse_without_spending() -> TestResult {
        let mut table = CapTable::with_clock(FakeMonotonicClock::new());
        let cap = CapId::new("run.openai")?;
        let rule = http_route_rule("run.openai")?;
        assert_eq!(
            rule.to_catalog_entry().auth_scheme,
            Some(AuthScheme::Bearer)
        );
        table.register_rule(rule);
        let binding = route_binding();

        // Requested methods may only narrow the route's methods.
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                http_route_binding: Some(binding.clone()),
                methods: vec!["GET".to_owned()],
                ..bare_request(&cap, CapVerb::Http, "sess-1")
            }),
            Err(PolicyError::InvalidAttenuation(_))
        ));
        // Only `http` leases may carry a route binding.
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                http_route_binding: Some(binding.clone()),
                ..bare_request(&cap, CapVerb::Exec, "sess-1")
            }),
            Err(PolicyError::VerbMismatch { .. })
        ));

        assert!(
            table
                .find_reusable_http_route("sess-1", &cap, &binding)?
                .is_none()
        );
        let grant = table.mint_lease(LeaseRequest {
            http_route_binding: Some(binding.clone()),
            max_uses: Some(2),
            ..bare_request(&cap, CapVerb::Http, "sess-1")
        })?;

        // CONNECT-style validation finds the lease without spending a use.
        for _ in 0..3 {
            let found = table
                .find_reusable_http_route("sess-1", &cap, &binding)?
                .ok_or("route lease should be reusable")?;
            assert_eq!(found.summary.lease_id, grant.lease_id);
            assert_eq!(found.summary.remaining_uses, Some(2));
        }
        assert!(
            table
                .find_reusable_http_route("sess-2", &cap, &binding)?
                .is_none()
        );
        assert!(
            table
                .find_reusable_http_route("", &cap, &binding)?
                .is_none()
        );
        let other_route = HttpRouteBinding {
            route_digest: "sha256:route-2".to_owned(),
            ..binding.clone()
        };
        assert!(
            table
                .find_reusable_http_route("sess-1", &cap, &other_route)?
                .is_none()
        );

        // Methods default to the route's; a disallowed method or out-of-scope URL is refused
        // without spending a use.
        let url = "https://api.openai.com/v1/chat/completions";
        assert!(matches!(
            table.authorize_http_route("sess-1", &cap, &binding, None, Some("GET"), Some(url)),
            Err(PolicyError::MethodNotAllowed(_))
        ));
        assert!(matches!(
            table.authorize_http_route(
                "sess-1",
                &cap,
                &binding,
                None,
                Some("POST"),
                Some("https://api.openai.com/v2/other")
            ),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        let token = grant.token.to_b64url();
        assert!(matches!(
            table.authorize_http_route(
                "sess-1",
                &cap,
                &binding,
                Some(&token),
                Some("DELETE"),
                Some(url)
            ),
            Err(PolicyError::MethodNotAllowed(_))
        ));
        assert_eq!(
            table
                .authorize_http_route("sess-1", &cap, &binding, None, Some("POST"), Some(url))?
                .summary
                .remaining_uses,
            Some(1)
        );
        assert_eq!(
            table
                .authorize_http_route(
                    "sess-1",
                    &cap,
                    &binding,
                    Some(&token),
                    Some("post"),
                    Some(url)
                )?
                .summary
                .remaining_uses,
            Some(0)
        );
        assert!(
            table
                .find_reusable_http_route("sess-1", &cap, &binding)?
                .is_none()
        );

        // Route leases never satisfy unbound HTTP authorization.
        assert!(matches!(
            table.authorize_session_capability(
                "sess-1",
                &cap,
                CapVerb::Http,
                Some("POST"),
                Some(url)
            ),
            Err(PolicyError::NeedsApproval(_))
        ));

        // find_reusable surfaces rule state changes as errors.
        table.replace_rules(vec![CatalogRule {
            approval_tier: ApprovalTier::Deny,
            ..http_route_rule("run.openai")?
        }]);
        assert!(matches!(
            table.find_reusable_http_route("sess-1", &cap, &binding),
            Err(PolicyError::Denied(_))
        ));
        Ok(())
    }

    #[test]
    fn reveal_leases_are_target_bound_and_reusable_until_spent() -> TestResult {
        let mut table = CapTable::with_clock(FakeMonotonicClock::new());
        let cap = CapId::new("latch.reveal.item")?;
        table.register_rule(CatalogRule {
            id: cap.clone(),
            verb: CapVerb::Reveal,
            description: "explicit reveal".to_owned(),
            target: None,
            methods: Vec::new(),
            approval_tier: ApprovalTier::SignedApproval,
            state: PendingState::Active,
            default_ttl_secs: 60,
            default_max_uses: Some(1),
            auth_scheme: None,
        });
        let binding = RevealBinding {
            kind: "item_field".to_owned(),
            target: "item:bw-1/password".to_owned(),
        };
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                reveal_binding: Some(binding.clone()),
                approved_by_key_id: None,
                ..bare_request(&cap, CapVerb::Reveal, "sess-1")
            }),
            Err(PolicyError::NeedsApproval(_))
        ));
        table.mint_lease(LeaseRequest {
            reveal_binding: Some(binding.clone()),
            ..bare_request(&cap, CapVerb::Reveal, "sess-1")
        })?;
        assert!(
            table
                .find_reusable_reveal("sess-1", &cap, &binding)?
                .is_some()
        );
        let other = RevealBinding {
            target: "item:bw-2/password".to_owned(),
            ..binding.clone()
        };
        assert!(
            table
                .find_reusable_reveal("sess-1", &cap, &other)?
                .is_none()
        );
        assert!(matches!(
            table.authorize_reveal("sess-1", &cap, &other, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert_eq!(
            table
                .authorize_reveal("sess-1", &cap, &binding, None)?
                .summary
                .remaining_uses,
            Some(0)
        );
        assert!(
            table
                .find_reusable_reveal("sess-1", &cap, &binding)?
                .is_none()
        );
        assert!(matches!(
            table.authorize_reveal("sess-1", &cap, &binding, None),
            Err(PolicyError::UsesExhausted(_))
        ));
        Ok(())
    }

    #[test]
    fn dynamic_rules_are_prefix_agnostic() -> TestResult {
        // The table treats ids opaquely: a third-party prefix behaves exactly like a
        // `latch.` one, and static rules still win over dynamic ones.
        let mut table = CapTable::with_clock(FakeMonotonicClock::new());
        let foreign = dynamic_fill_rule("example-vendor.vault.item", ApprovalTier::Auto)?;
        let neutral = dynamic_fill_rule("latch.browser_fill.neutral", ApprovalTier::Auto)?;
        table.register_dynamic_rule(foreign.clone())?;
        table.register_dynamic_rule(neutral.clone())?;
        assert!(table.is_dynamic_rule(&foreign.id));
        assert!(table.is_dynamic_rule(&neutral.id));
        assert!(table.catalog().is_empty());

        table.register_rule(CatalogRule {
            approval_tier: ApprovalTier::Deny,
            ..foreign.clone()
        });
        assert!(!table.is_dynamic_rule(&foreign.id));
        assert!(matches!(
            table.register_dynamic_rule(foreign.clone()),
            Err(PolicyError::Denied(_))
        ));
        assert!(matches!(
            table.check_rule(&foreign.id, CapVerb::BrowserFill),
            Err(PolicyError::Denied(_))
        ));
        assert!(table.check_rule(&neutral.id, CapVerb::BrowserFill).is_ok());
        Ok(())
    }

    fn capture_rule(
        id: &str,
        tier: ApprovalTier,
    ) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb: CapVerb::Exec,
            description: "captured secret exec".to_owned(),
            target: None,
            methods: Vec::new(),
            approval_tier: tier,
            state: PendingState::Active,
            default_ttl_secs: 120,
            default_max_uses: Some(2),
            auth_scheme: None,
        })
    }

    #[test]
    fn capture_binding_authorizes_matching_session_and_token_and_rejects_mismatches() -> TestResult
    {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock.clone());
        let cap = CapId::new("capture.secret")?;
        let other_cap = CapId::new("capture.other")?;
        table.register_dynamic_rule(capture_rule(
            "capture.secret",
            ApprovalTier::SignedApproval,
        )?)?;
        table
            .register_dynamic_rule(capture_rule("capture.other", ApprovalTier::SignedApproval)?)?;

        let binding = CaptureBinding {
            capture_id: "cap-001".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        let encoded = serde_json::to_string(&binding)?;
        assert_eq!(serde_json::from_str::<CaptureBinding>(&encoded)?, binding);

        let grant = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-1".to_owned(),
            session_id: "sess-1".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(binding.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let tok_str = grant.token.to_b64url();

        // Mismatched action (exec:stdin vs exec:env:TOKEN) must fail without consuming uses
        let wrong_action = CaptureBinding {
            capture_id: "cap-001".to_owned(),
            action: "exec:env:TOKEN".to_owned(),
        };
        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &wrong_action, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &wrong_action, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // Mismatched capture_id must fail without consuming uses
        let wrong_capture = CaptureBinding {
            capture_id: "cap-002".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &wrong_capture, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &wrong_capture, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // Mismatched or empty session_id must fail without consuming uses
        assert!(matches!(
            table.authorize_capture("sess-other", &cap, &binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-other", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_capture("", &cap, &binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::NeedsApproval(_))
        ));

        // Mismatched cap_id and malformed token must fail
        assert!(matches!(
            table.authorize_capture("sess-1", &other_cap, &binding, Some(&tok_str)),
            Err(PolicyError::CapabilityMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &binding, Some("not-a-valid-token")),
            Err(PolicyError::InvalidToken)
        ));

        // Use 1 via session lookup, Use 2 via explicit lease token, Use 3 exhausts
        let auth_session = table.authorize_capture("sess-1", &cap, &binding, None)?;
        assert_eq!(auth_session.summary.remaining_uses, Some(1));
        assert_eq!(auth_session.session_id, "sess-1");

        let auth_token = table.authorize_capture("sess-1", &cap, &binding, Some(&tok_str))?;
        assert_eq!(auth_token.summary.remaining_uses, Some(0));

        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &binding, None),
            Err(PolicyError::UsesExhausted(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-1", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Expiry check for both session lookup and explicit lease token
        let expiring = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-exp".to_owned(),
            session_id: "sess-exp".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(binding.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 30,
            max_uses: Some(2),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let exp_tok = expiring.token.to_b64url();
        clock.advance_secs(30);
        assert!(matches!(
            table.authorize_capture("sess-exp", &cap, &binding, None),
            Err(PolicyError::LeaseExpired(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-exp", &cap, &binding, Some(&exp_tok)),
            Err(PolicyError::LeaseExpired(_))
        ));
        Ok(())
    }

    #[test]
    fn capture_regular_and_browser_fill_leases_are_isolated() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let exec_cap = CapId::new("exec.shared")?;
        let fill_cap = CapId::new("browser.shared")?;
        table.register_rule(capture_rule("exec.shared", ApprovalTier::SignedApproval)?);
        table.register_dynamic_rule(dynamic_fill_rule(
            "browser.shared",
            ApprovalTier::SignedApproval,
        )?)?;

        let capture_binding = CaptureBinding {
            capture_id: "cap-iso".to_owned(),
            action: "exec:env:TOKEN".to_owned(),
        };
        let fill_binding = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "item-1".to_owned(),
            nonce: "nonce-1".to_owned(),
        };

        // 1. Regular unbound lease MUST NOT authorize capture
        let regular_grant = table.mint_lease(LeaseRequest {
            cap_id: exec_cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-reg".to_owned(),
            session_id: "sess-reg".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let regular_tok = regular_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_capture("sess-reg", &exec_cap, &capture_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-reg", &exec_cap, &capture_binding, Some(&regular_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(
            table
                .authorize_use(&regular_grant.token, &exec_cap, CapVerb::Exec, None, None)
                .is_ok()
        );

        // 2. Capture-bound lease MUST NOT authorize generic use or session capability
        let capture_grant = table.mint_lease(LeaseRequest {
            cap_id: exec_cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-cap".to_owned(),
            session_id: "sess-cap".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(capture_binding.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        assert!(matches!(
            table.authorize_use(&capture_grant.token, &exec_cap, CapVerb::Exec, None, None,),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_session_capability("sess-cap", &exec_cap, CapVerb::Exec, None, None,),
            Err(PolicyError::NeedsApproval(_))
        ));
        // Still intact for authorize_capture
        assert_eq!(
            table
                .authorize_capture("sess-cap", &exec_cap, &capture_binding, None)?
                .summary
                .remaining_uses,
            Some(0)
        );

        // 3. Browser-fill lease MUST NOT authorize generic use or capture
        let fill_grant = table.mint_lease(LeaseRequest {
            cap_id: fill_cap.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "sess-fill".to_owned(),
            session_id: "sess-fill".to_owned(),
            target_scope: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            fill_binding: Some(fill_binding.clone()),
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let fill_tok = fill_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_use(
                &fill_grant.token,
                &fill_cap,
                CapVerb::BrowserFill,
                None,
                None
            ),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_capture("sess-fill", &fill_cap, &capture_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-fill", &fill_cap, &capture_binding, Some(&fill_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert_eq!(
            table
                .authorize_browser_fill("sess-fill", &fill_cap, &fill_binding)?
                .summary
                .remaining_uses,
            Some(0)
        );

        // 4. Multi-binding lease MUST be rejected at mint time, and a capture-bound lease on
        // a BrowserFill rule MUST be rejected by authorize_browser_fill.
        assert!(matches!(
            table.mint_lease(LeaseRequest {
                cap_id: fill_cap.clone(),
                verb: CapVerb::BrowserFill,
                caller_uid: 502,
                thread_id: "sess-dual".to_owned(),
                session_id: "sess-dual".to_owned(),
                target_scope: Some("https://dash.cloudflare.com".to_owned()),
                methods: Vec::new(),
                fill_binding: Some(fill_binding.clone()),
                capture_binding: Some(capture_binding.clone()),
                generate_binding: None,
                vault_exec_binding: None,
                http_route_binding: None,
                passkey_binding: None,
                reveal_binding: None,
                ttl_secs: 60,
                max_uses: Some(1),
                approved_by_key_id: Some("key-1".to_owned()),
            }),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        let capture_on_fill = table.mint_lease(LeaseRequest {
            cap_id: fill_cap.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "sess-dual".to_owned(),
            session_id: "sess-dual".to_owned(),
            target_scope: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(capture_binding.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        assert!(matches!(
            table.authorize_browser_fill("sess-dual", &fill_cap, &fill_binding),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_use(
                &capture_on_fill.token,
                &fill_cap,
                CapVerb::BrowserFill,
                None,
                None
            ),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert_eq!(
            table
                .authorize_capture(
                    "sess-dual",
                    &fill_cap,
                    &capture_binding,
                    Some(&capture_on_fill.token.to_b64url())
                )?
                .summary
                .remaining_uses,
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn revoke_leases_for_capture_revokes_matching_and_descendants_only() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);
        let cap = CapId::new("capture.exec")?;
        table.register_dynamic_rule(capture_rule("capture.exec", ApprovalTier::Auto)?)?;

        let cap_a_stdin = CaptureBinding {
            capture_id: "cap-a".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        let cap_a_env = CaptureBinding {
            capture_id: "cap-a".to_owned(),
            action: "exec:env:TOKEN".to_owned(),
        };
        let cap_b_stdin = CaptureBinding {
            capture_id: "cap-b".to_owned(),
            action: "exec:stdin".to_owned(),
        };

        let grant_a1 = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-a".to_owned(),
            session_id: "sess-a".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(cap_a_stdin.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(3),
            approved_by_key_id: None,
        })?;
        let child_a1 = table.attenuate_lease(
            &grant_a1.token,
            60,
            Some(1),
            None,
            Some("sess-a-child".to_owned()),
        )?;
        let grant_a2 = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-a".to_owned(),
            session_id: "sess-a".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(cap_a_env.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(2),
            approved_by_key_id: None,
        })?;
        let grant_b = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-b".to_owned(),
            session_id: "sess-b".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(cap_b_stdin.clone()),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(2),
            approved_by_key_id: None,
        })?;
        let regular_grant = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-reg".to_owned(),
            session_id: "sess-reg".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 120,
            max_uses: Some(2),
            approved_by_key_id: None,
        })?;

        assert_eq!(table.revoke_leases_for_capture("cap-a"), 3);
        assert_eq!(table.revoke_leases_for_capture("cap-a"), 0);

        assert!(matches!(
            table.authorize_capture("sess-a", &cap, &cap_a_stdin, None),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_capture(
                "sess-a",
                &cap,
                &cap_a_stdin,
                Some(&child_a1.token.to_b64url()),
            ),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_capture(
                "sess-a",
                &cap,
                &cap_a_env,
                Some(&grant_a2.token.to_b64url()),
            ),
            Err(PolicyError::LeaseRevoked(_))
        ));

        // Unrelated capture and unbound leases remain usable
        assert!(
            table
                .authorize_capture(
                    "sess-b",
                    &cap,
                    &cap_b_stdin,
                    Some(&grant_b.token.to_b64url()),
                )
                .is_ok()
        );
        assert!(
            table
                .authorize_use(&regular_grant.token, &cap, CapVerb::Exec, None, None)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn dynamic_rule_ids_and_update_dynamic_rule_tier() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let static_cap = CapId::new("cf.dns.read")?;
        let dyn_a = CapId::new("capture.alpha")?;
        let dyn_b = CapId::new("capture.beta")?;
        let unknown = CapId::new("capture.missing")?;

        table.register_rule(sample_rule(
            "cf.dns.read",
            CapVerb::Http,
            PendingState::Active,
            ApprovalTier::Auto,
        )?);
        table.register_dynamic_rule(capture_rule("capture.beta", ApprovalTier::SignedApproval)?)?;
        table.register_dynamic_rule(capture_rule("capture.alpha", ApprovalTier::Auto)?)?;

        assert_eq!(table.dynamic_rule_ids(), vec![dyn_a.clone(), dyn_b.clone()]);

        // Tightening a dynamic rule returns its previous tier and leaves other dynamic rules intact
        assert_eq!(
            table.update_dynamic_rule_tier(&dyn_a, ApprovalTier::SignedApproval),
            Some(ApprovalTier::Auto)
        );
        assert_eq!(
            table.get_rule(&dyn_a).map(|r| r.approval_tier),
            Some(ApprovalTier::SignedApproval)
        );
        assert_eq!(
            table.get_rule(&dyn_b).map(|r| r.approval_tier),
            Some(ApprovalTier::SignedApproval)
        );

        // Updating to Deny blocks check_rule and authorize_capture immediately
        assert_eq!(
            table.update_dynamic_rule_tier(&dyn_a, ApprovalTier::Deny),
            Some(ApprovalTier::SignedApproval)
        );
        assert!(matches!(
            table.check_rule(&dyn_a, CapVerb::Exec),
            Err(PolicyError::Denied(_))
        ));
        let binding = CaptureBinding {
            capture_id: "cap-1".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        assert!(matches!(
            table.authorize_capture("sess-1", &dyn_a, &binding, None),
            Err(PolicyError::Denied(_))
        ));

        // Static rules and unknown IDs are never modified
        assert_eq!(
            table.update_dynamic_rule_tier(&static_cap, ApprovalTier::Deny),
            None
        );
        assert_eq!(
            table.get_rule(&static_cap).map(|r| r.approval_tier),
            Some(ApprovalTier::Auto)
        );
        assert_eq!(
            table.update_dynamic_rule_tier(&unknown, ApprovalTier::Deny),
            None
        );
        Ok(())
    }

    fn generate_rule(
        id: &str,
        state: PendingState,
        tier: ApprovalTier,
    ) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb: CapVerb::Discover,
            description: "blind credential generation".to_owned(),
            target: None,
            methods: Vec::new(),
            approval_tier: tier,
            state,
            default_ttl_secs: 120,
            default_max_uses: Some(2),
            auth_scheme: None,
        })
    }

    #[test]
    fn generate_binding_authorizes_matching_session_and_token_and_rejects_mismatches() -> TestResult
    {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock.clone());
        let cap = CapId::new("generate.ssh")?;
        let other_cap = CapId::new("generate.other")?;
        let pending_cap = CapId::new("generate.pending")?;
        let denied_cap = CapId::new("generate.denied")?;
        let unknown_cap = CapId::new("generate.unknown")?;

        table.register_dynamic_rule(generate_rule(
            "generate.ssh",
            PendingState::Active,
            ApprovalTier::SignedApproval,
        )?)?;
        table.register_dynamic_rule(generate_rule(
            "generate.other",
            PendingState::Active,
            ApprovalTier::SignedApproval,
        )?)?;
        table.register_dynamic_rule(generate_rule(
            "generate.pending",
            PendingState::PendingOnboarding,
            ApprovalTier::SignedApproval,
        )?)?;
        table.register_dynamic_rule(generate_rule(
            "generate.denied",
            PendingState::Active,
            ApprovalTier::Deny,
        )?)?;

        let binding = GenerateBinding {
            operation: "ssh_keygen".to_owned(),
            target: "github-deploy".to_owned(),
        };
        let encoded = serde_json::to_string(&binding)?;
        assert_eq!(serde_json::from_str::<GenerateBinding>(&encoded)?, binding);

        // Rule state checks
        assert!(matches!(
            table.authorize_generate("sess-1", &unknown_cap, &binding, None),
            Err(PolicyError::UnknownCapability(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-1", &pending_cap, &binding, None),
            Err(PolicyError::PendingOnboarding(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-1", &denied_cap, &binding, None),
            Err(PolicyError::Denied(_))
        ));

        let grant = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Discover,
            caller_uid: 502,
            thread_id: "sess-1".to_owned(),
            session_id: "sess-1".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: Some(binding.clone()),
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let tok_str = grant.token.to_b64url();

        // Mismatched operation must fail without consuming uses
        let wrong_op = GenerateBinding {
            operation: "password".to_owned(),
            target: "github-deploy".to_owned(),
        };
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &wrong_op, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &wrong_op, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // Mismatched target must fail without consuming uses
        let wrong_target = GenerateBinding {
            operation: "ssh_keygen".to_owned(),
            target: "prod-bastion".to_owned(),
        };
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &wrong_target, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &wrong_target, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // Mismatched or empty session_id must fail without consuming uses
        assert!(matches!(
            table.authorize_generate("sess-other", &cap, &binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-other", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_generate("", &cap, &binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::NeedsApproval(_))
        ));

        // Mismatched cap_id and malformed token must fail
        assert!(matches!(
            table.authorize_generate("sess-1", &other_cap, &binding, Some(&tok_str)),
            Err(PolicyError::CapabilityMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &binding, Some("not-a-valid-token")),
            Err(PolicyError::InvalidToken)
        ));

        // Attenuated child preserves generate_binding
        let child = table.attenuate_lease(
            &grant.token,
            30,
            Some(1),
            None,
            Some("sess-1-child".to_owned()),
        )?;
        let child_tok = child.token.to_b64url();
        assert_eq!(
            table
                .authorize_generate("sess-1", &cap, &binding, Some(&child_tok))?
                .summary
                .remaining_uses,
            Some(0)
        );
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &binding, Some(&child_tok)),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Use 1 via session lookup, Use 2 via explicit lease token, Use 3 exhausts
        let auth_session = table.authorize_generate("sess-1", &cap, &binding, None)?;
        assert_eq!(auth_session.summary.remaining_uses, Some(1));
        assert_eq!(auth_session.session_id, "sess-1");

        let auth_token = table.authorize_generate("sess-1", &cap, &binding, Some(&tok_str))?;
        assert_eq!(auth_token.summary.remaining_uses, Some(0));

        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &binding, None),
            Err(PolicyError::UsesExhausted(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-1", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Expiry check for both session lookup and explicit lease token
        let expiring = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Discover,
            caller_uid: 502,
            thread_id: "sess-exp".to_owned(),
            session_id: "sess-exp".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: Some(binding.clone()),
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 30,
            max_uses: Some(2),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let exp_tok = expiring.token.to_b64url();
        clock.advance_secs(30);
        assert!(matches!(
            table.authorize_generate("sess-exp", &cap, &binding, None),
            Err(PolicyError::LeaseExpired(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-exp", &cap, &binding, Some(&exp_tok)),
            Err(PolicyError::LeaseExpired(_))
        ));

        // Revocation check for both session lookup and explicit lease token
        let revocable = table.mint_lease(LeaseRequest {
            cap_id: cap.clone(),
            verb: CapVerb::Discover,
            caller_uid: 502,
            thread_id: "sess-rev".to_owned(),
            session_id: "sess-rev".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: Some(binding.clone()),
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let rev_tok = revocable.token.to_b64url();
        assert_eq!(table.revoke_lease(&revocable.lease_id), 1);
        assert!(matches!(
            table.authorize_generate("sess-rev", &cap, &binding, None),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-rev", &cap, &binding, Some(&rev_tok)),
            Err(PolicyError::LeaseRevoked(_))
        ));
        Ok(())
    }

    #[test]
    fn generate_leases_are_isolated_from_regular_fill_capture_and_ssh_leases() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let exec_cap = CapId::new("exec.iso")?;
        let fill_cap = CapId::new("browser.iso")?;
        let ssh_cap = CapId::new("ssh.iso")?;
        table.register_rule(capture_rule("exec.iso", ApprovalTier::SignedApproval)?);
        table.register_dynamic_rule(dynamic_fill_rule(
            "browser.iso",
            ApprovalTier::SignedApproval,
        )?)?;
        table.register_rule(CatalogRule {
            id: ssh_cap.clone(),
            verb: CapVerb::Ssh,
            description: "ssh signing".to_owned(),
            target: None,
            methods: Vec::new(),
            approval_tier: ApprovalTier::SignedApproval,
            state: PendingState::Active,
            default_ttl_secs: 120,
            default_max_uses: Some(1),
            auth_scheme: None,
        });

        let generate_binding = GenerateBinding {
            operation: "password".to_owned(),
            target: "vault/app".to_owned(),
        };
        let capture_binding = CaptureBinding {
            capture_id: "cap-iso".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        let fill_binding = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "item-1".to_owned(),
            nonce: "nonce-1".to_owned(),
        };

        // 1. Generate-bound lease MUST NOT authorize authorize_use, authorize_session_capability,
        // authorize_capture, authorize_browser_fill, or authorize_ssh_capability
        let gen_exec_grant = table.mint_lease(LeaseRequest {
            cap_id: exec_cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-gen-exec".to_owned(),
            session_id: "sess-gen-exec".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: Some(generate_binding.clone()),
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let gen_exec_tok = gen_exec_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_use(&gen_exec_grant.token, &exec_cap, CapVerb::Exec, None, None,),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_session_capability(
                "sess-gen-exec",
                &exec_cap,
                CapVerb::Exec,
                None,
                None,
            ),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-gen-exec", &exec_cap, &capture_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture(
                "sess-gen-exec",
                &exec_cap,
                &capture_binding,
                Some(&gen_exec_tok),
            ),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        // Still intact for authorize_generate
        assert_eq!(
            table
                .authorize_generate("sess-gen-exec", &exec_cap, &generate_binding, None)?
                .summary
                .remaining_uses,
            Some(0)
        );

        let gen_fill_grant = table.mint_lease(LeaseRequest {
            cap_id: fill_cap.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "sess-gen-fill".to_owned(),
            session_id: "sess-gen-fill".to_owned(),
            target_scope: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: Some(generate_binding.clone()),
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        assert!(matches!(
            table.authorize_browser_fill("sess-gen-fill", &fill_cap, &fill_binding),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert_eq!(
            table
                .authorize_generate(
                    "sess-gen-fill",
                    &fill_cap,
                    &generate_binding,
                    Some(&gen_fill_grant.token.to_b64url()),
                )?
                .summary
                .remaining_uses,
            Some(0)
        );

        let gen_ssh_grant = table.mint_lease(LeaseRequest {
            cap_id: ssh_cap.clone(),
            verb: CapVerb::Ssh,
            caller_uid: 502,
            thread_id: "sess-gen-ssh".to_owned(),
            session_id: "sess-gen-ssh".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: Some(generate_binding.clone()),
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        assert!(matches!(
            table.authorize_ssh_capability(502, &ssh_cap),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert_eq!(
            table
                .authorize_generate(
                    "sess-gen-ssh",
                    &ssh_cap,
                    &generate_binding,
                    Some(&gen_ssh_grant.token.to_b64url()),
                )?
                .summary
                .remaining_uses,
            Some(0)
        );

        // 2. Unbound regular lease MUST NOT authorize generate
        let regular_grant = table.mint_lease(LeaseRequest {
            cap_id: exec_cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-reg".to_owned(),
            session_id: "sess-reg".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let regular_tok = regular_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_generate("sess-reg", &exec_cap, &generate_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-reg", &exec_cap, &generate_binding, Some(&regular_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(
            table
                .authorize_use(&regular_grant.token, &exec_cap, CapVerb::Exec, None, None,)
                .is_ok()
        );

        // 3. Browser-fill lease MUST NOT authorize generate
        let fill_grant = table.mint_lease(LeaseRequest {
            cap_id: fill_cap.clone(),
            verb: CapVerb::BrowserFill,
            caller_uid: 502,
            thread_id: "sess-fill".to_owned(),
            session_id: "sess-fill".to_owned(),
            target_scope: Some("https://dash.cloudflare.com".to_owned()),
            methods: Vec::new(),
            fill_binding: Some(fill_binding.clone()),
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let fill_tok = fill_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_generate("sess-fill", &fill_cap, &generate_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-fill", &fill_cap, &generate_binding, Some(&fill_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));

        // 4. Capture-bound lease MUST NOT authorize generate
        let capture_grant = table.mint_lease(LeaseRequest {
            cap_id: exec_cap.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: "sess-cap".to_owned(),
            session_id: "sess-cap".to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: Some(capture_binding),
            generate_binding: None,
            vault_exec_binding: None,
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs: 60,
            max_uses: Some(1),
            approved_by_key_id: Some("key-1".to_owned()),
        })?;
        let cap_tok = capture_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_generate("sess-cap", &exec_cap, &generate_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-cap", &exec_cap, &generate_binding, Some(&cap_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn mint_lease_rejects_multiple_bindings() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);
        let cap = CapId::new("multi.bind")?;
        table.register_dynamic_rule(dynamic_fill_rule(
            "multi.bind",
            ApprovalTier::SignedApproval,
        )?)?;

        let fill_binding = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "item-1".to_owned(),
            nonce: "nonce-1".to_owned(),
        };
        let capture_binding = CaptureBinding {
            capture_id: "cap-1".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        let generate_binding = GenerateBinding {
            operation: "ssh_keygen".to_owned(),
            target: "prod-key".to_owned(),
        };
        let vault_exec_binding = VaultExecBinding {
            item_id: "item-1".to_owned(),
            field: "password".to_owned(),
        };

        // Every subset of the four binding kinds with two or more members.
        let mut rejected = 0usize;
        for mask in 0u8..16 {
            if mask.count_ones() < 2 {
                continue;
            }
            let result = table.mint_lease(LeaseRequest {
                cap_id: cap.clone(),
                verb: CapVerb::BrowserFill,
                caller_uid: 502,
                thread_id: "sess-multi".to_owned(),
                session_id: "sess-multi".to_owned(),
                target_scope: Some("https://dash.cloudflare.com".to_owned()),
                methods: Vec::new(),
                fill_binding: (mask & 1 != 0).then(|| fill_binding.clone()),
                capture_binding: (mask & 2 != 0).then(|| capture_binding.clone()),
                generate_binding: (mask & 4 != 0).then(|| generate_binding.clone()),
                vault_exec_binding: (mask & 8 != 0).then(|| vault_exec_binding.clone()),
                http_route_binding: None,
                passkey_binding: None,
                reveal_binding: None,
                ttl_secs: 60,
                max_uses: Some(1),
                approved_by_key_id: Some("key-1".to_owned()),
            });
            assert!(
                matches!(result, Err(PolicyError::ScopeMismatch { .. })),
                "binding mask {mask:#06b} must be rejected"
            );
            rejected += 1;
        }
        assert_eq!(rejected, 11);
        assert!(table.active_leases().is_empty());
        Ok(())
    }

    fn vault_exec_rule(
        id: &str,
        state: PendingState,
        tier: ApprovalTier,
    ) -> Result<CatalogRule, Box<dyn std::error::Error>> {
        Ok(CatalogRule {
            id: CapId::new(id)?,
            verb: CapVerb::Exec,
            description: "vault item exec".to_owned(),
            target: None,
            methods: Vec::new(),
            approval_tier: tier,
            state,
            default_ttl_secs: 120,
            default_max_uses: Some(2),
            auth_scheme: None,
        })
    }

    fn vault_exec_request(
        cap_id: &CapId,
        session: &str,
        binding: &VaultExecBinding,
        ttl_secs: u64,
    ) -> LeaseRequest {
        LeaseRequest {
            cap_id: cap_id.clone(),
            verb: CapVerb::Exec,
            caller_uid: 502,
            thread_id: session.to_owned(),
            session_id: session.to_owned(),
            target_scope: None,
            methods: Vec::new(),
            fill_binding: None,
            capture_binding: None,
            generate_binding: None,
            vault_exec_binding: Some(binding.clone()),
            http_route_binding: None,
            passkey_binding: None,
            reveal_binding: None,
            ttl_secs,
            max_uses: Some(2),
            approved_by_key_id: Some("key-1".to_owned()),
        }
    }

    #[test]
    fn vault_exec_binding_authorizes_matching_session_and_token_and_rejects_mismatches()
    -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock.clone());
        let cap = CapId::new("vault.exec")?;
        let other_cap = CapId::new("vault.other")?;
        let pending_cap = CapId::new("vault.pending")?;
        let denied_cap = CapId::new("vault.denied")?;
        let unknown_cap = CapId::new("vault.unknown")?;

        for (id, state, tier) in [
            (
                "vault.exec",
                PendingState::Active,
                ApprovalTier::SignedApproval,
            ),
            (
                "vault.other",
                PendingState::Active,
                ApprovalTier::SignedApproval,
            ),
            (
                "vault.pending",
                PendingState::PendingOnboarding,
                ApprovalTier::SignedApproval,
            ),
            ("vault.denied", PendingState::Active, ApprovalTier::Deny),
        ] {
            table.register_dynamic_rule(vault_exec_rule(id, state, tier)?)?;
        }

        let binding = VaultExecBinding {
            item_id: "item-gh".to_owned(),
            field: "password".to_owned(),
        };
        let encoded = serde_json::to_string(&binding)?;
        assert_eq!(serde_json::from_str::<VaultExecBinding>(&encoded)?, binding);

        // Rule state checks come before any lease lookup.
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &unknown_cap, &binding, None),
            Err(PolicyError::UnknownCapability(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &pending_cap, &binding, None),
            Err(PolicyError::PendingOnboarding(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &denied_cap, &binding, None),
            Err(PolicyError::Denied(_))
        ));

        // SignedApproval rules refuse a vault-exec lease without an approving key.
        let mut unapproved = vault_exec_request(&cap, "sess-1", &binding, 60);
        unapproved.approved_by_key_id = None;
        assert!(matches!(
            table.mint_lease(unapproved),
            Err(PolicyError::NeedsApproval(_))
        ));

        let grant = table.mint_lease(vault_exec_request(&cap, "sess-1", &binding, 60))?;
        let tok_str = grant.token.to_b64url();

        // A different field or a different item must fail without consuming uses.
        let wrong_field = VaultExecBinding {
            item_id: "item-gh".to_owned(),
            field: "totp".to_owned(),
        };
        let wrong_item = VaultExecBinding {
            item_id: "item-aws".to_owned(),
            field: "password".to_owned(),
        };
        for wrong in [&wrong_field, &wrong_item] {
            assert!(matches!(
                table.authorize_vault_exec("sess-1", &cap, wrong, None),
                Err(PolicyError::NeedsApproval(_))
            ));
            assert!(matches!(
                table.authorize_vault_exec("sess-1", &cap, wrong, Some(&tok_str)),
                Err(PolicyError::ScopeMismatch { .. })
            ));
        }

        // A mismatched or empty session must fail without consuming uses.
        assert!(matches!(
            table.authorize_vault_exec("sess-other", &cap, &binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-other", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_vault_exec("", &cap, &binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::NeedsApproval(_))
        ));

        // A mismatched cap_id or a malformed token must fail.
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &other_cap, &binding, Some(&tok_str)),
            Err(PolicyError::CapabilityMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &cap, &binding, Some("not-a-valid-token")),
            Err(PolicyError::InvalidToken)
        ));

        // An attenuated child keeps the vault-exec binding and nothing wider.
        let child = table.attenuate_lease(
            &grant.token,
            30,
            Some(1),
            None,
            Some("sess-1-child".to_owned()),
        )?;
        let child_tok = child.token.to_b64url();
        assert!(matches!(
            table.authorize_use(&child.token, &cap, CapVerb::Exec, None, None),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &cap, &wrong_field, Some(&child_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert_eq!(
            table
                .authorize_vault_exec("sess-1", &cap, &binding, Some(&child_tok))?
                .summary
                .remaining_uses,
            Some(0)
        );
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &cap, &binding, Some(&child_tok)),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Use 1 via session lookup, use 2 via explicit token, use 3 exhausts. The failed
        // attempts above consumed nothing.
        let auth_session = table.authorize_vault_exec("sess-1", &cap, &binding, None)?;
        assert_eq!(auth_session.summary.remaining_uses, Some(1));
        assert_eq!(auth_session.session_id, "sess-1");
        let auth_token = table.authorize_vault_exec("sess-1", &cap, &binding, Some(&tok_str))?;
        assert_eq!(auth_token.summary.remaining_uses, Some(0));
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &cap, &binding, None),
            Err(PolicyError::UsesExhausted(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-1", &cap, &binding, Some(&tok_str)),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Expiry, for both session lookup and explicit token.
        let expiring = table.mint_lease(vault_exec_request(&cap, "sess-exp", &binding, 30))?;
        let exp_tok = expiring.token.to_b64url();
        clock.advance_secs(30);
        assert!(matches!(
            table.authorize_vault_exec("sess-exp", &cap, &binding, None),
            Err(PolicyError::LeaseExpired(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-exp", &cap, &binding, Some(&exp_tok)),
            Err(PolicyError::LeaseExpired(_))
        ));

        // Revocation, for both session lookup and explicit token.
        let revocable = table.mint_lease(vault_exec_request(&cap, "sess-rev", &binding, 60))?;
        let rev_tok = revocable.token.to_b64url();
        assert_eq!(table.revoke_lease(&revocable.lease_id), 1);
        assert!(matches!(
            table.authorize_vault_exec("sess-rev", &cap, &binding, None),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_vault_exec("sess-rev", &cap, &binding, Some(&rev_tok)),
            Err(PolicyError::LeaseRevoked(_))
        ));
        Ok(())
    }

    #[test]
    fn vault_exec_leases_are_isolated_from_every_other_lease_kind() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);

        let exec_cap = CapId::new("exec.iso")?;
        let fill_cap = CapId::new("browser.iso")?;
        let ssh_cap = CapId::new("ssh.iso")?;
        table.register_rule(capture_rule("exec.iso", ApprovalTier::SignedApproval)?);
        table.register_dynamic_rule(dynamic_fill_rule(
            "browser.iso",
            ApprovalTier::SignedApproval,
        )?)?;
        table.register_rule(CatalogRule {
            id: ssh_cap.clone(),
            verb: CapVerb::Ssh,
            description: "ssh signing".to_owned(),
            target: None,
            methods: Vec::new(),
            approval_tier: ApprovalTier::SignedApproval,
            state: PendingState::Active,
            default_ttl_secs: 120,
            default_max_uses: Some(1),
            auth_scheme: None,
        });

        let vault_binding = VaultExecBinding {
            item_id: "item-1".to_owned(),
            field: "password".to_owned(),
        };
        let capture_binding = CaptureBinding {
            capture_id: "cap-iso".to_owned(),
            action: "exec:stdin".to_owned(),
        };
        let generate_binding = GenerateBinding {
            operation: "password".to_owned(),
            target: "vault/app".to_owned(),
        };
        let fill_binding = BrowserFillBinding {
            origin: "https://dash.cloudflare.com".to_owned(),
            item_id: "item-1".to_owned(),
            nonce: "nonce-1".to_owned(),
        };
        let mint = |table: &mut CapTable<FakeMonotonicClock>,
                    cap_id: &CapId,
                    verb: CapVerb,
                    session: &str,
                    req_binding: Option<LeaseBinding>|
         -> Result<LeaseGrant, PolicyError> {
            let mut req = LeaseRequest {
                cap_id: cap_id.clone(),
                verb,
                caller_uid: 502,
                thread_id: session.to_owned(),
                session_id: session.to_owned(),
                target_scope: None,
                methods: Vec::new(),
                fill_binding: None,
                capture_binding: None,
                generate_binding: None,
                vault_exec_binding: None,
                http_route_binding: None,
                passkey_binding: None,
                reveal_binding: None,
                ttl_secs: 60,
                max_uses: Some(1),
                approved_by_key_id: Some("key-1".to_owned()),
            };
            match req_binding {
                Some(LeaseBinding::BrowserFill(b)) => req.fill_binding = Some(b),
                Some(LeaseBinding::Capture(b)) => req.capture_binding = Some(b),
                Some(LeaseBinding::Generate(b)) => req.generate_binding = Some(b),
                Some(LeaseBinding::VaultExec(b)) => req.vault_exec_binding = Some(b),
                Some(LeaseBinding::HttpRoute(b)) => req.http_route_binding = Some(b),
                Some(LeaseBinding::PasskeySign(b)) => req.passkey_binding = Some(b),
                Some(LeaseBinding::Reveal(b)) => req.reveal_binding = Some(b),
                None => {}
            }
            table.mint_lease(req)
        };

        // 1. A vault-exec lease authorizes nothing except authorize_vault_exec.
        let vault_grant = mint(
            &mut table,
            &exec_cap,
            CapVerb::Exec,
            "sess-vault",
            Some(LeaseBinding::VaultExec(vault_binding.clone())),
        )?;
        let vault_tok = vault_grant.token.to_b64url();
        assert!(matches!(
            table.authorize_use(&vault_grant.token, &exec_cap, CapVerb::Exec, None, None),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_session_capability("sess-vault", &exec_cap, CapVerb::Exec, None, None,),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-vault", &exec_cap, &capture_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_capture("sess-vault", &exec_cap, &capture_binding, Some(&vault_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        assert!(matches!(
            table.authorize_generate("sess-vault", &exec_cap, &generate_binding, None),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(matches!(
            table.authorize_generate("sess-vault", &exec_cap, &generate_binding, Some(&vault_tok)),
            Err(PolicyError::ScopeMismatch { .. })
        ));
        // None of the rejected attempts consumed the single use.
        assert_eq!(
            table
                .authorize_vault_exec("sess-vault", &exec_cap, &vault_binding, None)?
                .summary
                .remaining_uses,
            Some(0)
        );

        let vault_fill = mint(
            &mut table,
            &fill_cap,
            CapVerb::BrowserFill,
            "sess-vault-fill",
            Some(LeaseBinding::VaultExec(vault_binding.clone())),
        )?;
        assert!(matches!(
            table.authorize_browser_fill("sess-vault-fill", &fill_cap, &fill_binding),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(
            table
                .authorize_vault_exec(
                    "sess-vault-fill",
                    &fill_cap,
                    &vault_binding,
                    Some(&vault_fill.token.to_b64url()),
                )
                .is_ok()
        );

        let vault_ssh = mint(
            &mut table,
            &ssh_cap,
            CapVerb::Ssh,
            "sess-vault-ssh",
            Some(LeaseBinding::VaultExec(vault_binding.clone())),
        )?;
        assert!(matches!(
            table.authorize_ssh_capability(502, &ssh_cap),
            Err(PolicyError::NeedsApproval(_))
        ));
        assert!(
            table
                .authorize_vault_exec(
                    "sess-vault-ssh",
                    &ssh_cap,
                    &vault_binding,
                    Some(&vault_ssh.token.to_b64url()),
                )
                .is_ok()
        );

        // 2. No other lease kind authorizes vault exec, by session lookup or by token.
        let others = [
            ("sess-reg", exec_cap.clone(), CapVerb::Exec, None),
            (
                "sess-cap",
                exec_cap.clone(),
                CapVerb::Exec,
                Some(LeaseBinding::Capture(capture_binding)),
            ),
            (
                "sess-gen",
                exec_cap.clone(),
                CapVerb::Exec,
                Some(LeaseBinding::Generate(generate_binding)),
            ),
            (
                "sess-fill",
                fill_cap.clone(),
                CapVerb::BrowserFill,
                Some(LeaseBinding::BrowserFill(fill_binding)),
            ),
        ];
        for (session, cap_id, verb, other) in others {
            let grant = mint(&mut table, &cap_id, verb, session, other)?;
            assert!(matches!(
                table.authorize_vault_exec(session, &cap_id, &vault_binding, None),
                Err(PolicyError::NeedsApproval(_))
            ));
            assert!(matches!(
                table.authorize_vault_exec(
                    session,
                    &cap_id,
                    &vault_binding,
                    Some(&grant.token.to_b64url()),
                ),
                Err(PolicyError::ScopeMismatch { .. })
            ));
        }
        // The unbound lease still works for its own path after the rejected attempts.
        assert!(
            table
                .authorize_session_capability("sess-reg", &exec_cap, CapVerb::Exec, None, None)
                .is_ok()
        );
        Ok(())
    }
}
