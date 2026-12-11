//! Capability lease table with parent-child attenuation, opaque 256-bit constant-time tokens,
//! monotonic TTLs, cascading revocation, anti-fatigue cooldowns, and live-activating pending rules.

use crate::error::PolicyError;
use latch_protocol::{ApprovalTier, CapId, CapVerb, CatalogEntry, LeaseSummary, PendingState};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq as _;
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
        }
    }
}

#[derive(Clone, Debug)]
pub struct LeaseRequest {
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub thread_id: String,
    pub session_id: String,
    pub target_scope: Option<String>,
    pub ttl_secs: u64,
    pub max_uses: Option<u32>,
    pub approved_by_key_id: Option<String>,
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

struct LeaseRow {
    lease_id: String,
    parent_lease_id: Option<String>,
    token_hash: [u8; 32],
    cap_id: CapId,
    verb: CapVerb,
    thread_id: String,
    session_id: String,
    target_scope: Option<String>,
    expires_at_nanos: u64,
    remaining_uses: Option<u32>,
    approved_by_key_id: Option<String>,
    revoked: bool,
}

pub struct CapTable<C: MonotonicClock = SystemMonotonicClock> {
    clock: C,
    rules: BTreeMap<CapId, CatalogRule>,
    leases: Vec<LeaseRow>,
    next_lease_seq: u64,
    denial_cooldowns_nanos: HashMap<(String, CapId), u64>,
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
            rules: BTreeMap::new(),
            leases: Vec::new(),
            next_lease_seq: 1,
            denial_cooldowns_nanos: HashMap::new(),
            approval_counts: HashMap::new(),
        }
    }

    pub fn register_rule(&mut self, rule: CatalogRule) {
        self.rules.insert(rule.id.clone(), rule);
    }

    pub fn get_rule(&self, cap_id: &CapId) -> Option<&CatalogRule> {
        self.rules.get(cap_id)
    }

    pub fn replace_rules(&mut self, rules: Vec<CatalogRule>) {
        self.rules.clear();
        for rule in rules {
            self.rules.insert(rule.id.clone(), rule);
        }
    }

    /// Activates a previously `PendingOnboarding` rule live with zero restart.
    pub fn mark_onboarded(&mut self, cap_id: &CapId) -> Result<(), PolicyError> {
        let rule = self
            .rules
            .get_mut(cap_id)
            .ok_or_else(|| PolicyError::UnknownCapability(cap_id.clone()))?;
        rule.state = PendingState::Active;
        Ok(())
    }

    pub fn catalog(&self) -> Vec<CatalogEntry> {
        self.rules
            .values()
            .map(CatalogRule::to_catalog_entry)
            .collect()
    }

    /// Checks whether a capability rule is currently callable (detects unknown, pending, or denied).
    pub fn check_rule(&self, cap_id: &CapId, verb: CapVerb) -> Result<&CatalogRule, PolicyError> {
        let rule = self
            .rules
            .get(cap_id)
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

    /// Records a denial for `(session_id, cap_id)` and starts a 60-second monotonic cooldown.
    pub fn record_denial(&mut self, session_id: &str, cap_id: &CapId) {
        let until = self
            .clock
            .now_nanos()
            .saturating_add(Duration::from_secs(DENIAL_COOLDOWN_SECS).as_nanos() as u64);
        self.denial_cooldowns_nanos
            .insert((session_id.to_owned(), cap_id.clone()), until);
    }

    /// Checks anti-fatigue cooldown state before prompting the human approver.
    pub fn check_approval_prompt(&self, session_id: &str, cap_id: &CapId) -> ApprovalPromptCheck {
        let now = self.clock.now_nanos();
        if let Some(&until) = self
            .denial_cooldowns_nanos
            .get(&(session_id.to_owned(), cap_id.clone()))
            && now < until
        {
            let rem_nanos = until.saturating_sub(now);
            let remaining_secs = rem_nanos.div_ceil(1_000_000_000);
            return ApprovalPromptCheck::SilentCooldown { remaining_secs };
        }
        ApprovalPromptCheck::Allowed
    }

    /// Mints a root capability lease after rule & approval validation.
    pub fn mint_lease(&mut self, req: LeaseRequest) -> Result<LeaseGrant, PolicyError> {
        let rule = self.check_rule(&req.cap_id, req.verb)?;
        if rule.approval_tier == ApprovalTier::SignedApproval && req.approved_by_key_id.is_none() {
            return Err(PolicyError::NeedsApproval(req.cap_id));
        }
        let default_target = rule.target.clone();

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
            thread_id: req.thread_id.clone(),
            session_id: req.session_id,
            target_scope: req.target_scope.or(default_target),
            expires_at_nanos,
            remaining_uses: req.max_uses,
            approved_by_key_id: req.approved_by_key_id.clone(),
            revoked: false,
        };
        let summary = Self::row_summary(&row, now);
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
            thread_id,
            session_id,
            target_scope,
            expires_at_nanos: now.saturating_add(requested_ttl_nanos),
            remaining_uses: effective_uses,
            approved_by_key_id,
            revoked: false,
        };
        let summary = Self::row_summary(&row, now);
        self.leases.push(row);

        Ok(LeaseGrant {
            lease_id,
            token,
            summary,
            promotion_suggestion: None,
        })
    }

    /// Looks up a token in constant time, verifies rule state, exact non-implying verb,
    /// revocation, monotonic expiry, and decrements remaining uses.
    pub fn authorize_use(
        &mut self,
        token: &LeaseToken,
        required_verb: CapVerb,
    ) -> Result<LeaseSummary, PolicyError> {
        let now = self.clock.now_nanos();
        let idx = self.find_lease_index_ct(token)?;

        let cap_id = self
            .leases
            .get(idx)
            .map(|r| r.cap_id.clone())
            .ok_or(PolicyError::InvalidToken)?;
        // Re-check live catalog rule (handles pending or denied transitions).
        self.check_rule(&cap_id, required_verb)?;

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
        if let Some(uses) = row.remaining_uses.as_mut() {
            if *uses == 0 {
                return Err(PolicyError::UsesExhausted(row.lease_id.clone()));
            }
            *uses -= 1;
        }
        Ok(Self::row_summary(row, now))
    }

    /// Authorizes one use of `(session_id, cap_id, required_verb)` using an active lease
    /// in the session (or returns `NeedsApproval`/`LeaseRevoked`/`LeaseExpired`/`UsesExhausted`).
    pub fn authorize_session_capability(
        &mut self,
        session_id: &str,
        cap_id: &CapId,
        required_verb: CapVerb,
    ) -> Result<LeaseSummary, PolicyError> {
        let now = self.clock.now_nanos();
        self.check_rule(cap_id, required_verb)?;

        let mut saw_revoked: Option<String> = None;
        let mut saw_expired: Option<String> = None;
        let mut saw_exhausted: Option<String> = None;

        for row in self.leases.iter_mut().rev() {
            if row.cap_id != *cap_id || row.verb != required_verb {
                continue;
            }
            if !session_id.is_empty() && row.session_id != session_id && row.thread_id != session_id
            {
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
            return Ok(Self::row_summary(row, now));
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

    /// Wipes all active leases and token digests immediately when the vault locks.
    pub fn wipe_on_lock(&mut self) -> usize {
        let count = self.leases.len();
        for row in &mut self.leases {
            row.token_hash.zeroize();
            row.revoked = true;
        }
        self.leases.clear();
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

/// Checks that `child_scope` is equal to or a strict narrowing of `parent_scope`.
fn is_scope_attenuation(parent_scope: &str, child_scope: &str) -> bool {
    if parent_scope == child_scope {
        return true;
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
        })
    }

    #[test]
    fn non_implying_verbs_monotonic_ttl_and_max_uses() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock.clone());
        table.register_rule(sample_rule(
            "cf.dns.write",
            CapVerb::HttpProxy,
            PendingState::Active,
            ApprovalTier::SignedApproval,
        )?);

        // Missing approval must fail with NeedsApproval
        let no_approval = table.mint_lease(LeaseRequest {
            cap_id: CapId::new("cf.dns.write")?,
            verb: CapVerb::HttpProxy,
            thread_id: "t-1".to_owned(),
            session_id: "s-1".to_owned(),
            target_scope: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: None,
        });
        assert!(matches!(no_approval, Err(PolicyError::NeedsApproval(_))));

        let grant = table.mint_lease(LeaseRequest {
            cap_id: CapId::new("cf.dns.write")?,
            verb: CapVerb::HttpProxy,
            thread_id: "t-1".to_owned(),
            session_id: "s-1".to_owned(),
            target_scope: None,
            ttl_secs: 60,
            max_uses: Some(2),
            approved_by_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
        })?;
        assert!(!format!("{:?}", grant.token).contains("0x"));

        // Non-implying verb check: HttpProxy does NOT grant Reveal
        assert!(matches!(
            table.authorize_use(&grant.token, CapVerb::Reveal),
            Err(PolicyError::VerbMismatch { .. })
        ));

        // Use 1 & Use 2 succeed, Use 3 exhausts max_uses
        let u1 = table.authorize_use(&grant.token, CapVerb::HttpProxy)?;
        assert_eq!(u1.remaining_uses, Some(1));
        let u2 = table.authorize_use(&grant.token, CapVerb::HttpProxy)?;
        assert_eq!(u2.remaining_uses, Some(0));
        assert!(matches!(
            table.authorize_use(&grant.token, CapVerb::HttpProxy),
            Err(PolicyError::UsesExhausted(_))
        ));

        // Monotonic TTL expiration
        let grant2 = table.mint_lease(LeaseRequest {
            cap_id: CapId::new("cf.dns.write")?,
            verb: CapVerb::HttpProxy,
            thread_id: "t-1".to_owned(),
            session_id: "s-1".to_owned(),
            target_scope: None,
            ttl_secs: 30,
            max_uses: None,
            approved_by_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
        })?;
        clock.advance_secs(29);
        assert!(
            table
                .authorize_use(&grant2.token, CapVerb::HttpProxy)
                .is_ok()
        );
        clock.advance_secs(1);
        assert!(matches!(
            table.authorize_use(&grant2.token, CapVerb::HttpProxy),
            Err(PolicyError::LeaseExpired(_))
        ));
        Ok(())
    }

    #[test]
    fn attenuation_cascading_revocation_and_wipe_on_lock() -> TestResult {
        let clock = FakeMonotonicClock::new();
        let mut table = CapTable::with_clock(clock);
        table.register_rule(sample_rule(
            "cf.dns.write",
            CapVerb::HttpProxy,
            PendingState::Active,
            ApprovalTier::Auto,
        )?);

        let parent = table.mint_lease(LeaseRequest {
            cap_id: CapId::new("cf.dns.write")?,
            verb: CapVerb::HttpProxy,
            thread_id: "thread-parent".to_owned(),
            session_id: "sess-1".to_owned(),
            target_scope: Some("https://api.cloudflare.com/client/v4/zones/*".to_owned()),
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
            table.authorize_use(&parent.token, CapVerb::HttpProxy),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_use(&child.token, CapVerb::HttpProxy),
            Err(PolicyError::LeaseRevoked(_))
        ));
        assert!(matches!(
            table.authorize_use(&grandchild.token, CapVerb::HttpProxy),
            Err(PolicyError::LeaseRevoked(_))
        ));

        // Wipe on lock clears everything
        let fresh = table.mint_lease(LeaseRequest {
            cap_id: CapId::new("cf.dns.write")?,
            verb: CapVerb::HttpProxy,
            thread_id: "t-new".to_owned(),
            session_id: "s-new".to_owned(),
            target_scope: None,
            ttl_secs: 100,
            max_uses: None,
            approved_by_key_id: None,
        })?;
        assert_eq!(table.active_leases().len(), 1);
        assert!(table.wipe_on_lock() >= 1);
        assert!(table.active_leases().is_empty());
        assert!(matches!(
            table.authorize_use(&fresh.token, CapVerb::HttpProxy),
            Err(PolicyError::InvalidToken)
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
            CapVerb::HttpProxy,
            PendingState::PendingOnboarding,
            ApprovalTier::SignedApproval,
        )?);
        assert!(matches!(
            table.check_rule(&cap, CapVerb::HttpProxy),
            Err(PolicyError::PendingOnboarding(_))
        ));
        table.mark_onboarded(&cap)?;
        assert!(table.check_rule(&cap, CapVerb::HttpProxy).is_ok());

        // 60-second silent cooldown after denial
        assert_eq!(
            table.check_approval_prompt("sess-a", &cap),
            ApprovalPromptCheck::Allowed
        );
        table.record_denial("sess-a", &cap);
        assert!(matches!(
            table.check_approval_prompt("sess-a", &cap),
            ApprovalPromptCheck::SilentCooldown { remaining_secs: 60 }
        ));
        clock.advance_secs(59);
        assert!(matches!(
            table.check_approval_prompt("sess-a", &cap),
            ApprovalPromptCheck::SilentCooldown { remaining_secs: 1 }
        ));
        clock.advance_secs(1);
        assert_eq!(
            table.check_approval_prompt("sess-a", &cap),
            ApprovalPromptCheck::Allowed
        );

        // 3x repeat approval emits PolicyPromotionSuggestion on the 3rd approval
        for i in 1..=3u32 {
            let grant = table.mint_lease(LeaseRequest {
                cap_id: cap.clone(),
                verb: CapVerb::HttpProxy,
                thread_id: format!("t-{i}"),
                session_id: "sess-a".to_owned(),
                target_scope: None,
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
}
