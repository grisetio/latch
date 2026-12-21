use crate::config::{DaemonConfig, ScopedListenerConfig};
use crate::state::DaemonState;
use latch_platform::{PeerIdentity, current_uid};
use latch_policy::{
    CatalogRule, LISTENER_SCOPE_PREFIX, scoped_thread_id, thread_in_listener_scope,
};
use latch_protocol::{ApprovalTier, CapId, CapVerb, DecisionCode, LeaseSummary};
use latch_ssh::{ManagedSshKey, SshAgentBackend, SshSignDecision};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

pub const MAX_SCOPED_SESSION_ID_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScopeSettings {
    allow_signed_approval: bool,
    allow_exec: bool,
    allowed_uids: Vec<u32>,
}

impl ScopeSettings {
    fn from_config(cfg: &ScopedListenerConfig) -> Self {
        Self {
            allow_signed_approval: cfg.allow_signed_approval,
            allow_exec: cfg.allow_exec,
            allowed_uids: cfg.allowed_uids.clone(),
        }
    }
}

pub struct ListenerScope {
    pub name: String,
    pub allowed_caps: Arc<RwLock<BTreeSet<CapId>>>,
    settings: RwLock<ScopeSettings>,
    advertised_reverse_addr: RwLock<Option<SocketAddr>>,
    advertised_forward_addr: RwLock<Option<SocketAddr>>,
    pub revocation: Arc<watch::Sender<u64>>,
    pub ssh_agent_socket: Option<PathBuf>,
}

impl std::fmt::Debug for ListenerScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerScope")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl ListenerScope {
    pub fn from_config(cfg: &ScopedListenerConfig) -> Self {
        Self {
            name: cfg.name.clone(),
            allowed_caps: Arc::new(RwLock::new(cfg.capabilities.iter().cloned().collect())),
            settings: RwLock::new(ScopeSettings::from_config(cfg)),
            advertised_reverse_addr: RwLock::new(cfg.advertised_reverse_proxy_addr),
            advertised_forward_addr: RwLock::new(cfg.advertised_forward_proxy_addr),
            revocation: Arc::new(watch::Sender::new(0)),
            ssh_agent_socket: cfg.ssh_agent_socket.clone(),
        }
    }

    pub(crate) fn apply(&self, cfg: &ScopedListenerConfig) -> (BTreeSet<CapId>, bool) {
        let next: BTreeSet<CapId> = cfg.capabilities.iter().cloned().collect();
        let mut caps = self
            .allowed_caps
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = caps.difference(&next).cloned().collect();
        *caps = next;
        let next_settings = ScopeSettings::from_config(cfg);
        let mut settings = self
            .settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let uids_changed = settings.allowed_uids != next_settings.allowed_uids;
        *settings = next_settings;
        (removed, uids_changed)
    }

    pub(crate) fn notify_revocation(&self) {
        self.revocation.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn subscribe_revocation(&self) -> watch::Receiver<u64> {
        self.revocation.subscribe()
    }

    fn settings(&self) -> Option<ScopeSettings> {
        self.settings.read().ok().map(|s| s.clone())
    }

    pub fn allows_cap(&self, cap_id: &CapId) -> bool {
        self.allowed_caps
            .read()
            .is_ok_and(|caps| caps.contains(cap_id))
    }

    pub fn allow_signed_approval(&self) -> bool {
        self.settings().is_some_and(|s| s.allow_signed_approval)
    }

    pub fn allow_exec(&self) -> bool {
        self.settings().is_some_and(|s| s.allow_exec)
    }

    pub fn uid_allowed(&self, uid: u32, cfg: &DaemonConfig) -> bool {
        let Some(settings) = self.settings() else {
            return false;
        };
        if settings.allowed_uids.is_empty() {
            uid == current_uid() || cfg.daemon.agent_allowed_uids.contains(&uid)
        } else {
            settings.allowed_uids.contains(&uid)
        }
    }

    pub fn peer_allowed(&self, peer: &PeerIdentity, cfg: &DaemonConfig) -> bool {
        self.uid_allowed(peer.uid, cfg)
    }

    pub fn advertised_reverse_addr(&self) -> Option<SocketAddr> {
        self.advertised_reverse_addr.read().ok().and_then(|g| *g)
    }

    pub(crate) fn advertise_reverse_addr(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.advertised_reverse_addr.write()
            && g.is_none()
        {
            *g = Some(addr);
        }
    }

    pub fn advertised_forward_addr(&self) -> Option<SocketAddr> {
        self.advertised_forward_addr.read().ok().and_then(|g| *g)
    }

    pub(crate) fn advertise_forward_addr(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.advertised_forward_addr.write()
            && g.is_none()
        {
            *g = Some(addr);
        }
    }

    pub fn session(&self, raw: &str) -> Result<String, String> {
        let qualified = scoped_thread_id(&self.name, raw);
        if raw.is_empty() || qualified.len() > MAX_SCOPED_SESSION_ID_BYTES {
            return Err(format!(
                "session_id must be non-empty and fit in {MAX_SCOPED_SESSION_ID_BYTES} bytes once namespaced to this listener"
            ));
        }
        Ok(qualified)
    }

    pub fn owns_thread(&self, thread_id: &str) -> bool {
        thread_in_listener_scope(thread_id, Some(&self.name))
    }

    pub fn strip(&self, thread_id: &str) -> String {
        thread_id
            .strip_prefix(LISTENER_SCOPE_PREFIX)
            .and_then(|rest| rest.strip_prefix(self.name.as_str()))
            .and_then(|rest| rest.strip_prefix(':'))
            .unwrap_or(thread_id)
            .to_owned()
    }

    pub fn visible_lease(&self, lease: &LeaseSummary) -> bool {
        self.owns_thread(&lease.thread_id) && self.allows_cap(&lease.cap_id)
    }

    pub fn present_lease(&self, mut lease: LeaseSummary) -> LeaseSummary {
        lease.thread_id = self.strip(&lease.thread_id);
        lease
    }

    pub fn permits_rule(&self, rule: &CatalogRule) -> Result<(), String> {
        if !self.allows_cap(&rule.id) {
            return Err(format!(
                "capability `{}` is outside the `{}` listener scope",
                rule.id, self.name
            ));
        }
        match rule.approval_tier {
            ApprovalTier::Deny => return Err(format!("capability `{}` is denied", rule.id)),
            ApprovalTier::SignedApproval if !self.allow_signed_approval() => {
                return Err(format!(
                    "capability `{}` requires signed approval, which this listener does not allow",
                    rule.id
                ));
            }
            ApprovalTier::SignedApproval | ApprovalTier::Auto => {}
        }
        match rule.verb {
            CapVerb::Http | CapVerb::Ssh => Ok(()),
            CapVerb::Exec if self.allow_exec() => Ok(()),
            CapVerb::Exec => Err(format!(
                "exec capability `{}` is not allowed on this listener",
                rule.id
            )),
            CapVerb::Discover
            | CapVerb::BrowserFill
            | CapVerb::BrowserPasskey
            | CapVerb::BrowserCapture
            | CapVerb::BrowserSession
            | CapVerb::Generate
            | CapVerb::Reveal => Err(format!(
                "verb `{}` is not served on scoped listeners",
                rule.verb.as_str()
            )),
        }
    }
}

pub struct ScopedSshBackend {
    pub state: Arc<DaemonState>,
    pub scope: Arc<ListenerScope>,
}

impl SshAgentBackend for ScopedSshBackend {
    fn is_peer_allowed(&self, peer: &PeerIdentity) -> bool {
        !self.state.is_caller_tainted(peer)
            && self
                .state
                .config
                .read()
                .is_ok_and(|cfg| self.scope.peer_allowed(peer, &cfg))
    }

    fn list_permitted_keys(&self, peer: &PeerIdentity) -> Vec<Arc<ManagedSshKey>> {
        if !self.is_peer_allowed(peer) || self.state.is_locked() {
            return Vec::new();
        }
        self.state
            .ssh_keys
            .read()
            .map(|keys| {
                keys.iter()
                    .filter(|key| self.scope.allows_cap(&key.policy.cap_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn authorize_sign(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        _is_sshsig: bool,
        _host_key_fp: Option<&str>,
    ) -> SshSignDecision {
        if !self.is_peer_allowed(peer) || !self.scope.allows_cap(cap_id) {
            return SshSignDecision {
                allowed: false,
                decision: DecisionCode::Forbidden,
                lease_id: None,
            };
        }
        self.state
            .authorize_ssh_sign(peer, cap_id, Some(&self.scope))
    }

    fn record_sign_audit(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        is_sshsig: bool,
        host_key_fp: Option<&str>,
        decision: DecisionCode,
        lease_id: Option<String>,
    ) {
        self.state.record_ssh_audit(
            peer,
            &scoped_thread_id(&self.scope.name, "ssh-agent"),
            cap_id,
            is_sshsig,
            host_key_fp,
            decision,
            lease_id,
        );
    }
}
