//! Run-scoped proxy credentials. The registry owns the grants, while idle tunnels
//! only retain weak references to the grant accepted at CONNECT.

use crate::{CredentialInjection, ProxyError};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderMap, header::PROXY_AUTHORIZATION};
use latch_crypto::secret::SecretString;
use latch_policy::{HttpPolicyRule, InjectionSlot};
use latch_protocol::CapId;
use sha2::{Digest as _, Sha256, digest::CtOutput};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::sync::watch;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct RunBoundRoute {
    pub cap_id: CapId,
    pub lease_token: String,
    pub policy: HttpPolicyRule,
    pub injection: CredentialInjection,
    pub oauth_capture: bool,
    pub block_redirects: bool,
    pub allow_private_ip: bool,
    pub max_request_body_bytes: Option<usize>,
    pub upstream_base_path: String,
}

#[derive(Clone)]
pub struct EphemeralPlaceholder {
    /// SHA-256 of the UTF-8 bytes presented by the application.
    pub placeholder_sha256: [u8; 32],
    pub placeholder_raw: SecretString,
    pub cap_id: CapId,
    /// Service prefix for reverse routes. Forward routes bind by capability and lease.
    pub route_key: String,
    pub slot: InjectionSlot,
    pub lease_token: String,
}

impl EphemeralPlaceholder {
    pub fn matches(&self, presented: &str) -> bool {
        !presented.is_empty()
            && CtOutput::<Sha256>::new(Sha256::digest(presented.as_bytes()))
                == CtOutput::new(self.placeholder_sha256.into())
    }
}

#[derive(Clone)]
pub struct RunProxyGrant {
    pub run_id: String,
    /// SHA-256 of the encoded 256-bit token, as presented in the URL or Basic password.
    pub run_token_sha256: [u8; 32],
    pub session_id: String,
    pub caller_uid: u32,
    pub reverse_routes: HashMap<String, RunBoundRoute>,
    pub forward_routes: Vec<RunBoundRoute>,
    pub placeholders: Vec<EphemeralPlaceholder>,
}

struct Registration {
    grant: Arc<RunProxyGrant>,
    // Dropping a registration closes all opaque tunnels for exactly this run.
    lifetime: watch::Sender<()>,
}

#[derive(Default)]
pub struct RunProxyRegistry {
    grants: RwLock<HashMap<String, Registration>>,
}

impl RunProxyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_run(&self, grant: RunProxyGrant) {
        let mut grants = self
            .grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        grants.insert(
            grant.run_id.clone(),
            Registration {
                grant: Arc::new(grant),
                lifetime: watch::Sender::new(()),
            },
        );
    }

    pub fn revoke_run(&self, run_id: &str) -> bool {
        self.grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(run_id)
            .is_some()
    }

    pub fn revoke_session(&self, session_id: &str) -> usize {
        let mut grants = self
            .grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = grants.len();
        grants.retain(|_, entry| entry.grant.session_id != session_id);
        before - grants.len()
    }

    pub fn clear(&self) {
        self.grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub(crate) fn is_active(&self, grant: &Arc<RunProxyGrant>) -> bool {
        self.grants.read().is_ok_and(|grants| {
            grants
                .get(&grant.run_id)
                .is_some_and(|active| Arc::ptr_eq(&active.grant, grant))
        })
    }

    pub(crate) fn tunnel_lifetime(
        &self,
        grant: &Arc<RunProxyGrant>,
    ) -> Option<watch::Receiver<()>> {
        let grants = self.grants.read().ok()?;
        let entry = grants.get(&grant.run_id)?;
        Arc::ptr_eq(&entry.grant, grant).then(|| entry.lifetime.subscribe())
    }

    pub fn lookup_token(&self, token: &str) -> Option<Arc<RunProxyGrant>> {
        if token.is_empty() {
            return None;
        }
        let digest = CtOutput::<Sha256>::new(Sha256::digest(token.as_bytes()));
        let grants = self.grants.read().ok()?;
        // Never index or short-circuit on a secret. Ambiguous credentials fail closed.
        let mut matches = grants
            .values()
            .map(|entry| &entry.grant)
            .filter(|grant| digest == CtOutput::new(grant.run_token_sha256.into()));
        let grant = matches.next()?;
        matches.next().is_none().then(|| Arc::clone(grant))
    }

    /// Resolve a URI path (without its query) to a grant, service prefix and origin path.
    pub fn lookup_reverse<'a>(
        &self,
        path: &'a str,
    ) -> Option<(Arc<RunProxyGrant>, &'a str, &'a str)> {
        let (token, tail) = path.strip_prefix("/_run/")?.split_once('/')?;
        let grant = self.lookup_token(token)?;
        let prefix = tail.split('/').next()?;
        if prefix.is_empty() || !grant.reverse_routes.contains_key(prefix) {
            return None;
        }
        let rest = tail.strip_prefix(prefix)?;
        Some((grant, prefix, if rest.is_empty() { "/" } else { rest }))
    }

    /// Basic username `latch` is reserved for runs. An invalid run must never fall
    /// through to ordinary lease authorization or an unguarded tunnel.
    pub fn lookup_proxy_authorization(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<Arc<RunProxyGrant>>, ProxyError> {
        let denied = || ProxyError::PolicyDenied("invalid proxy credentials".into());
        let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(denied());
        }
        let value = value.to_str().map_err(|_| denied())?.trim();
        let Some((scheme, base64)) = value.split_once(' ') else {
            return Ok(None);
        };
        if !scheme.eq_ignore_ascii_case("Basic") {
            return Ok(None);
        }
        let bytes = Zeroizing::new(STANDARD.decode(base64.trim()).map_err(|_| denied())?);
        let credentials = std::str::from_utf8(&bytes).map_err(|_| denied())?;
        let Some(token) = credentials.strip_prefix("latch:") else {
            return Ok(None);
        };
        self.lookup_token(token).map(Some).ok_or_else(denied)
    }

    pub fn lookup_placeholder(&self, run_id: &str, raw: &str) -> Option<EphemeralPlaceholder> {
        let grants = self.grants.read().ok()?;
        let grant = &grants.get(run_id)?.grant;
        let mut matches = grant.placeholders.iter().filter(|p| p.matches(raw));
        let placeholder = matches.next()?;
        matches.next().is_none().then(|| placeholder.clone())
    }
}
