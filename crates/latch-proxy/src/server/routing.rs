use super::placeholder::{Located, Misplaced, Placeholder};
use super::*;
use latch_policy::matcher::path_glob_matches;

/// A borrowed view of the three route sources. Only a run route supplies its own lease.
#[derive(Clone, Copy)]
pub(super) struct Route<'a> {
    pub cap_id: &'a CapId,
    pub verb: CapVerb,
    pub policy: &'a HttpPolicyRule,
    pub injection: &'a CredentialInjection,
    pub oauth_capture: bool,
    pub block_redirects: bool,
    pub allow_private_ip: bool,
    pub max_request_body_bytes: Option<usize>,
    pub base: &'a str,
    pub lease: Option<&'a str>,
}

impl<'a> Route<'a> {
    pub fn from_run_reverse(r: &'a RunBoundRoute) -> Self {
        Self {
            base: &r.upstream_base_path,
            ..Self::from_run_forward(r)
        }
    }

    // Forward clients already supply the full upstream path inside CONNECT.
    pub fn from_run_forward(r: &'a RunBoundRoute) -> Self {
        Self {
            cap_id: &r.cap_id,
            verb: CapVerb::Http,
            policy: &r.policy,
            injection: &r.injection,
            oauth_capture: r.oauth_capture,
            block_redirects: r.block_redirects,
            allow_private_ip: r.allow_private_ip,
            max_request_body_bytes: r.max_request_body_bytes,
            base: "",
            lease: Some(&r.lease_token),
        }
    }
}

impl<'a> From<&'a ReverseRoute> for Route<'a> {
    fn from(r: &'a ReverseRoute) -> Self {
        Self {
            cap_id: &r.cap_id,
            verb: r.verb,
            policy: &r.policy,
            injection: &r.injection,
            oauth_capture: r.oauth_capture,
            block_redirects: r.block_redirects,
            allow_private_ip: r.allow_private_ip,
            max_request_body_bytes: r.max_request_body_bytes,
            base: &r.upstream_base_path,
            lease: None,
        }
    }
}

impl<'a> From<&'a ForwardRoute> for Route<'a> {
    fn from(r: &'a ForwardRoute) -> Self {
        Self {
            cap_id: &r.cap_id,
            verb: r.verb,
            policy: &r.policy,
            injection: &r.injection,
            oauth_capture: r.oauth_capture,
            block_redirects: r.block_redirects,
            allow_private_ip: r.allow_private_ip,
            max_request_body_bytes: r.max_request_body_bytes,
            base: "",
            lease: None,
        }
    }
}

impl<'a> Route<'a> {
    pub fn run_secret(self) -> Option<&'a SecretString> {
        self.lease?;
        match self.injection {
            CredentialInjection::PlaceholderSwap { secret, .. }
            | CredentialInjection::InjectHeader { secret, .. } => Some(secret),
            CredentialInjection::SignAws(config) => config.session_token.as_ref(),
            CredentialInjection::SignOci(_)
            | CredentialInjection::GitHubApp(_)
            | CredentialInjection::TailscaleOAuth(_)
            | CredentialInjection::OAuth2ClientCredentials(_)
            | CredentialInjection::OAuth2AuthorizationCode(_)
            | CredentialInjection::Mtls { .. }
            | CredentialInjection::None => None,
        }
    }

    pub fn path(&self, path_and_query: &str) -> String {
        format!("{}{path_and_query}", self.base.trim_end_matches('/'))
    }

    pub fn matches_target(&self, method: &Method, path: &str) -> bool {
        self.policy
            .methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method.as_str()))
            && path_glob_matches(&self.policy.path_glob, &self.path(path))
    }

    fn binds(&self, marker: &EphemeralPlaceholder) -> bool {
        self.cap_id == &marker.cap_id && self.lease == Some(marker.lease_token.as_str())
    }
}

fn same_slot(a: &InjectionSlot, b: &InjectionSlot) -> bool {
    match (a, b) {
        (InjectionSlot::Header(a), InjectionSlot::Header(b)) => a.eq_ignore_ascii_case(b),
        (InjectionSlot::BodyField(a), InjectionSlot::BodyField(b)) => a == b,
        (InjectionSlot::Header(_), InjectionSlot::BodyField(_))
        | (InjectionSlot::BodyField(_), InjectionSlot::Header(_)) => false,
    }
}

pub(super) struct Dispatch<'a> {
    pub routes: Vec<Route<'a>>,
    pub run: Option<&'a Arc<RunProxyGrant>>,
    pub reverse_prefix: Option<&'a str>,
    pub connect_lease: Option<&'a str>,
    pub global_oauth_guard: bool,
}

impl<'a> Dispatch<'a> {
    /// Validate every active marker, even ones for a different destination.
    /// A marker narrows the route set before the policy chooses a method and path.
    pub fn select(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<(Route<'a>, Option<Located<'a>>), Misplaced> {
        let path = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(p, _)| p);
        let markers = self.run.map_or(&[][..], |g| g.placeholders.as_slice());
        let mut presented = None;
        for marker in markers {
            let placeholder = Placeholder {
                slot: &marker.slot,
                raw: marker.placeholder_raw.as_str(),
            };
            if !marker.matches(placeholder.raw) {
                return Err(Misplaced);
            }
            if let Some(location) = placeholder.check(headers, path_and_query, body)? {
                if presented.is_some() || self.reverse_prefix.is_some_and(|p| p != marker.route_key)
                {
                    return Err(Misplaced);
                }
                presented = Some((marker, location));
            }
        }

        let mut candidates = Vec::new();
        for &route in &self.routes {
            let placeholder = if let Some((marker, placeholder)) = presented {
                if !route.binds(marker) || !same_slot(&route.policy.slot, &marker.slot) {
                    continue;
                }
                Some(placeholder)
            } else if markers.iter().any(|p| route.binds(p)) {
                continue;
            } else if let CredentialInjection::PlaceholderSwap {
                placeholder, slot, ..
            } = route.injection
            {
                let placeholder = Placeholder {
                    slot,
                    raw: placeholder,
                };
                if !same_slot(&route.policy.slot, slot) {
                    return Err(Misplaced);
                }
                let Some(location) = placeholder.check(headers, path_and_query, body)? else {
                    continue;
                };
                Some(location)
            } else {
                None
            };
            candidates.push((route, placeholder));
        }
        // Never allow an invalid target on a marked route to fall through to an
        // unmarked one. The final canonical policy check still runs before debit.
        let marked = candidates.iter().any(|(_, slot)| slot.is_some());
        let mut matching = candidates.into_iter().filter(|(route, slot)| {
            slot.is_some() == marked
                && (self.routes.len() == 1 || route.matches_target(method, path))
        });
        let selected = matching.next().ok_or(Misplaced)?;
        if matching.next().is_some() {
            return Err(Misplaced);
        }
        Ok(selected)
    }
}
