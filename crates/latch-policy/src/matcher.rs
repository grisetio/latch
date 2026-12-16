//! Strict canonical HTTP policy matcher, credential-minting denylist, and exact origin matcher.

use latch_protocol::DecisionCode;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MatchError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("smuggling or traversal pattern rejected: {0}")]
    SmugglingRejected(&'static str),
    #[error("scheme mismatch: expected `{expected}`, got `{actual}`")]
    SchemeMismatch { expected: String, actual: String },
    #[error("host mismatch: expected `{expected}`, got `{actual}`")]
    HostMismatch { expected: String, actual: String },
    #[error("port mismatch: expected {expected}, got {actual}")]
    PortMismatch { expected: u16, actual: u16 },
    #[error("HTTP method `{0}` not allowed by rule")]
    MethodNotAllowed(String),
    #[error("path `{0}` does not match rule glob")]
    PathMismatch(String),
    #[error("injection slot mismatch")]
    SlotMismatch,
    #[error("blocked by built-in credential-minting denylist: {0}")]
    CredentialMintingDenied(&'static str),
    #[error("invalid origin `{0}`: {1}")]
    InvalidOrigin(String, &'static str),
    #[error("origin mismatch: `{left}` != `{right}`")]
    OriginMismatch { left: String, right: String },
}

impl MatchError {
    pub const fn decision_code(&self) -> DecisionCode {
        match self {
            Self::InvalidOrigin(_, _) | Self::OriginMismatch { .. } => DecisionCode::OriginMismatch,
            Self::InvalidUrl(_)
            | Self::SmugglingRejected(_)
            | Self::SchemeMismatch { .. }
            | Self::HostMismatch { .. }
            | Self::PortMismatch { .. }
            | Self::MethodNotAllowed(_)
            | Self::PathMismatch(_)
            | Self::SlotMismatch
            | Self::CredentialMintingDenied(_) => DecisionCode::PathDenied,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionSlot {
    Header(String),
    BodyField(String),
}

impl InjectionSlot {
    fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Header(a), Self::Header(b)) => a.eq_ignore_ascii_case(b),
            (Self::BodyField(a), Self::BodyField(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpPolicyRule {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub methods: Vec<String>,
    pub path_glob: String,
    pub slot: InjectionSlot,
    #[serde(default)]
    pub allow_credential_minting: bool,
}

#[derive(Clone, Debug)]
pub struct HttpRequestTarget {
    pub raw_url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub slot: InjectionSlot,
    /// All action names extracted from headers (`x-amz-target`) or form body (`Action=...`).
    pub action_hints: Vec<String>,
}

/// Validates a raw HTTP request against smuggling rules, credential-minting denylist,
/// and exact `(scheme, host, port, method, canonical path glob, slot)` rule constraints.
pub fn match_http_request(
    rule: &HttpPolicyRule,
    req: &HttpRequestTarget,
) -> Result<(), MatchError> {
    reject_method_override_headers(&req.headers)?;
    reject_raw_url_smuggling(&req.raw_url)?;

    let parsed = Url::parse(&req.raw_url).map_err(|e| MatchError::InvalidUrl(e.to_string()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MatchError::SmugglingRejected("userinfo in URL"));
    }
    if parsed.fragment().is_some() {
        return Err(MatchError::SmugglingRejected("fragment in URL"));
    }

    let scheme = parsed.scheme();
    if !scheme.eq_ignore_ascii_case(&rule.scheme) {
        return Err(MatchError::SchemeMismatch {
            expected: rule.scheme.clone(),
            actual: scheme.to_owned(),
        });
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| MatchError::InvalidUrl("missing host".to_owned()))?;
    if !host.eq_ignore_ascii_case(&rule.host) {
        return Err(MatchError::HostMismatch {
            expected: rule.host.clone(),
            actual: host.to_owned(),
        });
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| MatchError::InvalidUrl("unknown default port".to_owned()))?;
    if port != rule.port {
        return Err(MatchError::PortMismatch {
            expected: rule.port,
            actual: port,
        });
    }

    let method = req.method.to_ascii_uppercase();
    if !rule.methods.iter().any(|m| m.eq_ignore_ascii_case(&method)) {
        return Err(MatchError::MethodNotAllowed(method));
    }

    let path = parsed.path();
    reject_path_traversal(path)?;

    if !rule.allow_credential_minting {
        check_credential_minting_denylist(&method, path, parsed.query(), &req.action_hints)?;
    }

    if !path_glob_matches(&rule.path_glob, path) {
        return Err(MatchError::PathMismatch(path.to_owned()));
    }

    if !rule.slot.matches(&req.slot) {
        return Err(MatchError::SlotMismatch);
    }

    Ok(())
}

fn reject_method_override_headers(headers: &[(String, String)]) -> Result<(), MatchError> {
    for (name, _) in headers {
        let lower = name.to_ascii_lowercase();
        if METHOD_OVERRIDE_HEADERS.contains(&lower.as_str()) {
            return Err(MatchError::SmugglingRejected(
                "HTTP method override header forbidden",
            ));
        }
    }
    Ok(())
}

fn reject_raw_url_smuggling(raw_url: &str) -> Result<(), MatchError> {
    if raw_url
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(MatchError::SmugglingRejected(
            "control character or whitespace in URL",
        ));
    }
    if raw_url.contains('#') {
        return Err(MatchError::SmugglingRejected("URL fragment `#` rejected"));
    }
    if raw_url.contains('\\') {
        return Err(MatchError::SmugglingRejected("backslash `\\` rejected"));
    }

    // Isolate the raw path+query portion (after scheme://authority) for strict inspection.
    let Some((_, after_scheme)) = raw_url.split_once("://") else {
        return Err(MatchError::InvalidUrl("missing scheme://".to_owned()));
    };
    let path_and_query = match after_scheme.find('/') {
        Some(idx) => after_scheme.get(idx..).unwrap_or(""),
        None => "",
    };
    let raw_path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);

    if raw_path.contains(';') {
        return Err(MatchError::SmugglingRejected(
            "semicolon matrix parameter `;` rejected",
        ));
    }
    if raw_path.contains("..") {
        return Err(MatchError::SmugglingRejected(
            "path traversal `..` rejected",
        ));
    }

    let lower_path = raw_path.to_ascii_lowercase();
    if lower_path.contains("%2e") {
        return Err(MatchError::SmugglingRejected("encoded dot `%2e` rejected"));
    }
    if lower_path.contains("%2f") {
        return Err(MatchError::SmugglingRejected(
            "encoded slash `%2f` rejected",
        ));
    }
    if lower_path.contains("%5c") {
        return Err(MatchError::SmugglingRejected(
            "encoded backslash `%5c` rejected",
        ));
    }
    if lower_path.contains("%25") {
        return Err(MatchError::SmugglingRejected(
            "double percent-encoding `%25` rejected",
        ));
    }
    if lower_path.contains("%3b") {
        return Err(MatchError::SmugglingRejected(
            "encoded semicolon `%3b` rejected",
        ));
    }
    Ok(())
}

fn reject_path_traversal(path: &str) -> Result<(), MatchError> {
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(MatchError::SmugglingRejected("dot path segment rejected"));
    }
    Ok(())
}

fn normalize_path_for_denylist(path: &str) -> String {
    let decoded = percent_decode_str(path).decode_utf8_lossy();
    let mut collapsed = String::with_capacity(decoded.len());
    let mut prev_slash = false;
    for ch in decoded.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch.to_ascii_lowercase());
            prev_slash = false;
        }
    }
    collapsed.trim_end_matches('/').to_owned()
}

fn is_denied_action(raw_action: &str) -> bool {
    const DENIED_ACTIONS: [&str; 26] = [
        "iam:createaccesskey",
        "createaccesskey",
        "iam:createloginprofile",
        "createloginprofile",
        "iam:createuser",
        "createuser",
        "iam:createservicespecificcredential",
        "createservicespecificcredential",
        "iam:attachuserpolicy",
        "attachuserpolicy",
        "iam:attachrolepolicy",
        "attachrolepolicy",
        "iam:putuserpolicy",
        "putuserpolicy",
        "iam:putrolepolicy",
        "putrolepolicy",
        "sts:getfederationtoken",
        "getfederationtoken",
        "sts:assumerole",
        "assumerole",
        "sts:assumerolewithwebidentity",
        "assumerolewithwebidentity",
        "sts:assumerolewithsaml",
        "assumerolewithsaml",
        "sts:getsessiontoken",
        "getsessiontoken",
    ];

    let decoded = percent_decode_str(raw_action).decode_utf8_lossy();
    let lower = decoded.trim().to_ascii_lowercase();
    if DENIED_ACTIONS.contains(&lower.as_str()) {
        return true;
    }
    if let Some((_, suffix)) = lower.rsplit_once('.')
        && DENIED_ACTIONS.contains(&suffix)
    {
        return true;
    }
    false
}

fn check_credential_minting_denylist(
    method: &str,
    path: &str,
    query: Option<&str>,
    action_hints: &[String],
) -> Result<(), MatchError> {
    let normalized_path = normalize_path_for_denylist(path);
    if method == "POST" {
        if normalized_path == "/user/keys" || normalized_path.ends_with("/user/keys") {
            return Err(MatchError::CredentialMintingDenied("POST /user/keys"));
        }
        if normalized_path == "/user/gpg_keys" || normalized_path.ends_with("/user/gpg_keys") {
            return Err(MatchError::CredentialMintingDenied("POST /user/gpg_keys"));
        }
        if normalized_path == "/user/ssh_signing_keys"
            || normalized_path.ends_with("/user/ssh_signing_keys")
        {
            return Err(MatchError::CredentialMintingDenied(
                "POST /user/ssh_signing_keys",
            ));
        }
        if normalized_path == "/authorizations" || normalized_path.ends_with("/authorizations") {
            return Err(MatchError::CredentialMintingDenied("POST /authorizations"));
        }
        if normalized_path == "/client/v4/user/tokens"
            || normalized_path.ends_with("/client/v4/user/tokens")
        {
            return Err(MatchError::CredentialMintingDenied(
                "POST /client/v4/user/tokens",
            ));
        }
    }

    for hint in action_hints {
        if is_denied_action(hint) {
            return Err(MatchError::CredentialMintingDenied(
                "credential-minting AWS action",
            ));
        }
    }

    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let k_dec = percent_decode_str(k).decode_utf8_lossy();
                if k_dec.eq_ignore_ascii_case("action") && is_denied_action(v) {
                    return Err(MatchError::CredentialMintingDenied(
                        "credential-minting AWS action",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Segment-aware canonical path glob matcher:
/// - `*` matches any characters within a single path segment (never crosses `/`).
/// - `**` matches zero or more path segments.
pub fn path_glob_matches(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            let pat_rest = pat.get(1..).unwrap_or(&[]);
            if match_segments(pat_rest, path) {
                return true;
            }
            if let Some(path_rest) = path.get(1..) {
                return match_segments(pat, path_rest);
            }
            false
        }
        (Some(&p), Some(&s)) => {
            segment_wildcard_matches(p, s)
                && match_segments(pat.get(1..).unwrap_or(&[]), path.get(1..).unwrap_or(&[]))
        }
        _ => false,
    }
}

fn segment_wildcard_matches(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let t_bytes = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi] == t_bytes[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == p_bytes.len()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OriginPolicy {
    /// Only enable in local test configs; production requires `https://`.
    pub allow_loopback_http: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginMatchKind {
    Exact,
    BaseDomain {
        registrable_domain: String,
        is_parent: bool,
    },
}

impl OriginMatchKind {
    pub const fn rank(&self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::BaseDomain {
                is_parent: true, ..
            } => 1,
            Self::BaseDomain {
                is_parent: false, ..
            } => 2,
        }
    }

    pub const fn wire_label(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::BaseDomain {
                is_parent: true, ..
            } => "parent",
            Self::BaseDomain {
                is_parent: false, ..
            } => "sibling",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginMatch {
    pub page_origin: String,
    pub saved_origin: String,
    pub saved_host: String,
    pub match_kind: OriginMatchKind,
}

impl OriginMatch {
    pub const fn rank(&self) -> u8 {
        self.match_kind.rank()
    }

    pub const fn wire_label(&self) -> &'static str {
        self.match_kind.wire_label()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub is_ip: bool,
}

impl ParsedOrigin {
    fn parse_strict(raw: &str, policy: OriginPolicy) -> Result<Self, MatchError> {
        if raw.contains('#') || raw.contains('?') {
            return Err(MatchError::InvalidOrigin(
                raw.to_owned(),
                "origin must not contain query or fragment",
            ));
        }
        let parsed = Url::parse(raw)
            .map_err(|_| MatchError::InvalidOrigin(raw.to_owned(), "malformed URL"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(MatchError::InvalidOrigin(
                raw.to_owned(),
                "origin must not contain userinfo",
            ));
        }
        if parsed.path() != "/" && !parsed.path().is_empty() {
            return Err(MatchError::InvalidOrigin(
                raw.to_owned(),
                "origin must not contain a path",
            ));
        }
        Self::from_url(raw, &parsed, policy)
    }

    fn parse_saved_uri(raw: &str, policy: OriginPolicy) -> Result<Self, MatchError> {
        let parsed = Url::parse(raw)
            .map_err(|_| MatchError::InvalidOrigin(raw.to_owned(), "malformed URL"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(MatchError::InvalidOrigin(
                raw.to_owned(),
                "origin must not contain userinfo",
            ));
        }
        Self::from_url(raw, &parsed, policy)
    }

    fn from_url(raw: &str, parsed: &Url, policy: OriginPolicy) -> Result<Self, MatchError> {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let is_ip = matches!(parsed.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)));
        let host = parsed
            .host_str()
            .ok_or_else(|| MatchError::InvalidOrigin(raw.to_owned(), "missing host"))?
            .to_ascii_lowercase();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| MatchError::InvalidOrigin(raw.to_owned(), "missing port"))?;

        let scheme_ok = match scheme.as_str() {
            "https" => true,
            "http" => {
                policy.allow_loopback_http
                    && (host == "127.0.0.1" || host == "localhost" || host == "[::1]")
            }
            _ => false,
        };
        if !scheme_ok {
            return Err(MatchError::InvalidOrigin(
                raw.to_owned(),
                "origin scheme must be https (or loopback http in test mode)",
            ));
        }

        Ok(Self {
            scheme,
            host,
            port,
            is_ip,
        })
    }

    pub fn canonical(&self) -> String {
        let is_default_port = (self.scheme == "https" && self.port == 443)
            || (self.scheme == "http" && self.port == 80);
        if is_default_port {
            format!("{}://{}", self.scheme, self.host)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

/// Origin matcher for browser-plane blind-fill supporting strict exact matching for page/frame/form
/// origins and Public Suffix List (eTLD+1) base-domain matching for HTTPS port-443 credential URIs.
#[derive(Clone, Copy, Debug, Default)]
pub struct OriginMatcher {
    policy: OriginPolicy,
}

impl OriginMatcher {
    pub const fn new(policy: OriginPolicy) -> Self {
        Self { policy }
    }

    pub fn parse_origin(&self, raw: &str) -> Result<ParsedOrigin, MatchError> {
        ParsedOrigin::parse_strict(raw, self.policy)
    }

    pub fn verify_exact_origin(
        &self,
        expected_origin: &str,
        actual_origin: &str,
    ) -> Result<(), MatchError> {
        let exp = ParsedOrigin::parse_strict(expected_origin, self.policy)?;
        let act = ParsedOrigin::parse_strict(actual_origin, self.policy)?;
        if exp.scheme != act.scheme || exp.host != act.host || exp.port != act.port {
            return Err(MatchError::OriginMismatch {
                left: expected_origin.to_owned(),
                right: actual_origin.to_owned(),
            });
        }
        Ok(())
    }

    /// Matches a saved vault credential URI against a browser `page_origin`.
    ///
    /// - Exact `(scheme, host, port)` match returns `OriginMatchKind::Exact`.
    /// - Otherwise, ONLY for `https` on default port `443` with non-IP domain hosts, computes
    ///   eTLD+1 via the Public Suffix List (`psl`) and accepts `OriginMatchKind::BaseDomain`
    ///   when both hosts share an identical known registrable domain strictly longer than its suffix.
    /// - Never allows base-domain relaxation for loopback, HTTP, IP addresses, or non-443 ports.
    pub fn match_credential_uri(
        &self,
        saved_uri: &str,
        page_origin: &str,
    ) -> Result<OriginMatch, MatchError> {
        let saved = ParsedOrigin::parse_saved_uri(saved_uri, self.policy)?;
        let page = self.parse_origin(page_origin)?;

        if saved.scheme == page.scheme && saved.host == page.host && saved.port == page.port {
            return Ok(OriginMatch {
                page_origin: page.canonical(),
                saved_origin: saved.canonical(),
                saved_host: saved.host,
                match_kind: OriginMatchKind::Exact,
            });
        }

        let eligible_for_psl = saved.scheme == "https"
            && page.scheme == "https"
            && saved.port == 443
            && page.port == 443
            && !saved.is_ip
            && !page.is_ip
            && is_psl_eligible_host(&saved.host)
            && is_psl_eligible_host(&page.host);

        if eligible_for_psl
            && let (Some(saved_dom), Some(page_dom)) = (
                psl::domain(saved.host.as_bytes()),
                psl::domain(page.host.as_bytes()),
            )
            && saved_dom.suffix().is_known()
            && page_dom.suffix().is_known()
            && saved_dom.as_bytes().len() > saved_dom.suffix().as_bytes().len()
            && page_dom.as_bytes().len() > page_dom.suffix().as_bytes().len()
            && saved_dom
                .as_bytes()
                .eq_ignore_ascii_case(page_dom.as_bytes())
            && let Ok(reg) = std::str::from_utf8(page_dom.as_bytes())
        {
            let registrable_domain = reg.to_ascii_lowercase();
            let is_parent =
                is_parent_base_domain_host(&saved.host, &page.host, &registrable_domain);
            return Ok(OriginMatch {
                page_origin: page.canonical(),
                saved_origin: saved.canonical(),
                saved_host: saved.host,
                match_kind: OriginMatchKind::BaseDomain {
                    registrable_domain,
                    is_parent,
                },
            });
        }

        Err(MatchError::OriginMismatch {
            left: saved_uri.to_owned(),
            right: page_origin.to_owned(),
        })
    }

    /// Validates all four origins involved in a browser-plane `fill.resolve` request.
    ///
    /// `frame_origin` and `form_action_origin` MUST exactly match `page_origin`;
    /// `credential_origin` is matched against `page_origin` via `match_credential_uri`.
    pub fn verify_blind_fill_origins(
        &self,
        credential_origin: &str,
        page_origin: &str,
        frame_origin: &str,
        form_action_origin: &str,
    ) -> Result<OriginMatch, MatchError> {
        let matched = self.match_credential_uri(credential_origin, page_origin)?;
        self.verify_exact_origin(page_origin, frame_origin)?;
        self.verify_exact_origin(page_origin, form_action_origin)?;
        Ok(matched)
    }
}

fn is_psl_eligible_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host != "localhost"
        && !host.ends_with(".localhost")
}

fn is_parent_base_domain_host(saved_host: &str, page_host: &str, registrable_domain: &str) -> bool {
    let saved_norm = saved_host.trim_end_matches('.').to_ascii_lowercase();
    let page_norm = page_host.trim_end_matches('.').to_ascii_lowercase();
    let reg_norm = registrable_domain
        .trim_end_matches('.')
        .to_ascii_lowercase();

    let saved_root = match saved_norm.strip_prefix("www.") {
        Some(stripped)
            if stripped.len() >= reg_norm.len()
                && (stripped == reg_norm || stripped.ends_with(&format!(".{reg_norm}"))) =>
        {
            stripped
        }
        _ => saved_norm.as_str(),
    };

    page_norm == saved_root || page_norm.ends_with(&format!(".{saved_root}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cf_rule() -> HttpPolicyRule {
        HttpPolicyRule {
            scheme: "https".to_owned(),
            host: "api.cloudflare.com".to_owned(),
            port: 443,
            methods: vec!["POST".to_owned(), "PUT".to_owned()],
            path_glob: "/client/v4/zones/*/dns_records*".to_owned(),
            slot: InjectionSlot::Header("Authorization".to_owned()),
            allow_credential_minting: false,
        }
    }

    #[test]
    fn allows_valid_canonical_request() {
        let req = HttpRequestTarget {
            raw_url: "https://api.cloudflare.com/client/v4/zones/abc123/dns_records".to_owned(),
            method: "POST".to_owned(),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            slot: InjectionSlot::Header("authorization".to_owned()),
            action_hints: Vec::new(),
        };
        assert!(match_http_request(&cf_rule(), &req).is_ok());
    }

    #[test]
    fn rejects_all_smuggling_and_traversal_vectors() {
        let rule = cf_rule();
        let bad_urls = [
            "https://api.cloudflare.com/client/v4/zones/abc/../user/tokens",
            "https://api.cloudflare.com/client/v4/zones/%2e%2e/user/tokens",
            "https://api.cloudflare.com/client/v4/zones/a%2fb/dns_records",
            "https://api.cloudflare.com/client/v4/zones/a\\b/dns_records",
            "https://api.cloudflare.com/client/v4/zones/a%5cb/dns_records",
            "https://api.cloudflare.com/client/v4/zones/abc;admin/dns_records",
            "https://api.cloudflare.com/client/v4/zones/%252e%252e/dns_records",
            "https://api.cloudflare.com/client/v4/zones/abc/dns_records#frag",
        ];
        for url in bad_urls {
            let req = HttpRequestTarget {
                raw_url: url.to_owned(),
                method: "POST".to_owned(),
                headers: Vec::new(),
                slot: InjectionSlot::Header("Authorization".to_owned()),
                action_hints: Vec::new(),
            };
            assert!(
                matches!(
                    match_http_request(&rule, &req),
                    Err(MatchError::SmugglingRejected(_))
                ),
                "expected smuggling rejection for {url}"
            );
        }

        // Method override header smuggling
        let override_req = HttpRequestTarget {
            raw_url: "https://api.cloudflare.com/client/v4/zones/abc/dns_records".to_owned(),
            method: "POST".to_owned(),
            headers: vec![("X-HTTP-Method-Override".to_owned(), "DELETE".to_owned())],
            slot: InjectionSlot::Header("Authorization".to_owned()),
            action_hints: Vec::new(),
        };
        assert!(matches!(
            match_http_request(&rule, &override_req),
            Err(MatchError::SmugglingRejected(_))
        ));
    }

    #[test]
    fn blocks_credential_minting_unless_explicitly_overridden() {
        let mut gh_rule = HttpPolicyRule {
            scheme: "https".to_owned(),
            host: "api.github.com".to_owned(),
            port: 443,
            methods: vec!["POST".to_owned()],
            path_glob: "/**".to_owned(),
            slot: InjectionSlot::Header("Authorization".to_owned()),
            allow_credential_minting: false,
        };

        // Covers direct paths, percent-encoded unreserved chars (`%73` -> `s`), repeated slashes, and GHES prefix!
        for path in [
            "/user/keys",
            "/user/gpg_keys",
            "/user/key%73",
            "//user//keys",
            "/api/v3/user/keys",
            "/api/v3/user/ssh_signing_keys",
        ] {
            let req = HttpRequestTarget {
                raw_url: format!("https://api.github.com{path}"),
                method: "POST".to_owned(),
                headers: Vec::new(),
                slot: InjectionSlot::Header("Authorization".to_owned()),
                action_hints: Vec::new(),
            };
            assert!(
                matches!(
                    match_http_request(&gh_rule, &req),
                    Err(MatchError::CredentialMintingDenied(_))
                ),
                "expected credential-minting denial for {path}"
            );
        }

        // AWS IAM/STS bare action names, percent-encoded actions, and SECOND Action parameter
        let aws_rule = HttpPolicyRule {
            scheme: "https".to_owned(),
            host: "iam.amazonaws.com".to_owned(),
            port: 443,
            methods: vec!["POST".to_owned()],
            path_glob: "/".to_owned(),
            slot: InjectionSlot::Header("Authorization".to_owned()),
            allow_credential_minting: false,
        };
        for query in [
            "Action=CreateAccessKey",
            "Action=CreateUser",
            "Action=GetFederationToken",
            "Action=AssumeRole",
            "Action=GetCallerIdentity&Action=CreateUser",
            "%41ction=Create%55ser",
        ] {
            let iam_req = HttpRequestTarget {
                raw_url: format!("https://iam.amazonaws.com/?{query}"),
                method: "POST".to_owned(),
                headers: Vec::new(),
                slot: InjectionSlot::Header("Authorization".to_owned()),
                action_hints: Vec::new(),
            };
            assert!(
                matches!(
                    match_http_request(&aws_rule, &iam_req),
                    Err(MatchError::CredentialMintingDenied(_))
                ),
                "expected denial for query `{query}`"
            );
        }

        // Multiple body Action hints: benign first, malicious second must STILL be blocked!
        let multi_hint_req = HttpRequestTarget {
            raw_url: "https://iam.amazonaws.com/".to_owned(),
            method: "POST".to_owned(),
            headers: Vec::new(),
            slot: InjectionSlot::Header("Authorization".to_owned()),
            action_hints: vec!["GetCallerIdentity".to_owned(), "CreateUser".to_owned()],
        };
        assert!(matches!(
            match_http_request(&aws_rule, &multi_hint_req),
            Err(MatchError::CredentialMintingDenied(_))
        ));

        // Explicit override allows it
        gh_rule.allow_credential_minting = true;
        let allowed_req = HttpRequestTarget {
            raw_url: "https://api.github.com/user/keys".to_owned(),
            method: "POST".to_owned(),
            headers: Vec::new(),
            slot: InjectionSlot::Header("Authorization".to_owned()),
            action_hints: Vec::new(),
        };
        assert!(match_http_request(&gh_rule, &allowed_req).is_ok());
    }

    #[test]
    fn origin_matcher_enforces_exact_scheme_host_port() {
        let strict = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: false,
        });
        assert!(
            strict
                .verify_blind_fill_origins(
                    "https://example.com",
                    "https://example.com:443",
                    "https://example.com",
                    "https://example.com"
                )
                .is_ok()
        );

        // Subdomain MUST NOT match base domain
        assert!(
            strict
                .verify_exact_origin("https://example.com", "https://sub.example.com")
                .is_err()
        );

        // Different port MUST NOT match
        assert!(
            strict
                .verify_exact_origin("https://example.com", "https://example.com:8443")
                .is_err()
        );

        // HTTP rejected in production mode
        assert!(
            strict
                .verify_exact_origin("http://127.0.0.1:8080", "http://127.0.0.1:8080")
                .is_err()
        );

        // HTTP loopback allowed only when explicitly enabled in test mode
        let test_mode = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: true,
        });
        assert!(
            test_mode
                .verify_exact_origin("http://127.0.0.1:8080", "http://127.0.0.1:8080")
                .is_ok()
        );
        assert!(
            test_mode
                .verify_exact_origin("http://example.com", "http://example.com")
                .is_err()
        );
    }

    #[test]
    fn psl_base_domain_matching_allows_same_registrable_domain_and_rejects_public_suffixes() {
        let strict = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: false,
        });

        // Exact match returns Exact and canonical page_origin
        let exact = strict
            .match_credential_uri("https://my.samsonite.com/login", "https://my.samsonite.com");
        assert_eq!(
            exact,
            Ok(OriginMatch {
                page_origin: "https://my.samsonite.com".to_owned(),
                saved_origin: "https://my.samsonite.com".to_owned(),
                saved_host: "my.samsonite.com".to_owned(),
                match_kind: OriginMatchKind::Exact,
            })
        );

        // Same registrable domain matches via PSL BaseDomain
        for (saved, page) in [
            ("https://samsonite.com", "https://my.samsonite.com"),
            ("https://www.samsonite.com", "https://my.samsonite.com"),
            (
                "https://www.samsonite.com/account",
                "https://auth.samsonite.com",
            ),
            ("https://samsonite.com:443", "https://auth.samsonite.com"),
        ] {
            let res = strict.match_credential_uri(saved, page);
            let is_www = saved.contains("www.");
            assert_eq!(
                res,
                Ok(OriginMatch {
                    page_origin: page.to_owned(),
                    saved_origin: if is_www {
                        "https://www.samsonite.com".to_owned()
                    } else {
                        "https://samsonite.com".to_owned()
                    },
                    saved_host: if is_www {
                        "www.samsonite.com".to_owned()
                    } else {
                        "samsonite.com".to_owned()
                    },
                    match_kind: OriginMatchKind::BaseDomain {
                        registrable_domain: "samsonite.com".to_owned(),
                        is_parent: true,
                    },
                }),
                "expected PSL BaseDomain match for {saved} -> {page}"
            );
        }

        // Shared hosting public suffixes, lookalike domains, and evil subdomains MUST FAIL
        for (saved, page) in [
            ("https://a.github.io", "https://b.github.io"),
            ("https://a.vercel.app", "https://b.vercel.app"),
            ("https://a.pages.dev", "https://b.pages.dev"),
            ("https://samsonite.evil.com", "https://samsonite.com"),
            ("https://samsonite.com", "https://samsonite.evil.com"),
            ("https://my-samsonite.com", "https://samsonite.com"),
            ("https://samsonite.com", "https://my-samsonite.com"),
            ("https://github.io", "https://a.github.io"),
            // Non-default port MUST NOT relax via PSL
            (
                "https://samsonite.com:8443",
                "https://my.samsonite.com:8443",
            ),
            ("https://samsonite.com", "https://my.samsonite.com:8443"),
            // IP addresses MUST NOT relax
            ("https://1.2.3.4", "https://1.2.3.5"),
        ] {
            let res = strict.match_credential_uri(saved, page);
            assert!(
                matches!(res, Err(MatchError::OriginMismatch { .. })),
                "expected OriginMismatch for {saved} -> {page}, got {res:?}"
            );
        }

        // Loopback HTTP in test mode: exact only, never base-domain relaxed
        let test_mode = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: true,
        });
        assert!(matches!(
            test_mode.match_credential_uri("http://127.0.0.1:8080/login", "http://127.0.0.1:8080"),
            Ok(OriginMatch {
                match_kind: OriginMatchKind::Exact,
                ..
            })
        ));
        assert!(matches!(
            test_mode.match_credential_uri("http://localhost:8080", "http://localhost:8081"),
            Err(MatchError::OriginMismatch { .. })
        ));

        // verify_blind_fill_origins allows PSL for credential->page while keeping frame & form_action STRICT exact
        assert!(matches!(
            strict.verify_blind_fill_origins(
                "https://samsonite.com",
                "https://my.samsonite.com",
                "https://my.samsonite.com",
                "https://my.samsonite.com",
            ),
            Ok(OriginMatch {
                match_kind: OriginMatchKind::BaseDomain { .. },
                ..
            })
        ));
        assert!(matches!(
            strict.verify_blind_fill_origins(
                "https://samsonite.com",
                "https://my.samsonite.com",
                "https://samsonite.com",
                "https://my.samsonite.com",
            ),
            Err(MatchError::OriginMismatch { .. })
        ));
        assert!(matches!(
            strict.verify_blind_fill_origins(
                "https://samsonite.com",
                "https://my.samsonite.com",
                "https://my.samsonite.com",
                "https://evil.samsonite.com",
            ),
            Err(MatchError::OriginMismatch { .. })
        ));
    }

    #[test]
    fn origin_match_classifies_exact_parent_and_sibling_hosts() -> Result<(), MatchError> {
        let strict = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: false,
        });

        // Exact match (canonical lowercased host, stripping path/query)
        let exact = strict.match_credential_uri(
            "https://Dash.Cloudflare.COM/login?next=/zones",
            "https://dash.cloudflare.com",
        )?;
        assert_eq!(exact.saved_host, "dash.cloudflare.com");
        assert_eq!(exact.match_kind, OriginMatchKind::Exact);
        assert_eq!(exact.rank(), 0);
        assert_eq!(exact.wire_label(), "exact");
        assert_eq!(exact.match_kind.rank(), 0);
        assert_eq!(exact.match_kind.wire_label(), "exact");

        // Apex parent -> subdomain
        let apex_parent =
            strict.match_credential_uri("https://cloudflare.com", "https://dash.cloudflare.com")?;
        assert_eq!(apex_parent.saved_host, "cloudflare.com");
        assert_eq!(
            apex_parent.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "cloudflare.com".to_owned(),
                is_parent: true,
            }
        );
        assert_eq!(apex_parent.rank(), 1);
        assert_eq!(apex_parent.wire_label(), "parent");

        // www. parent -> subdomain
        let www_sub = strict.match_credential_uri(
            "https://WWW.Cloudflare.com/account",
            "https://dash.cloudflare.com",
        )?;
        assert_eq!(www_sub.saved_host, "www.cloudflare.com");
        assert_eq!(
            www_sub.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "cloudflare.com".to_owned(),
                is_parent: true,
            }
        );
        assert_eq!(www_sub.rank(), 1);
        assert_eq!(www_sub.wire_label(), "parent");

        // www. parent -> apex
        let www_apex =
            strict.match_credential_uri("https://www.cloudflare.com", "https://cloudflare.com")?;
        assert_eq!(www_apex.saved_host, "www.cloudflare.com");
        assert_eq!(
            www_apex.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "cloudflare.com".to_owned(),
                is_parent: true,
            }
        );
        assert_eq!(www_apex.rank(), 1);
        assert_eq!(www_apex.wire_label(), "parent");

        // Nested subdomain parent
        let nested_parent =
            strict.match_credential_uri("https://sub.example.com", "https://a.sub.example.com")?;
        assert_eq!(nested_parent.saved_host, "sub.example.com");
        assert_eq!(
            nested_parent.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "example.com".to_owned(),
                is_parent: true,
            }
        );
        assert_eq!(nested_parent.rank(), 1);
        assert_eq!(nested_parent.wire_label(), "parent");

        // Nested www. subdomain strips at most one leading "www."
        let nested_www_parent = strict
            .match_credential_uri("https://www.sub.example.com", "https://a.sub.example.com")?;
        assert_eq!(
            nested_www_parent.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "example.com".to_owned(),
                is_parent: true,
            }
        );
        let double_www_sibling = strict.match_credential_uri(
            "https://www.www.cloudflare.com",
            "https://dash.cloudflare.com",
        )?;
        assert_eq!(
            double_www_sibling.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "cloudflare.com".to_owned(),
                is_parent: false,
            }
        );

        // Sibling subdomains
        let sibling = strict.match_credential_uri(
            "https://community.cloudflare.com",
            "https://dash.cloudflare.com",
        )?;
        assert_eq!(sibling.saved_host, "community.cloudflare.com");
        assert_eq!(
            sibling.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "cloudflare.com".to_owned(),
                is_parent: false,
            }
        );
        assert_eq!(sibling.rank(), 2);
        assert_eq!(sibling.wire_label(), "sibling");

        // Saved subdomain on apex page is NOT a parent match (it is a sibling/non-parent)
        let sub_to_apex =
            strict.match_credential_uri("https://dash.cloudflare.com", "https://cloudflare.com")?;
        assert_eq!(
            sub_to_apex.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "cloudflare.com".to_owned(),
                is_parent: false,
            }
        );
        assert_eq!(sub_to_apex.rank(), 2);
        assert_eq!(sub_to_apex.wire_label(), "sibling");

        // Label boundary check: `mysub.example.com` is NOT a child of `sub.example.com`
        let label_boundary =
            strict.match_credential_uri("https://sub.example.com", "https://mysub.example.com")?;
        assert_eq!(
            label_boundary.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "example.com".to_owned(),
                is_parent: false,
            }
        );

        // Multi-label PSL: example.co.uk -> dash.example.co.uk vs other.co.uk
        let uk_parent =
            strict.match_credential_uri("https://example.co.uk", "https://dash.example.co.uk")?;
        assert_eq!(uk_parent.saved_host, "example.co.uk");
        assert_eq!(
            uk_parent.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "example.co.uk".to_owned(),
                is_parent: true,
            }
        );
        assert_eq!(uk_parent.rank(), 1);
        assert_eq!(uk_parent.wire_label(), "parent");

        let uk_www_parent = strict
            .match_credential_uri("https://www.example.co.uk", "https://dash.example.co.uk")?;
        assert_eq!(
            uk_www_parent.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "example.co.uk".to_owned(),
                is_parent: true,
            }
        );

        let uk_sibling = strict
            .match_credential_uri("https://blog.example.co.uk", "https://dash.example.co.uk")?;
        assert_eq!(
            uk_sibling.match_kind,
            OriginMatchKind::BaseDomain {
                registrable_domain: "example.co.uk".to_owned(),
                is_parent: false,
            }
        );

        assert!(matches!(
            strict.match_credential_uri("https://example.co.uk", "https://other.co.uk"),
            Err(MatchError::OriginMismatch { .. })
        ));

        // Helper edge cases: trailing dot normalization and `www.` registrable-domain floor
        assert!(is_parent_base_domain_host(
            "WWW.Cloudflare.COM.",
            "DASH.Cloudflare.COM.",
            "cloudflare.com"
        ));
        assert!(is_parent_base_domain_host(
            "www.com",
            "a.www.com",
            "www.com"
        ));
        assert!(!is_parent_base_domain_host("www.com", "com", "www.com"));
        Ok(())
    }
}
