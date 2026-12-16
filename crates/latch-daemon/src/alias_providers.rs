//! One validated transport for preset and declarative forwarding services.

use crate::config::{AliasProviderConfig, AliasProviderKind as Kind};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, header};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use latch_crypto::generate::{
    generate_catchall_address, generate_plus_address, validate_ascii_email,
};
use latch_proxy::ssrf::{SsrfPolicy, resolve_and_connect};
use rustls_pki_types::ServerName;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use url::{Host, Position, Url};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Provider {
    pub domains: Vec<String>,
    service: Service,
}

enum Service {
    Plus(String, bool),
    Catchall(String, bool),
    External(Box<HttpSpec>),
}

pub(crate) const DDG_BASE: &str = "https://quack.duckduckgo.com";

const DDG_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0";

fn ddg_headers() -> HeaderMap {
    HeaderMap::from_iter([(header::USER_AGENT, HeaderValue::from_static(DDG_USER_AGENT))])
}

struct Endpoint {
    url: Url,
    policy: SsrfPolicy,
}

struct HttpSpec {
    endpoint: Endpoint,
    method: Method,
    auth: HeaderName,
    prefix: String,
    headers: HeaderMap,
    body: Option<Value>,
    statuses: Vec<u16>,
    pointer: String,
    suffix: Option<String>,
}

impl Kind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Duckduckgo => "duckduckgo",
            Self::Simplelogin => "simplelogin",
            Self::Addy => "addy",
            Self::FirefoxRelay => "firefox_relay",
            Self::Fastmail => "fastmail",
            Self::PlusAddress => "plus_address",
            Self::Catchall => "catchall",
            Self::Http => "http",
        }
    }

    pub(crate) fn external(self) -> bool {
        !matches!(self, Self::PlusAddress | Self::Catchall)
    }
}

fn required(field: &Option<String>) -> Result<&str> {
    field
        .as_deref()
        .filter(|s| !s.trim().is_empty() && !s.chars().any(char::is_control))
        .ok_or("missing or invalid required field")
}

fn valid_domain(domain: &str) -> bool {
    validate_ascii_email(&format!("x@{domain}"), None).is_ok()
        && matches!(Host::parse(domain), Ok(Host::Domain(_)))
}

fn endpoint(raw: &str, test_loopback: bool) -> Result<(Url, bool)> {
    let bad = "expected HTTPS URL with a DNS hostname";
    let url = Url::parse(raw).map_err(|_| bad)?;
    let authority = raw
        .split_once("://")
        .and_then(|(_, s)| s.split(['/', '?', '#']).next())
        .ok_or(bad)?;
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port_or_known_default().is_none_or(|p| p == 0)
    {
        return Err(bad);
    }
    let loopback = match url.host().ok_or(bad)? {
        Host::Domain(host) => {
            if host.split('.').any(|l| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }) || host.len() > 253
            {
                return Err(bad);
            }
            host == "localhost"
        }
        Host::Ipv4(ip) if test_loopback && ip.is_loopback() => true,
        Host::Ipv6(ip) if test_loopback && ip.is_loopback() => true,
        Host::Ipv4(_) | Host::Ipv6(_) => return Err(bad),
    };
    if url.scheme() != "https" && !(test_loopback && loopback && url.scheme() == "http") {
        return Err(bad);
    }
    Ok((url, test_loopback && loopback))
}

fn header_name(raw: &str) -> Result<HeaderName> {
    let name = HeaderName::from_bytes(raw.as_bytes()).map_err(|_| "invalid header name")?;
    if matches!(
        name.as_str(),
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "upgrade"
            | "trailer"
            | "te"
            | "expect"
            | "proxy-authorization"
    ) {
        return Err("reserved HTTP header");
    }
    Ok(name)
}

// Parse JSON first, substitute only inside string values in one pass, and
// serialize again. A supplied name can neither change JSON structure nor
// introduce another placeholder.
fn render(value: &mut Value, origin: &str, host: &str, name: &str) -> Result<()> {
    let invalid = "invalid JSON template placeholder";
    match value {
        Value::String(s) => {
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some((before, after)) = rest.split_once("{{") {
                if before.contains("}}") {
                    return Err(invalid);
                }
                out.push_str(before);
                let (key, tail) = after.split_once("}}").ok_or(invalid)?;
                out.push_str(match key {
                    "origin" => origin,
                    "host" => host,
                    "name" => name,
                    _ => return Err(invalid),
                });
                rest = tail;
            }
            if rest.contains("}}") {
                return Err(invalid);
            }
            out.push_str(rest);
            *s = out;
        }
        Value::Array(values) => {
            for v in values {
                render(v, origin, host, name)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.contains("{{") || k.contains("}}") {
                    return Err(invalid);
                }
                render(v, origin, host, name)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

impl AliasProviderConfig {
    pub(crate) fn resolve(&self, test_loopback: bool) -> Result<Provider> {
        let local = !self.kind.external();
        let http = self.kind == Kind::Http;
        let custom = self.url.is_some()
            || self.method.is_some()
            || self.auth_header.is_some()
            || self.auth_prefix.is_some()
            || !self.extra_headers.is_empty()
            || self.body_template.is_some()
            || self.expected_status.is_some()
            || self.response_json_pointer.is_some()
            || self.address_suffix.is_some();
        if (!http && custom)
            || (http && self.base_url.is_some())
            || (local
                && (self.vault_id.is_some()
                    || self.vault_item_id.is_some()
                    || self.vault_field.is_some()
                    || self.base_url.is_some()
                    || self.allow_private_ip
                    || !self.allowed_domains.is_empty()))
            || (!local && self.include_site_hint)
            || (self.kind != Kind::PlusAddress && self.base_email.is_some())
            || (self.kind != Kind::Fastmail && self.account_id.is_some())
            || (!matches!(self.kind, Kind::Catchall | Kind::Addy) && self.domain.is_some())
            || self.domain.as_ref().is_some_and(|s| !valid_domain(s))
            || self.allowed_domains.iter().any(|s| !valid_domain(s))
        {
            return Err("incompatible provider fields or invalid domain");
        }
        if self.kind == Kind::PlusAddress {
            let base = required(&self.base_email)?;
            validate_ascii_email(base, None).map_err(|_| "invalid base_email")?;
            let (_, domain) = base.split_once('@').ok_or("invalid base_email")?;
            return Ok(Provider {
                domains: vec![domain.to_owned()],
                service: Service::Plus(base.to_owned(), self.include_site_hint),
            });
        }
        if self.kind == Kind::Catchall {
            let domain = required(&self.domain)?.to_owned();
            return Ok(Provider {
                domains: vec![domain.clone()],
                service: Service::Catchall(domain, self.include_site_hint),
            });
        }
        required(&self.vault_item_id).map_err(|_| "vault_item_id is required")?;
        if self.vault_field.is_some() {
            required(&self.vault_field)?;
        }
        let mut headers = HeaderMap::new();
        let mut auth = header::AUTHORIZATION;
        let mut prefix = "Bearer ".to_owned();
        let mut statuses = vec![200, 201];
        let mut method = Method::POST;
        let mut suffix = None;
        let mut domains = self.allowed_domains.clone();
        let (base, path, body, pointer, domain) = match self.kind {
            Kind::Duckduckgo => {
                headers = ddg_headers();
                suffix = Some("@duck.com".to_owned());
                (
                    DDG_BASE,
                    "/api/email/addresses",
                    None,
                    "/address",
                    "duck.com",
                )
            }
            Kind::Simplelogin => {
                auth = HeaderName::from_static("authentication");
                prefix.clear();
                (
                    "https://app.simplelogin.io",
                    "/api/alias/random/new",
                    Some(json!({"note":""})),
                    "/alias",
                    "simplelogin.com",
                )
            }
            Kind::Addy => {
                let domain = required(&self.domain)?;
                headers.insert(
                    "x-requested-with",
                    HeaderValue::from_static("XMLHttpRequest"),
                );
                (
                    "https://app.addy.io",
                    "/api/v1/aliases",
                    Some(json!({"domain":domain,"format":"random_characters"})),
                    "/data/email",
                    domain,
                )
            }
            Kind::FirefoxRelay => {
                prefix = "Token ".to_owned();
                (
                    "https://relay.firefox.com",
                    "/api/v1/relayaddresses/",
                    Some(json!({"enabled":true})),
                    "/full_address",
                    "mozmail.com",
                )
            }
            Kind::Fastmail => {
                statuses = vec![200];
                let account = required(&self.account_id)?;
                let body = json!({
                    "using": ["urn:ietf:params:jmap:core","https://www.fastmail.com/dev/maskedemail"],
                    "methodCalls": [["MaskedEmail/set", {
                        "accountId":account,"create":{"latch0":{"state":"enabled"}}
                    }, "latch0"]]
                });
                (
                    "https://api.fastmail.com/jmap/api/",
                    "",
                    Some(body),
                    "/methodResponses/0/1/created/latch0/email",
                    "fastmail.com",
                )
            }
            Kind::Http => {
                if domains.is_empty() {
                    return Err("http requires allowed_domains");
                }
                method = match self.method.as_deref().unwrap_or("POST") {
                    "POST" => Method::POST,
                    "PUT" => Method::PUT,
                    _ => return Err("method must be POST or PUT"),
                };
                if let Some(name) = &self.auth_header {
                    auth = header_name(name)?;
                }
                if let Some(p) = &self.auth_prefix {
                    if p.chars().any(char::is_control) || HeaderValue::from_str(p).is_err() {
                        return Err("invalid auth_prefix");
                    }
                    prefix.clone_from(p);
                }
                for (key, value) in &self.extra_headers {
                    let key = header_name(key)?;
                    if key == auth
                        || key == header::AUTHORIZATION
                        || headers.contains_key(&key)
                        || value.chars().any(char::is_control)
                    {
                        return Err("invalid or duplicate extra header");
                    }
                    headers.insert(
                        key,
                        HeaderValue::from_str(value).map_err(|_| "invalid extra header")?,
                    );
                }
                if let Some(codes) = &self.expected_status {
                    if codes.is_empty() || codes.iter().any(|n| !(200..300).contains(n)) {
                        return Err("expected_status requires 2xx codes");
                    }
                    statuses.clone_from(codes);
                }
                let pointer = required(&self.response_json_pointer)?;
                if !pointer.starts_with('/')
                    || pointer
                        .split('~')
                        .skip(1)
                        .any(|s| !s.starts_with(['0', '1']))
                {
                    return Err("invalid response_json_pointer");
                }
                if let Some(s) = &self.address_suffix {
                    validate_ascii_email(&format!("x{s}"), Some(&domains))
                        .map_err(|_| "invalid address_suffix")?;
                    suffix = Some(s.clone());
                }
                let body: Option<Value> = self
                    .body_template
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|_| "invalid JSON body_template")?;
                if let Some(template) = &body {
                    render(&mut template.clone(), "", "", "")?;
                }
                (required(&self.url)?, "", body, pointer, "")
            }
            Kind::PlusAddress | Kind::Catchall => return Err("expected external provider"),
        };
        if domains.is_empty() {
            domains.push(domain.to_owned());
        }
        let base = self.base_url.as_deref().unwrap_or(base);
        let (mut url, allow_loopback) = endpoint(base, test_loopback)?;
        if self.base_url.is_some()
            && !matches!(self.kind, Kind::Simplelogin | Kind::Addy)
            && !allow_loopback
        {
            return Err("base_url override requires a loopback test server");
        }
        if !path.is_empty() {
            if url.query().is_some() {
                return Err("base_url must not have a query");
            }
            url.set_path(&format!("{}{path}", url.path().trim_end_matches('/')));
        }
        let policy = SsrfPolicy {
            allow_loopback,
            allow_private_ips: self.allow_private_ip,
            allowed_ips: vec![],
        };
        Ok(Provider {
            domains,
            service: Service::External(Box::new(HttpSpec {
                endpoint: Endpoint { url, policy },
                method,
                auth,
                prefix,
                headers,
                body,
                statuses,
                pointer: pointer.to_owned(),
                suffix,
            })),
        })
    }
}

impl Provider {
    pub(crate) async fn mint(
        self,
        origin: &str,
        name: &str,
        token: Option<&str>,
    ) -> Result<String> {
        let parsed = Url::parse(origin).ok();
        let host = parsed.as_ref().and_then(Url::host_str);
        match self.service {
            Service::Plus(base, hint) => {
                generate_plus_address(&base, host, hint).map_err(|_| "invalid plus address")
            }
            Service::Catchall(domain, hint) => generate_catchall_address(&domain, host, hint)
                .map_err(|_| "invalid catchall address"),
            Service::External(spec) => {
                let token = token
                    .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                    .ok_or("missing or invalid vault secret")?;
                let address = spec
                    .send(origin, host.unwrap_or_default(), name, token)
                    .await?;
                let address = validate_ascii_email(&address, Some(&self.domains))
                    .map_err(|_| "invalid address")?;
                if address.contains(token)
                    || address.as_bytes().windows(8).any(|part| {
                        token
                            .as_bytes()
                            .windows(8)
                            .any(|s| s.eq_ignore_ascii_case(part))
                    })
                {
                    return Err("invalid address");
                }
                Ok(address)
            }
        }
    }
}

impl HttpSpec {
    async fn send(mut self, origin: &str, host: &str, name: &str, token: &str) -> Result<String> {
        self.headers
            .insert(self.auth, auth_value(&self.prefix, token)?);
        let body = if let Some(body) = &mut self.body {
            render(body, origin, host, name)?;
            self.headers
                .entry(header::CONTENT_TYPE)
                .or_insert(HeaderValue::from_static("application/json"));
            serde_json::to_vec(body).map_err(|_| "invalid request body")?
        } else {
            Vec::new()
        };
        let buf = self
            .endpoint
            .send(self.method, self.headers, body, &self.statuses)
            .await?;
        let json: Value = serde_json::from_slice(&buf).map_err(|_| "invalid JSON response")?;
        let mut address = json
            .pointer(&self.pointer)
            .and_then(Value::as_str)
            .ok_or("missing address")?
            .to_owned();
        if let Some(suffix) = &self.suffix {
            if address.contains('@') {
                return Err("invalid local part");
            }
            address.push_str(suffix);
        }
        Ok(address)
    }
}

fn auth_value(prefix: &str, token: &str) -> Result<HeaderValue> {
    let bytes = Zeroizing::new(format!("{prefix}{token}").into_bytes());
    let mut auth = HeaderValue::from_maybe_shared(Bytes::from_owner(bytes))
        .map_err(|_| "invalid credentials")?;
    auth.set_sensitive(true);
    Ok(auth)
}

impl Endpoint {
    async fn send(
        &self,
        method: Method,
        headers: HeaderMap,
        body: Vec<u8>,
        statuses: &[u16],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let uri: http::Uri = self.url[Position::BeforePath..]
            .parse()
            .map_err(|_| "invalid request")?;
        self.send_uri(method, uri, headers, body, statuses).await
    }

    async fn send_uri(
        &self,
        method: Method,
        uri: http::Uri,
        mut headers: HeaderMap,
        body: Vec<u8>,
        statuses: &[u16],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| "invalid request")?;
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&self.url[Position::BeforeHost..Position::AfterPort])
                .map_err(|_| "invalid host")?,
        );
        *req.headers_mut() = headers;
        timeout(Duration::from_secs(10), self.connect(req, statuses))
            .await
            .map_err(|_| "request timeout")?
    }

    async fn connect(
        &self,
        req: Request<Full<Bytes>>,
        statuses: &[u16],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let host = self.url.host_str().ok_or("missing host")?;
        let port = self.url.port_or_known_default().ok_or("missing port")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let socket = timeout_at(deadline, resolve_and_connect(host, port, &self.policy))
            .await
            .map_err(|_| "connection timeout")?
            .map_err(|_| "connection blocked or failed")?;
        if self.policy.allow_loopback && !socket.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
            return Err("expected loopback endpoint");
        }
        if self.url.scheme() == "http" {
            if !self.policy.allow_loopback {
                return Err("insecure endpoint");
            }
            return Self::exchange(socket, req, statuses).await;
        }
        static UPSTREAM_TLS: LazyLock<std::result::Result<Arc<rustls::ClientConfig>, ()>> =
            LazyLock::new(|| latch_proxy::build_upstream_tls_config(&[]).map_err(|_| ()));
        let tls = UPSTREAM_TLS
            .as_ref()
            .map(Arc::clone)
            .map_err(|()| "TLS failed")?;
        let server = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
            .map_err(|_| "invalid TLS hostname")?;
        let connector = TlsConnector::from(tls);
        let stream = timeout_at(deadline, connector.connect(server, socket))
            .await
            .map_err(|_| "connection timeout")?
            .map_err(|_| "TLS failed")?;
        Self::exchange(stream, req, statuses).await
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        req: Request<Full<Bytes>>,
        statuses: &[u16],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| "HTTP handshake failed")?;
        // Poll the driver in the request task so a timeout drops the socket too.
        let response = async {
            let response = sender
                .send_request(req)
                .await
                .map_err(|_| "HTTP request failed")?;
            if !statuses.contains(&response.status().as_u16()) {
                return Err("unexpected HTTP status");
            }
            let mut body = response.into_body();
            let mut buf = Zeroizing::new(Vec::with_capacity(65536));
            while let Some(frame) = body.frame().await {
                if let Ok(bytes) = frame.map_err(|_| "response read failed")?.into_data() {
                    if bytes.len() > 65536 - buf.len() {
                        return Err("response too large");
                    }
                    buf.extend_from_slice(&bytes);
                }
            }
            Ok(buf)
        };
        tokio::pin!(response);
        tokio::select! {
            result = &mut response => result,
            _ = connection => response.await,
        }
    }
}

pub(crate) fn validate_ddg_username(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let user = lower.strip_suffix("@duck.com").unwrap_or(&lower);
    if !(1..=64).contains(&user.len())
        || !user.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid DuckDuckGo username");
    }
    Ok(user.to_owned())
}

fn ddg_endpoint(base_url: &str, path: &str, allow_loopback: bool) -> Result<Endpoint> {
    let (mut url, loopback) = endpoint(base_url, allow_loopback)?;
    if (!loopback && url.origin().ascii_serialization() != DDG_BASE)
        || url.path() != "/"
        || url.query().is_some()
    {
        return Err("invalid DuckDuckGo endpoint");
    }
    url.set_path(path);
    Ok(Endpoint {
        url,
        policy: SsrfPolicy {
            allow_loopback: loopback,
            ..Default::default()
        },
    })
}

pub(crate) async fn duckduckgo_request_otp(
    base_url: &str,
    username: &str,
    allow_loopback: bool,
) -> Result<()> {
    let mut login = ddg_endpoint(base_url, "/api/auth/loginlink", allow_loopback)?;
    login.url.query_pairs_mut().append_pair("user", username);
    login
        .send(Method::GET, ddg_headers(), Vec::new(), &[200])
        .await?;
    Ok(())
}

// Deserialize only the credential we need. Never propagate JSON diagnostics,
// which can include data from the response.
fn ddg_token<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    let token = Zeroizing::new(String::deserialize(deserializer)?);
    if !(8..=4096).contains(&token.len())
        || token.trim().is_empty()
        || token.chars().any(char::is_control)
    {
        return Err(serde::de::Error::custom("invalid DuckDuckGo token"));
    }
    Ok(token)
}

#[derive(Deserialize)]
struct DdgLogin {
    #[serde(deserialize_with = "ddg_token")]
    token: Zeroizing<String>,
}

#[derive(Deserialize)]
struct DdgDashboard {
    user: DdgUser,
}

#[derive(Deserialize)]
struct DdgUser {
    #[serde(deserialize_with = "ddg_token")]
    access_token: Zeroizing<String>,
}

pub(crate) fn validate_ddg_otp(raw: &str) -> Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    if !(1..=256).contains(&trimmed.len()) || !trimmed.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err("invalid DuckDuckGo passphrase");
    }
    let mut normalized = Zeroizing::new(String::with_capacity(trimmed.len()));
    for (idx, word) in trimmed.split_ascii_whitespace().enumerate() {
        if idx > 0 {
            normalized.push(' ');
        }
        normalized.push_str(word);
    }
    if normalized.is_empty() {
        return Err("invalid DuckDuckGo passphrase");
    }
    Ok(normalized)
}

pub(crate) async fn duckduckgo_exchange_otp(
    base_url: &str,
    username: &str,
    otp: &str,
    allow_loopback: bool,
) -> Result<Zeroizing<String>> {
    let normalized = validate_ddg_otp(otp)?;
    let mut headers = ddg_headers();
    {
        let login = ddg_endpoint(base_url, "/api/auth/login", allow_loopback)?;
        let mut target = Zeroizing::new(format!("{}?user={username}&otp=", login.url.path()));
        for chunk in url::form_urlencoded::byte_serialize(normalized.as_bytes()) {
            target.push_str(chunk);
        }
        let target_bytes = Zeroizing::new(std::mem::take(&mut *target).into_bytes());
        let uri = http::Uri::from_maybe_shared(Bytes::from_owner(target_bytes))
            .map_err(|_| "invalid request")?;
        let body = login
            .send_uri(Method::GET, uri, ddg_headers(), Vec::new(), &[200])
            .await?;
        let login: DdgLogin =
            serde_json::from_slice(&body).map_err(|_| "invalid DuckDuckGo login response")?;
        headers.insert(header::AUTHORIZATION, auth_value("Bearer ", &login.token)?);
    }
    let dashboard = ddg_endpoint(base_url, "/api/email/dashboard", allow_loopback)?;
    let body = dashboard
        .send(Method::GET, headers, Vec::new(), &[200])
        .await?;
    let dashboard: DdgDashboard =
        serde_json::from_slice(&body).map_err(|_| "invalid DuckDuckGo dashboard response")?;
    Ok(dashboard.user.access_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddg_endpoints_are_fixed_except_for_explicit_loopback_tests() {
        let path = "/api/auth/login";
        assert!(ddg_endpoint(DDG_BASE, path, false).is_ok());
        assert!(ddg_endpoint("http://127.0.0.1:8080", path, true).is_ok());
        assert!(ddg_endpoint("http://127.0.0.1:8080", path, false).is_err());
        for url in [
            "http://quack.duckduckgo.com",
            "https://quack.duckduckgo.com:444",
            "https://quack.duckduckgo.com.example",
            "https://quack.duckduckgo.com@localhost",
            "https://quack.duckduckgo.com/foo",
            "https://quack.duckduckgo.com/?extra=1",
            "https://example.com",
            "http://192.168.0.1",
        ] {
            assert!(ddg_endpoint(url, path, true).is_err());
        }
    }

    #[test]
    fn ddg_username_and_token_boundaries() {
        assert_eq!(
            validate_ddg_username(" TeSt_0@DUCK.COM ").as_deref(),
            Ok("test_0")
        );
        assert!(validate_ddg_username(&"a".repeat(64)).is_ok());
        for user in ["", "@duck.com", "u@other.com", "ü", "u.x", &"a".repeat(65)] {
            assert!(validate_ddg_username(user).is_err());
        }
        for (token, valid) in [
            ("x".repeat(7), false),
            ("x".repeat(8), true),
            ("x".repeat(4096), true),
            ("x".repeat(4097), false),
            (" ".repeat(8), false),
            ("synthetic\r\n".to_owned(), false),
        ] {
            let response = json!({"user":{"access_token":token}});
            assert_eq!(
                serde_json::from_value::<DdgDashboard>(response).is_ok(),
                valid
            );
        }
    }
}
