//! RFC 6749 client credentials and refresh of an existing authorization-code grant.

use crate::ProxyError;
use chrono::Utc;
use latch_crypto::secret::SecretString;
use serde::Deserialize;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const REFRESH_SKEW_SECS: i64 = 30;

struct CachedToken {
    token: SecretString,
    expires_at_unix: Option<i64>,
}

impl CachedToken {
    fn fresh(&self) -> bool {
        self.expires_at_unix
            .is_none_or(|expires| Utc::now().timestamp() + REFRESH_SKEW_SECS < expires)
    }
}

fn token_client(extra_roots_pem: &[Vec<u8>]) -> Result<reqwest::Client, ProxyError> {
    // Never replay the credential form to a redirect target.
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30));
    for pem in extra_roots_pem {
        let certs = reqwest::Certificate::from_pem_bundle(pem)
            .map_err(|_| ProxyError::TokenExchange("invalid token endpoint root PEM".into()))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|_| ProxyError::TokenExchange("could not build token endpoint client".into()))
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<i64>,
    refresh_token: Option<String>,
}

async fn exchange(
    http: &reqwest::Client,
    token_url: &str,
    form: &[(&str, &str)],
    default_ttl: Option<i64>,
) -> Result<(CachedToken, Option<SecretString>), ProxyError> {
    let url = url::Url::parse(token_url)
        .map_err(|_| ProxyError::TokenExchange("invalid token URL".into()))?;
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => false,
    };
    if !(url.scheme() == "https" || (local && url.scheme() == "http")) {
        return Err(ProxyError::TokenExchange("token URL requires HTTPS".into()));
    }
    let now = Utc::now().timestamp();
    let response = http
        .post(url)
        .form(form)
        .send()
        .await
        .map_err(|_| ProxyError::TokenExchange("token endpoint request failed".into()))?;
    if !response.status().is_success() {
        return Err(ProxyError::TokenExchange(format!(
            "token endpoint returned HTTP {}",
            response.status()
        )));
    }
    // Neither response bodies nor URLs belong in errors returned to proxy clients.
    let parsed: TokenResponse = response
        .json()
        .await
        .map_err(|_| ProxyError::TokenExchange("invalid token response".into()))?;
    let token = SecretString::from(parsed.access_token);
    let refresh_token = parsed.refresh_token.map(SecretString::from);
    let expires_at_unix = parsed
        .expires_in
        .or(default_ttl)
        .map(|ttl| now.saturating_add(ttl));
    if token.as_str().trim().is_empty()
        || token.as_str().contains(['\r', '\n'])
        || expires_at_unix.is_some_and(|t| t <= Utc::now().timestamp())
        || refresh_token.as_ref().is_some_and(SecretString::is_empty)
    {
        return Err(ProxyError::TokenExchange(
            "invalid or expired token response".into(),
        ));
    }
    Ok((
        CachedToken {
            token,
            expires_at_unix,
        },
        refresh_token,
    ))
}

pub struct OAuth2ClientCredentialsExchanger {
    token_url: String,
    client_id: String,
    client_secret: SecretString,
    scope: Option<String>,
    audience: Option<String>,
    pub header_name: String,
    pub prefix: String,
    http: reqwest::Client,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for OAuth2ClientCredentialsExchanger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuth2ClientCredentialsExchanger([REDACTED])")
    }
}

impl OAuth2ClientCredentialsExchanger {
    pub fn new(
        token_url: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretString,
        scope: Option<String>,
        audience: Option<String>,
        extra_roots_pem: &[Vec<u8>],
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            token_url: token_url.into(),
            client_id: client_id.into(),
            client_secret,
            scope,
            audience,
            header_name: "authorization".into(),
            prefix: "Bearer ".into(),
            http: token_client(extra_roots_pem)?,
            cache: Mutex::new(None),
        })
    }

    pub async fn get_access_token(&self) -> Result<SecretString, ProxyError> {
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref().filter(|t| t.fresh()) {
            return Ok(cached.token.clone());
        }
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
        ];
        if let Some(scope) = &self.scope {
            form.push(("scope", scope));
        }
        if let Some(audience) = &self.audience {
            form.push(("audience", audience));
        }
        let (issued, _) = exchange(&self.http, &self.token_url, &form, Some(3600)).await?;
        Ok(cache.insert(issued).token.clone())
    }
}

/// Credentials issued together by an authorization-code refresh.
/// Both secrets are zeroized on drop by `SecretString`.
pub struct OAuth2TokenUpdate {
    pub access_token: SecretString,
    /// Unix seconds, or `i64::MAX` when the issuer omitted `expires_in`.
    pub expires_at_unix: i64,
    pub refresh_token: Option<SecretString>,
}

impl fmt::Debug for OAuth2TokenUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2TokenUpdate")
            .field("access_token", &"[REDACTED]")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("refresh_token", &"[REDACTED]")
            .finish()
    }
}

pub type OAuth2RotationCallback =
    Arc<dyn Fn(OAuth2TokenUpdate) -> Result<(), String> + Send + Sync>;

struct TokenSet {
    access_token: Option<CachedToken>,
    refresh_token: Option<SecretString>,
    rotation_pending: bool,
}

pub struct OAuth2AuthorizationCodeExchanger {
    token_url: Option<String>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
    pub header_name: String,
    pub prefix: String,
    http: reqwest::Client,
    tokens: Arc<Mutex<TokenSet>>,
    on_rotation: Option<OAuth2RotationCallback>,
}

impl fmt::Debug for OAuth2AuthorizationCodeExchanger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuth2AuthorizationCodeExchanger([REDACTED])")
    }
}

impl OAuth2AuthorizationCodeExchanger {
    pub fn new(
        access_token: Option<SecretString>,
        expires_at_unix: Option<i64>,
        refresh_token: Option<SecretString>,
        token_url: Option<String>,
        client_id: Option<String>,
        client_secret: Option<SecretString>,
        extra_roots_pem: &[Vec<u8>],
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            token_url,
            client_id,
            client_secret,
            header_name: "authorization".into(),
            prefix: "Bearer ".into(),
            http: token_client(extra_roots_pem)?,
            tokens: Arc::new(Mutex::new(TokenSet {
                access_token: access_token
                    .filter(|t| !t.as_str().trim().is_empty())
                    .map(|token| CachedToken {
                        token,
                        expires_at_unix,
                    }),
                refresh_token: refresh_token.filter(|t| !t.is_empty()),
                rotation_pending: false,
            })),
            on_rotation: None,
        })
    }

    /// Returns a view over the same shared token set and refresh lock with a distinct
    /// outbound header slot and prefix.
    pub fn with_header_slot(
        &self,
        header_name: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        Self {
            token_url: self.token_url.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            header_name: header_name.into(),
            prefix: prefix.into(),
            http: self.http.clone(),
            tokens: Arc::clone(&self.tokens),
            on_rotation: self.on_rotation.clone(),
        }
    }

    /// Persist a replacement refresh token and its access token before use.
    /// Runs synchronously under the refresh lock. Failed writes are retried on
    /// the next request, so the callback must be idempotent.
    pub fn with_rotation_callback(mut self, callback: OAuth2RotationCallback) -> Self {
        self.on_rotation = Some(callback);
        self
    }

    fn persist_rotation(&self, tokens: &mut TokenSet) -> Result<(), ProxyError> {
        if tokens.rotation_pending
            && let (Some(callback), Some(access)) = (&self.on_rotation, &tokens.access_token)
        {
            callback(OAuth2TokenUpdate {
                access_token: access.token.clone(),
                expires_at_unix: access.expires_at_unix.unwrap_or(i64::MAX),
                refresh_token: tokens.refresh_token.clone(),
            })
            // Proxy clients see exchange errors, so keep vault diagnostics private.
            .map_err(|_| {
                ProxyError::TokenExchange("failed to persist rotated oauth2 token".into())
            })?;
            tokens.rotation_pending = false;
        }
        Ok(())
    }

    pub async fn get_access_token(&self) -> Result<SecretString, ProxyError> {
        // Serialize refreshes so a rotated, single-use token cannot be spent twice.
        let mut tokens = self.tokens.lock().await;
        self.persist_rotation(&mut tokens)?;
        if let Some(cached) = tokens.access_token.as_ref().filter(|t| t.fresh()) {
            return Ok(cached.token.clone());
        }
        let (Some(url), Some(refresh)) = (&self.token_url, &tokens.refresh_token) else {
            return Err(ProxyError::TokenExchange(
                "no usable access token or refresh credentials".into(),
            ));
        };
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ];
        if let Some(id) = &self.client_id {
            form.push(("client_id", id));
        }
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.as_str()));
        }
        let (issued, rotated) = exchange(&self.http, url, &form, None).await?;
        let access = tokens.access_token.insert(issued).token.clone();
        if let Some(next_refresh) = rotated {
            tokens.refresh_token = Some(next_refresh);
        }
        if self.on_rotation.is_some() {
            tokens.rotation_pending = true;
            self.persist_rotation(&mut tokens)?;
        }
        Ok(access)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stored_access_tokens_require_no_exchange_when_fresh_or_without_expiry()
    -> Result<(), ProxyError> {
        for expiry in [None, Some(Utc::now().timestamp() + 3600)] {
            let exchanger = OAuth2AuthorizationCodeExchanger::new(
                Some("stored-access".into()),
                expiry,
                None,
                None,
                None,
                None,
                &[],
            )?;
            assert_eq!(
                exchanger.get_access_token().await?.as_str(),
                "stored-access"
            );
            assert!(!format!("{exchanger:?}").contains("stored-access"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn missing_or_expiring_access_without_refresh_fails_closed() -> Result<(), ProxyError> {
        for (token, expiry) in [
            (None, None),
            (Some("expired".into()), Some(1)),
            (Some("expiring".into()), Some(Utc::now().timestamp() + 30)),
        ] {
            let exchanger =
                OAuth2AuthorizationCodeExchanger::new(token, expiry, None, None, None, None, &[])?;
            assert!(matches!(
                exchanger.get_access_token().await,
                Err(ProxyError::TokenExchange(_))
            ));
        }
        Ok(())
    }
}
