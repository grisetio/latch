//! Tailscale OAuth `client_credentials` token exchanger with short-lived caching.

use crate::ProxyError;
use chrono::Utc;
use latch_crypto::secret::SecretString;
use serde::Deserialize;
use std::fmt;
use tokio::sync::Mutex;

#[derive(Clone)]
struct CachedToken {
    token: SecretString,
    expires_at_unix: i64,
}

pub struct TailscaleOAuthExchanger {
    client_id: String,
    client_secret: SecretString,
    api_base_url: String,
    http: reqwest::Client,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for TailscaleOAuthExchanger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscaleOAuthExchanger")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

impl TailscaleOAuthExchanger {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: SecretString,
        api_base_url: Option<String>,
        extra_roots_pem: &[Vec<u8>],
    ) -> Result<Self, ProxyError> {
        let mut builder = reqwest::Client::builder().use_rustls_tls();
        for pem in extra_roots_pem {
            if let Ok(cert) = reqwest::Certificate::from_pem(pem) {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder
            .build()
            .map_err(|e| ProxyError::TokenExchange(format!("http client build failed: {e}")))?;

        Ok(Self {
            client_id: client_id.into(),
            client_secret,
            api_base_url: api_base_url
                .unwrap_or_else(|| "https://api.tailscale.com".to_owned())
                .trim_end_matches('/')
                .to_owned(),
            http,
            cache: Mutex::new(None),
        })
    }

    pub async fn get_access_token(&self) -> Result<SecretString, ProxyError> {
        let mut guard = self.cache.lock().await;
        let now = Utc::now().timestamp();
        if let Some(cached) = guard.as_ref()
            && now + 30 < cached.expires_at_unix
        {
            return Ok(cached.token.clone());
        }

        let url = format!("{}/api/v2/oauth/token", self.api_base_url);
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
        ];
        let resp = self.http.post(&url).form(&form).send().await.map_err(|e| {
            ProxyError::TokenExchange(format!("Tailscale OAuth exchange failed: {e}"))
        })?;

        if !resp.status().is_success() {
            return Err(ProxyError::TokenExchange(format!(
                "Tailscale OAuth returned HTTP {}",
                resp.status()
            )));
        }

        let parsed: OAuthTokenResponse = resp.json().await.map_err(|e| {
            ProxyError::TokenExchange(format!("Tailscale OAuth response parse failed: {e}"))
        })?;
        let ttl = parsed.expires_in.unwrap_or(3600).max(60);
        let token = SecretString::from(parsed.access_token);
        *guard = Some(CachedToken {
            token: token.clone(),
            expires_at_unix: now.saturating_add(ttl),
        });
        Ok(token)
    }
}
