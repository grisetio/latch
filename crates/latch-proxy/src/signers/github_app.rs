//! GitHub App RS256 JWT signer and 1-hour installation access token minter with caching.

use crate::ProxyError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use latch_crypto::secret::SecretString;
use rsa::RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey as _;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use serde::Deserialize;
use sha2::Sha256;
use std::fmt;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
struct CachedToken {
    token: SecretString,
    expires_at_unix: i64,
}

pub struct GitHubAppMinter {
    app_id: String,
    installation_id: String,
    api_base_url: String,
    private_key: Arc<RsaPrivateKey>,
    http: reqwest::Client,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for GitHubAppMinter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppMinter")
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .field("api_base_url", &self.api_base_url)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
struct InstallationTokenResponse {
    token: String,
    #[serde(default)]
    expires_at: Option<String>,
}

impl GitHubAppMinter {
    pub fn new(
        app_id: impl Into<String>,
        installation_id: impl Into<String>,
        private_key_pem: &str,
        api_base_url: Option<String>,
        extra_roots_pem: &[Vec<u8>],
    ) -> Result<Self, ProxyError> {
        let key = RsaPrivateKey::from_pkcs8_pem(private_key_pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(private_key_pem))
            .map_err(|e| {
                ProxyError::Signer(format!("failed to parse GitHub App RSA private key: {e}"))
            })?;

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
            app_id: app_id.into(),
            installation_id: installation_id.into(),
            api_base_url: api_base_url
                .unwrap_or_else(|| "https://api.github.com".to_owned())
                .trim_end_matches('/')
                .to_owned(),
            private_key: Arc::new(key),
            http,
            cache: Mutex::new(None),
        })
    }

    /// Signs a short-lived RS256 GitHub App JWT (`iat = now - 60`, `exp = now + 600`, `iss = app_id`).
    pub fn sign_app_jwt(&self, now_unix: i64) -> Result<String, ProxyError> {
        let header = serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iat": now_unix.saturating_sub(60),
            "exp": now_unix.saturating_add(600),
            "iss": self.app_id,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&header)
                .map_err(|e| ProxyError::Signer(format!("JWT header encode failed: {e}")))?,
        );
        let claims_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&claims)
                .map_err(|e| ProxyError::Signer(format!("JWT claims encode failed: {e}")))?,
        );
        let signing_input = format!("{header_b64}.{claims_b64}");
        let signing_key = SigningKey::<Sha256>::new(self.private_key.as_ref().clone());
        let sig = signing_key.sign(signing_input.as_bytes()).to_bytes();
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Returns a cached installation access token or mints a fresh 1-hour token from GitHub.
    pub async fn get_installation_token(&self) -> Result<SecretString, ProxyError> {
        let mut guard = self.cache.lock().await;
        let now = Utc::now().timestamp();
        if let Some(cached) = guard.as_ref()
            && now + 60 < cached.expires_at_unix
        {
            return Ok(cached.token.clone());
        }

        let jwt = self.sign_app_jwt(now)?;
        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.api_base_url, self.installation_id
        );
        let resp = self
            .http
            .post(&url)
            .header("Authorization", format!("Bearer {jwt}"))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "latch")
            .send()
            .await
            .map_err(|e| ProxyError::TokenExchange(format!("GitHub token mint failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(ProxyError::TokenExchange(format!(
                "GitHub token mint returned HTTP {}",
                resp.status()
            )));
        }

        let parsed: InstallationTokenResponse = resp.json().await.map_err(|e| {
            ProxyError::TokenExchange(format!("GitHub token response parse failed: {e}"))
        })?;

        let expires_at_unix = parsed
            .expires_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map_or_else(|| now.saturating_add(3600), |dt| dt.timestamp());

        let token = SecretString::from(parsed.token);
        *guard = Some(CachedToken {
            token: token.clone(),
            expires_at_unix,
        });
        Ok(token)
    }
}
