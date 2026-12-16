//! Tailscale OAuth `client_credentials` token exchanger with short-lived caching.

use super::oauth2::OAuth2ClientCredentialsExchanger;
use crate::ProxyError;
use latch_crypto::secret::SecretString;

#[derive(Debug)]
pub struct TailscaleOAuthExchanger(OAuth2ClientCredentialsExchanger);

impl TailscaleOAuthExchanger {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: SecretString,
        api_base_url: Option<String>,
        extra_roots_pem: &[Vec<u8>],
    ) -> Result<Self, ProxyError> {
        let base = api_base_url
            .as_deref()
            .unwrap_or("https://api.tailscale.com");
        OAuth2ClientCredentialsExchanger::new(
            format!("{}/api/v2/oauth/token", base.trim_end_matches('/')),
            client_id,
            client_secret,
            None,
            None,
            extra_roots_pem,
        )
        .map(Self)
    }

    pub async fn get_access_token(&self) -> Result<SecretString, ProxyError> {
        self.0.get_access_token().await
    }
}
