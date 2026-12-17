//! Credentialed Bitwarden writes use the server and user key of the sealed sync session.
use super::*;

pub(super) struct WriteSession {
    pub client: BitwardenClient,
    pub user_key: UserKey,
    pub sync: SyncResponse,
}

impl DaemonState {
    pub(super) fn write_credentials(
        &self,
        bw: &BitwardenConfig,
    ) -> CaptureResult<CachedBitwardenAutoSyncCreds> {
        let cached = self
            .load_cached_auto_sync_creds()
            .map_err(|_| capture_error("cannot load Bitwarden sync credentials"))?
            .ok_or_else(|| {
                capture_denied("missing sealed Bitwarden auto-sync credentials. Run `latch vault sync --api-client-id <id> --prompt` first")
            })?;
        if normalize_bitwarden_base_url(&cached.server_url)
            != normalize_bitwarden_base_url(&bw.base_url)
        {
            return Err(capture_denied(
                "sealed credentials do not match the configured Bitwarden server",
            ));
        }
        Ok(cached)
    }

    pub(super) async fn bitwarden_write_session(
        &self,
        bw: &BitwardenConfig,
    ) -> CaptureResult<WriteSession> {
        let cached = self.write_credentials(bw)?;
        WriteSession::open(bw, &cached).await
    }
}

impl WriteSession {
    pub(super) async fn open(
        bw: &BitwardenConfig,
        cached: &CachedBitwardenAutoSyncCreds,
    ) -> CaptureResult<Self> {
        let raw = Zeroizing::new(
            STANDARD
                .decode(&cached.user_key_b64)
                .map_err(|_| capture_error("invalid sealed key"))?,
        );
        let user_key =
            UserKey::from_bytes(&raw).map_err(|_| capture_error("invalid sealed key"))?;
        let mut client_cfg = ClientConfig::new(&bw.base_url, &bw.device_identifier);
        client_cfg.kdf_policy = bw.kdf_policy();
        let mut client = BitwardenClient::new(client_cfg)
            .map_err(|_| capture_error("invalid Bitwarden server configuration"))?;
        client
            .login_api_key(
                &cached.client_id,
                &SecretString::from(cached.client_secret.as_str()),
            )
            .await
            .map_err(|_| capture_error("Bitwarden login failed"))?;
        let sync = client
            .sync_strict()
            .await
            .map_err(|_| capture_error("Bitwarden sync failed"))?;
        Ok(WriteSession {
            client,
            user_key,
            sync,
        })
    }
}
