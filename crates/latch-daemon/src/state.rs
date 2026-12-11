//! Shared `latchd` runtime state, vault/capability/proxy/SSH binding, and approval coordinator.

use crate::DaemonError;
use crate::config::{
    CapabilityConfig, DaemonConfig, SignerKind, VaultBackend, canonicalize_handover_output_path,
    format_handover_export_target, validate_age_recipient, validate_pq_age_recipient,
    verify_age_pq_only_header,
};
use crate::elevation::{
    ElevationRelayOutcome, build_capability_approval_payload, exchange_elevation_relay,
    load_verified_enrolled_keys, verify_capability_approval_locally,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use latch_bitwarden::{
    BitwardenClient, BitwardenError, ClientConfig, DecryptedField, DecryptedLogin, DecryptedUri,
    UserKey, VaultItem, load_cached_item,
};
use latch_crypto::random_bytes;
use latch_crypto::secret::SecretString;
use latch_crypto::ssh_keys::SshPrivateKey;
use latch_crypto::store::{BackupKey, StoredItemMetadata, VaultMasterKey, VaultStore};
use latch_crypto::totp::TotpConfig;
use latch_platform::{KeyUnsealer, PeerIdentity, current_uid};
use latch_policy::{
    ApprovalPromptCheck, AuditEvent, AuditLedger, AuditVerifySummary, AuthorizedLease,
    BrowserFillBinding, CapTable, CatalogRule, LeaseRequest, LeaseToken, OriginMatch,
    OriginMatchKind, OriginMatcher, OriginPolicy, PolicyError, SystemMonotonicClock,
    are_methods_attenuation, is_scope_attenuation,
};
use latch_protocol::{
    ApprovalResponse, ApprovalTier, BackupMaterial, BetakeRequest, BitwardenSyncCredentials, CapId,
    CapVerb, CapabilityApprovalSpec, CatalogEntry, CookieReadRequest, CookieReadResponse,
    DecisionCode, DestructiveAction, FillFailureCode, FillFailureResponse,
    HandoverBackupTargetSummary, HandoverManifest, ItemCandidate, LeaseSummary,
    ListForOriginRequest, ListForOriginResponse, MAX_NDJSON_LINE_BYTES, MigratedCipherSummary,
    OriginItemSummary, PendingState, ResolveFillRequest, ResolveFillResponse, ResolveFillSuccess,
    ResolvePasskeyRequest, ResolvePasskeyResponse, ResolvePasskeySuccess, ResolvedFillValues,
    VaultItemKind, VaultItemSummary, VerifyError, b64, decode_ndjson_line, encode_ndjson_line,
    key_id, webauthn_site,
};
use latch_proxy::{
    AuthContext, AuthDecision, AwsSignerConfig, CapturedOAuthEntry, CapturedOAuthTokens,
    CredentialInjection, ForwardRoute, GitHubAppMinter, OAuthTokenMap, OciSignerConfig,
    ProxyAuthorizer, ProxyRoutingTable, ReverseRoute, SecretRegistry, SessionCa,
    TailscaleOAuthExchanger,
};
use latch_ssh::{ManagedSshKey, SshAgentBackend, SshKeyPolicy, SshSignDecision};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use zeroize::{Zeroize as _, ZeroizeOnDrop};

const SEALED_BW_CREDS_META_KEY: &str = "bitwarden_sync_creds_v1";
const SEALED_BW_AUTO_SYNC_KEY: &str = "bitwarden_auto_sync_v2";
const SEALED_OAUTH_META_PREFIX: &str = "oauth_tokens_v1:";
const DYNAMIC_BROWSER_FILL_MAX_USES: u32 = 5;

/// Cached Bitwarden auto-sync credentials sealed in `vault_meta` (NEVER stores master password).
#[derive(Clone, serde::Serialize, serde::Deserialize, zeroize::Zeroize, ZeroizeOnDrop)]
struct CachedBitwardenAutoSyncCreds {
    #[serde(default)]
    server_url: String,
    #[serde(default)]
    allowed_collection_ids: Vec<String>,
    #[serde(default)]
    allowed_folder_ids: Vec<String>,
    client_id: String,
    client_secret: String,
    user_key_b64: String,
}

#[derive(Clone, Debug)]
pub enum PendingApprovalKind {
    CapabilityLease,
    AdminAction {
        action: DestructiveAction,
        target: String,
    },
}

#[derive(Clone, Debug)]
pub enum PendingResolution {
    Pending,
    InFlight,
    Approved {
        lease: LeaseSummary,
        lease_token: Option<String>,
    },
    AdminApproved {
        approval_token: Option<String>,
        approving_key_id: String,
    },
    Denied(String),
    Expired,
}

pub struct PendingApproval {
    pub request_id: String,
    pub kind: PendingApprovalKind,
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub session_id: String,
    pub caller_uid: u32,
    pub canonical_payload: Vec<u8>,
    pub expires_at: i64,
    pub lease_ttl_secs: u64,
    pub max_uses: Option<u32>,
    pub target_scope: Option<String>,
    pub methods: Vec<String>,
    pub fill_binding: Option<BrowserFillBinding>,
    pub resolution: PendingResolution,
    pub notify: Arc<Notify>,
}

struct AdminApprovalTokenRow {
    token_hash: [u8; 32],
    action: DestructiveAction,
    target: String,
    approving_key_id: String,
    expires_at_unix: i64,
    consumed: bool,
}

type BrokeredCookieMap = HashMap<String, Vec<(String, SecretString)>>;

pub struct DaemonState {
    pub config: RwLock<DaemonConfig>,
    pub config_path: Option<PathBuf>,
    pub vault_store: Mutex<Option<VaultStore>>,
    pub cap_table: Mutex<CapTable<SystemMonotonicClock>>,
    pub audit: Mutex<AuditLedger>,
    pub pending_approvals: Mutex<HashMap<String, PendingApproval>>,
    admin_approval_tokens: Mutex<Vec<AdminApprovalTokenRow>>,
    pub proxy_routing: Arc<RwLock<ProxyRoutingTable>>,
    pub secret_registry: Arc<RwLock<SecretRegistry>>,
    pub oauth_tokens: Arc<RwLock<OAuthTokenMap>>,
    pub brokered_cookies: Arc<RwLock<BrokeredCookieMap>>,
    pub ssh_keys: Arc<RwLock<Vec<Arc<ManagedSshKey>>>>,
    pub session_ca: Arc<SessionCa>,
    pub extra_upstream_roots_pem: Vec<Vec<u8>>,
    pub broker_key_id: String,
    pub unsealer: Option<Arc<dyn KeyUnsealer>>,
    pub bound_reverse_addr: RwLock<Option<SocketAddr>>,
    pub bound_forward_addr: RwLock<Option<SocketAddr>>,
    last_auto_sync: Mutex<Option<tokio::time::Instant>>,
    auto_sync_lock: tokio::sync::Mutex<()>,
    pub shutdown_notify: Arc<Notify>,
}

impl DaemonState {
    pub fn new(
        config: DaemonConfig,
        config_path: Option<PathBuf>,
        unsealer: Option<Arc<dyn KeyUnsealer>>,
        extra_upstream_roots_pem: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, DaemonError> {
        config.validate()?;
        if let Some(parent) = config.daemon.audit_log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = config.daemon.audit_head_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = config.daemon.vault_db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let audit = AuditLedger::open(
            &config.daemon.audit_log_path,
            &config.daemon.audit_head_path,
        )?;
        let session_ca = Arc::new(SessionCa::generate()?);

        // Generate an ephemeral broker P-256 identity key for `brokerKeyId`.
        let broker_sk = SigningKey::random(&mut OsRng);
        let broker_spki = broker_sk
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| DaemonError::Config(format!("failed encoding broker SPKI: {e}")))?;
        let broker_key_id = key_id(broker_spki.as_bytes());

        let mut cap_table = CapTable::new();
        for cap in &config.capabilities {
            cap_table.register_rule(cap.to_catalog_rule()?);
        }

        let state = Arc::new(Self {
            config: RwLock::new(config),
            config_path,
            vault_store: Mutex::new(None),
            cap_table: Mutex::new(cap_table),
            audit: Mutex::new(audit),
            pending_approvals: Mutex::new(HashMap::new()),
            admin_approval_tokens: Mutex::new(Vec::new()),
            proxy_routing: Arc::new(RwLock::new(ProxyRoutingTable::default())),
            secret_registry: Arc::new(RwLock::new(SecretRegistry::new())),
            oauth_tokens: Arc::new(RwLock::new(HashMap::new())),
            brokered_cookies: Arc::new(RwLock::new(HashMap::new())),
            ssh_keys: Arc::new(RwLock::new(Vec::new())),
            session_ca,
            extra_upstream_roots_pem,
            broker_key_id,
            unsealer,
            bound_reverse_addr: RwLock::new(None),
            bound_forward_addr: RwLock::new(None),
            last_auto_sync: Mutex::new(None),
            auto_sync_lock: tokio::sync::Mutex::new(()),
            shutdown_notify: Arc::new(Notify::new()),
        });

        // If an unsealer is provided at startup, unlock immediately.
        if let Some(u) = &state.unsealer {
            let mk = u.unseal()?;
            state.unlock_with_master_key(mk)?;
        }

        Ok(state)
    }

    pub fn is_locked(&self) -> bool {
        self.vault_store.lock().map(|g| g.is_none()).unwrap_or(true)
    }

    pub fn unlock_with_master_key(&self, master_key: VaultMasterKey) -> Result<(), DaemonError> {
        let db_path = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .daemon
            .vault_db_path
            .clone();
        let store = VaultStore::open_file(&db_path, master_key)?;
        {
            let mut guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            *guard = Some(store);
        }
        self.inspect_legacy_bw_sync_creds_on_unlock()?;
        self.rebuild_runtime_bindings()?;
        Ok(())
    }

    pub fn unlock_with_passphrase(&self, passphrase: &str) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();
        if let Some(sealed_path) = &cfg.daemon.sealed_master_key_path
            && sealed_path.exists()
        {
            if passphrase.is_empty() {
                return Err(DaemonError::Config(
                    "vault unlock passphrase must not be empty".to_owned(),
                ));
            }
            let unsealer = latch_platform::PassphraseUnsealer::new(
                sealed_path,
                SecretString::from(passphrase),
            );
            let mk = unsealer.unseal()?;
            return self.unlock_with_master_key(mk);
        }
        if let Some(u) = &self.unsealer {
            let mk = u.unseal()?;
            return self.unlock_with_master_key(mk);
        }
        if passphrase.is_empty() {
            return Err(DaemonError::Config(
                "vault unlock passphrase must not be empty".to_owned(),
            ));
        }
        // S7: Derive vault master key with Argon2id (persisted random salt) and verify the
        // encrypted key-check sentinel BEFORE mutating `self.vault_store`!
        let store = VaultStore::open_with_passphrase(
            &cfg.daemon.vault_db_path,
            &SecretString::from(passphrase),
        )?;
        {
            let mut guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            *guard = Some(store);
        }
        self.inspect_legacy_bw_sync_creds_on_unlock()?;
        self.rebuild_runtime_bindings()?;
        Ok(())
    }

    /// Inspects legacy `bitwarden_sync_creds_v1` upon vault unlock:
    /// - If `bitwarden_auto_sync_v2` already exists, deletes `v1` immediately.
    /// - If `v1` cannot be migrated to passwordless `v2` (missing API credentials, local backend,
    ///   missing `[bitwarden]` section, or malformed JSON), deletes `v1` immediately so no master
    ///   password remains sealed in `vault.sqlite`.
    /// - If `v1` is migratable (API key + master password on Bitwarden backend), logs a warning
    ///   and lets the next sync derive `UserKey`, seal `v2`, and delete `v1`.
    fn inspect_legacy_bw_sync_creds_on_unlock(&self) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let Some(store) = guard.as_ref() else {
            return Ok(());
        };
        let v1_sealed = match store.get_sealed_meta(SEALED_BW_CREDS_META_KEY) {
            Ok(Some(v1)) => v1,
            Ok(None) => return Ok(()),
            Err(e) => {
                let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
                tracing::warn!(
                    "deleted unreadable legacy `{SEALED_BW_CREDS_META_KEY}` on unlock ({e}); run `latch vault sync` with API credentials to enable auto-sync"
                );
                return Ok(());
            }
        };
        if matches!(store.get_sealed_meta(SEALED_BW_AUTO_SYNC_KEY), Ok(Some(_))) {
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
            tracing::warn!(
                "removed superseded legacy `{SEALED_BW_CREDS_META_KEY}` because `{SEALED_BW_AUTO_SYNC_KEY}` is already present"
            );
            return Ok(());
        }
        let parsed = serde_json::from_slice::<BitwardenSyncCredentials>(v1_sealed.as_slice()).ok();
        let can_migrate = parsed.as_ref().is_some_and(|v1| {
            cfg.effective_vault_backend() == VaultBackend::Bitwarden
                && cfg.bitwarden.as_ref().is_some_and(|bw| {
                    let has_email = bw.email.as_deref().is_some_and(|s| !s.is_empty());
                    let has_pw = v1.master_password.as_deref().is_some_and(|s| !s.is_empty());
                    let has_cid = v1
                        .api_client_id
                        .as_deref()
                        .or(bw.api_client_id.as_deref())
                        .is_some_and(|s| !s.is_empty());
                    let has_csec = v1
                        .api_client_secret
                        .as_deref()
                        .is_some_and(|s| !s.is_empty());
                    has_email && has_pw && has_cid && has_csec
                })
        });
        if !can_migrate {
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
            tracing::warn!(
                "deleted non-migratable legacy `{SEALED_BW_CREDS_META_KEY}` on unlock so no master password stays sealed; run `latch vault sync` with API credentials to enable auto-sync"
            );
        } else {
            tracing::warn!(
                "legacy `{SEALED_BW_CREDS_META_KEY}` present; will migrate to passwordless UserKey `{SEALED_BW_AUTO_SYNC_KEY}` and delete master password on next sync"
            );
        }
        Ok(())
    }

    /// Locks the vault: drops `VaultStore`, wipes all active leases and token digests,
    /// clears `SecretRegistry`, clears captured OAuth tokens, brokered cookies, loaded SSH keys,
    /// and empties proxy injection routes.
    pub fn lock_vault(&self) -> usize {
        if let Ok(mut g) = self.vault_store.lock() {
            *g = None;
        }
        let wiped = self
            .cap_table
            .lock()
            .map(|mut t| t.wipe_on_lock())
            .unwrap_or(0);
        if let Ok(mut reg) = self.secret_registry.write() {
            reg.clear();
        }
        if let Ok(mut oauth) = self.oauth_tokens.write() {
            oauth.clear();
        }
        if let Ok(mut cookies) = self.brokered_cookies.write() {
            cookies.clear();
        }
        if let Ok(mut ssh) = self.ssh_keys.write() {
            ssh.clear();
        }
        if let Ok(mut rt) = self.proxy_routing.write() {
            rt.reverse_routes.clear();
            rt.forward_routes.clear();
        }
        wiped
    }

    /// Upserts a `VaultItem` directly into the encrypted local store and refreshes bindings.
    pub fn store_vault_item(&self, item: &VaultItem) -> Result<(), DaemonError> {
        let meta = StoredItemMetadata {
            item_id: item.id.clone(),
            revision_date: item.revision_date.clone(),
            org_id: item.organization_id.clone(),
            folder_id: item.folder_id.clone(),
            collection_ids: item.collection_ids.clone(),
            browser_fillable: item.browser_fillable,
            cipher_type: item.cipher_type,
        };
        let bytes = serde_json::to_vec(item)
            .map_err(|e| DaemonError::Config(format!("failed serializing item: {e}")))?;
        {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            store.upsert_item(&meta, &bytes)?;
        }
        self.rebuild_runtime_bindings()?;
        Ok(())
    }

    /// Syncs from configured Bitwarden/Vaultwarden server into the encrypted local SQLite store.
    ///
    /// - Initial sync with `api_client_id` + `api_client_secret` + `master_password` derives the
    ///   Bitwarden `UserKey`; when `save_credentials == true`, ONLY `(server_url, collections,
    ///   client_id, client_secret, user_key)` is sealed in `vault_meta` — NEVER the master password!
    /// - Subsequent syncs with `credentials: None` (and automatic/on-demand syncs) reuse the sealed
    ///   `UserKey` + API key (`grant_type=client_credentials`), zero master password required.
    pub async fn sync_bitwarden(
        &self,
        supplied_creds: Option<BitwardenSyncCredentials>,
        save_credentials: bool,
    ) -> Result<latch_bitwarden::SyncReport, DaemonError> {
        let bw_cfg = {
            let cfg = self
                .config
                .read()
                .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
            if cfg.effective_vault_backend() == VaultBackend::Local {
                return Err(DaemonError::Config(
                    "bitwarden sync disabled on local vault backend".to_owned(),
                ));
            }
            cfg.bitwarden
                .clone()
                .ok_or_else(|| DaemonError::Config("bitwarden section not configured".to_owned()))?
        };

        let (creds, effective_save_creds) = match supplied_creds {
            Some(c) => (c, save_credentials),
            None => {
                if let Some(cached) = self.load_cached_auto_sync_creds()? {
                    self.delete_legacy_v1_sync_creds();
                    return self.run_user_key_sync(&cached).await;
                }
                if let Some(v1_creds) = self.load_legacy_v1_sync_creds()? {
                    let has_cid = v1_creds
                        .api_client_id
                        .as_deref()
                        .or(bw_cfg.api_client_id.as_deref())
                        .is_some_and(|s| !s.is_empty());
                    let has_csec = v1_creds
                        .api_client_secret
                        .as_deref()
                        .is_some_and(|s| !s.is_empty());
                    let has_pw = v1_creds
                        .master_password
                        .as_deref()
                        .is_some_and(|s| !s.is_empty());
                    if has_cid && has_csec && has_pw {
                        (v1_creds, true)
                    } else {
                        self.delete_legacy_v1_sync_creds();
                        return Err(DaemonError::Config(
                            "legacy bitwarden_sync_creds_v1 lacked API credentials and was removed; pass credentials to `latch vault sync`"
                                .to_owned(),
                        ));
                    }
                } else {
                    return Err(DaemonError::Config(
                        "no stored bitwarden sync credentials; pass credentials to `latch vault sync`"
                            .to_owned(),
                    ));
                }
            }
        };

        let mut client_cfg = ClientConfig::new(&bw_cfg.base_url, &bw_cfg.device_identifier);
        client_cfg.kdf_policy = bw_cfg.kdf_policy();
        let mut client = BitwardenClient::new(client_cfg)?;

        let email = bw_cfg
            .email
            .as_deref()
            .ok_or_else(|| DaemonError::Config("bitwarden.email required for sync".to_owned()))?;
        let master_password = creds
            .master_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DaemonError::Config(
                    "bitwarden master_password required via admin sync credentials".to_owned(),
                )
            })?;

        let api_client_id = creds
            .api_client_id
            .as_deref()
            .or(bw_cfg.api_client_id.as_deref())
            .filter(|s| !s.is_empty());
        let api_client_secret = creds.api_client_secret.as_deref().filter(|s| !s.is_empty());

        let (master_key, used_api_key) = match (api_client_id, api_client_secret) {
            (Some(cid), Some(csec)) => {
                let _ = client.login_api_key(cid, &SecretString::from(csec)).await?;
                let mk = client
                    .derive_master_key_for_email(email, &SecretString::from(master_password))
                    .await?;
                (mk, Some((cid.to_owned(), csec.to_owned())))
            }
            _ => {
                let (_token, mk) = client
                    .login_password(email, &SecretString::from(master_password))
                    .await?;
                (mk, None)
            }
        };

        let sync_opts = bw_cfg.sync_options();

        let sync = client.fetch_sync().await?;
        let sync_result = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            let res = BitwardenClient::apply_sync_response_returning_user_key(
                &sync,
                &master_key,
                store,
                &sync_opts,
            )?;
            if effective_save_creds && let Some((cid, csec)) = used_api_key {
                let mut uk_bytes = res.user_key.to_secret_bytes();
                let cached = CachedBitwardenAutoSyncCreds {
                    server_url: bw_cfg.base_url.clone(),
                    allowed_collection_ids: bw_cfg.allowed_collection_ids.clone(),
                    allowed_folder_ids: bw_cfg.allowed_folder_ids.clone(),
                    client_id: cid,
                    client_secret: csec,
                    user_key_b64: STANDARD.encode(uk_bytes.as_slice()),
                };
                uk_bytes.zeroize();
                if let Ok(mut json) = serde_json::to_vec(&cached) {
                    let _ = store.set_sealed_meta(SEALED_BW_AUTO_SYNC_KEY, &json);
                    json.zeroize();
                }
            }
            // Always retire legacy v1 credentials so no master password remains sealed in SQLite.
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
            res
        };

        self.rebuild_runtime_bindings()?;
        Ok(sync_result.report)
    }

    pub fn forget_sync_credentials(&self) -> Result<bool, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let store = guard
            .as_ref()
            .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
        let removed_v2 = store.delete_sealed_meta(SEALED_BW_AUTO_SYNC_KEY)?;
        let removed_v1 = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY)?;
        Ok(removed_v2 || removed_v1)
    }

    fn delete_legacy_v1_sync_creds(&self) {
        if let Ok(guard) = self.vault_store.lock()
            && let Some(store) = guard.as_ref()
        {
            let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
        }
    }

    fn load_legacy_v1_sync_creds(&self) -> Result<Option<BitwardenSyncCredentials>, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let Some(store) = guard.as_ref() else {
            return Ok(None);
        };
        let Some(sealed) = store.get_sealed_meta(SEALED_BW_CREDS_META_KEY)? else {
            return Ok(None);
        };
        match serde_json::from_slice::<BitwardenSyncCredentials>(sealed.as_slice()) {
            Ok(parsed) => Ok(Some(parsed)),
            Err(_) => {
                let _ = store.delete_sealed_meta(SEALED_BW_CREDS_META_KEY);
                Ok(None)
            }
        }
    }

    fn load_cached_auto_sync_creds(
        &self,
    ) -> Result<Option<CachedBitwardenAutoSyncCreds>, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let Some(store) = guard.as_ref() else {
            return Ok(None);
        };
        let Some(sealed) = store.get_sealed_meta(SEALED_BW_AUTO_SYNC_KEY)? else {
            return Ok(None);
        };
        let parsed = serde_json::from_slice::<CachedBitwardenAutoSyncCreds>(sealed.as_slice())
            .map_err(|e| {
                DaemonError::Config(format!(
                    "invalid sealed bitwarden auto-sync credentials: {e}"
                ))
            })?;
        Ok(Some(parsed))
    }

    fn is_bitwarden_auto_sync_enabled_in_config(&self) -> bool {
        self.config
            .read()
            .map(|cfg| {
                cfg.effective_vault_backend() != VaultBackend::Local && cfg.bitwarden.is_some()
            })
            .unwrap_or(false)
    }

    pub fn has_stored_auto_sync_creds(&self) -> bool {
        if !self.is_bitwarden_auto_sync_enabled_in_config() {
            return false;
        }
        self.load_cached_auto_sync_creds().ok().flatten().is_some()
            || self.load_legacy_v1_sync_creds().ok().flatten().is_some()
    }

    async fn run_user_key_sync(
        &self,
        cached: &CachedBitwardenAutoSyncCreds,
    ) -> Result<latch_bitwarden::SyncReport, DaemonError> {
        let (base_url, device_id, kdf_policy, sync_opts) = {
            let cfg = self
                .config
                .read()
                .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
            if cfg.effective_vault_backend() == VaultBackend::Local {
                return Err(DaemonError::Config(
                    "bitwarden auto-sync disabled on local vault backend".to_owned(),
                ));
            }
            let bw = cfg.bitwarden.as_ref().ok_or_else(|| {
                DaemonError::Config("bitwarden section not configured".to_owned())
            })?;
            let cached_url = normalize_bitwarden_base_url(&cached.server_url);
            let live_url = normalize_bitwarden_base_url(&bw.base_url);
            if !cached_url.is_empty() && cached_url != live_url {
                return Err(DaemonError::Config(format!(
                    "stored bitwarden auto-sync credentials belong to `{cached_url}` but bitwarden.base_url is now `{live_url}`; refusing auto-sync, run a fresh credentialed `latch vault sync`"
                )));
            }
            (
                bw.base_url.clone(),
                bw.device_identifier.clone(),
                bw.kdf_policy(),
                bw.sync_options(),
            )
        };

        let mut uk_raw = STANDARD
            .decode(&cached.user_key_b64)
            .map_err(|_| DaemonError::Config("invalid cached user_key encoding".to_owned()))?;
        let user_key = UserKey::from_bytes(&uk_raw)?;
        uk_raw.zeroize();

        let mut client_cfg = ClientConfig::new(base_url, device_id);
        client_cfg.kdf_policy = kdf_policy;
        let client = BitwardenClient::new(client_cfg)?;

        let sync = client
            .fetch_sync_with_client_credentials(&cached.client_id, &cached.client_secret)
            .await?;
        let report = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            BitwardenClient::apply_sync_response_with_user_key(&sync, &user_key, store, &sync_opts)?
        };
        self.rebuild_runtime_bindings()?;
        Ok(report)
    }

    /// Runs a rate-limited Bitwarden sync using sealed `UserKey` + API key (no master password).
    /// Returns `Ok(true)` if a sync ran, `Ok(false)` if locked, unconfigured, or rate-limited.
    pub async fn try_auto_sync_if_configured(
        &self,
        min_interval: Duration,
    ) -> Result<bool, DaemonError> {
        if self.is_locked() || !self.is_bitwarden_auto_sync_enabled_in_config() {
            return Ok(false);
        }
        if self.load_cached_auto_sync_creds()?.is_none()
            && self.load_legacy_v1_sync_creds()?.is_none()
        {
            return Ok(false);
        }
        if let Ok(last_guard) = self.last_auto_sync.lock()
            && let Some(last) = *last_guard
            && last.elapsed() < min_interval
        {
            return Ok(false);
        }

        let _guard = self.auto_sync_lock.lock().await;
        if self.is_locked() || !self.is_bitwarden_auto_sync_enabled_in_config() {
            return Ok(false);
        }
        enum AutoSyncPlan {
            Skip,
            UserKey(CachedBitwardenAutoSyncCreds),
            MigrateV1,
        }
        let plan = {
            let mut last_guard = self
                .last_auto_sync
                .lock()
                .map_err(|_| DaemonError::Config("auto-sync timer lock poisoned".to_owned()))?;
            if let Some(last) = *last_guard
                && last.elapsed() < min_interval
            {
                AutoSyncPlan::Skip
            } else if let Some(cached) = self.load_cached_auto_sync_creds()? {
                *last_guard = Some(tokio::time::Instant::now());
                AutoSyncPlan::UserKey(cached)
            } else if self.load_legacy_v1_sync_creds()?.is_some() {
                *last_guard = Some(tokio::time::Instant::now());
                AutoSyncPlan::MigrateV1
            } else {
                AutoSyncPlan::Skip
            }
        };
        match plan {
            AutoSyncPlan::Skip => Ok(false),
            AutoSyncPlan::UserKey(cached) => {
                self.delete_legacy_v1_sync_creds();
                let _report = self.run_user_key_sync(&cached).await?;
                Ok(true)
            }
            AutoSyncPlan::MigrateV1 => {
                let _report = self.sync_bitwarden(None, false).await?;
                Ok(true)
            }
        }
    }

    /// Copies every active item in `[bitwarden].allowed_collection_ids` into the personal folder
    /// `folder_name`, re-encrypted with the sealed `UserKey`, and returns the folder ID with a
    /// value-free `old_id -> new_id` mapping.
    ///
    /// Runs entirely inside latchd on the sealed API key and `UserKey`, so no master password or
    /// secret value crosses `admin.sock`. Non-destructive and idempotent: organization items,
    /// local `vault.sqlite` items, and capability bindings stay untouched, and a re-run reuses
    /// copies already in the folder.
    pub async fn migrate_collections_to_folder(
        &self,
        actor_uid: u32,
        folder_name: &str,
    ) -> Result<(String, Vec<MigratedCipherSummary>), (DecisionCode, String)> {
        let folder_name = folder_name.trim();
        if folder_name.is_empty() {
            return Err((
                DecisionCode::Denied,
                "folder name must not be empty".to_owned(),
            ));
        }
        let bw_cfg = {
            let cfg = self
                .config
                .read()
                .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?;
            if cfg.effective_vault_backend() != VaultBackend::Bitwarden {
                return Err((
                    DecisionCode::Denied,
                    "migrate-to-folder requires the bitwarden vault backend".to_owned(),
                ));
            }
            cfg.bitwarden.clone().ok_or_else(|| {
                (
                    DecisionCode::Denied,
                    "bitwarden section not configured".to_owned(),
                )
            })?
        };
        if bw_cfg.allowed_collection_ids.is_empty() {
            return Err((
                DecisionCode::Denied,
                "[bitwarden].allowed_collection_ids is empty; there are no collection items to migrate".to_owned(),
            ));
        }
        if self.is_locked() {
            return Err((
                DecisionCode::BrokerDown,
                "vault is locked; unlock latchd first".to_owned(),
            ));
        }
        let cached = self
            .load_cached_auto_sync_creds()
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?
            .ok_or_else(|| {
                (
                    DecisionCode::Denied,
                    "no sealed Bitwarden API key and UserKey in vault.sqlite; run `latch vault sync --api-client-id <id> --prompt` first".to_owned(),
                )
            })?;
        let cached_url = normalize_bitwarden_base_url(&cached.server_url);
        let live_url = normalize_bitwarden_base_url(&bw_cfg.base_url);
        if !cached_url.is_empty() && cached_url != live_url {
            return Err((
                DecisionCode::Denied,
                format!(
                    "sealed bitwarden credentials belong to `{cached_url}` but bitwarden.base_url is now `{live_url}`; run a fresh credentialed `latch vault sync`"
                ),
            ));
        }

        let mut uk_raw = STANDARD.decode(&cached.user_key_b64).map_err(|_| {
            (
                DecisionCode::BrokerDown,
                "invalid sealed user_key encoding".to_owned(),
            )
        })?;
        let user_key = UserKey::from_bytes(&uk_raw);
        uk_raw.zeroize();
        let user_key = user_key.map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        let bw_err = |e: BitwardenError| {
            let refused = matches!(
                e,
                BitwardenError::UnsupportedCipherType { .. }
                    | BitwardenError::DuplicateItemName { .. }
                    | BitwardenError::EmptyFolderName
            );
            let code = if refused {
                DecisionCode::Denied
            } else {
                DecisionCode::BrokerDown
            };
            (code, e.to_string())
        };
        let mut client_cfg = ClientConfig::new(&bw_cfg.base_url, &bw_cfg.device_identifier);
        client_cfg.kdf_policy = bw_cfg.kdf_policy();
        let mut client = BitwardenClient::new(client_cfg).map_err(bw_err)?;
        let _ = client
            .login_api_key(
                &cached.client_id,
                &SecretString::from(cached.client_secret.as_str()),
            )
            .await
            .map_err(bw_err)?;
        let sync = client.fetch_sync().await.map_err(bw_err)?;
        let allowed: HashSet<String> = bw_cfg.allowed_collection_ids.iter().cloned().collect();
        let report = client
            .migrate_collections_to_folder(&sync, &user_key, &allowed, folder_name)
            .await
            .map_err(bw_err)?;

        let created_count = report.items.iter().filter(|i| i.created).count();
        let reused_count = report.items.len() - created_count;
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid: actor_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.vault.migrate_to_folder".to_owned(),
            dest_host: None,
            method: Some("vault.migrate_to_folder".to_owned()),
            path_template: Some(format!(
                "folder_id={} folder_created={} created_count={created_count} reused_count={reused_count}",
                report.folder_id, report.folder_created
            )),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });

        let items = report
            .items
            .into_iter()
            .map(|i| MigratedCipherSummary {
                old_id: i.old_id,
                new_id: i.new_id,
                name: i.name,
                created: i.created,
            })
            .collect();
        Ok((report.folder_id, items))
    }

    /// Exports an encrypted offline backup using `BackupKey::live_passphrase` (Argon2id >= 32 MiB,
    /// >= 3 iters) or a raw 32-byte recovery key, written atomically with mode `0600` (S6).
    pub fn export_backup(
        &self,
        output_path: &Path,
        material: &BackupMaterial,
    ) -> Result<usize, DaemonError> {
        let key = parse_backup_key(material)?;
        let blob = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            store.export_encrypted_backup(&key)?
        };

        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let rand_suffix = hex::encode(random_bytes::<8>()?);
        let mut tmp_os = output_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{rand_suffix}"));
        let tmp_path = PathBuf::from(tmp_os);
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(&blob)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp_path, output_path)?;
        Ok(blob.len())
    }

    pub fn import_backup(
        &self,
        input_path: &Path,
        material: &BackupMaterial,
    ) -> Result<usize, DaemonError> {
        let key = parse_backup_key(material)?;
        let blob = std::fs::read(input_path)?;
        let imported = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            store.import_encrypted_backup(&blob, &key)?
        };
        self.rebuild_runtime_bindings()?;
        Ok(imported)
    }

    /// Reseals captured OAuth tokens (`access_token`, `refresh_token`, `id_token`) into memory,
    /// runtime redactor, and encrypted local SQLite vault metadata (S17).
    pub fn on_oauth_tokens_captured(&self, cap_id: &CapId, captured: &CapturedOAuthTokens) {
        if captured.is_empty() {
            return;
        }
        let host_opt = self
            .config
            .read()
            .ok()
            .and_then(|cfg| {
                cfg.capabilities
                    .iter()
                    .find(|c| c.id == cap_id.as_str())
                    .and_then(|c| c.host.clone())
            })
            .map(|h| h.to_ascii_lowercase());

        if let Ok(mut reg) = self.secret_registry.write() {
            for entry in [
                &captured.access_token,
                &captured.refresh_token,
                &captured.id_token,
            ]
            .into_iter()
            .flatten()
            {
                reg.register_runtime(entry.0.clone(), &entry.1);
            }
        }

        if let Some(host_lower) = host_opt
            && let Ok(mut map) = self.oauth_tokens.write()
        {
            let cid_str = cap_id.as_str().to_owned();
            for entry in [
                &captured.access_token,
                &captured.refresh_token,
                &captured.id_token,
            ]
            .into_iter()
            .flatten()
            {
                map.insert(
                    entry.0.clone(),
                    CapturedOAuthEntry {
                        cap_id: cid_str.clone(),
                        host_lower: host_lower.clone(),
                        secret: entry.1.clone(),
                    },
                );
            }
        }

        // Persist sealed copy inside encrypted VaultStore so captured tokens survive reloads.
        let mut sealed_map: BTreeMap<String, String> = BTreeMap::new();
        if let Some((ph, tok)) = &captured.access_token {
            sealed_map.insert(ph.clone(), tok.as_str().to_owned());
        }
        if let Some((ph, tok)) = &captured.refresh_token {
            sealed_map.insert(ph.clone(), tok.as_str().to_owned());
        }
        if let Some((ph, tok)) = &captured.id_token {
            sealed_map.insert(ph.clone(), tok.as_str().to_owned());
        }
        if let Ok(mut json) = serde_json::to_vec(&sealed_map) {
            if let Ok(guard) = self.vault_store.lock()
                && let Some(store) = guard.as_ref()
            {
                let meta_key = format!("{SEALED_OAUTH_META_PREFIX}{}", cap_id.as_str());
                let _ = store.set_sealed_meta(&meta_key, &json);
            }
            json.zeroize();
        }
        for val in sealed_map.values_mut() {
            val.zeroize();
        }
    }

    /// Queries `betake_cookie_socket` (`PROTOCOL.md` §2.5 `read_domain_cookies`) for a
    /// cookie-backed capability and stores the brokered cookies in zeroized memory (S14).
    pub async fn reauth_capability(
        &self,
        caller_uid: u32,
        session_id: &str,
        cap_id: &CapId,
    ) -> Result<Option<i64>, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        let Some(cap_cfg) = cfg
            .capabilities
            .iter()
            .find(|c| c.id == cap_id.as_str())
            .cloned()
        else {
            return Err((
                DecisionCode::NoCapability,
                format!("unknown capability `{cap_id}`"),
            ));
        };

        let Some(cookie_sock) = cfg.daemon.betake_cookie_socket.clone() else {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: cap_cfg.cookie_domain.or(cap_cfg.host),
                method: Some("reauth".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                approving_key_id: None,
            });
            return Err((
                DecisionCode::BrokerDown,
                "betake_cookie_socket is not configured".to_owned(),
            ));
        };

        let domain = cap_cfg
            .cookie_domain
            .clone()
            .or(cap_cfg.host.clone())
            .ok_or_else(|| {
                (
                    DecisionCode::NoCapability,
                    format!("capability `{cap_id}` has no cookie_domain or host configured"),
                )
            })?;

        let req_id = random_bytes::<8>()
            .map(|b| format!("ck_{}", hex::encode(b)))
            .unwrap_or_else(|_| "ck_0".to_owned());
        let req = BetakeRequest::ReadDomainCookies(CookieReadRequest {
            v: 1,
            id: req_id,
            domain: domain.clone(),
            allowed_cookie_names: cap_cfg.allowed_cookie_names.clone(),
        });

        let resp_res = query_betake_cookie_socket(&cookie_sock, &req).await;
        match resp_res {
            Ok(CookieReadResponse::Ok(ok)) => {
                let now = Utc::now().timestamp();
                let expired = ok.earliest_expires_at.is_some_and(|exp| exp <= now);
                if ok.cookies.is_empty() || expired {
                    self.append_audit(AuditEvent {
                        seq: 0,
                        timestamp_unix: now,
                        thread_id: session_id.to_owned(),
                        caller_uid,
                        session_id: session_id.to_owned(),
                        cap_id: cap_id.as_str().to_owned(),
                        dest_host: Some(domain),
                        method: Some("reauth".to_owned()),
                        path_template: None,
                        header_slot: None,
                        decision: DecisionCode::ReauthRequired,
                        lease_id: None,
                        approving_key_id: None,
                    });
                    return Err((
                        DecisionCode::ReauthRequired,
                        "session cookies missing or expired; sign in via betake and retry"
                            .to_owned(),
                    ));
                }

                let mut stored = Vec::with_capacity(ok.cookies.len());
                if let Ok(mut reg) = self.secret_registry.write() {
                    for c in &ok.cookies {
                        let sec = SecretString::from(c.value.as_str());
                        reg.register_runtime(
                            format!("cookie:{}:{}", cap_id.as_str(), c.name),
                            &sec,
                        );
                        stored.push((c.name.clone(), sec));
                    }
                }
                if let Ok(mut map) = self.brokered_cookies.write() {
                    map.insert(cap_id.as_str().to_owned(), stored);
                }

                self.append_audit(AuditEvent {
                    seq: 0,
                    timestamp_unix: now,
                    thread_id: session_id.to_owned(),
                    caller_uid,
                    session_id: session_id.to_owned(),
                    cap_id: cap_id.as_str().to_owned(),
                    dest_host: Some(domain),
                    method: Some("reauth".to_owned()),
                    path_template: None,
                    header_slot: None,
                    decision: DecisionCode::Ok,
                    lease_id: None,
                    approving_key_id: None,
                });
                Ok(ok.earliest_expires_at)
            }
            Ok(CookieReadResponse::Err(err)) => {
                let code = match err.code {
                    FillFailureCode::BrokerError | FillFailureCode::Locked => {
                        DecisionCode::BrokerDown
                    }
                    FillFailureCode::Forbidden | FillFailureCode::Denied => DecisionCode::Denied,
                    FillFailureCode::OriginMismatch => DecisionCode::OriginMismatch,
                    FillFailureCode::NotFound
                    | FillFailureCode::NeedsApproval
                    | FillFailureCode::NoTotp => DecisionCode::ReauthRequired,
                };
                self.append_audit(AuditEvent {
                    seq: 0,
                    timestamp_unix: Utc::now().timestamp(),
                    thread_id: session_id.to_owned(),
                    caller_uid,
                    session_id: session_id.to_owned(),
                    cap_id: cap_id.as_str().to_owned(),
                    dest_host: Some(domain),
                    method: Some("reauth".to_owned()),
                    path_template: None,
                    header_slot: None,
                    decision: code,
                    lease_id: None,
                    approving_key_id: None,
                });
                Err((code, err.message))
            }
            Err(msg) => {
                self.append_audit(AuditEvent {
                    seq: 0,
                    timestamp_unix: Utc::now().timestamp(),
                    thread_id: session_id.to_owned(),
                    caller_uid,
                    session_id: session_id.to_owned(),
                    cap_id: cap_id.as_str().to_owned(),
                    dest_host: Some(domain),
                    method: Some("reauth".to_owned()),
                    path_template: None,
                    header_slot: None,
                    decision: DecisionCode::BrokerDown,
                    lease_id: None,
                    approving_key_id: None,
                });
                Err((DecisionCode::BrokerDown, msg))
            }
        }
    }

    /// Hot-reloads `latch.toml` from disk and rebuilds all runtime capability, proxy, and SSH
    /// bindings live without restarting listeners.
    pub fn reload_policy(&self) -> Result<usize, DaemonError> {
        if let Some(path) = &self.config_path {
            let fresh = DaemonConfig::load_from_path(path)?;
            if let Ok(mut cfg_guard) = self.config.write() {
                *cfg_guard = fresh;
            }
        }
        let rules = {
            let cfg = self
                .config
                .read()
                .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
            let mut out = Vec::with_capacity(cfg.capabilities.len());
            for cap in &cfg.capabilities {
                out.push(cap.to_catalog_rule()?);
            }
            out
        };
        let count = rules.len();
        if let Ok(mut table) = self.cap_table.lock() {
            table.replace_rules(rules);
        }
        self.rebuild_runtime_bindings()?;
        Ok(count)
    }

    pub fn mark_capability_onboarded(&self, cap_id: &CapId) -> Result<(), DaemonError> {
        if let Ok(mut cfg) = self.config.write()
            && let Some(c) = cfg
                .capabilities
                .iter_mut()
                .find(|c| c.id == cap_id.as_str())
        {
            c.state = PendingState::Active;
        }
        if let Ok(mut table) = self.cap_table.lock() {
            table.mark_onboarded(cap_id)?;
        }
        self.rebuild_runtime_bindings()?;
        Ok(())
    }

    /// Rebuilds `ProxyRoutingTable`, `SecretRegistry`, and `ManagedSshKey`s from the current
    /// config and decrypted vault items.
    pub fn rebuild_runtime_bindings(&self) -> Result<(), DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();

        let mut items_by_id: HashMap<String, VaultItem> = HashMap::new();
        {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            if let Some(store) = guard.as_ref() {
                for meta in store.list_metadata()? {
                    if let Some(item) = load_cached_item(store, &meta.item_id)? {
                        items_by_id.insert(item.id.clone(), item);
                    }
                }
            }
        }

        let mut registry = SecretRegistry::new();
        // S25: Only register fields actually used as secrets by configured capabilities
        // (NOT metadata fields like `app_id`, `installation_id`, `region`, `oci_key_id`, `client_id`).

        let mut routing = ProxyRoutingTable {
            reverse_routes: HashMap::new(),
            forward_routes: Vec::new(),
            allowlisted_tunnel_hosts: cfg
                .daemon
                .allowlisted_tunnel_hosts
                .iter()
                .cloned()
                .collect(),
            strict_mode: cfg.daemon.strict_forward_proxy,
            global_oauth_capture_guard: cfg.daemon.global_oauth_capture_guard,
        };
        let mut ssh_keys: Vec<Arc<ManagedSshKey>> = Vec::new();

        for cap in &cfg.capabilities {
            let Ok(cap_id) = CapId::new(cap.id.clone()) else {
                continue;
            };
            let item_opt = cap
                .vault_item_id
                .as_deref()
                .and_then(|id| items_by_id.get(id));

            if cap.verb == CapVerb::BrowserFill {
                if let Some(item) = item_opt {
                    if let Some(login) = &item.login {
                        if let Some(pw) = &login.password {
                            registry.register_str(format!("{}:password", item.id), pw);
                        }
                        if let Some(totp) = &login.totp {
                            registry.register_str(format!("{}:totp", item.id), totp);
                        }
                    }
                    for field in &item.fields {
                        if !field.value.is_empty() {
                            registry.register_str(
                                format!("{}:field:{}", item.id, field.name),
                                &field.value,
                            );
                        }
                    }
                }
                continue;
            }

            if cap.verb == CapVerb::ExecInject {
                if let Some(item) = item_opt
                    && let Some(secret_val) = extract_secret_value(item, cap.vault_field.as_deref())
                {
                    registry.register_str(format!("{}:exec", cap.id), &secret_val);
                }
                continue;
            }

            if cap.verb == CapVerb::SshSign {
                if let Some(item) = item_opt
                    && let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref())
                    && let Ok(ssh_key) = SshPrivateKey::from_openssh_pem(&pem)
                {
                    registry.register_str(format!("{}:ssh_pem", cap.id), &pem);
                    let allowed_host_key_blobs: Vec<Vec<u8>> = cap
                        .ssh_allowed_host_keys_b64
                        .iter()
                        .filter_map(|b| {
                            STANDARD
                                .decode(b)
                                .ok()
                                .or_else(|| URL_SAFE_NO_PAD.decode(b).ok())
                        })
                        .collect();
                    let managed = ManagedSshKey::new(
                        Arc::new(ssh_key),
                        SshKeyPolicy {
                            cap_id,
                            allow_sshsig: cap.ssh_allow_sshsig,
                            allow_login: cap.ssh_allow_login,
                            require_session_bind: cap.ssh_require_session_bind,
                            allowed_host_key_blobs,
                            allow_forwarding: cap.ssh_allow_forwarding,
                        },
                    );
                    ssh_keys.push(Arc::new(managed));
                }
                continue;
            }

            let Some(http_policy) = cap.to_http_policy_rule() else {
                continue;
            };
            let injection = build_injection_for_cap(
                cap,
                item_opt,
                &self.extra_upstream_roots_pem,
                &mut registry,
            );

            // Reload any previously sealed captured OAuth tokens for this capability (S17)
            if cap.oauth_capture
                && let Ok(guard) = self.vault_store.lock()
                && let Some(store) = guard.as_ref()
                && let Ok(Some(sealed)) =
                    store.get_sealed_meta(&format!("{SEALED_OAUTH_META_PREFIX}{}", cap.id))
                && let Ok(map) =
                    serde_json::from_slice::<BTreeMap<String, String>>(sealed.as_slice())
            {
                let host_lower = http_policy.host.to_ascii_lowercase();
                if let Ok(mut oauth_map) = self.oauth_tokens.write() {
                    for (ph, val) in map {
                        let sec = SecretString::from(val);
                        registry.register_runtime(ph.clone(), &sec);
                        oauth_map.insert(
                            ph,
                            CapturedOAuthEntry {
                                cap_id: cap.id.clone(),
                                host_lower: host_lower.clone(),
                                secret: sec,
                            },
                        );
                    }
                }
            }

            if let Some(prefix) = &cap.service_prefix {
                routing.reverse_routes.insert(
                    prefix.clone(),
                    ReverseRoute {
                        service_prefix: prefix.clone(),
                        cap_id: cap_id.clone(),
                        verb: cap.verb,
                        policy: http_policy.clone(),
                        injection: injection.clone(),
                        oauth_capture: cap.oauth_capture,
                        block_redirects: cap.block_redirects,
                        upstream_base_path: cap.upstream_base_path.clone(),
                        allow_private_ip: cap.allow_private_ip,
                        max_request_body_bytes: cap.max_request_body_bytes,
                    },
                );
            }

            if cap.forward_mitm {
                routing.forward_routes.push(ForwardRoute {
                    cap_id,
                    verb: cap.verb,
                    policy: http_policy,
                    injection,
                    oauth_capture: cap.oauth_capture,
                    block_redirects: cap.block_redirects,
                    allow_private_ip: cap.allow_private_ip,
                    max_request_body_bytes: cap.max_request_body_bytes,
                });
            }
        }

        if let Ok(mut r) = self.proxy_routing.write() {
            *r = routing;
        }
        // S17: Preserve runtime-minted and captured secret values across static binding rebuilds!
        if let Ok(mut reg) = self.secret_registry.write() {
            reg.replace_static_from(registry);
        }
        if let Ok(mut ssh) = self.ssh_keys.write() {
            *ssh = ssh_keys;
        }
        Ok(())
    }

    pub fn catalog(&self) -> Vec<CatalogEntry> {
        self.cap_table
            .lock()
            .map(|t| t.catalog())
            .unwrap_or_default()
    }

    pub fn active_leases(&self) -> Vec<LeaseSummary> {
        self.cap_table
            .lock()
            .map(|t| t.active_leases())
            .unwrap_or_default()
    }

    pub fn audit_verify(&self) -> Result<AuditVerifySummary, DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?;
        Ok(AuditLedger::verify_chain(
            &cfg.daemon.audit_log_path,
            &cfg.daemon.audit_head_path,
        )?)
    }

    pub fn append_audit(&self, event: AuditEvent) {
        if let Ok(mut ledger) = self.audit.lock() {
            let _ = ledger.append(event);
        }
    }

    /// Handles an agent capability request:
    /// - `Auto` tier -> mints a session-scoped lease + `LeaseToken` immediately.
    /// - `SignedApproval` tier -> checks UID-keyed anti-fatigue cooldown, rejects widening
    ///   overrides, creates a `PendingApproval`, dispatches to T3's `elevation.sock` if configured,
    ///   and returns a high-entropy `request_id`.
    #[expect(
        clippy::too_many_arguments,
        reason = "capability request carries explicit caller, session, scope, and fill-binding parameters"
    )]
    pub fn request_capability(
        self: &Arc<Self>,
        caller_uid: u32,
        session_id: &str,
        cap_id: CapId,
        verb: CapVerb,
        host_override: Option<String>,
        methods_override: Option<Vec<String>>,
        ttl_override: Option<u64>,
        max_uses_override: Option<u32>,
        fill_binding: Option<BrowserFillBinding>,
    ) -> Result<RequestOutcome, PolicyError> {
        self.request_capability_with_target_display(
            caller_uid,
            session_id,
            cap_id,
            verb,
            host_override,
            methods_override,
            ttl_override,
            max_uses_override,
            fill_binding,
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capability request carries explicit caller, session, scope, fill-binding, and display-target parameters"
    )]
    pub fn request_capability_with_target_display(
        self: &Arc<Self>,
        caller_uid: u32,
        session_id: &str,
        cap_id: CapId,
        verb: CapVerb,
        host_override: Option<String>,
        methods_override: Option<Vec<String>>,
        ttl_override: Option<u64>,
        max_uses_override: Option<u32>,
        fill_binding: Option<BrowserFillBinding>,
        approval_target_display: Option<String>,
    ) -> Result<RequestOutcome, PolicyError> {
        let (rule, cooldown) = {
            let table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
            let rule = table.check_rule(&cap_id, verb)?.clone();
            let cd = table.check_approval_prompt(caller_uid, &cap_id);
            (rule, cd)
        };

        if let ApprovalPromptCheck::SilentCooldown { remaining_secs } = cooldown {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: host_override,
                method: None,
                path_template: rule.target,
                header_slot: None,
                decision: DecisionCode::Denied,
                lease_id: None,
                approving_key_id: None,
            });
            return Ok(RequestOutcome::Cooldown { remaining_secs });
        }

        // S3: Reject agent-supplied `host` or `methods` overrides that widen the declarative rule!
        let effective_target = match (&rule.target, &host_override) {
            (Some(rule_target), Some(req_target)) => {
                if !is_scope_attenuation(rule_target, req_target) {
                    return Err(PolicyError::InvalidAttenuation(format!(
                        "requested target `{req_target}` widens rule target `{rule_target}`"
                    )));
                }
                Some(req_target.clone())
            }
            (Some(rule_target), None) => Some(rule_target.clone()),
            (None, Some(req_target)) => Some(req_target.clone()),
            (None, None) => None,
        };

        let effective_methods = match &methods_override {
            Some(req_methods) => {
                if !rule.methods.is_empty() && !are_methods_attenuation(&rule.methods, req_methods)
                {
                    return Err(PolicyError::InvalidAttenuation(
                        "requested HTTP methods widen declarative rule methods".to_owned(),
                    ));
                }
                if req_methods.is_empty() || req_methods.iter().any(String::is_empty) {
                    return Err(PolicyError::InvalidAttenuation(
                        "requested HTTP methods must be non-empty".to_owned(),
                    ));
                }
                req_methods.clone()
            }
            None => rule.methods.clone(),
        };

        let ttl_secs = ttl_override
            .map(|t| t.min(rule.default_ttl_secs).max(1))
            .unwrap_or(rule.default_ttl_secs.max(1));
        let max_uses = match (rule.default_max_uses, max_uses_override) {
            (Some(def), Some(req)) => Some(req.min(def).max(1)),
            (Some(def), None) => Some(def.max(1)),
            (None, Some(req)) => Some(req.max(1)),
            (None, None) => None,
        };

        if rule.approval_tier == ApprovalTier::Auto {
            let grant = {
                let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
                table.mint_lease(LeaseRequest {
                    cap_id: cap_id.clone(),
                    verb,
                    caller_uid,
                    thread_id: session_id.to_owned(),
                    session_id: session_id.to_owned(),
                    target_scope: effective_target,
                    methods: effective_methods,
                    fill_binding,
                    ttl_secs,
                    max_uses,
                    approved_by_key_id: None,
                })?
            };
            let lease_token = grant.token.to_b64url();
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: host_override,
                method: None,
                path_template: rule.target,
                header_slot: None,
                decision: DecisionCode::Ok,
                lease_id: Some(grant.lease_id),
                approving_key_id: None,
            });
            return Ok(RequestOutcome::Granted {
                lease: grant.summary,
                lease_token,
            });
        }

        // Tier 2: SignedApproval required
        let cfg = self.config.read().map_err(|_| PolicyError::Rng)?.clone();
        let enrolled_keys = load_verified_enrolled_keys(&cfg)
            .map_err(|_| PolicyError::NeedsApproval(cap_id.clone()))?;
        let enrolled_ids: Vec<String> = enrolled_keys.into_iter().map(|k| k.key_id).collect();

        let target_str = approval_target_display
            .or_else(|| effective_target.clone())
            .unwrap_or_else(|| cap_id.as_str().to_owned());
        // S4: Always serialize a positive `maxUses` (>= 1) in `CapabilityApprovalPayload`!
        let positive_max_uses = max_uses.unwrap_or(1).max(1);

        let spec = CapabilityApprovalSpec {
            id: cap_id.clone(),
            verb: verb.as_str().to_owned(),
            target: target_str,
            methods: effective_methods.clone(),
            lease_ttl_secs: ttl_secs,
            max_uses: positive_max_uses,
        };
        let (payload, canonical_bytes) = build_capability_approval_payload(
            &cfg,
            &self.broker_key_id,
            caller_uid,
            session_id,
            spec,
            enrolled_ids,
            300,
        )
        .map_err(|_| PolicyError::NeedsApproval(cap_id.clone()))?;

        // S20: High-entropy random request ID (`r_<32 random hex>`)
        let rand_id = random_bytes::<16>().map_err(|_| PolicyError::Rng)?;
        let request_id = format!("r_{}", hex::encode(rand_id));
        let expires_at = payload.expires_at;
        let notify = Arc::new(Notify::new());

        {
            let mut pending = self
                .pending_approvals
                .lock()
                .map_err(|_| PolicyError::Rng)?;
            prune_expired_pending(&mut pending);
            pending.insert(
                request_id.clone(),
                PendingApproval {
                    request_id: request_id.clone(),
                    kind: PendingApprovalKind::CapabilityLease,
                    cap_id: cap_id.clone(),
                    verb,
                    session_id: session_id.to_owned(),
                    caller_uid,
                    canonical_payload: canonical_bytes.clone(),
                    expires_at,
                    lease_ttl_secs: ttl_secs,
                    max_uses: Some(positive_max_uses),
                    target_scope: effective_target,
                    methods: effective_methods,
                    fill_binding,
                    resolution: PendingResolution::Pending,
                    notify,
                },
            );
        }

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.to_owned(),
            caller_uid,
            session_id: session_id.to_owned(),
            cap_id: cap_id.as_str().to_owned(),
            dest_host: host_override,
            method: None,
            path_template: rule.target,
            header_slot: None,
            decision: DecisionCode::NeedsApproval,
            lease_id: None,
            approving_key_id: None,
        });

        // S4: If `T3_ELEVATION_SOCKET` is configured, speak T3's exact `request` -> `response`/`cancel` -> `result` protocol!
        if let Some(relay_sock) = cfg.effective_t3_socket() {
            let state_clone = Arc::clone(self);
            let req_id_clone = request_id.clone();
            let payload_b64url = b64::encode(&canonical_bytes);
            let wait_secs = expires_at
                .saturating_sub(Utc::now().timestamp())
                .clamp(1, 305) as u64;
            tokio::spawn(async move {
                let st_for_cb = Arc::clone(&state_clone);
                let rid_for_cb = req_id_clone.clone();
                let p_for_cb = payload_b64url.clone();
                let outcome = exchange_elevation_relay(
                    &relay_sock,
                    &payload_b64url,
                    Duration::from_secs(wait_secs),
                    move |resp| {
                        st_for_cb
                            .deliver_signed_approval_with_outcome(&rid_for_cb, &p_for_cb, &resp)
                            .map(|_| ())
                    },
                )
                .await;
                match outcome {
                    ElevationRelayOutcome::Approved => {}
                    ElevationRelayOutcome::Denied(reason)
                    | ElevationRelayOutcome::Cancelled(reason)
                    | ElevationRelayOutcome::BadSignature(reason) => {
                        state_clone.deny_pending_approval(&req_id_clone, &reason);
                    }
                    ElevationRelayOutcome::Expired(reason) => {
                        state_clone.expire_pending_approval(&req_id_clone, &reason);
                    }
                }
            });
        }

        Ok(RequestOutcome::Pending {
            request_id,
            expires_at,
        })
    }

    /// Locally verifies a hardware-signed `ApprovalResponse` against `keys_dir` and atomically
    /// consumes the single-use `PendingApproval` to mint the capability lease (S8).
    pub fn deliver_signed_approval(
        &self,
        request_id: &str,
        payload_b64url: &str,
        response: &ApprovalResponse,
    ) -> Result<LeaseSummary, DaemonError> {
        self.deliver_signed_approval_with_outcome(request_id, payload_b64url, response)
            .map_err(|(_, msg)| DaemonError::Approval(msg))
    }

    /// Verifies and consumes a pending approval, returning T3 `result.outcome` string on failure.
    pub fn deliver_signed_approval_with_outcome(
        &self,
        request_id: &str,
        payload_b64url: &str,
        response: &ApprovalResponse,
    ) -> Result<LeaseSummary, (&'static str, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| ("denied", "config lock poisoned".to_owned()))?
            .clone();

        let supplied_bytes = b64::decode(payload_b64url)
            .ok_or_else(|| ("invalid_encoding", "invalid base64url payload".to_owned()))?;

        // S8: Atomically check `Pending` state and reserve `InFlight` under lock so replays
        // or concurrent deliveries (or deliveries after denial/expiry) are ALWAYS rejected!
        let (
            expected_payload,
            expires_at,
            approval_kind,
            cap_id,
            verb,
            session_id,
            caller_uid,
            ttl_secs,
            max_uses,
            target_scope,
            methods,
            fill_binding,
            notify,
        ) = {
            let mut guard = self
                .pending_approvals
                .lock()
                .map_err(|_| ("denied", "pending lock poisoned".to_owned()))?;
            let pending = guard
                .get_mut(request_id)
                .ok_or_else(|| ("denied", format!("unknown approval request `{request_id}`")))?;
            match &pending.resolution {
                PendingResolution::Pending => {}
                PendingResolution::Expired => {
                    return Err(("expired", "approval request has expired".to_owned()));
                }
                PendingResolution::Approved { .. }
                | PendingResolution::AdminApproved { .. }
                | PendingResolution::Denied(_)
                | PendingResolution::InFlight => {
                    return Err((
                        "denied",
                        "approval request already consumed or resolved".to_owned(),
                    ));
                }
            }
            if Utc::now().timestamp() >= pending.expires_at {
                pending.resolution = PendingResolution::Expired;
                return Err(("expired", "approval request has expired".to_owned()));
            }
            if supplied_bytes != pending.canonical_payload {
                return Err((
                    "bad_signature",
                    "approval payload mismatch with pending request".to_owned(),
                ));
            }
            pending.resolution = PendingResolution::InFlight;
            (
                pending.canonical_payload.clone(),
                pending.expires_at,
                pending.kind.clone(),
                pending.cap_id.clone(),
                pending.verb,
                pending.session_id.clone(),
                pending.caller_uid,
                pending.lease_ttl_secs,
                pending.max_uses,
                pending.target_scope.clone(),
                pending.methods.clone(),
                pending.fill_binding.clone(),
                Arc::clone(&pending.notify),
            )
        };

        // CRITICAL: Hardware signature verification under `latch-capability-v1\0`
        let approving_key_id =
            match verify_capability_approval_locally(&cfg, &expected_payload, expires_at, response)
            {
                Ok(kid) => kid,
                Err(err) => {
                    if let Ok(mut guard) = self.pending_approvals.lock()
                        && let Some(p) = guard.get_mut(request_id)
                        && matches!(p.resolution, PendingResolution::InFlight)
                    {
                        p.resolution = if err == VerifyError::Expired {
                            PendingResolution::Expired
                        } else {
                            PendingResolution::Pending
                        };
                    }
                    let outcome = match err {
                        VerifyError::Expired => "expired",
                        VerifyError::UnsupportedAlg
                        | VerifyError::UnknownKey
                        | VerifyError::BadSignature => "bad_signature",
                    };
                    return Err((
                        outcome,
                        format!("signature verification failed: {}", err.as_str()),
                    ));
                }
            };

        if let PendingApprovalKind::AdminAction { action, target } = approval_kind {
            let raw_tok = random_bytes::<32>()
                .map_err(|_| ("denied", "failed generating approval token".to_owned()))?;
            let approval_token = b64::encode(&raw_tok);
            let token_hash: [u8; 32] = Sha256::digest(approval_token.as_bytes()).into();
            let now = Utc::now().timestamp();
            {
                let mut tokens = self
                    .admin_approval_tokens
                    .lock()
                    .map_err(|_| ("denied", "admin approval token lock poisoned".to_owned()))?;
                tokens.retain(|t| !t.consumed && t.expires_at_unix > now);
                tokens.push(AdminApprovalTokenRow {
                    token_hash,
                    action,
                    target: target.clone(),
                    approving_key_id: approving_key_id.clone(),
                    expires_at_unix: now.saturating_add(120),
                    consumed: false,
                });
            }
            if let Ok(mut guard) = self.pending_approvals.lock()
                && let Some(p) = guard.get_mut(request_id)
            {
                p.resolution = PendingResolution::AdminApproved {
                    approval_token: Some(approval_token),
                    approving_key_id: approving_key_id.clone(),
                };
            }
            notify.notify_waiters();

            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: now,
                thread_id: session_id.clone(),
                caller_uid,
                session_id: session_id.clone(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: Some(target),
                method: Some(format!("admin_approve:{}", action.as_str())),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::Ok,
                lease_id: None,
                approving_key_id: Some(approving_key_id.clone()),
            });

            return Ok(LeaseSummary {
                lease_id: format!("admin_{request_id}"),
                cap_id,
                verb,
                thread_id: session_id,
                remaining_ttl_secs: 120,
                remaining_uses: Some(1),
                approved_by_key_id: Some(approving_key_id),
            });
        }

        let grant = {
            let mut table = self
                .cap_table
                .lock()
                .map_err(|_| ("denied", "cap_table lock poisoned".to_owned()))?;
            match table.mint_lease(LeaseRequest {
                cap_id: cap_id.clone(),
                verb,
                caller_uid,
                thread_id: session_id.clone(),
                session_id: session_id.clone(),
                target_scope,
                methods,
                fill_binding,
                ttl_secs,
                max_uses,
                approved_by_key_id: Some(approving_key_id.clone()),
            }) {
                Ok(g) => g,
                Err(e) => {
                    if let Ok(mut guard) = self.pending_approvals.lock()
                        && let Some(p) = guard.get_mut(request_id)
                        && matches!(p.resolution, PendingResolution::InFlight)
                    {
                        p.resolution = PendingResolution::Denied(e.to_string());
                    }
                    notify.notify_waiters();
                    return Err(("denied", e.to_string()));
                }
            }
        };

        let lease_token = grant.token.to_b64url();
        if let Ok(mut guard) = self.pending_approvals.lock()
            && let Some(p) = guard.get_mut(request_id)
        {
            p.resolution = PendingResolution::Approved {
                lease: grant.summary.clone(),
                lease_token: Some(lease_token),
            };
        }
        notify.notify_waiters();

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: session_id.clone(),
            caller_uid,
            session_id,
            cap_id: cap_id.as_str().to_owned(),
            dest_host: None,
            method: Some("approve".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: Some(grant.lease_id),
            approving_key_id: Some(approving_key_id),
        });

        Ok(grant.summary)
    }

    /// Returns the canonical approval payload bytes for a pending request (value-free metadata).
    pub fn pending_payload_bytes(&self, request_id: &str) -> Option<Vec<u8>> {
        self.pending_approvals
            .lock()
            .ok()?
            .get(request_id)
            .map(|p| p.canonical_payload.clone())
    }

    pub fn deny_pending_approval(&self, request_id: &str, reason: &str) {
        let mut notify_opt = None;
        let mut audit_info = None;
        if let Ok(mut guard) = self.pending_approvals.lock()
            && let Some(p) = guard.get_mut(request_id)
            && matches!(p.resolution, PendingResolution::Pending)
        {
            p.resolution = PendingResolution::Denied(reason.to_owned());
            notify_opt = Some(Arc::clone(&p.notify));
            audit_info = Some((p.session_id.clone(), p.cap_id.clone(), p.caller_uid));
        }
        if let Some((session_id, cap_id, caller_uid)) = audit_info {
            // S20: Key denial cooldown by OS-verified `caller_uid`!
            if let Ok(mut table) = self.cap_table.lock() {
                table.record_denial(caller_uid, &cap_id);
            }
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.clone(),
                caller_uid,
                session_id,
                cap_id: cap_id.as_str().to_owned(),
                dest_host: None,
                method: Some("deny".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::Denied,
                lease_id: None,
                approving_key_id: None,
            });
        }
        if let Some(n) = notify_opt {
            n.notify_waiters();
        }
    }

    pub fn expire_pending_approval(&self, request_id: &str, _reason: &str) {
        let mut notify_opt = None;
        if let Ok(mut guard) = self.pending_approvals.lock()
            && let Some(p) = guard.get_mut(request_id)
            && matches!(p.resolution, PendingResolution::Pending)
        {
            p.resolution = PendingResolution::Expired;
            notify_opt = Some(Arc::clone(&p.notify));
        }
        if let Some(n) = notify_opt {
            n.notify_waiters();
        }
    }

    pub async fn wait_for_approval(
        &self,
        request_id: &str,
        timeout_secs: u64,
    ) -> PendingResolution {
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(timeout_secs.clamp(1, 300));

        loop {
            let notify = {
                let Ok(mut guard) = self.pending_approvals.lock() else {
                    return PendingResolution::Denied("internal state error".to_owned());
                };
                let Some(p) = guard.get_mut(request_id) else {
                    return PendingResolution::Denied(format!(
                        "unknown approval request `{request_id}`"
                    ));
                };
                match &mut p.resolution {
                    PendingResolution::Pending | PendingResolution::InFlight => {
                        if Utc::now().timestamp() >= p.expires_at {
                            p.resolution = PendingResolution::Expired;
                            return PendingResolution::Expired;
                        }
                        Arc::clone(&p.notify)
                    }
                    PendingResolution::Approved { lease, lease_token } => {
                        // S1: Return the minted `LeaseToken` ONCE when first observed.
                        let token_once = lease_token.take();
                        return PendingResolution::Approved {
                            lease: lease.clone(),
                            lease_token: token_once,
                        };
                    }
                    PendingResolution::AdminApproved {
                        approval_token,
                        approving_key_id,
                    } => {
                        let token_once = approval_token.take();
                        return PendingResolution::AdminApproved {
                            approval_token: token_once,
                            approving_key_id: approving_key_id.clone(),
                        };
                    }
                    PendingResolution::Denied(r) => return PendingResolution::Denied(r.clone()),
                    PendingResolution::Expired => return PendingResolution::Expired,
                }
            };

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return PendingResolution::Expired;
            }
            let _ = tokio::time::timeout(deadline - now, notify.notified()).await;
        }
    }

    /// Resolves ephemeral env vars + scrub values for `latch run <cap> -- <cmd...>`.
    /// SignedApproval caps MUST present a valid `LeaseToken` (S28), never an unverified `session_id`.
    pub fn resolve_exec_env(
        &self,
        caller_uid: u32,
        session_id: &str,
        cap_ids: &[CapId],
        lease_token: Option<&str>,
    ) -> Result<(BTreeMap<String, String>, Vec<String>), PolicyError> {
        if session_id.is_empty() {
            let first = cap_ids
                .first()
                .cloned()
                .unwrap_or_else(|| CapId::new("exec").unwrap_or_else(|_| unreachable!()));
            return Err(PolicyError::NeedsApproval(first));
        }
        let cfg = self.config.read().map_err(|_| PolicyError::Rng)?.clone();

        let mut env_map = BTreeMap::new();
        let mut scrub_values = Vec::new();

        for cap_id in cap_ids {
            let lease_summary = {
                let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
                let rule = table.check_rule(cap_id, CapVerb::ExecInject)?.clone();
                match rule.approval_tier {
                    ApprovalTier::Auto => None,
                    ApprovalTier::SignedApproval => {
                        let raw_tok = lease_token
                            .filter(|t| !t.is_empty())
                            .ok_or_else(|| PolicyError::NeedsApproval(cap_id.clone()))?;
                        let tok =
                            LeaseToken::from_b64url(raw_tok).ok_or(PolicyError::InvalidToken)?;
                        let auth =
                            table.authorize_use(&tok, cap_id, CapVerb::ExecInject, None, None)?;
                        Some(auth)
                    }
                    ApprovalTier::Deny => return Err(PolicyError::Denied(cap_id.clone())),
                }
            };
            let cap_cfg = cfg
                .capabilities
                .iter()
                .find(|c| c.id == cap_id.as_str())
                .ok_or_else(|| PolicyError::UnknownCapability(cap_id.clone()))?;
            let env_name = cap_cfg
                .env_var
                .clone()
                .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?;
            let item_id = cap_cfg
                .vault_item_id
                .as_deref()
                .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?;

            let secret_val = {
                let guard = self.vault_store.lock().map_err(|_| PolicyError::Rng)?;
                let store = guard.as_ref().ok_or(PolicyError::Rng)?;
                let item = load_cached_item(store, item_id)
                    .map_err(|_| PolicyError::Rng)?
                    .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?;
                extract_secret_value(&item, cap_cfg.vault_field.as_deref())
                    .ok_or_else(|| PolicyError::Denied(cap_id.clone()))?
            };

            scrub_values.push(secret_val.clone());
            env_map.insert(env_name, secret_val);

            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: session_id.to_owned(),
                caller_uid,
                session_id: session_id.to_owned(),
                cap_id: cap_id.as_str().to_owned(),
                dest_host: None,
                method: Some("exec_inject".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::Ok,
                lease_id: lease_summary.map(|l| l.summary.lease_id),
                approving_key_id: None,
            });
        }

        Ok((env_map, scrub_values))
    }

    /// Authorizes a `betake` blind-fill/passkey request bound to `(origin, item_id, nonce)` (S9).
    fn authorize_browser_fill_or_auto(
        &self,
        session_id: &str,
        cap_id: &CapId,
        binding: &BrowserFillBinding,
    ) -> Result<Option<AuthorizedLease>, PolicyError> {
        let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
        let rule = table.check_rule(cap_id, CapVerb::BrowserFill)?.clone();
        if let Some(rule_target) = &rule.target
            && !is_scope_attenuation(rule_target, &binding.origin)
        {
            return Err(PolicyError::ScopeMismatch {
                expected: rule_target.clone(),
                actual: binding.origin.clone(),
            });
        }
        match rule.approval_tier {
            ApprovalTier::Auto => Ok(None),
            ApprovalTier::SignedApproval => {
                let auth = table.authorize_browser_fill(session_id, cap_id, binding)?;
                Ok(Some(auth))
            }
            ApprovalTier::Deny => Err(PolicyError::Denied(cap_id.clone())),
        }
    }

    /// Resolves the `CapId` for a browser-fill or passkey request, registering a dynamic
    /// `betake.vault.<prefix>` rule when `allow_vault_browser_fill` is enabled and no static
    /// capability matches. Items bound only to non-`browser_fill` static capabilities are
    /// service credentials and never receive a dynamic rule.
    fn resolve_browser_fill_cap_id(
        &self,
        cfg: &DaemonConfig,
        fill_binding: ItemFillBinding<'_>,
        item: &VaultItem,
    ) -> Result<CapId, FillFailureCode> {
        match fill_binding {
            ItemFillBinding::Static(cap_cfg) => {
                if !cap_cfg.browser_fillable {
                    return Err(FillFailureCode::Forbidden);
                }
                return CapId::new(cap_cfg.id.clone()).map_err(|_| FillFailureCode::BrokerError);
            }
            ItemFillBinding::ServiceCredential => return Err(FillFailureCode::Forbidden),
            ItemFillBinding::Dynamic => {}
        }
        if !cfg.daemon.allow_vault_browser_fill {
            return Err(FillFailureCode::Forbidden);
        }
        let cid = dynamic_vault_cap_id(&item.id).map_err(|_| FillFailureCode::BrokerError)?;
        let tier = dynamic_browser_fill_tier(item);
        let mut table = self
            .cap_table
            .lock()
            .map_err(|_| FillFailureCode::BrokerError)?;
        table.register_rule(CatalogRule {
            id: cid.clone(),
            verb: CapVerb::BrowserFill,
            description: format!("Dynamic vault browser fill for {}", item.name),
            target: None,
            methods: Vec::new(),
            approval_tier: tier,
            state: PendingState::Active,
            default_ttl_secs: 300,
            default_max_uses: Some(DYNAMIC_BROWSER_FILL_MAX_USES),
        });
        Ok(cid)
    }

    fn list_origin_summaries_sync(
        &self,
        req_id: &str,
        cfg: &DaemonConfig,
        matcher: &OriginMatcher,
        page_origin: &str,
    ) -> Result<Vec<OriginItemSummary>, FillFailureResponse> {
        let guard = self.vault_store.lock().map_err(|_| {
            fill_err(
                req_id,
                FillFailureCode::BrokerError,
                None,
                "vault lock poisoned",
            )
        })?;
        let Some(store) = guard.as_ref() else {
            return Err(fill_err(
                req_id,
                FillFailureCode::Locked,
                None,
                "vault is locked; run `latch vault unlock`",
            ));
        };

        let fillable_metas = store
            .list_browser_fillable()
            .map_err(|e| fill_err(req_id, FillFailureCode::BrokerError, None, &e.to_string()))?;

        let mut exact = Vec::new();
        let mut base_domain = Vec::new();
        for meta in fillable_metas {
            let Ok(Some(item)) = load_cached_item(store, &meta.item_id) else {
                continue;
            };
            let Some(origin_match) = item_matching_origin(&item, page_origin, matcher) else {
                continue;
            };

            let requires_approval = match item_fill_binding(cfg, &item.id) {
                ItemFillBinding::Static(c) => {
                    if !c.browser_fillable {
                        continue;
                    }
                    if !static_target_allows_origin(c.target.as_deref(), &origin_match.page_origin)
                    {
                        continue;
                    }
                    c.approval_tier == ApprovalTier::SignedApproval
                }
                ItemFillBinding::ServiceCredential => continue,
                ItemFillBinding::Dynamic => {
                    if !cfg.daemon.allow_vault_browser_fill {
                        continue;
                    }
                    dynamic_browser_fill_tier(&item) != ApprovalTier::Auto
                }
            };

            let non_empty = |v: Option<&str>| v.is_some_and(|s| !s.is_empty());
            let mut fields = Vec::new();
            let mut has_passkey = false;
            if let Some(login) = &item.login {
                if non_empty(login.username.as_deref()) {
                    fields.push("username".to_owned());
                }
                if non_empty(login.password.as_deref()) {
                    fields.push("password".to_owned());
                }
                if non_empty(login.totp.as_deref()) {
                    fields.push("totp".to_owned());
                }
                has_passkey = !login.passkeys.is_empty();
            }
            for f in &item.fields {
                if !is_internal_latch_field(&f.name) && !f.value.is_empty() {
                    fields.push(format!("field:{}", f.name));
                }
            }
            if fields.is_empty() && !has_passkey {
                continue;
            }

            let bucket = match origin_match.match_kind {
                OriginMatchKind::Exact => &mut exact,
                OriginMatchKind::BaseDomain { .. } => &mut base_domain,
            };
            // CRITICAL betake wire compatibility: ALWAYS emit canonical `page_origin`, never saved URI.
            bucket.push(OriginItemSummary {
                item_id: item.id.clone(),
                name: item.name.clone(),
                origin: origin_match.page_origin,
                fields,
                has_passkey,
                requires_approval,
            });
        }
        // Exact-origin candidates shadow PSL base-domain siblings; base-domain matches are only a fallback.
        Ok(if exact.is_empty() { base_domain } else { exact })
    }

    // -----------------------------------------------------------------------
    // `betake.sock` blind-fill & passkey resolution
    // -----------------------------------------------------------------------

    pub async fn betake_list_for_origin(
        &self,
        req: &ListForOriginRequest,
    ) -> Result<ListForOriginResponse, FillFailureResponse> {
        self.betake_list_for_origin_with_sync_timeout(req, Duration::from_secs(8))
            .await
    }

    pub async fn betake_list_for_origin_with_sync_timeout(
        &self,
        req: &ListForOriginRequest,
        sync_timeout: Duration,
    ) -> Result<ListForOriginResponse, FillFailureResponse> {
        let cfg = self
            .config
            .read()
            .map_err(|_| {
                fill_err(
                    &req.id,
                    FillFailureCode::BrokerError,
                    None,
                    "config lock poisoned",
                )
            })?
            .clone();
        let matcher = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: cfg.daemon.allow_loopback_http,
        });

        if matcher
            .verify_exact_origin(&req.origin, &req.frame_origin)
            .is_err()
        {
            return Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "frame_origin does not exactly match page origin",
            ));
        }

        let mut summaries =
            self.list_origin_summaries_sync(&req.id, &cfg, &matcher, &req.origin)?;

        // On-demand Bitwarden sync when local cache misses and sealed UserKey creds exist (rate-limited >= 30s, bounded timeout).
        if summaries.is_empty() && self.has_stored_auto_sync_creds() {
            match tokio::time::timeout(
                sync_timeout,
                self.try_auto_sync_if_configured(Duration::from_secs(30)),
            )
            .await
            {
                Ok(Ok(true)) => {
                    summaries =
                        self.list_origin_summaries_sync(&req.id, &cfg, &matcher, &req.origin)?;
                }
                Ok(Ok(false)) => {}
                Ok(Err(e)) => {
                    tracing::warn!("on-demand bitwarden auto-sync failed: {e}");
                }
                Err(_) => {
                    tracing::warn!(
                        "on-demand bitwarden auto-sync timed out after {}ms",
                        sync_timeout.as_millis()
                    );
                }
            }
        }

        Ok(ListForOriginResponse {
            v: 1,
            id: req.id.clone(),
            ok: true,
            items: summaries,
        })
    }

    pub fn betake_resolve_fill(
        self: &Arc<Self>,
        caller_uid: u32,
        req: &ResolveFillRequest,
    ) -> ResolveFillResponse {
        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => {
                return ResolveFillResponse::Err(fill_err(
                    &req.id,
                    FillFailureCode::BrokerError,
                    None,
                    "config lock poisoned",
                ));
            }
        };
        let matcher = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: cfg.daemon.allow_loopback_http,
        });

        let item = {
            let Ok(guard) = self.vault_store.lock() else {
                return ResolveFillResponse::Err(fill_err(
                    &req.id,
                    FillFailureCode::BrokerError,
                    None,
                    "vault lock poisoned",
                ));
            };
            let Some(store) = guard.as_ref() else {
                return ResolveFillResponse::Err(fill_err(
                    &req.id,
                    FillFailureCode::Locked,
                    None,
                    "vault is locked; unlock latchd first",
                ));
            };
            match load_cached_item(store, &req.item_id) {
                Ok(Some(i)) => i,
                Ok(None) => {
                    return ResolveFillResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::NotFound,
                        None,
                        "credential item not found in agent vault scope",
                    ));
                }
                Err(e) => {
                    return ResolveFillResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::BrokerError,
                        None,
                        &e.to_string(),
                    ));
                }
            }
        };

        // 1. Enforce `browser_fillable` flag (Vault item AND optional policy); service credentials never fill.
        let fill_binding = item_fill_binding(&cfg, &item.id);
        let cap_cfg_opt = fill_binding.static_cap();

        let service_credential = matches!(fill_binding, ItemFillBinding::ServiceCredential);
        let policy_fillable = cap_cfg_opt.is_none_or(|c| c.browser_fillable);
        if !item.browser_fillable || !policy_fillable || service_credential {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg_opt.map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
                dest_host: Some(req.origin.clone()),
                method: Some("resolve_fill".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::Denied,
                lease_id: None,
                approving_key_id: None,
            });
            return ResolveFillResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                if service_credential {
                    "item is bound to a non-browser_fill capability"
                } else {
                    "item is not marked browser_fillable"
                },
            ));
        }

        // 2. Enforce PSL/exact credential URI match + strict exact frame_origin and form_action_origin!
        let Some(origin_match) = item_matching_origin(&item, &req.origin, &matcher) else {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg_opt.map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
                dest_host: Some(req.origin.clone()),
                method: Some("resolve_fill".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::OriginMismatch,
                lease_id: None,
                approving_key_id: None,
            });
            return ResolveFillResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "requested origin does not match credential URI",
            ));
        };
        if matcher
            .verify_blind_fill_origins(
                &origin_match.saved_origin,
                &req.origin,
                &req.frame_origin,
                &req.form_action_origin,
            )
            .is_err()
        {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg_opt.map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
                dest_host: Some(req.origin.clone()),
                method: Some("resolve_fill".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::OriginMismatch,
                lease_id: None,
                approving_key_id: None,
            });
            return ResolveFillResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "frame_origin and form_action_origin must exactly match page origin",
            ));
        }

        if let Some(cap_cfg) = cap_cfg_opt
            && !static_target_allows_origin(cap_cfg.target.as_deref(), &origin_match.page_origin)
        {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg.id.clone(),
                dest_host: Some(req.origin.clone()),
                method: Some("resolve_fill".to_owned()),
                path_template: cap_cfg.target.clone(),
                header_slot: None,
                decision: DecisionCode::OriginMismatch,
                lease_id: None,
                approving_key_id: None,
            });
            return ResolveFillResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "requested origin is outside static browser_fill capability target",
            ));
        }

        // 3. Resolve static or dynamic browser_fill capability and enforce approval policy (S9).
        let cid = match self.resolve_browser_fill_cap_id(&cfg, fill_binding, &item) {
            Ok(cid) => cid,
            Err(code) => {
                return ResolveFillResponse::Err(fill_err(
                    &req.id,
                    code,
                    None,
                    "no browser_fill capability configured for this item",
                ));
            }
        };

        // Always bind to canonical `page_origin`!
        let binding = BrowserFillBinding {
            origin: origin_match.page_origin.clone(),
            item_id: item.id.clone(),
            nonce: req.nonce.clone(),
        };
        let lease_id_used =
            match self.authorize_browser_fill_or_auto(&req.session_id, &cid, &binding) {
                Ok(summary) => summary.map(|s| s.summary.lease_id),
                Err(
                    PolicyError::NeedsApproval(_)
                    | PolicyError::UsesExhausted(_)
                    | PolicyError::LeaseExpired(_),
                ) => {
                    let approval_target = format_browser_fill_target(&origin_match, &item.name);
                    let req_id_opt = match self.request_capability_with_target_display(
                        caller_uid,
                        &req.session_id,
                        cid.clone(),
                        CapVerb::BrowserFill,
                        Some(origin_match.page_origin.clone()),
                        None,
                        None,
                        None,
                        Some(binding),
                        Some(approval_target),
                    ) {
                        Ok(RequestOutcome::Pending { request_id, .. }) => Some(request_id),
                        _ => None,
                    };
                    return ResolveFillResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::NeedsApproval,
                        req_id_opt,
                        "signed hardware approval required for blind fill",
                    ));
                }
                Err(e) => {
                    return ResolveFillResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::Denied,
                        None,
                        &e.to_string(),
                    ));
                }
            };
        let cap_id_label = cid.as_str().to_owned();

        // 4. Resolve requested fields
        let mut values = ResolvedFillValues {
            username: None,
            password: None,
            totp: None,
            custom: BTreeMap::new(),
        };
        let mut scrub_values = Vec::new();
        let login = item.login.as_ref();

        for field in &req.fields {
            match field.as_str() {
                "username" => {
                    if let Some(u) = login.and_then(|l| l.username.clone()) {
                        scrub_values.push(u.clone());
                        values.username = Some(u);
                    }
                }
                "password" => {
                    if let Some(p) = login.and_then(|l| l.password.clone()) {
                        scrub_values.push(p.clone());
                        values.password = Some(p);
                    }
                }
                "totp" => {
                    let Some(totp_seed) = login.and_then(|l| l.totp.as_deref()) else {
                        return ResolveFillResponse::Err(fill_err(
                            &req.id,
                            FillFailureCode::NoTotp,
                            None,
                            "credential has no TOTP secret configured",
                        ));
                    };
                    let Ok(totp_cfg) = TotpConfig::parse(totp_seed) else {
                        return ResolveFillResponse::Err(fill_err(
                            &req.id,
                            FillFailureCode::BrokerError,
                            None,
                            "invalid TOTP secret format",
                        ));
                    };
                    let now_secs = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
                    let Ok(code) = totp_cfg.generate_at(now_secs) else {
                        return ResolveFillResponse::Err(fill_err(
                            &req.id,
                            FillFailureCode::BrokerError,
                            None,
                            "failed generating TOTP code",
                        ));
                    };
                    scrub_values.push(code.clone());
                    values.totp = Some(code);
                }
                other => {
                    let custom_name = other.strip_prefix("field:").unwrap_or(other);
                    if let Some(f) = item.fields.iter().find(|f| f.name == custom_name) {
                        scrub_values.push(f.value.clone());
                        values
                            .custom
                            .insert(custom_name.to_owned(), f.value.clone());
                    }
                }
            }
        }

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: req.session_id.clone(),
            caller_uid,
            session_id: req.session_id.clone(),
            cap_id: cap_id_label,
            dest_host: Some(req.origin.clone()),
            method: Some("resolve_fill".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: lease_id_used,
            approving_key_id: None,
        });

        ResolveFillResponse::Ok(ResolveFillSuccess {
            v: 1,
            id: req.id.clone(),
            ok: true,
            item_id: item.id.clone(),
            origin: origin_match.page_origin,
            values,
            scrub_values,
        })
    }

    pub fn betake_resolve_passkey(
        self: &Arc<Self>,
        caller_uid: u32,
        req: &ResolvePasskeyRequest,
    ) -> ResolvePasskeyResponse {
        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => {
                return ResolvePasskeyResponse::Err(fill_err(
                    &req.id,
                    FillFailureCode::BrokerError,
                    None,
                    "config lock poisoned",
                ));
            }
        };
        let matcher = OriginMatcher::new(OriginPolicy {
            allow_loopback_http: cfg.daemon.allow_loopback_http,
        });

        let item = {
            let Ok(guard) = self.vault_store.lock() else {
                return ResolvePasskeyResponse::Err(fill_err(
                    &req.id,
                    FillFailureCode::BrokerError,
                    None,
                    "vault lock poisoned",
                ));
            };
            let Some(store) = guard.as_ref() else {
                return ResolvePasskeyResponse::Err(fill_err(
                    &req.id,
                    FillFailureCode::Locked,
                    None,
                    "vault is locked",
                ));
            };
            match load_cached_item(store, &req.item_id) {
                Ok(Some(i)) => i,
                Ok(None) => {
                    return ResolvePasskeyResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::NotFound,
                        None,
                        "item not found",
                    ));
                }
                Err(e) => {
                    return ResolvePasskeyResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::BrokerError,
                        None,
                        &e.to_string(),
                    ));
                }
            }
        };

        let fill_binding = item_fill_binding(&cfg, &item.id);
        let cap_cfg_opt = fill_binding.static_cap();

        if !item.browser_fillable || matches!(fill_binding, ItemFillBinding::ServiceCredential) {
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                "item is not authorized for browser passkey resolution",
            ));
        }

        // S21: Verify `rp_id` covers `origin` via `webauthn_site(rp_id, origin)`.
        if webauthn_site(&req.rp_id, &req.origin).is_none() {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg_opt.map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
                dest_host: Some(req.origin.clone()),
                method: Some("resolve_passkey".to_owned()),
                path_template: None,
                header_slot: None,
                decision: DecisionCode::OriginMismatch,
                lease_id: None,
                approving_key_id: None,
            });
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "rp_id does not validly cover origin",
            ));
        }

        let Some(origin_match) = item_matching_origin(&item, &req.origin, &matcher) else {
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "origin does not match credential URI",
            ));
        };

        if let Some(cap_cfg) = cap_cfg_opt
            && !static_target_allows_origin(cap_cfg.target.as_deref(), &origin_match.page_origin)
        {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg.id.clone(),
                dest_host: Some(req.origin.clone()),
                method: Some("resolve_passkey".to_owned()),
                path_template: cap_cfg.target.clone(),
                header_slot: None,
                decision: DecisionCode::OriginMismatch,
                lease_id: None,
                approving_key_id: None,
            });
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "requested origin is outside static browser_fill capability target",
            ));
        }

        let cid = match self.resolve_browser_fill_cap_id(&cfg, fill_binding, &item) {
            Ok(cid) => cid,
            Err(code) => {
                return ResolvePasskeyResponse::Err(fill_err(
                    &req.id,
                    code,
                    None,
                    "no browser_fill capability configured",
                ));
            }
        };

        let binding = BrowserFillBinding {
            origin: origin_match.page_origin.clone(),
            item_id: item.id.clone(),
            nonce: req.nonce.clone(),
        };
        let lease_id_used =
            match self.authorize_browser_fill_or_auto(&req.session_id, &cid, &binding) {
                Ok(s) => s.map(|l| l.summary.lease_id),
                Err(
                    PolicyError::NeedsApproval(_)
                    | PolicyError::UsesExhausted(_)
                    | PolicyError::LeaseExpired(_),
                ) => {
                    let approval_target = format_browser_fill_target(&origin_match, &item.name);
                    let req_id_opt = match self.request_capability_with_target_display(
                        caller_uid,
                        &req.session_id,
                        cid.clone(),
                        CapVerb::BrowserFill,
                        Some(origin_match.page_origin.clone()),
                        None,
                        None,
                        None,
                        Some(binding),
                        Some(approval_target),
                    ) {
                        Ok(RequestOutcome::Pending { request_id, .. }) => Some(request_id),
                        _ => None,
                    };
                    return ResolvePasskeyResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::NeedsApproval,
                        req_id_opt,
                        "signed hardware approval required for passkey resolution",
                    ));
                }
                Err(e) => {
                    return ResolvePasskeyResponse::Err(fill_err(
                        &req.id,
                        FillFailureCode::Denied,
                        None,
                        &e.to_string(),
                    ));
                }
            };

        let passkey = item
            .login
            .as_ref()
            .and_then(|l| l.passkeys.iter().find(|pk| pk.rp_id == req.rp_id));

        let Some(pk) = passkey else {
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::NotFound,
                None,
                "no passkey matching rp_id on this item",
            ));
        };

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: req.session_id.clone(),
            caller_uid,
            session_id: req.session_id.clone(),
            cap_id: cid.as_str().to_owned(),
            dest_host: Some(req.origin.clone()),
            method: Some("resolve_passkey".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: lease_id_used,
            approving_key_id: None,
        });

        ResolvePasskeyResponse::Ok(ResolvePasskeySuccess {
            v: 1,
            id: req.id.clone(),
            ok: true,
            credential_id_b64url: pk.credential_id.clone(),
            rp_id: pk.rp_id.clone(),
            user_handle_b64url: pk.user_handle.clone(),
            private_key_pkcs8_b64url: pk.private_key_pkcs8.clone(),
            sign_count: pk.sign_count,
        })
    }

    // -----------------------------------------------------------------------
    // Local vault backend CRUD, handover manifest/export, and Tier 3 admin approvals
    // -----------------------------------------------------------------------

    #[expect(
        clippy::too_many_arguments,
        reason = "secret_set carries explicit vault item metadata, secret fields, and replace flag"
    )]
    pub fn secret_set(
        &self,
        caller_uid: u32,
        name: String,
        kind: Option<VaultItemKind>,
        uris: Vec<String>,
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        secret_value: Option<String>,
        fields: BTreeMap<String, String>,
        browser_fillable: Option<bool>,
        replace: bool,
    ) -> Result<VaultItemSummary, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        if cfg.effective_vault_backend() == VaultBackend::Bitwarden {
            return Err((
                DecisionCode::Denied,
                "forbidden: local secret mutations are disabled on bitwarden backend".to_owned(),
            ));
        }
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err((
                DecisionCode::Denied,
                "secret name must not be empty".to_owned(),
            ));
        }

        // Preserve existing item ID (and omitted fields unless `replace == true`) when updating by ID or exact name.
        let existing_item = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
            let store = guard.as_ref().ok_or_else(|| {
                (
                    DecisionCode::BrokerDown,
                    "vault is locked; unlock latchd first".to_owned(),
                )
            })?;
            let mut found = None;
            for meta in store
                .list_metadata()
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?
            {
                if meta.item_id == trimmed_name {
                    found = load_cached_item(store, &meta.item_id)
                        .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?
                        .map(|item| (item, true));
                    if found.is_some() {
                        break;
                    }
                }
                if let Ok(Some(existing)) = load_cached_item(store, &meta.item_id)
                    && existing.name == trimmed_name
                {
                    found = Some((existing, false));
                    break;
                }
            }
            found
        };
        let (existing_item, matched_by_id) = match existing_item {
            Some((item, by_id)) => (Some(item), by_id),
            None => (None, false),
        };
        let display_name = match &existing_item {
            Some(prev) if matched_by_id => prev.name.clone(),
            Some(_) | None => trimmed_name.to_owned(),
        };

        let item_id = match &existing_item {
            Some(prev) => prev.id.clone(),
            None => {
                let rand_id =
                    random_bytes::<16>().map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
                format!("local-{}", hex::encode(rand_id))
            }
        };

        let prev_for_merge = if replace {
            None
        } else {
            existing_item.as_ref()
        };

        let effective_kind = match kind {
            Some(k) => k,
            None => {
                if username.is_some() || password.is_some() || totp.is_some() || !uris.is_empty() {
                    VaultItemKind::Login
                } else if let Some(prev) = prev_for_merge {
                    VaultItemKind::from_cipher_type(prev.cipher_type, prev.login.is_some())
                } else {
                    VaultItemKind::Secret
                }
            }
        };

        let decrypted_fields: Vec<DecryptedField> = match prev_for_merge {
            Some(prev) => {
                let mut merged = prev.fields.clone();
                for (k, v) in fields {
                    if let Some(existing_field) = merged.iter_mut().find(|f| f.name == k) {
                        existing_field.value = v;
                    } else {
                        merged.push(DecryptedField {
                            name: k,
                            value: v,
                            field_type: 1,
                        });
                    }
                }
                merged
            }
            None => fields
                .into_iter()
                .map(|(k, v)| DecryptedField {
                    name: k,
                    value: v,
                    field_type: 1,
                })
                .collect(),
        };

        let prev_login = prev_for_merge.and_then(|p| p.login.as_ref());
        let has_login_material = effective_kind == VaultItemKind::Login
            || username.is_some()
            || password.is_some()
            || totp.is_some()
            || !uris.is_empty()
            || prev_login.is_some();

        let login = if has_login_material {
            let merged_username = username.or_else(|| prev_login.and_then(|l| l.username.clone()));
            let merged_password = password
                .or_else(|| {
                    if effective_kind == VaultItemKind::Login {
                        secret_value.clone()
                    } else {
                        None
                    }
                })
                .or_else(|| prev_login.and_then(|l| l.password.clone()));
            let merged_totp = totp.or_else(|| prev_login.and_then(|l| l.totp.clone()));
            let merged_uris = if uris.is_empty() {
                prev_login.map(|l| l.uris.clone()).unwrap_or_default()
            } else {
                uris.into_iter().map(DecryptedUri::domain_default).collect()
            };
            let merged_passkeys = prev_login.map(|l| l.passkeys.clone()).unwrap_or_default();
            Some(DecryptedLogin {
                username: merged_username,
                password: merged_password,
                totp: merged_totp,
                uris: merged_uris,
                passkeys: merged_passkeys,
            })
        } else {
            None
        };

        let notes = if effective_kind == VaultItemKind::Login {
            prev_for_merge.and_then(|p| p.notes.clone())
        } else {
            secret_value.or_else(|| prev_for_merge.and_then(|p| p.notes.clone()))
        };

        let fillable = browser_fillable.unwrap_or_else(|| {
            prev_for_merge.map_or(effective_kind == VaultItemKind::Login, |p| {
                p.browser_fillable
            })
        });

        let item = VaultItem {
            id: item_id,
            cipher_type: effective_kind.to_cipher_type(),
            revision_date: Utc::now().to_rfc3339(),
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: fillable,
            name: display_name,
            notes,
            login,
            fields: decrypted_fields,
        };
        let summary = vault_item_summary(&item);
        self.store_vault_item(&item)
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.secret_set".to_owned(),
            dest_host: None,
            method: Some("secret_set".to_owned()),
            path_template: Some(summary.id.clone()),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });
        Ok(summary)
    }

    pub fn secret_list(&self) -> Result<Vec<VaultItemSummary>, (DecisionCode, String)> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
        let store = guard.as_ref().ok_or_else(|| {
            (
                DecisionCode::BrokerDown,
                "vault is locked; unlock latchd first".to_owned(),
            )
        })?;
        let metas = store
            .list_metadata()
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
        let mut items = Vec::with_capacity(metas.len());
        for meta in metas {
            if let Ok(Some(item)) = load_cached_item(store, &meta.item_id) {
                items.push(vault_item_summary(&item));
            }
        }
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(items)
    }

    pub fn secret_delete(
        &self,
        caller_uid: u32,
        id_or_name: &str,
    ) -> Result<String, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        if cfg.effective_vault_backend() == VaultBackend::Bitwarden {
            return Err((
                DecisionCode::Denied,
                "forbidden: local secret mutations are disabled on bitwarden backend".to_owned(),
            ));
        }

        let target_id = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
            let store = guard.as_ref().ok_or_else(|| {
                (
                    DecisionCode::BrokerDown,
                    "vault is locked; unlock latchd first".to_owned(),
                )
            })?;
            let metas = store
                .list_metadata()
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
            let mut exact_id = None;
            let mut name_matches = Vec::new();
            for meta in metas {
                if meta.item_id == id_or_name {
                    exact_id = Some(meta.item_id);
                    break;
                }
                if let Ok(Some(item)) = load_cached_item(store, &meta.item_id)
                    && item.name == id_or_name
                {
                    name_matches.push(item.id.clone());
                }
            }
            let resolved = if let Some(id) = exact_id {
                id
            } else if name_matches.len() == 1 {
                name_matches
                    .into_iter()
                    .next()
                    .ok_or_else(|| (DecisionCode::NoCapability, "secret not found".to_owned()))?
            } else if name_matches.len() > 1 {
                return Err((
                    DecisionCode::Denied,
                    format!("multiple secrets match name `{id_or_name}`; delete by exact item id"),
                ));
            } else {
                return Err((
                    DecisionCode::NoCapability,
                    format!("secret `{id_or_name}` not found"),
                ));
            };
            store
                .delete_item(&resolved)
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
            resolved
        };

        self.rebuild_runtime_bindings()
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: "admin.secret_delete".to_owned(),
            dest_host: None,
            method: Some("secret_delete".to_owned()),
            path_template: Some(target_id.clone()),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        });
        Ok(target_id)
    }

    pub fn handover_manifest(&self) -> Result<HandoverManifest, (DecisionCode, String)> {
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        let items = self.secret_list()?;
        let audit_summary = self
            .audit_verify()
            .map_err(|e| (DecisionCode::Denied, format!("audit verify failed: {e}")))?;
        let backup_targets = cfg
            .backup
            .as_ref()
            .map(|b| {
                b.targets
                    .iter()
                    .map(|t| HandoverBackupTargetSummary {
                        name: t.name().to_owned(),
                        target_type: t.kind_str().to_owned(),
                        destination: t.destination_display(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(HandoverManifest {
            profile: cfg.effective_profile().to_owned(),
            backend: cfg.effective_vault_backend().as_str().to_owned(),
            capabilities: self.catalog(),
            items,
            audit_entries: audit_summary.entries_verified,
            audit_head_hash: audit_summary.head_hash,
            backup_targets,
        })
    }

    /// Initiates a Tier 3 single-use hardware-signed approval request through T3 `elevation.sock`.
    pub fn request_admin_approval(
        self: &Arc<Self>,
        caller_uid: u32,
        action: DestructiveAction,
        target: String,
    ) -> Result<(String, i64), (DecisionCode, String)> {
        if target.trim().is_empty() {
            return Err((
                DecisionCode::Denied,
                "admin approval target must not be empty".to_owned(),
            ));
        }
        let cfg = self
            .config
            .read()
            .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?
            .clone();
        let cap_id = CapId::new(action.cap_id_str())
            .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;

        let enrolled_keys = load_verified_enrolled_keys(&cfg).map_err(|e| {
            (
                DecisionCode::Denied,
                format!("cannot verify hardware approvals: {e}"),
            )
        })?;
        let enrolled_ids: Vec<String> = enrolled_keys.into_iter().map(|k| k.key_id).collect();
        if enrolled_ids.is_empty() {
            return Err((
                DecisionCode::Denied,
                "no enrolled hardware keys found in keys_dir".to_owned(),
            ));
        }

        let spec = CapabilityApprovalSpec {
            id: cap_id.clone(),
            verb: "admin".to_owned(),
            target: target.clone(),
            methods: Vec::new(),
            lease_ttl_secs: 120,
            max_uses: 1,
        };
        let (payload, canonical_bytes) = build_capability_approval_payload(
            &cfg,
            &self.broker_key_id,
            caller_uid,
            "admin",
            spec,
            enrolled_ids,
            120,
        )
        .map_err(|e| (DecisionCode::Denied, e.to_string()))?;

        let rand_id =
            random_bytes::<16>().map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
        let request_id = format!("r_{}", hex::encode(rand_id));
        let expires_at = payload.expires_at;
        let notify = Arc::new(Notify::new());

        {
            let mut pending = self
                .pending_approvals
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "pending lock poisoned".to_owned()))?;
            prune_expired_pending(&mut pending);
            pending.insert(
                request_id.clone(),
                PendingApproval {
                    request_id: request_id.clone(),
                    kind: PendingApprovalKind::AdminAction {
                        action,
                        target: target.clone(),
                    },
                    cap_id: cap_id.clone(),
                    verb: CapVerb::Meta,
                    session_id: "admin".to_owned(),
                    caller_uid,
                    canonical_payload: canonical_bytes.clone(),
                    expires_at,
                    lease_ttl_secs: 120,
                    max_uses: Some(1),
                    target_scope: Some(target.clone()),
                    methods: Vec::new(),
                    fill_binding: None,
                    resolution: PendingResolution::Pending,
                    notify,
                },
            );
        }

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: cap_id.as_str().to_owned(),
            dest_host: Some(target),
            method: Some(format!("request_admin_approval:{}", action.as_str())),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::NeedsApproval,
            lease_id: None,
            approving_key_id: None,
        });

        if let Some(relay_sock) = cfg.effective_t3_socket() {
            let state_clone = Arc::clone(self);
            let req_id_clone = request_id.clone();
            let payload_b64url = b64::encode(&canonical_bytes);
            let wait_secs = expires_at
                .saturating_sub(Utc::now().timestamp())
                .clamp(1, 125) as u64;
            tokio::spawn(async move {
                let st_for_cb = Arc::clone(&state_clone);
                let rid_for_cb = req_id_clone.clone();
                let p_for_cb = payload_b64url.clone();
                let outcome = exchange_elevation_relay(
                    &relay_sock,
                    &payload_b64url,
                    Duration::from_secs(wait_secs),
                    move |resp| {
                        st_for_cb
                            .deliver_signed_approval_with_outcome(&rid_for_cb, &p_for_cb, &resp)
                            .map(|_| ())
                    },
                )
                .await;
                match outcome {
                    ElevationRelayOutcome::Approved => {}
                    ElevationRelayOutcome::Denied(reason)
                    | ElevationRelayOutcome::Cancelled(reason)
                    | ElevationRelayOutcome::BadSignature(reason) => {
                        state_clone.deny_pending_approval(&req_id_clone, &reason);
                    }
                    ElevationRelayOutcome::Expired(reason) => {
                        state_clone.expire_pending_approval(&req_id_clone, &reason);
                    }
                }
            });
        }

        Ok((request_id, expires_at))
    }

    pub async fn wait_for_admin_approval(
        &self,
        request_id: &str,
        timeout_secs: u64,
    ) -> Result<(String, String), (DecisionCode, String)> {
        match self.wait_for_approval(request_id, timeout_secs).await {
            PendingResolution::AdminApproved {
                approval_token: Some(tok),
                approving_key_id,
            } => Ok((tok, approving_key_id)),
            PendingResolution::AdminApproved {
                approval_token: None,
                ..
            } => Err((
                DecisionCode::Denied,
                "admin approval token was already observed".to_owned(),
            )),
            PendingResolution::Approved { .. } => Err((
                DecisionCode::Denied,
                "approval request is not an admin approval".to_owned(),
            )),
            PendingResolution::Denied(reason) => Err((DecisionCode::Denied, reason)),
            PendingResolution::Expired
            | PendingResolution::Pending
            | PendingResolution::InFlight => Err((
                DecisionCode::Expired,
                "admin approval request timed out or expired".to_owned(),
            )),
        }
    }

    /// Atomically verifies and consumes a single-use hardware-signed `approval_token`.
    pub fn consume_admin_approval(
        &self,
        caller_uid: u32,
        approval_token: &str,
        expected_action: DestructiveAction,
        expected_target: &str,
    ) -> Result<String, (DecisionCode, String)> {
        if approval_token.is_empty() {
            return Err((
                DecisionCode::Denied,
                "approval_token must not be empty".to_owned(),
            ));
        }
        let presented_hash: [u8; 32] = Sha256::digest(approval_token.as_bytes()).into();
        let now = Utc::now().timestamp();

        let approving_key_id = {
            let mut tokens = self.admin_approval_tokens.lock().map_err(|_| {
                (
                    DecisionCode::BrokerDown,
                    "admin approval token lock poisoned".to_owned(),
                )
            })?;
            let mut matched_idx = None;
            for (idx, row) in tokens.iter().enumerate() {
                let eq: bool = row.token_hash.ct_eq(&presented_hash).into();
                if eq {
                    matched_idx = Some(idx);
                }
            }
            let Some(idx) = matched_idx else {
                return Err((
                    DecisionCode::Denied,
                    "invalid or unknown admin approval token".to_owned(),
                ));
            };
            let Some(row) = tokens.get_mut(idx) else {
                return Err((
                    DecisionCode::Denied,
                    "invalid admin approval token".to_owned(),
                ));
            };
            if row.consumed {
                return Err((
                    DecisionCode::Denied,
                    "admin approval token already consumed".to_owned(),
                ));
            }
            if now >= row.expires_at_unix {
                row.consumed = true;
                return Err((
                    DecisionCode::Expired,
                    "admin approval token has expired".to_owned(),
                ));
            }
            if row.action != expected_action || row.target != expected_target {
                return Err((
                    DecisionCode::Denied,
                    "admin approval token does not match requested action or target".to_owned(),
                ));
            }
            row.consumed = true;
            row.approving_key_id.clone()
        };

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: now,
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: expected_action.cap_id_str().to_owned(),
            dest_host: Some(expected_target.to_owned()),
            method: Some(format!(
                "consume_admin_approval:{}",
                expected_action.as_str()
            )),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: Some(approving_key_id.clone()),
        });
        Ok(approving_key_id)
    }

    /// Exports all vault items as JSON encrypted directly to `recipient_age_pubkey` via
    /// `age -e -r <pubkey> -o <tmp_path>` (atomic rename to `output_path`, mode `0600`) after
    /// verifying vault unlock state and consuming a Tier 3 `HandoverExport` approval token bound
    /// to both recipient and canonical output path. Enforces PQ-only recipients and headers by
    /// default unless `allow_classical_recipient` is explicitly enabled.
    pub async fn handover_export(
        &self,
        caller_uid: u32,
        approval_token: &str,
        recipient_age_pubkey: &str,
        output_path: &Path,
        allow_classical_recipient: bool,
    ) -> Result<(usize, usize), (DecisionCode, String)> {
        if allow_classical_recipient {
            validate_age_recipient(recipient_age_pubkey)
                .map_err(|e| (DecisionCode::Denied, e.to_string()))?;
        } else {
            validate_pq_age_recipient(recipient_age_pubkey)
                .map_err(|e| (DecisionCode::Denied, e.to_string()))?;
        }

        let canonical_output = canonicalize_handover_output_path(output_path)
            .map_err(|e| (DecisionCode::Denied, e))?;

        // Check unlock state BEFORE consuming the single-use approval token.
        if self.is_locked() {
            return Err((
                DecisionCode::BrokerDown,
                "vault is locked; unlock latchd first".to_owned(),
            ));
        }

        let expected_target =
            format_handover_export_target(recipient_age_pubkey, &canonical_output);
        let approving_key_id = self.consume_admin_approval(
            caller_uid,
            approval_token,
            DestructiveAction::HandoverExport,
            &expected_target,
        )?;

        let (profile, age_bin) = {
            let cfg = self
                .config
                .read()
                .map_err(|_| (DecisionCode::BrokerDown, "config lock poisoned".to_owned()))?;
            (
                cfg.effective_profile().to_owned(),
                cfg.daemon
                    .age_bin
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("age")),
            )
        };

        let items = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| (DecisionCode::BrokerDown, "vault lock poisoned".to_owned()))?;
            let store = guard.as_ref().ok_or_else(|| {
                (
                    DecisionCode::BrokerDown,
                    "vault is locked; unlock latchd first".to_owned(),
                )
            })?;
            let metas = store
                .list_metadata()
                .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
            let mut out = Vec::with_capacity(metas.len());
            for meta in metas {
                if let Ok(Some(item)) = load_cached_item(store, &meta.item_id) {
                    out.push(item);
                }
            }
            out
        };
        let item_count = items.len();
        let bundle = serde_json::json!({
            "format_version": 1,
            "profile": profile,
            "exported_at": Utc::now().to_rfc3339(),
            "items": items,
        });
        let mut plaintext = serde_json::to_vec(&bundle)
            .map_err(|e| (DecisionCode::BrokerDown, format!("serialize failed: {e}")))?;

        let recipient_owned = recipient_age_pubkey.to_owned();
        let out_path_owned = canonical_output.clone();
        let bytes_written = tokio::task::spawn_blocking(move || {
            let result = (|| -> Result<usize, (DecisionCode, String)> {
                if let Some(parent) = out_path_owned.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
                }
                let rand_suffix = hex::encode(
                    random_bytes::<8>().map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?,
                );
                let mut tmp_os = out_path_owned.as_os_str().to_os_string();
                tmp_os.push(format!(".tmp.{rand_suffix}"));
                let tmp_path = PathBuf::from(tmp_os);

                // Pre-create 0600 temp file so `age -o <tmp_path>` writes ciphertext directly to disk
                // (never deadlocking on stdout pipe buffers for large vaults).
                let _precreated = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .map_err(|e| (DecisionCode::BrokerDown, e.to_string()))?;
                drop(_precreated);

                let mut child = Command::new(&age_bin)
                    .arg("-e")
                    .arg("-r")
                    .arg(&recipient_owned)
                    .arg("-o")
                    .arg(&tmp_path)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_path);
                        (
                            DecisionCode::BrokerDown,
                            format!("failed spawning `age`: {e}"),
                        )
                    })?;

                if let Some(mut stdin) = child.stdin.take() {
                    let write_res = stdin.write_all(&plaintext);
                    drop(stdin);
                    plaintext.zeroize();
                    if let Err(e) = write_res {
                        let _ = child.wait();
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err((
                            DecisionCode::BrokerDown,
                            format!("failed piping handover JSON to `age`: {e}"),
                        ));
                    }
                } else {
                    plaintext.zeroize();
                }

                let output = child.wait_with_output().map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (
                        DecisionCode::BrokerDown,
                        format!("failed waiting for `age`: {e}"),
                    )
                })?;
                if !output.status.success() {
                    let _ = std::fs::remove_file(&tmp_path);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err((
                        DecisionCode::BrokerDown,
                        format!("`age` encryption failed: {}", stderr.trim()),
                    ));
                }

                if !allow_classical_recipient {
                    let mut header_buf = Vec::new();
                    let file = std::fs::File::open(&tmp_path).map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_path);
                        (DecisionCode::BrokerDown, e.to_string())
                    })?;
                    file.take(65_536)
                        .read_to_end(&mut header_buf)
                        .map_err(|e| {
                            let _ = std::fs::remove_file(&tmp_path);
                            (DecisionCode::BrokerDown, e.to_string())
                        })?;
                    if let Err(e) = verify_age_pq_only_header(&header_buf) {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err((DecisionCode::Denied, e));
                    }
                }

                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_path);
                        (DecisionCode::BrokerDown, e.to_string())
                    })?;
                let tmp_file = std::fs::File::open(&tmp_path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (DecisionCode::BrokerDown, e.to_string())
                })?;
                tmp_file.sync_all().map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (DecisionCode::BrokerDown, e.to_string())
                })?;
                let written = usize::try_from(
                    tmp_file
                        .metadata()
                        .map_err(|e| {
                            let _ = std::fs::remove_file(&tmp_path);
                            (DecisionCode::BrokerDown, e.to_string())
                        })?
                        .len(),
                )
                .unwrap_or(usize::MAX);
                drop(tmp_file);

                std::fs::rename(&tmp_path, &out_path_owned).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    (DecisionCode::BrokerDown, e.to_string())
                })?;
                Ok(written)
            })();
            plaintext.zeroize();
            result
        })
        .await
        .map_err(|e| {
            (
                DecisionCode::BrokerDown,
                format!("handover export task failed: {e}"),
            )
        })??;

        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: DestructiveAction::HandoverExport.cap_id_str().to_owned(),
            dest_host: Some(recipient_age_pubkey.to_owned()),
            method: Some("handover_export".to_owned()),
            path_template: Some(canonical_output.display().to_string()),
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: Some(approving_key_id),
        });
        Ok((item_count, bytes_written))
    }

    pub fn trigger_shutdown(&self) {
        self.shutdown_notify.notify_waiters();
    }
}

pub enum RequestOutcome {
    Granted {
        lease: LeaseSummary,
        lease_token: String,
    },
    Pending {
        request_id: String,
        expires_at: i64,
    },
    Cooldown {
        remaining_secs: u64,
    },
}

impl ProxyAuthorizer for DaemonState {
    fn authorize(&self, ctx: &AuthContext) -> AuthDecision {
        if self.is_locked() {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("vault is locked".to_owned()),
            };
        }
        // S1: Every proxy request MUST present a valid minted LeaseToken in `x-latch-lease` or
        // `Proxy-Authorization`, verified via `CapTable::authorize_use` with exact method & URL (S3).
        let Some(raw_token) = ctx.lease_token.as_deref() else {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::NeedsApproval,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some(
                    "missing lease token (`x-latch-lease`, `Proxy-Authorization`, or the capability's credential header on the reverse proxy)".to_owned(),
                ),
            };
        };
        let Some(token) = LeaseToken::from_b64url(raw_token) else {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::LeaseRevoked,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("malformed lease token".to_owned()),
            };
        };
        let Ok(mut table) = self.cap_table.lock() else {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some("cap table lock poisoned".to_owned()),
            };
        };
        match table.authorize_use(
            &token,
            &ctx.cap_id,
            ctx.verb,
            Some(&ctx.method),
            Some(&ctx.canonical_url),
        ) {
            Ok(auth) => AuthDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: Some(auth.summary.lease_id),
                caller_uid: Some(auth.caller_uid),
                session_id: Some(auth.session_id),
                message: None,
            },
            Err(err) => AuthDecision {
                allowed: false,
                decision: err.decision_code(),
                lease_id: None,
                caller_uid: None,
                session_id: None,
                message: Some(err.to_string()),
            },
        }
    }

    fn record_event(&self, ctx: &AuthContext, decision: DecisionCode, lease_id: Option<String>) {
        // S26: Record the authenticated lease's caller UID instead of the daemon's own UID.
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: ctx.session_id.clone(),
            caller_uid: ctx.caller_uid.unwrap_or_else(current_uid),
            session_id: ctx.session_id.clone(),
            cap_id: ctx.cap_id.as_str().to_owned(),
            dest_host: Some(ctx.dest_host.clone()),
            method: Some(ctx.method.clone()),
            path_template: Some(ctx.path.clone()),
            header_slot: ctx.header_slot.clone(),
            decision,
            lease_id,
            approving_key_id: None,
        });
    }
}

impl SshAgentBackend for DaemonState {
    fn is_peer_allowed(&self, peer: &PeerIdentity) -> bool {
        let Ok(cfg) = self.config.read() else {
            return false;
        };
        let my_uid = current_uid();
        if cfg.daemon.ssh_allowed_uids.is_empty() {
            peer.uid == my_uid
        } else {
            peer.uid == my_uid || cfg.daemon.ssh_allowed_uids.contains(&peer.uid)
        }
    }

    fn list_permitted_keys(&self, _peer: &PeerIdentity) -> Vec<Arc<ManagedSshKey>> {
        if self.is_locked() {
            return Vec::new();
        }
        self.ssh_keys.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn authorize_sign(
        &self,
        peer: &PeerIdentity,
        cap_id: &CapId,
        _is_sshsig: bool,
        _host_key_fp: Option<&str>,
    ) -> SshSignDecision {
        if self.is_locked() {
            return SshSignDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
            };
        }
        let Ok(mut table) = self.cap_table.lock() else {
            return SshSignDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
            };
        };
        let rule = match table.check_rule(cap_id, CapVerb::SshSign) {
            Ok(r) => r.clone(),
            Err(e) => {
                return SshSignDecision {
                    allowed: false,
                    decision: e.decision_code(),
                    lease_id: None,
                };
            }
        };
        match rule.approval_tier {
            ApprovalTier::Auto => SshSignDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: None,
            },
            ApprovalTier::SignedApproval => {
                match table.authorize_ssh_capability(peer.uid, cap_id) {
                    Ok(auth) => SshSignDecision {
                        allowed: true,
                        decision: DecisionCode::Ok,
                        lease_id: Some(auth.summary.lease_id),
                    },
                    Err(e) => SshSignDecision {
                        allowed: false,
                        decision: e.decision_code(),
                        lease_id: None,
                    },
                }
            }
            ApprovalTier::Deny => SshSignDecision {
                allowed: false,
                decision: DecisionCode::Denied,
                lease_id: None,
            },
        }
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
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "ssh-agent".to_owned(),
            caller_uid: peer.uid,
            session_id: format!("pid-{}", peer.pid.unwrap_or(0)),
            cap_id: cap_id.as_str().to_owned(),
            dest_host: host_key_fp.map(str::to_owned),
            method: Some(if is_sshsig { "sshsig" } else { "ssh_sign" }.to_owned()),
            path_template: None,
            header_slot: None,
            decision,
            lease_id,
            approving_key_id: None,
        });
    }
}

fn extract_secret_value(item: &VaultItem, field_name: Option<&str>) -> Option<String> {
    if let Some(name) = field_name {
        if name == "notes" {
            return item.notes.clone();
        }
        if name == "username" {
            return item.login.as_ref().and_then(|l| l.username.clone());
        }
        if name == "password" {
            return item.login.as_ref().and_then(|l| l.password.clone());
        }
        return item
            .fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.clone());
    }
    item.login
        .as_ref()
        .and_then(|l| l.password.clone())
        .or_else(|| item.notes.clone())
}

fn build_injection_for_cap(
    cap: &CapabilityConfig,
    item_opt: Option<&VaultItem>,
    extra_roots_pem: &[Vec<u8>],
    registry: &mut SecretRegistry,
) -> CredentialInjection {
    let Some(item) = item_opt else {
        return CredentialInjection::None;
    };

    match cap.signer {
        SignerKind::None => CredentialInjection::None,
        SignerKind::PlaceholderSwap => {
            let Some(secret_str) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            let placeholder = cap
                .placeholder
                .clone()
                .unwrap_or_else(|| format!("sk-latch-{}", cap.id));
            let slot = match &cap.slot_body_field {
                Some(bf) => latch_policy::InjectionSlot::BodyField(bf.clone()),
                None => latch_policy::InjectionSlot::Header(cap.slot_header.clone()),
            };
            let secret = SecretString::from(secret_str);
            registry.register(cap.id.clone(), &secret);
            CredentialInjection::PlaceholderSwap {
                secret_id: cap.id.clone(),
                placeholder,
                slot,
                secret,
            }
        }
        SignerKind::InjectHeader => {
            let Some(secret_str) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            let secret = SecretString::from(secret_str);
            registry.register(cap.id.clone(), &secret);
            CredentialInjection::InjectHeader {
                secret_id: cap.id.clone(),
                header_name: cap.slot_header.clone(),
                prefix: cap.header_prefix.clone().unwrap_or_default(),
                secret,
            }
        }
        SignerKind::Oci => {
            let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            registry.register_str(format!("{}:oci_pem", cap.id), &pem);
            let key_id = cap
                .oci_key_id
                .clone()
                .or_else(|| extract_secret_value(item, Some("oci_key_id")))
                .unwrap_or_else(|| "ocid1.tenancy/ocid1.user/00:00".to_owned());
            match OciSignerConfig::from_pem(key_id, &pem) {
                Ok(oci) => CredentialInjection::SignOci(oci),
                Err(_) => CredentialInjection::None,
            }
        }
        SignerKind::Aws => {
            let Some(access_key_id) = extract_secret_value(item, Some("username"))
                .or_else(|| extract_secret_value(item, Some("access_key_id")))
            else {
                return CredentialInjection::None;
            };
            let Some(secret_key) = extract_secret_value(item, Some("password"))
                .or_else(|| extract_secret_value(item, Some("secret_access_key")))
            else {
                return CredentialInjection::None;
            };
            let secret = SecretString::from(secret_key);
            registry.register(format!("{}:aws_secret", cap.id), &secret);
            let session_token =
                extract_secret_value(item, Some("session_token")).map(SecretString::from);
            if let Some(st) = &session_token {
                registry.register(format!("{}:aws_session_token", cap.id), st);
            }
            CredentialInjection::SignAws(AwsSignerConfig {
                access_key_id,
                secret_access_key: secret,
                session_token,
                default_region: cap
                    .aws_region
                    .clone()
                    .unwrap_or_else(|| "us-east-1".to_owned()),
                allowed_regions: cap.aws_allowed_regions.clone(),
                default_service: cap.aws_service.clone().unwrap_or_else(|| "s3".to_owned()),
                endpoint_override: cap.aws_endpoint_override.clone(),
            })
        }
        SignerKind::GitHubApp => {
            let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
            registry.register_str(format!("{}:gh_app_pem", cap.id), &pem);
            let app_id = cap
                .github_app_id
                .clone()
                .or_else(|| extract_secret_value(item, Some("app_id")))
                .unwrap_or_else(|| "1".to_owned());
            let installation_id = cap
                .github_installation_id
                .clone()
                .or_else(|| extract_secret_value(item, Some("installation_id")))
                .unwrap_or_else(|| "1".to_owned());
            match GitHubAppMinter::new(
                app_id,
                installation_id,
                &pem,
                cap.github_api_base.clone(),
                extra_roots_pem,
            ) {
                Ok(m) => CredentialInjection::GitHubApp(Arc::new(m)),
                Err(_) => CredentialInjection::None,
            }
        }
        SignerKind::TailscaleOAuth => {
            let Some(client_id) = extract_secret_value(item, Some("username"))
                .or_else(|| extract_secret_value(item, Some("client_id")))
            else {
                return CredentialInjection::None;
            };
            let Some(client_secret) = extract_secret_value(item, Some("password"))
                .or_else(|| extract_secret_value(item, Some("client_secret")))
            else {
                return CredentialInjection::None;
            };
            let secret = SecretString::from(client_secret);
            registry.register(format!("{}:ts_secret", cap.id), &secret);
            match TailscaleOAuthExchanger::new(
                client_id,
                secret,
                cap.tailscale_api_base.clone(),
                extra_roots_pem,
            ) {
                Ok(t) => CredentialInjection::TailscaleOAuth(Arc::new(t)),
                Err(_) => CredentialInjection::None,
            }
        }
    }
}

/// How a vault item may reach browser fill, derived from the static capabilities bound to it.
#[derive(Clone, Copy)]
enum ItemFillBinding<'a> {
    /// Bound to an explicit `browser_fill` capability, whose flags and target govern filling.
    Static(&'a CapabilityConfig),
    /// Bound only to non-`browser_fill` capabilities: an API/service credential, never filled.
    ServiceCredential,
    /// Not bound to any static capability: eligible for dynamic vault browser fill.
    Dynamic,
}

impl<'a> ItemFillBinding<'a> {
    const fn static_cap(self) -> Option<&'a CapabilityConfig> {
        match self {
            Self::Static(c) => Some(c),
            Self::ServiceCredential | Self::Dynamic => None,
        }
    }
}

fn item_fill_binding<'a>(cfg: &'a DaemonConfig, item_id: &str) -> ItemFillBinding<'a> {
    let mut service_bound = false;
    for c in &cfg.capabilities {
        if c.vault_item_id.as_deref() != Some(item_id) {
            continue;
        }
        if c.verb == CapVerb::BrowserFill {
            return ItemFillBinding::Static(c);
        }
        service_bound = true;
    }
    if service_bound {
        ItemFillBinding::ServiceCredential
    } else {
        ItemFillBinding::Dynamic
    }
}

fn static_target_allows_origin(target: Option<&str>, page_origin: &str) -> bool {
    match target {
        Some(configured_target) => is_scope_attenuation(configured_target, page_origin),
        None => true,
    }
}

fn item_matching_origin(
    item: &VaultItem,
    requested_origin: &str,
    matcher: &OriginMatcher,
) -> Option<OriginMatch> {
    let login = item.login.as_ref()?;
    let mut base_domain_match: Option<OriginMatch> = None;
    for entry in &login.uris {
        match entry.match_type {
            // Bitwarden Match=5 (Never): skip completely, never fill.
            Some(5) => continue,
            // Bitwarden Match=0 or None (Domain / default): allow PSL base-domain relaxation.
            None | Some(0) => {
                if let Ok(m) = matcher.match_credential_uri(&entry.uri, requested_origin) {
                    match m.match_kind {
                        OriginMatchKind::Exact => return Some(m),
                        OriginMatchKind::BaseDomain { .. } => {
                            if base_domain_match.is_none() {
                                base_domain_match = Some(m);
                            }
                        }
                    }
                }
            }
            // Bitwarden Match=1 (Host), 2 (StartsWith), 3 (Exact), 4 (Regex), or unknown:
            // require exact origin match only (never base-domain relax).
            Some(_) => {
                if let Ok(m) = matcher.match_credential_uri(&entry.uri, requested_origin)
                    && m.match_kind == OriginMatchKind::Exact
                {
                    return Some(m);
                }
            }
        }
    }
    base_domain_match
}

fn is_forbidden_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn sanitize_display_item_name(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&c| !is_forbidden_display_char(c))
        .collect();
    let capped: String = filtered.trim().chars().take(64).collect();
    let trimmed = capped.trim_end();
    if trimmed.is_empty() {
        "unnamed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_browser_fill_target(origin_match: &OriginMatch, item_name: &str) -> String {
    let safe_name = sanitize_display_item_name(item_name);
    match &origin_match.match_kind {
        OriginMatchKind::Exact => format!("{} (item: {safe_name})", origin_match.page_origin),
        OriginMatchKind::BaseDomain { registrable_domain } => format!(
            "{} (item: {safe_name}, via {registrable_domain})",
            origin_match.page_origin
        ),
    }
}

fn dynamic_vault_cap_id(item_id: &str) -> Result<CapId, PolicyError> {
    let sanitized: String = item_id
        .bytes()
        .take(64)
        .map(|b| {
            let low = b.to_ascii_lowercase();
            if low.is_ascii_lowercase() || low.is_ascii_digit() || low == b'-' || low == b'_' {
                low as char
            } else {
                '_'
            }
        })
        .collect();
    let suffix = if sanitized.is_empty() {
        "item"
    } else {
        sanitized.as_str()
    };
    CapId::new(format!("betake.vault.{suffix}")).map_err(|_| PolicyError::Rng)
}

fn dynamic_browser_fill_tier(item: &VaultItem) -> ApprovalTier {
    let auto_opt_in = item.fields.iter().any(|f| {
        f.name.trim().eq_ignore_ascii_case("latch.approval_tier")
            && f.value.trim().eq_ignore_ascii_case("auto")
    });
    if auto_opt_in {
        ApprovalTier::Auto
    } else {
        ApprovalTier::SignedApproval
    }
}

fn is_internal_latch_field(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("latch.browser_fillable")
        || trimmed.eq_ignore_ascii_case("latch.approval_tier")
}

/// Canonical form of a Bitwarden server URL for identity comparison: lowercase scheme and host,
/// default port elided, no trailing slash.
fn normalize_bitwarden_base_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let canonical = url::Url::parse(trimmed)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| trimmed.to_owned());
    canonical.trim_end_matches('/').to_owned()
}

fn vault_item_summary(item: &VaultItem) -> VaultItemSummary {
    let kind = VaultItemKind::from_cipher_type(item.cipher_type, item.login.is_some());
    let uris = item
        .login
        .as_ref()
        .map(|l| l.uris.iter().map(|u| u.uri.clone()).collect())
        .unwrap_or_default();
    let field_names = item.fields.iter().map(|f| f.name.clone()).collect();
    VaultItemSummary {
        id: item.id.clone(),
        name: item.name.clone(),
        kind,
        uris,
        field_names,
        browser_fillable: item.browser_fillable,
    }
}

fn fill_err(
    id: &str,
    code: FillFailureCode,
    request_id: Option<String>,
    message: &str,
) -> FillFailureResponse {
    FillFailureResponse {
        v: 1,
        id: id.to_owned(),
        ok: false,
        code,
        request_id,
        message: message.to_owned(),
        candidates: Vec::<ItemCandidate>::new(),
    }
}

/// Validates and converts `BackupMaterial` into a `BackupKey` (S6).
/// Rejects empty/missing material and requires either a non-empty passphrase (Argon2id live
/// parameters: >= 32 MiB, >= 3 iterations) or a 32-byte raw recovery key.
fn parse_backup_key(material: &BackupMaterial) -> Result<BackupKey, DaemonError> {
    if let Some(raw_b64) = &material.raw_key_b64url {
        let trimmed = raw_b64.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::Config(
                "backup raw recovery key must not be empty".to_owned(),
            ));
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| hex::decode(trimmed))
            .map_err(|_| {
                DaemonError::Config(
                    "backup raw recovery key must be 32-byte base64url or 64-char hex".to_owned(),
                )
            })?;
        let raw: [u8; 32] = decoded.try_into().map_err(|_| {
            DaemonError::Config("backup raw recovery key must be exactly 32 bytes".to_owned())
        })?;
        return Ok(BackupKey::RawKey(raw));
    }
    if let Some(pass) = &material.passphrase {
        if pass.is_empty() {
            return Err(DaemonError::Config(
                "backup passphrase must not be empty".to_owned(),
            ));
        }
        return Ok(BackupKey::live_passphrase(SecretString::from(
            pass.as_str(),
        )));
    }
    Err(DaemonError::Config(
        "backup requires an explicit passphrase or 32-byte raw recovery key".to_owned(),
    ))
}

/// Prunes expired pending approvals to prevent unbounded memory growth (S20).
fn prune_expired_pending(pending: &mut HashMap<String, PendingApproval>) {
    let now = Utc::now().timestamp();
    pending.retain(|_, entry| {
        if matches!(entry.resolution, PendingResolution::Pending) {
            entry.expires_at > now
        } else {
            // Retain resolved entries briefly so concurrent waiters can still read the outcome.
            entry.expires_at.saturating_add(60) > now
        }
    });
}

/// Sends a `PROTOCOL.md` §2.5 `read_domain_cookies` NDJSON request over `betake_cookie_socket`
/// with strict connect/read timeouts and 64 KiB line bound (S14).
async fn query_betake_cookie_socket(
    socket_path: &Path,
    req: &BetakeRequest,
) -> Result<CookieReadResponse, String> {
    let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(socket_path))
        .await
        .map_err(|_| "timed out connecting to betake_cookie_socket".to_owned())?
        .map_err(|e| format!("failed connecting to betake_cookie_socket: {e}"))?;

    let (read_half, mut write_half) = stream.into_split();
    let encoded =
        encode_ndjson_line(req).map_err(|e| format!("failed encoding cookie request: {e}"))?;
    tokio::time::timeout(
        Duration::from_secs(5),
        write_half.write_all(encoded.as_bytes()),
    )
    .await
    .map_err(|_| "timed out writing to betake_cookie_socket".to_owned())?
    .map_err(|e| format!("failed writing to betake_cookie_socket: {e}"))?;
    let _ = write_half.flush().await;

    let mut reader = BufReader::new(read_half.take((MAX_NDJSON_LINE_BYTES + 1) as u64));
    let mut line = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_until(b'\n', &mut line))
        .await
        .map_err(|_| "timed out reading from betake_cookie_socket".to_owned())?
        .map_err(|e| format!("failed reading from betake_cookie_socket: {e}"))?;
    if n == 0 {
        return Err("betake_cookie_socket closed without responding".to_owned());
    }
    if line.len() > MAX_NDJSON_LINE_BYTES {
        return Err("betake_cookie_socket response exceeded 64 KiB limit".to_owned());
    }
    let line_str = std::str::from_utf8(&line)
        .map_err(|e| format!("betake_cookie_socket returned non-UTF-8 response: {e}"))?;
    decode_ndjson_line::<CookieReadResponse>(line_str)
        .map_err(|e| format!("invalid betake_cookie_socket response: {e}"))
}
