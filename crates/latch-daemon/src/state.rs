//! Shared `latchd` runtime state, vault/capability/proxy/SSH binding, and approval coordinator.

use crate::DaemonError;
use crate::config::{CapabilityConfig, DaemonConfig, SignerKind};
use crate::elevation::{
    RelayRequest, build_capability_approval_payload, load_verified_enrolled_keys,
    send_elevation_relay_request, verify_capability_approval_locally,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use latch_bitwarden::{BitwardenClient, ClientConfig, SyncOptions, VaultItem, load_cached_item};
use latch_crypto::secret::SecretString;
use latch_crypto::ssh_keys::SshPrivateKey;
use latch_crypto::store::{BackupKey, StoredItemMetadata, VaultMasterKey, VaultStore};
use latch_crypto::totp::TotpConfig;
use latch_platform::{KeyUnsealer, PeerIdentity};
use latch_policy::{
    ApprovalPromptCheck, AuditEvent, AuditLedger, AuditVerifySummary, CapTable, LeaseRequest,
    OriginMatcher, OriginPolicy, PolicyError, SystemMonotonicClock,
};
use latch_protocol::{
    ApprovalResponse, ApprovalTier, CapId, CapVerb, CapabilityApprovalSpec, CatalogEntry,
    DecisionCode, FillFailureCode, FillFailureResponse, ItemCandidate, LeaseSummary,
    ListForOriginRequest, ListForOriginResponse, OriginItemSummary, PendingState,
    ResolveFillRequest, ResolveFillResponse, ResolveFillSuccess, ResolvePasskeyRequest,
    ResolvePasskeyResponse, ResolvePasskeySuccess, ResolvedFillValues, b64, key_id,
};
use latch_proxy::{
    AuthContext, AuthDecision, AwsSignerConfig, CredentialInjection, ForwardRoute, GitHubAppMinter,
    OciSignerConfig, ProxyAuthorizer, ProxyRoutingTable, ReverseRoute, SecretRegistry, SessionCa,
    TailscaleOAuthExchanger,
};
use latch_ssh::{ManagedSshKey, SshAgentBackend, SshKeyPolicy, SshSignDecision};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Notify;

#[derive(Clone, Debug)]
pub enum PendingResolution {
    Pending,
    Approved(LeaseSummary),
    Denied(String),
    Expired,
}

pub struct PendingApproval {
    pub request_id: String,
    pub cap_id: CapId,
    pub verb: CapVerb,
    pub session_id: String,
    pub caller_uid: u32,
    pub canonical_payload: Vec<u8>,
    pub expires_at: i64,
    pub lease_ttl_secs: u64,
    pub max_uses: Option<u32>,
    pub target_scope: Option<String>,
    pub resolution: PendingResolution,
    pub notify: Arc<Notify>,
}

pub struct DaemonState {
    pub config: RwLock<DaemonConfig>,
    pub config_path: Option<PathBuf>,
    pub vault_store: Mutex<Option<VaultStore>>,
    pub cap_table: Mutex<CapTable<SystemMonotonicClock>>,
    pub audit: Mutex<AuditLedger>,
    pub pending_approvals: Mutex<HashMap<String, PendingApproval>>,
    pub next_request_seq: Mutex<u64>,
    pub proxy_routing: Arc<RwLock<ProxyRoutingTable>>,
    pub secret_registry: Arc<RwLock<SecretRegistry>>,
    pub ssh_keys: Arc<RwLock<Vec<Arc<ManagedSshKey>>>>,
    pub session_ca: Arc<SessionCa>,
    pub extra_upstream_roots_pem: Vec<Vec<u8>>,
    pub broker_key_id: String,
    pub unsealer: Option<Arc<dyn KeyUnsealer>>,
    pub bound_reverse_addr: RwLock<Option<SocketAddr>>,
    pub bound_forward_addr: RwLock<Option<SocketAddr>>,
}

impl DaemonState {
    pub fn new(
        config: DaemonConfig,
        config_path: Option<PathBuf>,
        unsealer: Option<Arc<dyn KeyUnsealer>>,
        extra_upstream_roots_pem: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, DaemonError> {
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
            next_request_seq: Mutex::new(1),
            proxy_routing: Arc::new(RwLock::new(ProxyRoutingTable::default())),
            secret_registry: Arc::new(RwLock::new(SecretRegistry::new())),
            ssh_keys: Arc::new(RwLock::new(Vec::new())),
            session_ca,
            extra_upstream_roots_pem,
            broker_key_id,
            unsealer,
            bound_reverse_addr: RwLock::new(None),
            bound_forward_addr: RwLock::new(None),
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
        // Derive deterministic 32-byte key from passphrase via SHA-256 fallback if no sealed file exists
        use sha2::{Digest as _, Sha256};
        let digest: [u8; 32] = Sha256::digest(passphrase.as_bytes()).into();
        self.unlock_with_master_key(VaultMasterKey::from_bytes(digest))
    }

    /// Locks the vault: drops `VaultStore`, wipes all active leases and token digests,
    /// clears `SecretRegistry`, clears loaded SSH keys, and empties proxy injection routes.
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
    pub async fn sync_bitwarden(&self) -> Result<latch_bitwarden::SyncReport, DaemonError> {
        let bw_cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .bitwarden
            .clone()
            .ok_or_else(|| DaemonError::Config("bitwarden section not configured".to_owned()))?;

        let mut client_cfg = ClientConfig::new(&bw_cfg.base_url, &bw_cfg.device_identifier);
        client_cfg.kdf_policy = bw_cfg.kdf_policy();
        let mut client = BitwardenClient::new(client_cfg)?;

        let email = bw_cfg
            .email
            .as_deref()
            .ok_or_else(|| DaemonError::Config("bitwarden.email required for sync".to_owned()))?;
        let master_password = bw_cfg.master_password.as_deref().ok_or_else(|| {
            DaemonError::Config("bitwarden.master_password required for sync".to_owned())
        })?;
        let (_token, master_key) = client
            .login_password(email, &SecretString::from(master_password))
            .await?;

        let sync_opts = SyncOptions {
            allowed_collection_ids: bw_cfg.collection_set(),
        };

        let sync = client.fetch_sync().await?;
        let report = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            BitwardenClient::apply_sync_response(&sync, &master_key, store, &sync_opts)?
        };

        self.rebuild_runtime_bindings()?;
        Ok(report)
    }

    pub fn export_backup(
        &self,
        output_path: &Path,
        passphrase: Option<&str>,
    ) -> Result<usize, DaemonError> {
        let guard = self
            .vault_store
            .lock()
            .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
        let store = guard
            .as_ref()
            .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
        let key = match passphrase {
            Some(p) => BackupKey::Passphrase {
                passphrase: SecretString::from(p),
                memory_kib: 4096,
                iterations: 2,
                parallelism: 1,
            },
            None => BackupKey::Passphrase {
                passphrase: SecretString::from("latch-default-backup"),
                memory_kib: 4096,
                iterations: 2,
                parallelism: 1,
            },
        };
        let blob = store.export_encrypted_backup(&key)?;
        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(output_path, &blob)?;
        Ok(blob.len())
    }

    pub fn import_backup(&self, input_path: &Path, passphrase: &str) -> Result<usize, DaemonError> {
        let blob = std::fs::read(input_path)?;
        let imported = {
            let guard = self
                .vault_store
                .lock()
                .map_err(|_| DaemonError::Config("vault lock poisoned".to_owned()))?;
            let store = guard
                .as_ref()
                .ok_or_else(|| DaemonError::Config("vault is locked".to_owned()))?;
            let key = BackupKey::Passphrase {
                passphrase: SecretString::from(passphrase),
                memory_kib: 4096,
                iterations: 2,
                parallelism: 1,
            };
            store.import_encrypted_backup(&blob, &key)?
        };
        self.rebuild_runtime_bindings()?;
        Ok(imported)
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
        // Register all secret values from all synced vault items for leak blocking & redaction.
        for item in items_by_id.values() {
            if let Some(login) = &item.login {
                if let Some(pw) = &login.password {
                    registry.register_str(format!("{}:password", item.id), pw);
                }
                if let Some(totp) = &login.totp {
                    registry.register_str(format!("{}:totp", item.id), totp);
                }
            }
            for f in &item.fields {
                if f.name != "latch.browser_fillable" {
                    registry.register_str(format!("{}:{}", item.id, f.name), &f.value);
                }
            }
        }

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

            if cap.verb == CapVerb::SshSign {
                if let Some(item) = item_opt
                    && let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref())
                    && let Ok(ssh_key) = SshPrivateKey::from_openssh_pem(&pem)
                {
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
                });
            }
        }

        if let Ok(mut r) = self.proxy_routing.write() {
            *r = routing;
        }
        if let Ok(mut reg) = self.secret_registry.write() {
            *reg = registry;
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
    /// - `Auto` tier -> mints a lease immediately.
    /// - `SignedApproval` tier -> checks anti-fatigue cooldown, creates a `PendingApproval`,
    ///   dispatches to `T3_ELEVATION_SOCKET` asynchronously if configured, and returns `request_id`.
    #[expect(
        clippy::too_many_arguments,
        reason = "capability request carries explicit caller, session, and optional override parameters"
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
    ) -> Result<RequestOutcome, PolicyError> {
        let (rule, cooldown) = {
            let table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
            let rule = table.check_rule(&cap_id, verb)?.clone();
            let cd = table.check_approval_prompt(session_id, &cap_id);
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

        let ttl_secs = ttl_override
            .map(|t| t.min(rule.default_ttl_secs))
            .unwrap_or(rule.default_ttl_secs);
        let max_uses = match (rule.default_max_uses, max_uses_override) {
            (Some(def), Some(req)) => Some(req.min(def)),
            (Some(def), None) => Some(def),
            (None, req) => req,
        };

        if rule.approval_tier == ApprovalTier::Auto {
            let grant = {
                let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
                table.mint_lease(LeaseRequest {
                    cap_id: cap_id.clone(),
                    verb,
                    thread_id: session_id.to_owned(),
                    session_id: session_id.to_owned(),
                    target_scope: host_override.clone().or(rule.target.clone()),
                    ttl_secs,
                    max_uses,
                    approved_by_key_id: None,
                })?
            };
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
            return Ok(RequestOutcome::Granted(grant.summary));
        }

        // Tier 2: SignedApproval required
        let cfg = self.config.read().map_err(|_| PolicyError::Rng)?.clone();
        let enrolled_keys = load_verified_enrolled_keys(&cfg)
            .map_err(|_| PolicyError::NeedsApproval(cap_id.clone()))?;
        let enrolled_ids: Vec<String> = enrolled_keys.into_iter().map(|k| k.key_id).collect();

        let target_str = host_override
            .clone()
            .or_else(|| rule.target.clone())
            .unwrap_or_else(|| cap_id.as_str().to_owned());
        let methods = methods_override.unwrap_or_else(|| rule.methods.clone());

        let spec = CapabilityApprovalSpec {
            id: cap_id.clone(),
            verb,
            target: target_str.clone(),
            methods,
            lease_ttl_secs: ttl_secs,
            max_uses,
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

        let request_id = {
            let mut seq = self.next_request_seq.lock().map_err(|_| PolicyError::Rng)?;
            let id = format!("r_{:06}", *seq);
            *seq = seq.saturating_add(1);
            id
        };
        let expires_at = payload.expires_at;
        let notify = Arc::new(Notify::new());

        {
            let mut pending = self
                .pending_approvals
                .lock()
                .map_err(|_| PolicyError::Rng)?;
            pending.insert(
                request_id.clone(),
                PendingApproval {
                    request_id: request_id.clone(),
                    cap_id: cap_id.clone(),
                    verb,
                    session_id: session_id.to_owned(),
                    caller_uid,
                    canonical_payload: canonical_bytes.clone(),
                    expires_at,
                    lease_ttl_secs: ttl_secs,
                    max_uses,
                    target_scope: Some(target_str),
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

        // If `T3_ELEVATION_SOCKET` is configured, dispatch approval request asynchronously!
        if let Some(relay_sock) = cfg.effective_t3_socket() {
            let state_clone = Arc::clone(self);
            let req_id_clone = request_id.clone();
            let relay_req = RelayRequest {
                v: 1,
                request_id: request_id.clone(),
                payload_b64url: b64::encode(&canonical_bytes),
                payload,
            };
            tokio::spawn(async move {
                match send_elevation_relay_request(&relay_sock, &relay_req).await {
                    Ok(reply) if reply.approved => {
                        if let Some(resp) = reply.response {
                            let _ = state_clone.deliver_signed_approval(
                                &req_id_clone,
                                &relay_req.payload_b64url,
                                &resp,
                            );
                        } else {
                            state_clone.deny_pending_approval(
                                &req_id_clone,
                                "relay approved without hardware signature",
                            );
                        }
                    }
                    Ok(reply) => {
                        let reason = reply
                            .reason
                            .unwrap_or_else(|| "denied by approver".to_owned());
                        state_clone.deny_pending_approval(&req_id_clone, &reason);
                    }
                    Err(e) => {
                        state_clone.deny_pending_approval(
                            &req_id_clone,
                            &format!("elevation relay error: {e}"),
                        );
                    }
                }
            });
        }

        Ok(RequestOutcome::Pending {
            request_id,
            expires_at,
        })
    }

    /// Locally verifies a hardware-signed `ApprovalResponse` against `keys_dir` and mints
    /// the capability lease if and only if the signature is valid!
    pub fn deliver_signed_approval(
        &self,
        request_id: &str,
        payload_b64url: &str,
        response: &ApprovalResponse,
    ) -> Result<LeaseSummary, DaemonError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| DaemonError::Config("config lock poisoned".to_owned()))?
            .clone();

        let (
            expected_payload,
            expires_at,
            cap_id,
            verb,
            session_id,
            caller_uid,
            ttl_secs,
            max_uses,
            target_scope,
            notify,
        ) = {
            let guard = self
                .pending_approvals
                .lock()
                .map_err(|_| DaemonError::Config("pending lock poisoned".to_owned()))?;
            let pending = guard.get(request_id).ok_or_else(|| {
                DaemonError::Approval(format!("unknown approval request `{request_id}`"))
            })?;
            (
                pending.canonical_payload.clone(),
                pending.expires_at,
                pending.cap_id.clone(),
                pending.verb,
                pending.session_id.clone(),
                pending.caller_uid,
                pending.lease_ttl_secs,
                pending.max_uses,
                pending.target_scope.clone(),
                Arc::clone(&pending.notify),
            )
        };

        let supplied_bytes = b64::decode(payload_b64url)
            .ok_or_else(|| DaemonError::Approval("invalid base64url payload".to_owned()))?;
        if supplied_bytes != expected_payload {
            return Err(DaemonError::Approval(
                "approval payload mismatch with pending request".to_owned(),
            ));
        }

        // CRITICAL: Hardware signature verification under `latch-capability-v1\0`
        let approving_key_id =
            verify_capability_approval_locally(&cfg, &expected_payload, expires_at, response)?;

        let grant = {
            let mut table = self
                .cap_table
                .lock()
                .map_err(|_| DaemonError::Config("cap_table lock poisoned".to_owned()))?;
            table.mint_lease(LeaseRequest {
                cap_id: cap_id.clone(),
                verb,
                thread_id: session_id.clone(),
                session_id: session_id.clone(),
                target_scope,
                ttl_secs,
                max_uses,
                approved_by_key_id: Some(approving_key_id.clone()),
            })?
        };

        if let Ok(mut guard) = self.pending_approvals.lock()
            && let Some(p) = guard.get_mut(request_id)
        {
            p.resolution = PendingResolution::Approved(grant.summary.clone());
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

    pub fn deny_pending_approval(&self, request_id: &str, reason: &str) {
        let mut notify_opt = None;
        let mut audit_info = None;
        if let Ok(mut guard) = self.pending_approvals.lock()
            && let Some(p) = guard.get_mut(request_id)
        {
            p.resolution = PendingResolution::Denied(reason.to_owned());
            notify_opt = Some(Arc::clone(&p.notify));
            audit_info = Some((p.session_id.clone(), p.cap_id.clone(), p.caller_uid));
        }
        if let Some((session_id, cap_id, caller_uid)) = audit_info {
            if let Ok(mut table) = self.cap_table.lock() {
                table.record_denial(&session_id, &cap_id);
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

    pub async fn wait_for_approval(
        &self,
        request_id: &str,
        timeout_secs: u64,
    ) -> PendingResolution {
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(timeout_secs.clamp(1, 300));

        loop {
            let notify = {
                let Ok(guard) = self.pending_approvals.lock() else {
                    return PendingResolution::Denied("internal state error".to_owned());
                };
                let Some(p) = guard.get(request_id) else {
                    return PendingResolution::Denied(format!(
                        "unknown approval request `{request_id}`"
                    ));
                };
                match &p.resolution {
                    PendingResolution::Pending => {
                        if Utc::now().timestamp() >= p.expires_at {
                            return PendingResolution::Expired;
                        }
                        Arc::clone(&p.notify)
                    }
                    PendingResolution::Approved(l) => {
                        return PendingResolution::Approved(l.clone());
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
    pub fn resolve_exec_env(
        &self,
        caller_uid: u32,
        session_id: &str,
        cap_ids: &[CapId],
    ) -> Result<(BTreeMap<String, String>, Vec<String>), PolicyError> {
        let cfg = self.config.read().map_err(|_| PolicyError::Rng)?.clone();

        let mut env_map = BTreeMap::new();
        let mut scrub_values = Vec::new();

        for cap_id in cap_ids {
            let lease_summary =
                self.authorize_auto_or_leased(session_id, cap_id, CapVerb::ExecInject)?;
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
                lease_id: lease_summary.map(|l| l.lease_id),
                approving_key_id: None,
            });
        }

        Ok((env_map, scrub_values))
    }

    /// Authorizes a capability use:
    /// - `ApprovalTier::Auto` succeeds directly if rule is `Active`.
    /// - `ApprovalTier::SignedApproval` requires a valid active lease in `session_id`.
    pub fn authorize_auto_or_leased(
        &self,
        session_id: &str,
        cap_id: &CapId,
        verb: CapVerb,
    ) -> Result<Option<LeaseSummary>, PolicyError> {
        let mut table = self.cap_table.lock().map_err(|_| PolicyError::Rng)?;
        let rule = table.check_rule(cap_id, verb)?.clone();
        match rule.approval_tier {
            ApprovalTier::Auto => Ok(None),
            ApprovalTier::SignedApproval => {
                let summary = table.authorize_session_capability(session_id, cap_id, verb)?;
                Ok(Some(summary))
            }
            ApprovalTier::Deny => Err(PolicyError::Denied(cap_id.clone())),
        }
    }

    // -----------------------------------------------------------------------
    // `betake.sock` blind-fill & passkey resolution
    // -----------------------------------------------------------------------

    pub fn betake_list_for_origin(
        &self,
        req: &ListForOriginRequest,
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

        let guard = self.vault_store.lock().map_err(|_| {
            fill_err(
                &req.id,
                FillFailureCode::BrokerError,
                None,
                "vault lock poisoned",
            )
        })?;
        let Some(store) = guard.as_ref() else {
            return Err(fill_err(
                &req.id,
                FillFailureCode::Locked,
                None,
                "vault is locked; run `latch vault unlock`",
            ));
        };

        let fillable_metas = store
            .list_browser_fillable()
            .map_err(|e| fill_err(&req.id, FillFailureCode::BrokerError, None, &e.to_string()))?;

        let mut summaries = Vec::new();
        for meta in fillable_metas {
            let Ok(Some(item)) = load_cached_item(store, &meta.item_id) else {
                continue;
            };
            let Some(matched_origin) = item_matching_origin(&item, &req.origin, &matcher) else {
                continue;
            };
            let mut fields = Vec::new();
            let mut has_passkey = false;
            if let Some(login) = &item.login {
                if login.username.is_some() {
                    fields.push("username".to_owned());
                }
                if login.password.is_some() {
                    fields.push("password".to_owned());
                }
                if login.totp.is_some() {
                    fields.push("totp".to_owned());
                }
                has_passkey = !login.passkeys.is_empty();
            }
            for f in &item.fields {
                if f.name != "latch.browser_fillable" {
                    fields.push(format!("field:{}", f.name));
                }
            }
            let requires_approval = cfg
                .capabilities
                .iter()
                .find(|c| {
                    c.verb == CapVerb::BrowserFill
                        && c.vault_item_id.as_deref() == Some(item.id.as_str())
                })
                .is_none_or(|c| c.approval_tier == ApprovalTier::SignedApproval);

            summaries.push(OriginItemSummary {
                item_id: item.id.clone(),
                name: item.name.clone(),
                origin: matched_origin,
                fields,
                has_passkey,
                requires_approval,
            });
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

        // 1. Enforce `browser_fillable` flag (Vault item AND optional policy)
        let cap_cfg_opt = cfg
            .capabilities
            .iter()
            .find(|c| {
                c.verb == CapVerb::BrowserFill
                    && c.vault_item_id.as_deref() == Some(item.id.as_str())
            })
            .cloned();

        let policy_fillable = cap_cfg_opt.as_ref().is_none_or(|c| c.browser_fillable);
        if !item.browser_fillable || !policy_fillable {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg_opt
                    .as_ref()
                    .map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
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
                "item is not marked browser_fillable",
            ));
        }

        // 2. Enforce exact (scheme, host, port) across credential URI, page origin, frame origin, and form action origin!
        let Some(matched_origin) = item_matching_origin(&item, &req.origin, &matcher) else {
            self.append_audit(AuditEvent {
                seq: 0,
                timestamp_unix: Utc::now().timestamp(),
                thread_id: req.session_id.clone(),
                caller_uid,
                session_id: req.session_id.clone(),
                cap_id: cap_cfg_opt
                    .as_ref()
                    .map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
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
                "requested origin does not exactly match credential URI",
            ));
        };
        if matcher
            .verify_blind_fill_origins(
                &matched_origin,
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
                cap_id: cap_cfg_opt
                    .as_ref()
                    .map_or_else(|| format!("betake.{}", item.id), |c| c.id.clone()),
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
                "origin, frame_origin, and form_action_origin must match credential origin exactly",
            ));
        }

        // 3. Enforce capability / approval policy
        let mut lease_id_used = None;
        let cap_id_label = if let Some(cap_cfg) = &cap_cfg_opt {
            if let Ok(cid) = CapId::new(cap_cfg.id.clone()) {
                match self.authorize_auto_or_leased(&req.session_id, &cid, CapVerb::BrowserFill) {
                    Ok(summary) => {
                        lease_id_used = summary.map(|s| s.lease_id);
                    }
                    Err(PolicyError::NeedsApproval(_)) => {
                        let req_id_opt = match self.request_capability(
                            caller_uid,
                            &req.session_id,
                            cid.clone(),
                            CapVerb::BrowserFill,
                            Some(req.origin.clone()),
                            None,
                            None,
                            Some(1),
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
                }
            }
            cap_cfg.id.clone()
        } else {
            return ResolveFillResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                "no browser_fill capability configured for this item",
            ));
        };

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
            origin: matched_origin,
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

        let cap_cfg_opt = cfg
            .capabilities
            .iter()
            .find(|c| {
                c.verb == CapVerb::BrowserFill
                    && c.vault_item_id.as_deref() == Some(item.id.as_str())
            })
            .cloned();

        if !item.browser_fillable || cap_cfg_opt.as_ref().is_none_or(|c| !c.browser_fillable) {
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                "item is not authorized for browser passkey resolution",
            ));
        }

        if item_matching_origin(&item, &req.origin, &matcher).is_none() {
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::OriginMismatch,
                None,
                "origin does not match credential URI",
            ));
        }

        let Some(cap_cfg) = cap_cfg_opt else {
            return ResolvePasskeyResponse::Err(fill_err(
                &req.id,
                FillFailureCode::Forbidden,
                None,
                "no browser_fill capability configured",
            ));
        };

        let lease_id_used = if let Ok(cid) = CapId::new(cap_cfg.id.clone()) {
            match self.authorize_auto_or_leased(&req.session_id, &cid, CapVerb::BrowserFill) {
                Ok(s) => s.map(|l| l.lease_id),
                Err(PolicyError::NeedsApproval(_)) => {
                    let req_id_opt = match self.request_capability(
                        caller_uid,
                        &req.session_id,
                        cid,
                        CapVerb::BrowserFill,
                        Some(req.origin.clone()),
                        None,
                        None,
                        Some(1),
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
            }
        } else {
            None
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
            cap_id: cap_cfg.id,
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
}

pub enum RequestOutcome {
    Granted(LeaseSummary),
    Pending { request_id: String, expires_at: i64 },
    Cooldown { remaining_secs: u64 },
}

impl ProxyAuthorizer for DaemonState {
    fn authorize(&self, ctx: &AuthContext) -> AuthDecision {
        if self.is_locked() {
            return AuthDecision {
                allowed: false,
                decision: DecisionCode::BrokerDown,
                lease_id: None,
                message: Some("vault is locked".to_owned()),
            };
        }
        match self.authorize_auto_or_leased(&ctx.session_id, &ctx.cap_id, ctx.verb) {
            Ok(summary) => AuthDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: summary.map(|s| s.lease_id),
                message: None,
            },
            Err(err) => AuthDecision {
                allowed: false,
                decision: err.decision_code(),
                lease_id: None,
                message: Some(err.to_string()),
            },
        }
    }

    fn record_event(&self, ctx: &AuthContext, decision: DecisionCode, lease_id: Option<String>) {
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: ctx.session_id.clone(),
            caller_uid: latch_platform::current_uid(),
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
    fn list_permitted_keys(&self, _peer: &PeerIdentity) -> Vec<Arc<ManagedSshKey>> {
        if self.is_locked() {
            return Vec::new();
        }
        self.ssh_keys.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn authorize_sign(
        &self,
        _peer: &PeerIdentity,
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
        match self.authorize_auto_or_leased("", cap_id, CapVerb::SshSign) {
            Ok(s) => SshSignDecision {
                allowed: true,
                decision: DecisionCode::Ok,
                lease_id: s.map(|l| l.lease_id),
            },
            Err(e) => SshSignDecision {
                allowed: false,
                decision: e.decision_code(),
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
            CredentialInjection::SignAws(AwsSignerConfig {
                access_key_id,
                secret_access_key: secret,
                session_token,
                default_region: cap
                    .aws_region
                    .clone()
                    .unwrap_or_else(|| "us-east-1".to_owned()),
                default_service: cap.aws_service.clone().unwrap_or_else(|| "s3".to_owned()),
                endpoint_override: cap.aws_endpoint_override.clone(),
            })
        }
        SignerKind::GitHubApp => {
            let Some(pem) = extract_secret_value(item, cap.vault_field.as_deref()) else {
                return CredentialInjection::None;
            };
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

fn item_matching_origin(
    item: &VaultItem,
    requested_origin: &str,
    matcher: &OriginMatcher,
) -> Option<String> {
    let login = item.login.as_ref()?;
    for uri in &login.uris {
        let origin_only = extract_origin_from_uri(uri);
        if matcher
            .verify_exact_origin(&origin_only, requested_origin)
            .is_ok()
        {
            return Some(origin_only);
        }
    }
    None
}

fn extract_origin_from_uri(raw: &str) -> String {
    let Ok(parsed) = url::Url::parse(raw) else {
        return raw.to_owned();
    };
    let scheme = parsed.scheme();
    let Some(host) = parsed.host_str() else {
        return raw.to_owned();
    };
    match parsed.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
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
