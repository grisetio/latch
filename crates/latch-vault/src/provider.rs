//! Closed, enum-dispatched vault providers and the registry that routes secret references.

use crate::bitwarden::BitwardenVaultProvider;
use crate::deadbolt::DeadboltVaultProvider;
use crate::error::VaultError;
use crate::exec::ExecVaultProvider;
use crate::local::LocalVaultProvider;
use crate::mirror::{self, SharedVaultStore};
use crate::model::{
    CreateItemRequest, NeutralItem, NeutralItemMeta, PasskeySignRequest, PasskeySignature,
    ResolvePurpose, ResolvedField, VaultCapabilities,
};
use crate::uri::{FieldSelector, SecretUriRef, UriScheme};
use std::fmt;
use std::sync::Arc;

pub enum VaultProvider {
    Local(LocalVaultProvider),
    /// Boxed: its client and scope make it several times larger than the other providers.
    Bitwarden(Box<BitwardenVaultProvider>),
    Deadbolt(DeadboltVaultProvider),
    Exec(ExecVaultProvider),
}

impl From<LocalVaultProvider> for VaultProvider {
    fn from(provider: LocalVaultProvider) -> Self {
        Self::Local(provider)
    }
}

impl From<BitwardenVaultProvider> for VaultProvider {
    fn from(provider: BitwardenVaultProvider) -> Self {
        Self::Bitwarden(Box::new(provider))
    }
}

impl From<DeadboltVaultProvider> for VaultProvider {
    fn from(provider: DeadboltVaultProvider) -> Self {
        Self::Deadbolt(provider)
    }
}

impl From<ExecVaultProvider> for VaultProvider {
    fn from(provider: ExecVaultProvider) -> Self {
        Self::Exec(provider)
    }
}

impl fmt::Debug for VaultProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultProvider")
            .field("kind", &self.kind())
            .field("id", &self.id())
            .finish()
    }
}

impl VaultProvider {
    pub fn id(&self) -> &str {
        match self {
            Self::Local(p) => p.id(),
            Self::Bitwarden(p) => p.id(),
            Self::Deadbolt(p) => p.id(),
            Self::Exec(p) => p.id(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Local(_) => "local",
            Self::Bitwarden(_) => "bitwarden",
            Self::Deadbolt(_) => "deadbolt",
            Self::Exec(_) => "exec",
        }
    }

    pub fn capabilities(&self) -> VaultCapabilities {
        match self {
            Self::Local(p) => p.capabilities(),
            Self::Bitwarden(p) => p.capabilities(),
            Self::Deadbolt(p) => p.capabilities(),
            Self::Exec(p) => p.capabilities(),
        }
    }

    /// Every decrypted item. Live providers never export items and return `Unsupported`.
    pub async fn list_items(&self) -> Result<Vec<NeutralItem>, VaultError> {
        match self {
            Self::Local(p) => p.list_items().await,
            Self::Bitwarden(p) => p.list_items().await,
            Self::Deadbolt(_) | Self::Exec(_) => Err(self.live_export_refused()),
        }
    }

    /// Value-free item descriptions.
    pub async fn list_metadata(&self) -> Result<Vec<NeutralItemMeta>, VaultError> {
        match self {
            Self::Local(p) => p.list_metadata().await,
            Self::Bitwarden(p) => p.list_metadata().await,
            Self::Deadbolt(p) => p.list_metadata().await,
            Self::Exec(p) => p.list_metadata().await,
        }
    }

    /// One decrypted item by exact ID. Live providers return `Unsupported`.
    pub async fn get_item(&self, item_id: &str) -> Result<Option<NeutralItem>, VaultError> {
        match self {
            Self::Local(p) => p.get_item(item_id).await,
            Self::Bitwarden(p) => p.get_item(item_id).await,
            Self::Deadbolt(_) | Self::Exec(_) => Err(self.live_export_refused()),
        }
    }

    /// Resolves one field (`username`, `password`, `totp`, `field:<name>`) for disclosure.
    ///
    /// This does not apply the service-credential exclusion: agent-facing references must be
    /// resolved through [`VaultRegistry::resolve`].
    pub async fn resolve_field(
        &self,
        item_id_or_title: &str,
        field: &str,
    ) -> Result<ResolvedField, VaultError> {
        self.resolve_field_for(item_id_or_title, field, ResolvePurpose::Read)
            .await
    }

    pub async fn resolve_field_for(
        &self,
        item_id_or_title: &str,
        field: &str,
        purpose: ResolvePurpose,
    ) -> Result<ResolvedField, VaultError> {
        let selector = FieldSelector::parse(field)?;
        self.resolve_checked(None, item_id_or_title, &selector, purpose, &|_| false)
            .await
    }

    pub async fn create_item(&self, req: &CreateItemRequest) -> Result<NeutralItem, VaultError> {
        match self {
            Self::Local(p) => p.create_item(req).await,
            Self::Bitwarden(p) => p.create_item(req).await,
            Self::Deadbolt(_) | Self::Exec(_) => Err(VaultError::Unsupported(format!(
                "{} vault `{}` is read-only through Latch",
                self.kind(),
                self.id()
            ))),
        }
    }

    /// Signs a WebAuthn assertion inside the provider; the private key never leaves it.
    pub async fn sign_passkey(
        &self,
        req: &PasskeySignRequest,
    ) -> Result<PasskeySignature, VaultError> {
        match self {
            Self::Local(p) => p.sign_passkey(req).await,
            Self::Bitwarden(p) => p.sign_passkey(req).await,
            Self::Deadbolt(_) | Self::Exec(_) => Err(VaultError::Unsupported(format!(
                "{} vault `{}` does not sign passkeys through Latch",
                self.kind(),
                self.id()
            ))),
        }
    }

    fn live_export_refused(&self) -> VaultError {
        VaultError::Unsupported(format!(
            "{} vault `{}` is live: values are resolved by reference and never exported",
            self.kind(),
            self.id()
        ))
    }

    /// The store and store vault a Mirrored provider writes, for overlap checks.
    fn mirror_binding(&self) -> Option<(&SharedVaultStore, &str)> {
        match self {
            Self::Local(p) => Some((p.store(), p.store_vault())),
            Self::Bitwarden(p) => Some((p.store(), p.config().store_vault())),
            Self::Deadbolt(_) | Self::Exec(_) => None,
        }
    }

    /// Resolves under `is_service`: an item it flags is refused before its value is read
    /// (Mirrored) or dropped unseen as soon as the provider names it (Live).
    async fn resolve_checked(
        &self,
        deadbolt_vault: Option<&str>,
        item: &str,
        selector: &FieldSelector,
        purpose: ResolvePurpose,
        is_service: &(dyn Fn(&ServiceCredentialCheck<'_>) -> bool + Send + Sync),
    ) -> Result<ResolvedField, VaultError> {
        let refuse = |vault_id: &str, item_id: &str, name: &str| {
            if is_service(&ServiceCredentialCheck {
                vault_id,
                item_id,
                name,
            }) {
                Err(VaultError::Forbidden(format!(
                    "item {item_id} in vault {vault_id} is a service credential bound to a \
                     capability and cannot be addressed by reference"
                )))
            } else {
                Ok(())
            }
        };
        let mirrored = |found: NeutralItem| {
            refuse(&found.vault_id, &found.item_id, &found.name)?;
            mirror::extract_field(&found, selector, mirror::unix_now())
        };
        let resolved = match self {
            Self::Local(p) => return mirrored(p.find_item(item)?),
            Self::Bitwarden(p) => return mirrored(p.find_item(item)?),
            Self::Deadbolt(p) => {
                p.resolve_ref(deadbolt_vault, item, selector, purpose)
                    .await?
            }
            Self::Exec(p) => p.resolve_selector(item, selector).await?,
        };
        refuse(&resolved.vault_id, &resolved.item_id, &resolved.item_name)?;
        Ok(resolved)
    }
}

/// The item a reference resolved to, offered to the service-credential exclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceCredentialCheck<'a> {
    /// Latch vault ID (registry ID).
    pub vault_id: &'a str,
    pub item_id: &'a str,
    pub name: &'a str,
}

type ServiceCredentialFilter = Arc<dyn Fn(&ServiceCredentialCheck<'_>) -> bool + Send + Sync>;

/// Maps Latch vault IDs to providers and resolves secret references across them.
pub struct VaultRegistry {
    providers: Vec<VaultProvider>,
    default_vault: String,
    is_service_credential: ServiceCredentialFilter,
}

impl fmt::Debug for VaultRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultRegistry")
            .field("providers", &self.providers)
            .field("default_vault", &self.default_vault)
            .finish_non_exhaustive()
    }
}

impl VaultRegistry {
    /// `is_service_credential` flags items bound to a static capability or alias provider.
    /// Those are never resolvable by reference, which keeps capability confinement intact.
    pub fn new(
        default_vault: impl Into<String>,
        is_service_credential: impl Fn(&ServiceCredentialCheck<'_>) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            providers: Vec::new(),
            default_vault: default_vault.into(),
            is_service_credential: Arc::new(is_service_credential),
        }
    }

    /// Adds a provider. Vault IDs are unique, and two Mirrored providers never share one store
    /// vault (a sync of one would prune the other's items).
    pub fn register(&mut self, provider: VaultProvider) -> Result<(), VaultError> {
        if self.get(provider.id()).is_some() {
            return Err(VaultError::Config(format!(
                "vault `{}` is registered twice",
                provider.id()
            )));
        }
        if let Some((store, store_vault)) = provider.mirror_binding()
            && let Some(other) = self.providers.iter().find(|p| {
                p.mirror_binding()
                    .is_some_and(|(s, v)| Arc::ptr_eq(s, store) && v == store_vault)
            })
        {
            return Err(VaultError::Config(format!(
                "vaults `{}` and `{}` would share store vault `{store_vault}`",
                other.id(),
                provider.id()
            )));
        }
        self.providers.push(provider);
        Ok(())
    }

    /// Fails unless the default vault is registered.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.get(&self.default_vault).is_none() {
            return Err(VaultError::Config(format!(
                "default vault `{}` is not registered",
                self.default_vault
            )));
        }
        Ok(())
    }

    pub fn default_vault(&self) -> &str {
        &self.default_vault
    }

    pub fn get(&self, vault_id: &str) -> Option<&VaultProvider> {
        self.providers.iter().find(|p| p.id() == vault_id)
    }

    pub fn providers(&self) -> impl Iterator<Item = &VaultProvider> {
        self.providers.iter()
    }

    pub fn is_service_credential(&self, check: &ServiceCredentialCheck<'_>) -> bool {
        (self.is_service_credential)(check)
    }

    /// Parses and resolves `latch://` or `deadbolt://` text.
    pub async fn resolve_str(
        &self,
        reference: &str,
        purpose: ResolvePurpose,
    ) -> Result<ResolvedField, VaultError> {
        self.resolve(&SecretUriRef::parse(reference)?, purpose)
            .await
    }

    /// Resolves a reference, refusing service credentials.
    ///
    /// `latch://` vaults are Latch vault IDs (default: the default vault). A `deadbolt://` vault
    /// that is not a Latch vault ID is a Deadbolt vault name, served by the one registered
    /// Deadbolt provider; without a vault, `deadbolt://` goes to that provider (Deadbolt's
    /// default vault), or to the default vault when no Deadbolt provider is registered.
    pub async fn resolve(
        &self,
        reference: &SecretUriRef,
        purpose: ResolvePurpose,
    ) -> Result<ResolvedField, VaultError> {
        let selector = reference.selector()?;
        let (provider, deadbolt_vault) = self.route(reference)?;
        provider
            .resolve_checked(
                deadbolt_vault,
                &reference.item,
                &selector,
                purpose,
                self.is_service_credential.as_ref(),
            )
            .await
    }

    fn route<'a>(
        &'a self,
        reference: &'a SecretUriRef,
    ) -> Result<(&'a VaultProvider, Option<&'a str>), VaultError> {
        if let Some(vault) = &reference.vault
            && let Some(provider) = self.get(vault)
        {
            return Ok((provider, None));
        }
        match (reference.scheme, reference.vault.as_deref()) {
            (UriScheme::Latch, Some(vault)) => {
                Err(VaultError::NotFound(format!("vault `{vault}`")))
            }
            (UriScheme::Latch, None) => self
                .get(&self.default_vault)
                .map(|p| (p, None))
                .ok_or_else(|| {
                    VaultError::Config(format!(
                        "default vault `{}` is not registered",
                        self.default_vault
                    ))
                }),
            (UriScheme::Deadbolt, vault) => {
                let deadbolt: Vec<&VaultProvider> = self
                    .providers
                    .iter()
                    .filter(|p| matches!(p, VaultProvider::Deadbolt(_)))
                    .collect();
                match (deadbolt.as_slice(), vault) {
                    ([one], vault) => Ok((one, vault)),
                    ([], None) => {
                        self.get(&self.default_vault)
                            .map(|p| (p, None))
                            .ok_or_else(|| {
                                VaultError::Config(format!(
                                    "default vault `{}` is not registered",
                                    self.default_vault
                                ))
                            })
                    }
                    ([], Some(vault)) => Err(VaultError::NotFound(format!("vault `{vault}`"))),
                    ([_, _, ..], _) => Err(VaultError::InvalidReference(
                        "several Deadbolt vaults are registered; name one by its Latch vault ID"
                            .to_owned(),
                    )),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deadbolt::DeadboltProviderConfig;
    use crate::model::{NeutralField, NeutralLogin};
    use latch_crypto::secret::SecretString;
    use latch_crypto::store::{VaultMasterKey, VaultStore};
    use latch_protocol::VaultItemKind;
    use serde_json::{Value, json};
    use std::path::Path;
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn store() -> Result<SharedVaultStore, Box<dyn std::error::Error>> {
        Ok(Arc::new(Mutex::new(VaultStore::open_in_memory(
            VaultMasterKey::generate()?,
        )?)))
    }

    fn secret(name: &str, value: &str) -> CreateItemRequest {
        CreateItemRequest {
            name: name.to_owned(),
            kind: VaultItemKind::Secret,
            login: None,
            notes: None,
            fields: vec![NeutralField::new("key", value, true)],
            browser_fillable: None,
        }
    }

    type MockDaemon = (std::path::PathBuf, JoinHandle<Option<Value>>);

    fn mock_deadbolt(dir: &Path) -> Result<MockDaemon, Box<dyn std::error::Error>> {
        let path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&path)?;
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.ok()?;
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            let request: Value = serde_json::from_str(&lines.next_line().await.ok()??).ok()?;
            let item = if request["refs"][0].as_str()?.contains("/Service/") {
                "svc-item"
            } else {
                "db-item"
            };
            let reply = json!({"type": "ok", "reply": {"reply": "secrets", "secrets": [{
                "vault": "personal", "item": item, "title": "T", "field": "password",
                "value": "from-deadbolt", "file": false
            }]}});
            write
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .ok()?;
            Some(request)
        });
        Ok((path, task))
    }

    #[tokio::test]
    async fn routes_references_and_refuses_service_credentials() -> TestResult {
        let shared = store()?;
        let personal = LocalVaultProvider::new("personal", shared.clone())?;
        let api = personal.create_item(&secret("API", "user-secret")).await?;
        let service = personal
            .create_item(&secret("Anthropic", "service-secret"))
            .await?;
        let work = LocalVaultProvider::new("work", shared.clone())?;
        work.create_item(&CreateItemRequest {
            name: "API".to_owned(),
            kind: VaultItemKind::Login,
            login: Some(NeutralLogin {
                username: Some("w".to_owned()),
                password: Some(SecretString::from("work-pw")),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            notes: None,
            fields: Vec::new(),
            browser_fillable: None,
        })
        .await?;

        let service_id = service.item_id.clone();
        let mut registry = VaultRegistry::new("personal", move |check| {
            check.item_id == service_id || check.item_id == "svc-item"
        });
        registry.register(VaultProvider::Local(personal))?;
        registry.register(VaultProvider::Local(work))?;
        registry.validate()?;

        let value = registry
            .resolve_str("latch://API/field:key", ResolvePurpose::Run)
            .await?;
        assert_eq!(value.value.as_str(), "user-secret");
        assert_eq!(value.item_id, api.item_id);
        let value = registry
            .resolve_str("latch://work/api/password", ResolvePurpose::Run)
            .await?;
        assert_eq!(value.value.as_str(), "work-pw");
        assert_eq!(value.vault_id, "work");

        // Service credentials are refused by title, by ID prefix, and by full ID.
        for reference in [
            "latch://Anthropic/field:key".to_owned(),
            format!("latch://personal/{}/field:key", service.item_id),
            format!(
                "latch://{}/field:key",
                service.item_id.chars().take(12).collect::<String>()
            ),
        ] {
            let err = registry.resolve_str(&reference, ResolvePurpose::Run).await;
            assert!(
                matches!(err, Err(VaultError::Forbidden(_))),
                "{reference}: {err:?}"
            );
        }
        // Direct provider access is the broker's own path and is not filtered.
        let direct = registry
            .get("personal")
            .ok_or("personal")?
            .resolve_field("Anthropic", "field:key")
            .await?;
        assert_eq!(direct.value.as_str(), "service-secret");

        assert!(matches!(
            registry
                .resolve_str("latch://nope/API/password", ResolvePurpose::Run)
                .await,
            Err(VaultError::NotFound(_))
        ));
        // Without a Deadbolt provider, vault-less deadbolt:// refs use the default vault.
        let value = registry
            .resolve_str("deadbolt://API/key", ResolvePurpose::Read)
            .await?;
        assert_eq!(value.value.as_str(), "user-secret");
        assert!(matches!(
            registry
                .resolve_str("deadbolt://elsewhere/API/key", ResolvePurpose::Read)
                .await,
            Err(VaultError::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn deadbolt_references_reach_the_deadbolt_provider() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut registry = VaultRegistry::new("personal", |check| check.item_id == "svc-item");
        registry.register(VaultProvider::Local(LocalVaultProvider::new(
            "personal",
            store()?,
        )?))?;
        let (path, server) = mock_deadbolt(dir.path())?;
        let mut config = DeadboltProviderConfig::new("db");
        config.socket_path = Some(path.clone());
        registry.register(VaultProvider::Deadbolt(DeadboltVaultProvider::new(config)?))?;

        let value = registry
            .resolve_str(
                "deadbolt://personal/GitHub/password",
                ResolvePurpose::Inject,
            )
            .await;
        // `personal` is a Latch vault ID, so the local vault answers (and has no GitHub item).
        assert!(matches!(value, Err(VaultError::NotFound(_))), "{value:?}");

        let value = registry
            .resolve_str("deadbolt://team/GitHub/password", ResolvePurpose::Inject)
            .await?;
        assert_eq!(value.value.as_str(), "from-deadbolt");
        assert_eq!(
            (value.vault_id.as_str(), value.item_id.as_str()),
            ("db", "db-item")
        );
        let request = server.await?.ok_or("request")?;
        assert_eq!(request["refs"], json!(["deadbolt://team/GitHub/password"]));
        assert_eq!(request["purpose"], "inject");

        // An item Deadbolt names as a service credential is dropped before it is returned.
        std::fs::remove_file(&path)?;
        let (_, _server) = mock_deadbolt(dir.path())?;
        let err = registry
            .resolve_str("deadbolt://Service/password", ResolvePurpose::Run)
            .await;
        assert!(matches!(err, Err(VaultError::Forbidden(_))), "{err:?}");

        let provider = registry.get("db").ok_or("db")?;
        assert!(matches!(
            provider.list_items().await,
            Err(VaultError::Unsupported(_))
        ));
        assert!(matches!(
            provider.create_item(&secret("x", "y")).await,
            Err(VaultError::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn providers_and_their_futures_cross_task_boundaries() -> TestResult {
        fn send_sync<T: Send + Sync>() {}
        fn send<T: Send>(_: T) {}
        send_sync::<VaultRegistry>();
        send_sync::<VaultProvider>();

        let mut registry = VaultRegistry::new("a", |_| false);
        registry.register(LocalVaultProvider::new("a", store()?)?.into())?;
        let reference = SecretUriRef::parse("latch://x/password")?;
        let provider = registry.get("a").ok_or("a")?;
        let create = secret("x", "y");
        let sign = PasskeySignRequest {
            item_id: "x".to_owned(),
            origin: "https://example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            challenge_b64url: "AA".to_owned(),
            allow_credential_ids_b64url: Vec::new(),
            user_verified: false,
        };
        send(registry.resolve(&reference, ResolvePurpose::Run));
        send(provider.list_items());
        send(provider.list_metadata());
        send(provider.get_item("x"));
        send(provider.resolve_field("x", "password"));
        send(provider.create_item(&create));
        send(provider.sign_passkey(&sign));
        Ok(())
    }

    #[test]
    fn registration_refuses_duplicates_and_shared_store_vaults() -> TestResult {
        let shared = store()?;
        let mut registry = VaultRegistry::new("a", |_| false);
        assert!(registry.validate().is_err());
        registry.register(VaultProvider::Local(LocalVaultProvider::new(
            "a",
            shared.clone(),
        )?))?;
        assert!(matches!(
            registry.register(VaultProvider::Local(LocalVaultProvider::new(
                "a",
                store()?
            )?)),
            Err(VaultError::Config(_))
        ));
        assert!(matches!(
            registry.register(VaultProvider::Local(LocalVaultProvider::with_store_vault(
                "b",
                "a",
                shared.clone()
            )?)),
            Err(VaultError::Config(_))
        ));
        // The same store vault name in a different store is fine.
        registry.register(VaultProvider::Local(LocalVaultProvider::with_store_vault(
            "c",
            "a",
            store()?,
        )?))?;
        registry.validate()?;
        Ok(())
    }
}
