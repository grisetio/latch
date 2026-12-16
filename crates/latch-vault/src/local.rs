//! `local` provider: Latch's own XAES-256-GCM SQLite store, with no external dependency.
//!
//! New items are v2 rows with a neutral payload. Legacy v1 rows (and v2 rows carrying Bitwarden
//! cipher metadata) in the same store vault are read through the same API, so a store written by
//! older Latch versions keeps working when this provider's store vault is `default`.

use crate::error::VaultError;
use crate::mirror::{self, LOCAL_PROVIDER_META, SharedVaultStore};
use crate::model::{
    CreateItemRequest, NeutralItem, NeutralItemMeta, PasskeySignRequest, PasskeySignature,
    ResolvedField, VaultCapabilities, VaultStorageMode,
};
use crate::uri::FieldSelector;
use latch_crypto::random_bytes;
use latch_protocol::VaultItemKind;

pub struct LocalVaultProvider {
    id: String,
    store_vault: String,
    store: SharedVaultStore,
}

impl LocalVaultProvider {
    /// A provider whose items live in store vault `id`.
    pub fn new(id: impl Into<String>, store: SharedVaultStore) -> Result<Self, VaultError> {
        let id = id.into();
        Self::with_store_vault(id.clone(), id, store)
    }

    /// A provider registered as `id` whose items live in store vault `store_vault`. Use
    /// `default` to serve rows written by earlier Latch versions.
    pub fn with_store_vault(
        id: impl Into<String>,
        store_vault: impl Into<String>,
        store: SharedVaultStore,
    ) -> Result<Self, VaultError> {
        let (id, store_vault) = (id.into(), store_vault.into());
        if id.trim().is_empty() || store_vault.trim().is_empty() {
            return Err(VaultError::Config(
                "local vault and store vault IDs must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            id,
            store_vault,
            store,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn store_vault(&self) -> &str {
        &self.store_vault
    }

    pub(crate) fn store(&self) -> &SharedVaultStore {
        &self.store
    }

    pub fn capabilities(&self) -> VaultCapabilities {
        VaultCapabilities {
            read: true,
            write: true,
            sync: false,
            passkeys: true,
            storage_mode: VaultStorageMode::Mirrored,
        }
    }

    pub async fn list_items(&self) -> Result<Vec<NeutralItem>, VaultError> {
        mirror::read_all(&self.store, &self.store_vault, &self.id)
    }

    pub async fn list_metadata(&self) -> Result<Vec<NeutralItemMeta>, VaultError> {
        Ok(self
            .list_items()
            .await?
            .iter()
            .map(NeutralItem::meta)
            .collect())
    }

    pub async fn get_item(&self, item_id: &str) -> Result<Option<NeutralItem>, VaultError> {
        mirror::read_one(&self.store, &self.store_vault, &self.id, item_id)
    }

    pub(crate) fn find_item(&self, query: &str) -> Result<NeutralItem, VaultError> {
        mirror::find_item(&self.store, &self.store_vault, &self.id, query)
    }

    pub async fn resolve_field(
        &self,
        item_id_or_title: &str,
        field: &str,
    ) -> Result<ResolvedField, VaultError> {
        let selector = FieldSelector::parse(field)?;
        let item = self.find_item(item_id_or_title)?;
        mirror::extract_field(&item, &selector, mirror::unix_now())
    }

    pub async fn create_item(&self, req: &CreateItemRequest) -> Result<NeutralItem, VaultError> {
        req.validate()?;
        let item_id = format!("local-{}", hex::encode(random_bytes::<16>()?));
        let item = NeutralItem {
            item_id,
            vault_id: self.id.clone(),
            name: req.name.trim().to_owned(),
            kind: req.kind,
            revision_date: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            browser_fillable: req.effective_browser_fillable(),
            login: match req.kind {
                VaultItemKind::Login => Some(req.login.clone().unwrap_or_default()),
                VaultItemKind::SecureNote | VaultItemKind::Secret => None,
            },
            notes: req.notes.clone(),
            fields: req.fields.clone(),
            provider_meta: LOCAL_PROVIDER_META.to_vec(),
        };
        mirror::write_local(&self.store, &self.store_vault, &item)?;
        Ok(item)
    }

    pub async fn sign_passkey(
        &self,
        req: &PasskeySignRequest,
    ) -> Result<PasskeySignature, VaultError> {
        let item = self
            .get_item(&req.item_id)
            .await?
            .ok_or_else(|| VaultError::NotFound(format!("item {}", req.item_id)))?;
        mirror::sign_passkey_with_item(&item, req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NeutralField, NeutralLogin, NeutralPasskey};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use latch_bitwarden::{DecryptedLogin, VaultItem, load_cached_item, write_mirror_item};
    use latch_crypto::secret::SecretString;
    use latch_crypto::store::{BackupKey, VaultMasterKey, VaultStore};
    use p256::SecretKey;
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::EncodePrivateKey as _;
    use sha2::{Digest as _, Sha256};
    use std::sync::{Arc, Mutex};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn store() -> Result<SharedVaultStore, Box<dyn std::error::Error>> {
        Ok(Arc::new(Mutex::new(VaultStore::open_in_memory(
            VaultMasterKey::generate()?,
        )?)))
    }

    fn login_request() -> CreateItemRequest {
        CreateItemRequest {
            name: " GitHub ".to_owned(),
            kind: VaultItemKind::Login,
            login: Some(NeutralLogin {
                username: Some("octocat".to_owned()),
                password: Some(SecretString::from("hunter2")),
                totp: Some(SecretString::from(
                    "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                )),
                uris: vec!["https://github.com".to_owned()],
                passkeys: Vec::new(),
            }),
            notes: Some(SecretString::from("recovery codes")),
            fields: vec![NeutralField::new("token", "ghp_secret", true)],
            browser_fillable: None,
        }
    }

    #[tokio::test]
    async fn creates_lists_and_resolves_items() -> TestResult {
        let local = LocalVaultProvider::new("personal", store()?)?;
        let created = local.create_item(&login_request()).await?;
        assert!(created.item_id.starts_with("local-"));
        assert_eq!(created.name, "GitHub");
        assert!(created.browser_fillable);

        let secret = CreateItemRequest {
            name: "Deploy".to_owned(),
            kind: VaultItemKind::Secret,
            login: None,
            notes: None,
            fields: vec![NeutralField::new("key", "deploy-value", true)],
            browser_fillable: None,
        };
        let deploy = local.create_item(&secret).await?;
        assert!(!deploy.browser_fillable);

        assert_eq!(
            local.get_item(&created.item_id).await?.as_ref(),
            Some(&created)
        );
        let metas = local.list_metadata().await?;
        assert_eq!(metas.len(), 2);
        let github = metas.iter().find(|m| m.name == "GitHub").ok_or("meta")?;
        assert_eq!(
            github.fields,
            ["username", "password", "totp", "field:token"]
        );
        assert_eq!(
            metas.iter().find(|m| m.name == "Deploy").map(|m| m.kind),
            Some(VaultItemKind::Secret)
        );

        assert_eq!(
            local
                .resolve_field("github", "password")
                .await?
                .value
                .as_str(),
            "hunter2"
        );
        assert_eq!(
            local
                .resolve_field("GitHub", "username")
                .await?
                .value
                .as_str(),
            "octocat"
        );
        assert_eq!(
            local
                .resolve_field(&created.item_id, "field:token")
                .await?
                .value
                .as_str(),
            "ghp_secret"
        );
        assert_eq!(
            local
                .resolve_field("Deploy", "field:key")
                .await?
                .value
                .as_str(),
            "deploy-value"
        );
        let totp = local.resolve_field("GitHub", "totp").await?;
        assert_eq!(totp.value.len(), 6);
        assert!(totp.value.as_str().bytes().all(|b| b.is_ascii_digit()));
        assert!(
            totp.totp_remaining_secs
                .is_some_and(|s| (1..=30).contains(&s))
        );

        assert!(matches!(
            local.resolve_field("Deploy", "password").await,
            Err(VaultError::NotFound(_))
        ));
        assert!(matches!(
            local
                .resolve_field("GitHub", "field:latch.browser_fillable")
                .await,
            Err(VaultError::InvalidReference(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn create_refuses_invalid_requests() -> TestResult {
        let local = LocalVaultProvider::new("personal", store()?)?;
        let mut reserved = login_request();
        reserved
            .fields
            .push(NeutralField::new("latch.browser_fillable", "true", false));
        assert!(matches!(
            local.create_item(&reserved).await,
            Err(VaultError::InvalidItem(_))
        ));
        let mut note_with_login = login_request();
        note_with_login.kind = VaultItemKind::SecureNote;
        assert!(local.create_item(&note_with_login).await.is_err());
        let mut blank = login_request();
        blank.name = "  ".to_owned();
        assert!(local.create_item(&blank).await.is_err());
        assert!(local.list_items().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn create_writes_neutral_v2_rows() -> TestResult {
        let shared = store()?;
        let local = LocalVaultProvider::with_store_vault("personal", "default", shared.clone())?;
        let created = local.create_item(&login_request()).await?;
        let backup_key = BackupKey::RawKey([9; 32]);
        let backup = {
            let store = mirror::lock(&shared)?;
            let (row, _) = store
                .get_neutral_item("default", &created.item_id)?
                .ok_or("row")?;
            assert_eq!(row.vault_id, "default");
            assert_eq!(row.kind, "login");
            assert_eq!(row.provider_meta_bytes, LOCAL_PROVIDER_META);
            assert!(row.browser_fillable);
            assert_eq!(store.list_neutral_metadata(None)?, [row]);
            // A local neutral row is not a Bitwarden mirror row.
            assert!(load_cached_item(&store, &created.item_id)?.is_none());
            store.export_neutral_backup(&backup_key)?
        };

        let restored = store()?;
        assert_eq!(
            mirror::lock(&restored)?.import_backup(&backup, &backup_key)?,
            1
        );
        let restored = LocalVaultProvider::with_store_vault("personal", "default", restored)?;
        assert_eq!(restored.get_item(&created.item_id).await?, Some(created));
        Ok(())
    }

    #[tokio::test]
    async fn reads_bitwarden_mirror_rows_in_the_default_vault() -> TestResult {
        let shared = store()?;
        let note = VaultItem {
            id: "local-legacy".to_owned(),
            cipher_type: 2,
            revision_date: "2026-01-01T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: false,
            name: "Old secret".to_owned(),
            notes: None,
            login: None,
            fields: vec![latch_bitwarden::DecryptedField {
                name: "value".to_owned(),
                value: "s3cret".to_owned(),
                field_type: 1,
            }],
        };
        let mut login = note.clone();
        login.id = "bw-login".to_owned();
        login.cipher_type = 1;
        login.name = "Old login".to_owned();
        login.login = Some(DecryptedLogin {
            username: Some("u".to_owned()),
            password: Some("p".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        });
        {
            let store = mirror::lock(&shared)?;
            for item in [&note, &login] {
                write_mirror_item(&store, "default", item)?;
            }
        }
        let local = LocalVaultProvider::with_store_vault("personal", "default", shared.clone())?;
        let items = local.list_items().await?;
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|i| i.vault_id == "personal"));
        assert_eq!(
            local
                .resolve_field("old secret", "field:value")
                .await?
                .value
                .as_str(),
            "s3cret"
        );
        assert_eq!(
            local
                .resolve_field("Old login", "password")
                .await?
                .value
                .as_str(),
            "p"
        );

        // New local rows coexist with Bitwarden mirror rows in the same store vault.
        local.create_item(&login_request()).await?;
        assert_eq!(local.list_items().await?.len(), 3);
        assert_eq!(
            mirror::lock(&shared)?
                .list_neutral_metadata(Some("default"))?
                .len(),
            3
        );
        Ok(())
    }

    #[tokio::test]
    async fn signs_passkeys_without_exposing_the_private_key() -> TestResult {
        let key = SecretKey::from_slice(&[7; 32])?;
        let pkcs8 = URL_SAFE_NO_PAD.encode(key.to_pkcs8_der()?.as_bytes());
        let mut req = login_request();
        if let Some(login) = req.login.as_mut() {
            login.passkeys = vec![
                NeutralPasskey {
                    credential_id: "b64.AQID".to_owned(),
                    rp_id: "github.com".to_owned(),
                    user_handle: "b64.dXNlcg".to_owned(),
                    private_key_pkcs8: Some(SecretString::new(pkcs8)),
                    sign_count: 9,
                    key_algorithm: Some("ECDSA".to_owned()),
                    key_curve: Some("P-256".to_owned()),
                    synced: false,
                },
                NeutralPasskey {
                    credential_id: "b64.BAUG".to_owned(),
                    rp_id: "other.example".to_owned(),
                    user_handle: String::new(),
                    private_key_pkcs8: None,
                    sign_count: 0,
                    key_algorithm: None,
                    key_curve: None,
                    synced: false,
                },
            ];
        }
        let local = LocalVaultProvider::new("personal", store()?)?;
        let item = local.create_item(&req).await?;
        assert!(!format!("{item:?}").contains("MIG"));

        let sign = PasskeySignRequest {
            item_id: item.item_id.clone(),
            origin: "https://github.com".to_owned(),
            rp_id: "github.com".to_owned(),
            challenge_b64url: URL_SAFE_NO_PAD.encode(b"challenge"),
            allow_credential_ids_b64url: vec!["AQID".to_owned()],
            user_verified: true,
        };
        let out = local.sign_passkey(&sign).await?;
        assert_eq!(out.credential_id_b64url, "AQID");
        assert_eq!(out.sign_count, 9);
        let auth = URL_SAFE_NO_PAD.decode(&out.authenticator_data_b64url)?;
        assert_eq!(auth.get(32), Some(&0x05)); // UP | UV, not backed up
        let mut signed = auth;
        signed.extend(Sha256::digest(
            URL_SAFE_NO_PAD.decode(&out.client_data_json_b64url)?,
        ));
        let sig = Signature::from_der(&URL_SAFE_NO_PAD.decode(&out.signature_der_b64url)?)?;
        VerifyingKey::from(key.public_key()).verify(&signed, &sig)?;

        let mut other_cred = sign.clone();
        other_cred.allow_credential_ids_b64url = vec!["BAUG".to_owned()];
        assert!(matches!(
            local.sign_passkey(&other_cred).await,
            Err(VaultError::NotFound(_))
        ));
        let mut other_rp = sign.clone();
        other_rp.rp_id = "other.example".to_owned();
        other_rp.origin = "https://other.example".to_owned();
        other_rp.allow_credential_ids_b64url.clear();
        assert!(matches!(
            local.sign_passkey(&other_rp).await,
            Err(VaultError::Unsupported(_))
        ));
        Ok(())
    }
}
