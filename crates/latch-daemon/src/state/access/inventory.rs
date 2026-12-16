//! Stored inventory spans all store vaults, including vaults restored before
//! their provider is configured. Live providers only contribute listing metadata.
use super::*;
use latch_bitwarden::{BitwardenItemMeta, LEGACY_STORE_VAULT};
use latch_vault::{FieldSelector, NeutralItem, NeutralItemMeta};

impl DaemonState {
    fn inventory_store(&self) -> CaptureResult<SharedVaultStore> {
        self.vault_store
            .lock()
            .map_err(|_| capture_error("vault lock poisoned"))?
            .clone()
            .ok_or_else(|| capture_error("vault is locked"))
    }

    pub(in crate::state) async fn handover_inventory(
        &self,
    ) -> CaptureResult<Vec<VaultItemSummary>> {
        let store = self.inventory_store()?;
        let mut items = Vec::new();
        visit_stored(&store, |item| {
            let mut summary = neutral_summary(&item);
            summary.id = bound_item_id(&item.vault_id, &item.item_id);
            items.push(summary);
        })
        .await?;
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(items)
    }

    pub(in crate::state) async fn list_vault_items(
        &self,
        query: &str,
    ) -> CaptureResult<AgentResponsePayload> {
        let generation = self
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?
            .clone();
        let store = self.inventory_store()?;
        let query = query.to_lowercase();
        let mut items = Vec::new();
        let floor = cfg.daemon.default_vault_exec_tier;
        let mut add = |item: NeutralItemMeta, tier| {
            if tier != ApprovalTier::Deny
                && !service(&cfg, &item.vault_id, &item.item_id)
                && let Some(entry) = entry(item, tier, &query)
            {
                items.push(entry);
            }
        };
        visit_stored(&store, |mut item| {
            if !visible_store_vault(&cfg, &item.vault_id) || !in_scope(&cfg, &item) {
                return;
            }
            let tier = item_tier(&item, floor);
            // Preserve the legacy discovery rule: empty values cannot be delivered.
            item.fields.retain(|f| !f.value.is_empty());
            if let Some(login) = &mut item.login {
                login.username.take_if(|v| v.is_empty());
                login.password.take_if(|v| v.is_empty());
                login.totp.take_if(|v| v.is_empty());
            }
            let mut meta = item.meta();
            meta.vault_id = logical_vault_id(&cfg, &item.vault_id).to_owned();
            add(meta, tier);
        })
        .await?;
        for item in self.live_inventory(None, None).await?.listed {
            add(item, floor);
        }
        if self
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire)
            != generation
        {
            return Err(capture_denied("vault or policy changed during discovery"));
        }
        items.sort_by_cached_key(|entry| {
            (
                newest_revision(&entry.revision_date),
                entry.name.clone(),
                entry.item_id.clone(),
                entry.vault_id.clone(),
            )
        });
        items.truncate(50);
        Ok(AgentResponsePayload::VaultItems { items })
    }
}

// Use the provider's authenticated row decoder for both legacy and neutral
// payloads. Release each decrypted item before looking up the next one.
async fn visit_stored(
    store: &SharedVaultStore,
    mut visit: impl FnMut(NeutralItem),
) -> CaptureResult<()> {
    let rows = store
        .lock()
        .map_err(|_| capture_error("vault lock poisoned"))?
        .list_neutral_metadata(None)
        .map_err(|_| capture_error("failed to list vault items"))?;
    for row in rows
        .into_iter()
        .filter(|row| row.vault_id != OAUTH_OVERLAY_VAULT)
    {
        let provider = LocalVaultProvider::new(row.vault_id, store.clone())
            .map_err(|_| capture_error("invalid store vault"))?;
        let Some(item) = provider
            .get_item(&row.item_id)
            .await
            .map_err(|_| capture_error("failed to read vault item"))?
        else {
            continue;
        };
        visit(item);
    }
    Ok(())
}

pub(in crate::state) fn in_scope(cfg: &DaemonConfig, item: &NeutralItem) -> bool {
    if item.provider_meta == latch_vault::LOCAL_PROVIDER_META {
        return true;
    }
    let Ok(meta) = BitwardenItemMeta::from_bytes(&item.provider_meta) else {
        return false;
    };
    if !matches!(meta.cipher_type, 1 | 2) {
        return false;
    }
    let bitwarden = if item.vault_id == LEGACY_STORE_VAULT {
        cfg.effective_vault_backend() == VaultBackend::Bitwarden
    } else {
        cfg.vaults
            .iter()
            .any(|v| matches!(v, Provider::Bitwarden { id, .. } if id == &item.vault_id))
    };
    if !bitwarden {
        return true;
    }
    cfg.bitwarden.as_ref().is_some_and(|bw| {
        meta.collection_ids
            .iter()
            .any(|id| bw.allowed_collection_ids.contains(id))
            || (meta.org_id.is_none()
                && ((meta.cipher_type == 1 && bw.include_personal_logins)
                    || meta
                        .folder_id
                        .is_some_and(|id| bw.allowed_folder_ids.contains(&id))))
    })
}

fn entry(
    mut item: NeutralItemMeta,
    approval_tier: ApprovalTier,
    query: &str,
) -> Option<VaultItemListEntry> {
    item.fields.retain(|f| FieldSelector::parse(f).is_ok());
    if item.fields.is_empty() {
        return None;
    }
    let mut matched = query.is_empty()
        || item.name.to_lowercase().contains(query)
        || (item.vault_id != LEGACY_STORE_VAULT && item.vault_id.to_lowercase().contains(query));
    let mut hosts = Vec::new();
    if item.kind == VaultItemKind::Login {
        for uri in item.uris {
            matched |= uri.to_lowercase().contains(query);
            if let Ok(url) = url::Url::parse(&uri)
                && let Some(host) = url.host_str()
            {
                let host = host.to_ascii_lowercase();
                matched |= host.contains(query);
                hosts.push(host);
            }
        }
    }
    if !matched {
        return None;
    }
    hosts.sort_unstable();
    hosts.dedup();
    Some(VaultItemListEntry {
        vault_id: Some(item.vault_id),
        item_id: item.item_id,
        name: item.name,
        kind: item.kind,
        fields: item.fields,
        hosts,
        approval_tier,
        revision_date: (!item.revision_date.is_empty()).then_some(item.revision_date),
    })
}

// Only metadata crosses an await before authorization. Stored items are
// selected under the vault lock on each attempt, including after a prompt.
#[derive(Default)]
pub(in crate::state) struct LiveInventory {
    registry: Option<VaultRegistry>,
    generation: u64,
    pub(in crate::state) listed: Vec<NeutralItemMeta>,
    unlisted: Vec<String>,
    default_only: bool,
}

impl DaemonState {
    pub(in crate::state) async fn live_inventory(
        &self,
        vault: Option<&str>,
        id: Option<&str>,
    ) -> CaptureResult<LiveInventory> {
        let generation = self
            .access_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let cfg = self
            .config
            .read()
            .map_err(|_| capture_error("config lock poisoned"))?
            .clone();
        let wanted = |v: &str| vault.is_none_or(|selected| selected == v);
        let mut inventory = LiveInventory {
            generation,
            ..Default::default()
        };
        let mut providers = cfg.vaults.iter().filter(|v| {
            wanted(v.entry().0) && matches!(v, Provider::Exec { .. } | Provider::Deadbolt { .. })
        });
        let Some(first) = providers.clone().next() else {
            return Ok(inventory);
        };
        {
            let store = self.inventory_store()?;
            // An ID with a row in a stored default vault is independent of every
            // live provider, including a helper that is offline. Pin that decision
            // so a concurrent deletion cannot fall back to another vault.
            let default_vault = default_store_vault(&cfg);
            if vault.is_none()
                && let Some(id) = id
                && !providers.any(|p| p.entry().0 == default_vault)
                && store
                    .lock()
                    .map_err(|_| capture_error("vault lock poisoned"))?
                    .get_neutral_item(default_vault, id)
                    .map_err(|_| capture_error("failed to read vault item"))?
                    .is_some()
            {
                inventory.default_only = true;
                return Ok(inventory);
            }
        }
        let registry = live_registry(&cfg, first.entry().0, vault)
            .map_err(|_| capture_error("vault registry unavailable"))?;
        for provider in registry.providers() {
            match provider.list_metadata().await {
                Ok(items) => inventory.listed.extend(
                    items
                        .into_iter()
                        .filter(|m| id.is_none_or(|id| id == m.item_id)),
                ),
                Err(VaultError::Unsupported(_)) => inventory.unlisted.push(provider.id().into()),
                Err(_) => return Err(capture_error("failed to list live vault")),
            }
        }
        inventory.registry = Some(registry);
        inventory.check(self)?;
        Ok(inventory)
    }
}

pub(in crate::state) struct Selected {
    pub vault: String,
    pub item: VaultItem,
    pub live_fields: Option<Vec<String>>,
    pub synced: Vec<bool>,
}

impl Selected {
    pub(in crate::state) fn stored(neutral: NeutralItem) -> CaptureResult<Self> {
        let vault = neutral.vault_id.clone();
        let synced = neutral
            .login
            .iter()
            .flat_map(|l| l.passkeys.iter().map(|p| p.synced))
            .collect();
        let item = policy_item(neutral).map_err(|_| capture_error("invalid vault item"))?;
        Ok(Self {
            vault,
            item,
            live_fields: None,
            synced,
        })
    }

    pub(in crate::state) fn live(meta: &NeutralItemMeta) -> Self {
        let login = (meta.kind == VaultItemKind::Login).then(|| DecryptedLogin {
            username: None,
            password: None,
            totp: None,
            passkeys: Vec::new(),
            uris: meta.uris.iter().map(DecryptedUri::domain_default).collect(),
        });
        Self {
            vault: meta.vault_id.clone(),
            item: VaultItem {
                id: meta.item_id.clone(),
                name: meta.name.clone(),
                login,
                cipher_type: latch_bitwarden::cipher_type_for_kind(meta.kind),
                browser_fillable: meta.browser_fillable,
                revision_date: meta.revision_date.clone(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                notes: None,
                fields: vec![],
            },
            live_fields: Some(
                meta.fields
                    .iter()
                    .filter(|s| FieldSelector::parse(s).is_ok())
                    .cloned()
                    .collect(),
            ),
            synced: vec![],
        }
    }
}

impl LiveInventory {
    pub(in crate::state) fn check(&self, state: &DaemonState) -> CaptureResult<()> {
        if self.generation
            != state
                .access_generation
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(capture_denied("vault or policy changed during request"));
        }
        Ok(())
    }

    pub(in crate::state) fn select(
        &self,
        cfg: &DaemonConfig,
        store: &VaultStore,
        requested: Option<&str>,
        id: &str,
    ) -> CaptureResult<Option<Selected>> {
        let read = |vault| {
            load_row(store, vault, id).map_err(|_| capture_error("failed to read vault item"))
        };
        let default_vault = default_store_vault(cfg);
        let default_unlisted = self.unlisted.iter().any(|v| v == default_vault);
        let requested = requested
            .map(|v| canonical_store_vault(cfg, v))
            .or((self.default_only || default_unlisted).then_some(default_vault));
        if requested == Some(OAUTH_OVERLAY_VAULT) {
            return Err(capture_denied("reserved vault"));
        }
        let listed = self.listed.iter().filter(|m| m.item_id == id);
        let rows;
        let mut default_hit = None;
        let vault = if let Some(vault) = requested {
            vault
        } else if let Some(item) = read(default_vault)? {
            default_hit = Some(item);
            default_vault
        } else {
            rows = store
                .list_neutral_metadata(None)
                .map_err(|_| capture_error("cannot list vault"))?;
            let candidates = rows
                .iter()
                .filter(|m| m.item_id == id && visible_store_vault(cfg, &m.vault_id))
                .map(|m| m.vault_id.as_str())
                .chain(listed.clone().map(|m| m.vault_id.as_str()));
            let Some(vault) = choose_vault(candidates, default_vault)? else {
                return Ok(None);
            };
            vault
        };
        let mut matching = listed.filter(|m| m.vault_id == vault);
        let live = matching.next();
        let unlisted = self.unlisted.iter().any(|v| v == vault);
        if matching.next().is_some() {
            return Err(capture_denied("duplicate vault item"));
        }
        let stored = match default_hit {
            Some(item) => Some(item),
            None => read(vault)?,
        };
        if let Some(item) = stored {
            if live.is_some() || unlisted {
                return Err(capture_denied("duplicate vault item"));
            }
            return stored_in_scope(cfg, item).map(Some);
        }
        if let Some(meta) = live {
            return Ok(Some(Selected::live(meta)));
        }
        if unlisted && requested.is_some() {
            // Deadbolt does not advertise origins, so it cannot authorize browser fill.
            return Ok(Some(Selected::live(&NeutralItemMeta {
                vault_id: vault.to_owned(),
                item_id: id.into(),
                name: id.into(),
                kind: VaultItemKind::Login,
                revision_date: String::new(),
                browser_fillable: false,
                fields: vec![],
                uris: vec![],
                provider_meta: vec![],
            })));
        }
        Ok(None)
    }

    pub(in crate::state) async fn fetch(
        &self,
        state: &Arc<DaemonState>,
        caller: Caller<'_>,
        vault: &str,
        id: &str,
        field: &str,
        purpose: ResolvePurpose,
    ) -> CaptureResult<SecretString> {
        let denied = || capture_denied("live vault field unavailable or changed");
        self.check(state)?;
        let access = Access::new(state, caller).map_err(|_| denied())?;
        let reference = latch_vault::SecretUriRef {
            scheme: latch_vault::UriScheme::Latch,
            vault: Some(vault.into()),
            item: id.into(),
            field: field.into(),
        };
        let resolved = self
            .registry
            .as_ref()
            .ok_or_else(denied)?
            .resolve(&reference, purpose)
            .await
            .map_err(|_| denied())?;
        self.check(state)?;
        if resolved.vault_id != vault
            || resolved.item_id != id
            || resolved.field != field
            || resolved.value.is_empty()
        {
            return Err(denied());
        }
        access
            .remember(&bound_item_id(vault, id), &resolved.value)
            .map_err(|_| denied())?;
        Ok(resolved.value.clone())
    }
}

fn stored_in_scope(cfg: &DaemonConfig, item: NeutralItem) -> CaptureResult<Selected> {
    if !in_scope(cfg, &item) {
        return Err(capture_denied("vault item outside configured scope"));
    }
    Selected::stored(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitwarden_starter_registers_a_usable_mirror() -> Result<(), Box<dyn std::error::Error>> {
        use crate::config::{StarterSpec, StarterUnseal, StarterVault};
        use latch_platform::ProfilePaths;

        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let cfg = DaemonConfig::starter(StarterSpec {
            paths: ProfilePaths::for_profile_with_base("personal", dir, dir, dir)?,
            vault: StarterVault::Bitwarden {
                base_url: "https://vault.example".into(),
                email: None,
                device_identifier: "device".into(),
            },
            approvers: Vec::new(),
            keys_dirs: Vec::new(),
            proxy_ports: None,
            allow_vault_browser_fill: false,
            enable_browser_socket: false,
            unseal: StarterUnseal::None,
            backup: None,
        })?;
        let store = Arc::new(Mutex::new(VaultStore::open_in_memory(
            VaultMasterKey::generate()?,
        )?));
        let providers = registry(&cfg, &store).map_err(|_| "invalid starter registry")?;
        let Some(latch_vault::VaultProvider::Bitwarden(provider)) =
            providers.get(providers.default_vault())
        else {
            return Err("missing primary mirror".into());
        };
        let scope = provider.config().sync_options();
        assert!(scope.include_personal_logins);
        assert!(scope.allowed_collection_ids.is_empty());
        assert!(scope.allowed_folder_ids.is_empty());
        Ok(())
    }

    #[test]
    fn primary_alias_selects_one_provider_and_one_store() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let state = crate::state::tests::test_state(tmp.path())?;
        let store = state.inventory_store().map_err(|e| e.1)?;
        let mut cfg = state.config.read().map_err(|_| "poison")?.clone();
        for (id, default, expected) in [
            ("other", false, LEGACY_STORE_VAULT),
            ("local", false, LEGACY_STORE_VAULT),
            ("local", true, "local"),
            ("work", true, "work"),
        ] {
            cfg.vaults = vec![Provider::Local {
                id: id.into(),
                default,
            }];
            cfg.validate()?;
            let providers = registry(&cfg, &store).map_err(|_| "registry")?;
            assert_eq!(providers.default_vault(), expected);
            assert_eq!(default_vault_id(&cfg), expected);
            assert_eq!(default_store_vault(&cfg), LEGACY_STORE_VAULT);
            assert_eq!(logical_vault_id(&cfg, LEGACY_STORE_VAULT), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn omitted_vault_selects_the_same_default_as_the_registry()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state = crate::state::tests::test_state(tmp.path())?;
        let store = state.inventory_store().map_err(|e| e.1)?;
        let write = |vault: &str, id: &str| -> Result<(), Box<dyn std::error::Error>> {
            let mut item = secure_note(id, "token", "stored".into(), None, String::new());
            item.id = id.into();
            let db = store.lock().map_err(|_| "poison")?;
            latch_vault::write_local_row(&db, vault, &item.into())?;
            Ok(())
        };
        write(LEGACY_STORE_VAULT, "shared")?;
        write(LEGACY_STORE_VAULT, "only-primary")?;
        let select = |inventory: &LiveInventory,
                      cfg: &DaemonConfig,
                      requested: Option<&str>,
                      id: &str|
         -> Result<Selected, Box<dyn std::error::Error>> {
            let db = store.lock().map_err(|_| "poison")?;
            Ok(inventory
                .select(cfg, &db, requested, id)
                .map_err(|e| e.1)?
                .ok_or("item not selected")?)
        };

        // A live helper marked default lists an ID the primary store also holds.
        let script = r#"read -r request && printf '%s\n' '{"items":[{"id":"shared","name":"Shared","kind":"secret","fields":["field:token"]}]}'"#;
        let cfg = {
            let mut cfg = state.config.write().map_err(|_| "poison")?;
            cfg.vaults = vec![Provider::Exec {
                id: "helper".into(),
                command: "/bin/sh".into(),
                args: vec!["-c".into(), script.into()],
                default: true,
            }];
            cfg.validate()?;
            cfg.clone()
        };
        assert_eq!(
            registry(&cfg, &store)
                .map_err(|_| "registry")?
                .default_vault(),
            "helper"
        );
        assert_eq!(default_store_vault(&cfg), "helper");
        for _ in 0..2 {
            let inventory = state
                .live_inventory(None, Some("shared"))
                .await
                .map_err(|e| e.1)?;
            assert!(!inventory.default_only);
            let selected = select(&inventory, &cfg, None, "shared")?;
            assert_eq!(selected.vault, "helper");
            assert!(selected.live_fields.is_some());
        }
        // An ID that only another vault holds is still found.
        let inventory = state
            .live_inventory(None, Some("only-primary"))
            .await
            .map_err(|e| e.1)?;
        let selected = select(&inventory, &cfg, None, "only-primary")?;
        assert_eq!(selected.vault, LEGACY_STORE_VAULT);

        // A secondary store vault marked default wins over the primary store vault as well.
        write("work", "shared")?;
        let cfg = {
            let mut cfg = state.config.write().map_err(|_| "poison")?;
            cfg.bitwarden = Some(serde_json::from_value(serde_json::json!({
                "base_url": "https://vault.example", "device_identifier": "test",
                "include_personal_logins": true
            }))?);
            cfg.vaults = vec![Provider::Local {
                id: "work".into(),
                default: true,
            }];
            cfg.validate()?;
            cfg.clone()
        };
        assert_eq!(cfg.effective_vault_backend(), VaultBackend::Bitwarden);
        assert_eq!(
            registry(&cfg, &store)
                .map_err(|_| "registry")?
                .default_vault(),
            "work"
        );
        let inventory = state
            .live_inventory(None, Some("shared"))
            .await
            .map_err(|e| e.1)?;
        for (requested, vault) in [
            (None, "work"),
            (Some("work"), "work"),
            (Some("bitwarden"), LEGACY_STORE_VAULT),
        ] {
            let selected = select(&inventory, &cfg, requested, "shared")?;
            assert_eq!(selected.vault, vault, "{requested:?}");
        }

        // An unlisted default provider (such as Deadbolt) routes bare requests to itself
        // instead of selecting another vault or reporting missing, and rejects restored
        // rows that collide with its vault ID.
        let cfg = {
            let mut cfg = state.config.write().map_err(|_| "poison")?;
            cfg.bitwarden = None;
            cfg.vaults = vec![Provider::Deadbolt {
                id: "deadbolt".into(),
                socket_path: Some(tmp.path().join("deadbolt.sock")),
                default: true,
            }];
            cfg.validate()?;
            cfg.clone()
        };
        assert_eq!(
            registry(&cfg, &store)
                .map_err(|_| "registry")?
                .default_vault(),
            "deadbolt"
        );
        for id in ["shared", "only-remote"] {
            let inventory = state
                .live_inventory(None, Some(id))
                .await
                .map_err(|e| e.1)?;
            assert!(!inventory.default_only);
            let selected = select(&inventory, &cfg, None, id)?;
            assert_eq!(selected.vault, "deadbolt", "{id}");
            assert!(selected.live_fields.is_some());
        }
        let explicit_primary = select(
            &state
                .live_inventory(Some("local"), Some("shared"))
                .await
                .map_err(|e| e.1)?,
            &cfg,
            Some("local"),
            "shared",
        )?;
        assert_eq!(explicit_primary.vault, LEGACY_STORE_VAULT);
        write("deadbolt", "colliding")?;
        let inventory = state
            .live_inventory(None, Some("colliding"))
            .await
            .map_err(|e| e.1)?;
        let db = store.lock().map_err(|_| "poison")?;
        assert!(inventory.select(&cfg, &db, None, "colliding").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn inventory_skips_rows_deleted_after_the_scan() -> Result<(), Box<dyn std::error::Error>>
    {
        let db = VaultStore::open_in_memory(VaultMasterKey::generate()?)?;
        for id in ["first", "second"] {
            let mut item = secure_note(id, "field", "test".into(), None, String::new());
            item.id = id.into();
            latch_vault::write_local_row(&db, "default", &item.into())?;
        }
        let store = Arc::new(Mutex::new(db));
        let mut count = 0;
        visit_stored(&store, |item| {
            count += 1;
            let other = if item.item_id == "first" {
                "second"
            } else {
                "first"
            };
            assert!(store.lock().is_ok_and(|db| {
                db.delete_neutral_item(LEGACY_STORE_VAULT, other)
                    .is_ok_and(|deleted| deleted)
            }));
        })
        .await
        .map_err(|e| e.1)?;
        assert_eq!(count, 1);
        Ok(())
    }
}
