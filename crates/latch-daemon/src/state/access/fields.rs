//! Validate the identity and selector before prompting. A time-dependent
//! value is materialized only after the last approval for the request.
use super::*;
use latch_vault::{
    FieldSelector, SecretUriRef, ServiceCredentialCheck, UriScheme, VaultProvider,
    VaultStorageMode, resolve_item_in_list,
};

pub(super) struct PreparedField {
    pub vault_id: String,
    pub item_id: String,
    pub field: String,
    source: Source,
    minimum_tier: ApprovalTier,
    login_uris: Vec<String>,
}

enum Source {
    Plain(SecretString),
    Totp(TotpConfig),
    Live {
        reference: SecretUriRef,
        listed: bool,
    },
}

pub(super) fn field_tier<'a>(
    floor: ApprovalTier,
    minimum: ApprovalTier,
    origin: Option<&str>,
    mut uris: impl Iterator<Item = &'a str>,
) -> ApprovalTier {
    let tier = std::cmp::max_by_key(minimum, floor, |t| tier_rank(*t));
    if tier == ApprovalTier::Auto
        && let Some(origin) = origin
        && !uris.any(|u| {
            url::Url::parse(u).is_ok_and(|url| url.origin().ascii_serialization() == origin)
        })
    {
        ApprovalTier::SignedApproval
    } else {
        tier
    }
}

impl PreparedField {
    pub fn static_exec(vault: &str, item: &VaultItem, field: Option<&str>) -> AccessResult<Self> {
        let missing = || deny("exec field unavailable");
        let source = if field == Some("totp")
            && item
                .login
                .as_ref()
                .and_then(|l| nonempty(&l.totp))
                .is_some()
        {
            Source::Totp(parsed_totp(item).ok_or_else(|| deny("invalid TOTP configuration"))?)
        } else {
            Source::Plain(SecretString::from(
                extract_secret_value(item, field).ok_or_else(missing)?,
            ))
        };
        Ok(Self {
            vault_id: vault.to_owned(),
            item_id: item.id.clone(),
            field: field.unwrap_or("password").into(),
            source,
            minimum_tier: ApprovalTier::Auto,
            login_uris: vec![],
        })
    }

    pub fn tier(&self, floor: ApprovalTier, origin: Option<&str>) -> ApprovalTier {
        field_tier(
            floor,
            self.minimum_tier,
            origin,
            self.login_uris.iter().map(String::as_str),
        )
    }

    pub fn identity(&self) -> (String, String, String) {
        (
            self.vault_id.clone(),
            self.item_id.clone(),
            self.field.clone(),
        )
    }

    pub async fn prepare(
        cfg: &DaemonConfig,
        registry: &VaultRegistry,
        raw: &str,
    ) -> AccessResult<Self> {
        let reference = SecretUriRef::parse(raw)?;
        let selector = reference.selector()?;
        // A deadbolt:// URI without a registered vault can refer to a vault
        // inside Deadbolt, or fall back to the default if Deadbolt is absent.
        let provider = reference
            .vault
            .as_deref()
            .and_then(|id| registry.get(logical_vault_id(cfg, canonical_store_vault(cfg, id))))
            .or_else(|| {
                if reference.scheme == UriScheme::Deadbolt {
                    let mut remote = registry
                        .providers()
                        .filter(|p| matches!(p, VaultProvider::Deadbolt(_)));
                    if let Some(first) = remote.next() {
                        return remote.next().is_none().then_some(first);
                    }
                }
                reference
                    .vault
                    .is_none()
                    .then(|| registry.get(registry.default_vault()))
                    .flatten()
            })
            .ok_or_else(|| deny("vault reference unavailable or forbidden"))?;
        if provider.capabilities().storage_mode == VaultStorageMode::Mirrored {
            let items = provider.list_items().await?;
            let item = resolve_item_in_list(&items, &reference.item)?;
            if registry.is_service_credential(&ServiceCredentialCheck {
                vault_id: &item.vault_id,
                item_id: &item.item_id,
                name: &item.name,
            }) {
                return Err(deny("vault reference unavailable or forbidden"));
            }
            let missing = || deny("vault field missing or ambiguous");
            let login = item.login.as_ref();
            let source = match selector {
                FieldSelector::Username => Source::Plain(SecretString::from(
                    login
                        .and_then(|l| l.username.as_deref())
                        .ok_or_else(missing)?,
                )),
                FieldSelector::Password => {
                    Source::Plain(login.and_then(|l| l.password.clone()).ok_or_else(missing)?)
                }
                FieldSelector::Totp => Source::totp(
                    login
                        .and_then(|l| l.totp.as_ref())
                        .ok_or_else(missing)?
                        .as_str(),
                )?,
                FieldSelector::Custom(name) => {
                    let mut matches = item.fields.iter().filter(|f| f.name == name);
                    let value = &matches.next().ok_or_else(missing)?.value;
                    if matches.next().is_some() {
                        return Err(missing());
                    }
                    if value
                        .as_str()
                        .trim()
                        .get(..10)
                        .is_some_and(|s| s.eq_ignore_ascii_case("otpauth://"))
                    {
                        Source::totp(value.as_str())?
                    } else {
                        Source::Plain(value.clone())
                    }
                }
            };
            return Ok(Self {
                vault_id: item.vault_id.clone(),
                item_id: item.item_id.clone(),
                field: reference.field,
                source,
                minimum_tier: item_tier(item, ApprovalTier::Auto),
                login_uris: if item.kind == VaultItemKind::Login {
                    login.map(|l| l.uris.clone()).unwrap_or_default()
                } else {
                    vec![]
                },
            });
        }
        // A live provider may return sensitive data for any selector.
        // Deadbolt has no listing, so bind the exact remote reference.
        let (item_id, listed) = match provider.list_metadata().await {
            Ok(items) => {
                let item = resolve_item_in_list(&items, &reference.item)?;
                if !item.fields.is_empty() && !item.fields.contains(&reference.field) {
                    return Err(deny("missing vault field"));
                }
                (item.item_id.clone(), true)
            }
            Err(VaultError::Unsupported(_)) => (reference.to_string(), false),
            Err(error) => return Err(error.into()),
        };
        if registry.is_service_credential(&ServiceCredentialCheck {
            vault_id: provider.id(),
            item_id: &item_id,
            name: &reference.item,
        }) {
            return Err(deny("vault reference unavailable or forbidden"));
        }
        Ok(Self {
            vault_id: provider.id().to_owned(),
            item_id,
            field: reference.field.clone(),
            source: Source::Live { reference, listed },
            minimum_tier: ApprovalTier::Auto,
            login_uris: vec![],
        })
    }

    pub async fn fetch_live(
        &mut self,
        registry: &VaultRegistry,
        purpose: ResolvePurpose,
    ) -> AccessResult<()> {
        if let Source::Live { reference, listed } = &self.source {
            let field = registry.resolve(reference, purpose).await?;
            if field.vault_id != self.vault_id
                || field.field != self.field
                || (*listed && field.item_id != self.item_id)
            {
                return Err(deny("vault field changed during approval"));
            }
            self.source = Source::Plain(field.value.clone());
        }
        Ok(())
    }

    pub fn deliver(
        self,
        access: &Access<'_>,
        operation: &str,
        now: u64,
    ) -> AccessResult<SecretString> {
        let id = format!(
            "{operation}:{}:{}",
            bound_item_id(&self.vault_id, &self.item_id),
            self.field
        );
        let value = self.materialize(now)?;
        access.remember(&id, &value)?;
        Ok(value)
    }

    pub fn materialize(self, now: u64) -> AccessResult<SecretString> {
        let value = match self.source {
            Source::Plain(value) => value,
            Source::Totp(config) => {
                SecretString::from(config.generate_at(now).map_err(unavailable)?)
            }
            Source::Live { .. } => return Err(deny("live field unavailable")),
        };
        Ok(value)
    }
}

impl Source {
    fn totp(seed: &str) -> AccessResult<Self> {
        TotpConfig::parse(seed)
            .map(Self::Totp)
            .map_err(|_| deny("invalid TOTP configuration"))
    }
}
