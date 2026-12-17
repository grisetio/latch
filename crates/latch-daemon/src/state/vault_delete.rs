//! Deletion is a signed transition from one live Bitwarden snapshot. Only the
//! local half of an interrupted transition can be retried without a new signature.
use super::*;
use bitwarden::WriteSession;
use latch_bitwarden::{CIPHER_TYPE_LOGIN, CIPHER_TYPE_SECURE_NOTE, SyncCipher, is_mirror_row};
use latch_protocol::{
    AdminResponsePayload, VaultDeleteOutcome, VaultDeletePlan, VaultDeleteResult,
};
use serde::{Deserialize, Serialize};

// The store reads sealed metadata by key. All updates to this table are
// serialized by vault_writes, including recovery during sync.
const INTENTS: &str = "vault_delete_intent:v1";
type StoreOwner = Weak<Mutex<VaultStore>>;

pub(crate) struct DeleteRequest {
    pub vault_id: Option<String>,
    pub item_id: String,
    pub permanent: bool,
    pub retire_denied: bool,
}

#[derive(Clone)]
pub(super) struct Snapshot {
    owner: StoreOwner,
    item_id: String,
    digest: [u8; 32],
}

impl PartialEq for Snapshot {
    fn eq(&self, other: &Self) -> bool {
        self.owner.ptr_eq(&other.owner) && self.digest == other.digest
    }
}

struct Inspection {
    owner: StoreOwner,
    session: WriteSession,
    account: String,
    bw: BitwardenConfig,
}

#[derive(Serialize, Deserialize)]
struct Intent {
    store_vault: String,
    account: String,
    caller_uid: u32,
    created_unix: i64,
    // Preserve the value-free receipt even when neither side has a row left.
    receipt: VaultDeleteResult,
}

impl Intent {
    fn matches(&self, account: &str, item_id: &str, permanent: bool) -> bool {
        self.store_vault == LEGACY_STORE_VAULT
            && self.account == account
            && self.receipt.item_id == item_id
            && self.receipt.permanent == permanent
    }

    fn load(store: &VaultStore) -> CaptureResult<Vec<Self>> {
        let Some(bytes) = store.get_sealed_meta(INTENTS).map_err(storage_error)? else {
            return Ok(vec![]);
        };
        serde_json::from_slice(bytes.as_slice()).map_err(storage_error)
    }

    fn record(&self, store: &VaultStore, insert: bool) -> CaptureResult<()> {
        let pending = Self::load(store)?;
        let mut rows: Vec<_> = pending
            .iter()
            .filter(|entry| {
                !entry.matches(&self.account, &self.receipt.item_id, self.receipt.permanent)
            })
            .collect();
        if insert {
            rows.push(self);
        }
        if rows.is_empty() {
            store.delete_sealed_meta(INTENTS).map_err(storage_error)?;
        } else {
            store
                .set_sealed_meta(INTENTS, &serde_json::to_vec(&rows).map_err(storage_error)?)
                .map_err(storage_error)?;
        }
        Ok(())
    }

    fn event(&self, method: &str, decision: DecisionCode) -> AuditEvent {
        AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".into(),
            caller_uid: self.caller_uid,
            session_id: "admin".into(),
            cap_id: action(self.receipt.permanent).cap_id_str().into(),
            dest_host: Some(format!("{}:{}", self.store_vault, self.receipt.item_id)),
            method: Some(method.into()),
            path_template: None,
            header_slot: None,
            decision,
            lease_id: None,
            approving_key_id: self.receipt.approving_key_id.clone(),
        }
    }
}

fn storage_error<T>(_: T) -> (DecisionCode, String) {
    capture_error("cannot read or persist vault deletion state")
}

fn drift() -> (DecisionCode, String) {
    capture_denied("Bitwarden item, vault, or policy changed. Request a new deletion approval")
}

fn not_found() -> (DecisionCode, String) {
    (
        DecisionCode::NoCapability,
        "not_found: no such Bitwarden item".into(),
    )
}

fn action(permanent: bool) -> DestructiveAction {
    if permanent {
        DestructiveAction::PurgeVaultItem
    } else {
        DestructiveAction::TrashVaultItem
    }
}

fn account_id(base_url: &str, sync: &SyncResponse) -> String {
    let mut hash = Sha256::new();
    hash.update(normalize_bitwarden_base_url(base_url));
    hash.update([0]);
    hash.update(&sync.profile.id);
    hex::encode(hash.finalize())
}

fn cipher_by_id<'a>(sync: &'a SyncResponse, id: &str) -> CaptureResult<Option<&'a SyncCipher>> {
    let mut ciphers = sync.ciphers.iter().filter(|c| c.id == id);
    let first = ciphers.next();
    if ciphers.next().is_some() {
        return Err(capture_error("ambiguous Bitwarden cipher ID"));
    }
    Ok(first)
}

fn confirmed(sync: &SyncResponse, receipt: &VaultDeleteResult) -> CaptureResult<bool> {
    Ok(cipher_by_id(sync, &receipt.item_id)?
        .is_none_or(|cipher| !receipt.permanent && cipher.deleted_date.is_some()))
}

fn display(value: &str, limit: usize) -> String {
    value
        .chars()
        .take(limit)
        .map(|c| match c {
            '"' | '\'' | '\\' => '?',
            ' '..='~' => c,
            _ => '?',
        })
        .collect()
}

fn approval_target(plan: &VaultDeletePlan) -> CaptureResult<String> {
    let mode = if plan.permanent { "PURGE" } else { "TRASH" };
    let kind = if plan.kind == VaultItemKind::Login {
        "login"
    } else {
        "note"
    };
    // Touch ID reserves the last three characters for its truncation marker.
    let fixed = format!("{mode} {} \"\" {kind}", plan.item_id);
    let room = 93usize
        .checked_sub(fixed.len())
        .ok_or_else(|| capture_denied("item ID is too long to display safely for approval"))?;
    let name = display(&plan.name, room.min(34));
    let folder = display(plan.folder_name.as_deref().unwrap_or_default(), 64);
    let mut target = format!(
        "{mode} {} \"{name}\" {kind} folder={folder}({}) rev={} vault={}",
        plan.item_id, plan.folder_id, plan.revision_date, plan.vault_id
    );
    if plan.already_trashed {
        target.push_str(" state=trashed");
    }
    if plan.attachment_count > 0 {
        target.push_str(&format!(" attachments={}", plan.attachment_count));
    }
    if !plan.denied_bindings.is_empty() {
        target.push_str(&format!(
            " retire_denied={}",
            plan.denied_bindings.join(",")
        ));
    }
    Ok(target)
}

impl DeleteRequest {
    pub(crate) fn action(&self) -> DestructiveAction {
        action(self.permanent)
    }

    fn policy<'a>(
        &self,
        cfg: &'a DaemonConfig,
    ) -> CaptureResult<(&'a BitwardenConfig, Vec<String>)> {
        if cfg.effective_vault_backend() != VaultBackend::Bitwarden
            || canonical_store_vault(
                cfg,
                self.vault_id
                    .as_deref()
                    .unwrap_or_else(|| default_vault_id(cfg)),
            ) != LEGACY_STORE_VAULT
        {
            return Err(capture_denied(
                "vault delete requires the configured Bitwarden vault",
            ));
        }
        let bw = cfg
            .bitwarden
            .as_ref()
            .ok_or_else(|| capture_denied("Bitwarden is not configured"))?;
        let bound = |vault: Option<&str>, id: Option<&str>| {
            binding_vault(cfg, vault) == LEGACY_STORE_VAULT && id == Some(self.item_id.as_str())
        };
        if let Some(provider) = cfg
            .alias_providers
            .iter()
            .find(|p| bound(p.vault_id.as_deref(), p.vault_item_id.as_deref()))
        {
            return Err(capture_denied(&format!(
                "item is bound to alias provider {}",
                provider.id
            )));
        }
        let mut denied = Vec::new();
        let mut blocked = Vec::new();
        for cap in cfg
            .capabilities
            .iter()
            .filter(|c| bound(c.vault_id.as_deref(), c.vault_item_id.as_deref()))
        {
            if cap.state == PendingState::PendingOnboarding
                || cap.approval_tier != ApprovalTier::Deny
            {
                blocked.push(cap.id.as_str());
            } else {
                denied.push(cap.id.clone());
            }
        }
        if !blocked.is_empty() {
            return Err(capture_denied(&format!(
                "item has active or pending onboarding capabilities: {}",
                blocked.join(", ")
            )));
        }
        denied.sort();
        if !denied.is_empty() && !self.retire_denied {
            return Err(capture_denied(&format!(
                "item is bound to denied capabilities {}. Use --retire-denied to confirm",
                denied.join(", ")
            )));
        }
        Ok((bw, denied))
    }

    async fn inspect(&self, state: &DaemonState) -> CaptureResult<Inspection> {
        let bw = {
            let cfg = state.config.read().map_err(storage_error)?;
            self.policy(&cfg)?.0.clone()
        };
        let owner = state.store_owner()?;
        let session = state.bitwarden_write_session(&bw).await?;
        let account = account_id(&bw.base_url, &session.sync);
        Ok(Inspection {
            owner,
            session,
            account,
            bw,
        })
    }

    // Re-read the policy after network I/O. Keep the same config and vault
    // guards through the decision, token consumption and intent write.
    fn with_plan<T>(
        &self,
        state: &DaemonState,
        live: &Inspection,
        decide: impl FnOnce(&VaultStore, Option<(VaultDeletePlan, Snapshot)>) -> CaptureResult<T>,
    ) -> CaptureResult<T> {
        let cfg = state.config.read().map_err(storage_error)?;
        let (bw, denied) = self.policy(&cfg)?;
        if bw != &live.bw {
            return Err(drift());
        }
        state.with_delete_store(&live.owner, |store| {
            if store
                .get_sync_meta("user_id")
                .map_err(storage_error)?
                .is_some_and(|id| id != live.session.sync.profile.id)
            {
                return Err(capture_denied(
                    "Bitwarden account does not match the local mirror",
                ));
            }
            let Some(cipher) = cipher_by_id(&live.session.sync, &self.item_id)? else {
                return decide(store, None);
            };
            let plan = self.plan(&cfg, bw, &live.session, cipher, store, denied)?;
            // The target may be abbreviated. Bind unabridged metadata and
            // the encrypted cipher as well, including the exact deletedDate.
            let bytes = serde_json::to_vec(&(
                &live.account,
                cipher,
                &plan.name,
                &plan.folder_name,
                &plan.vault_id,
                &plan.denied_bindings,
            ))
            .map_err(storage_error)?;
            let snapshot = Snapshot {
                owner: live.owner.clone(),
                item_id: self.item_id.clone(),
                digest: Sha256::digest(bytes).into(),
            };
            decide(store, Some((plan, snapshot)))
        })
    }

    fn plan(
        &self,
        cfg: &DaemonConfig,
        bw: &BitwardenConfig,
        session: &WriteSession,
        cipher: &SyncCipher,
        store: &VaultStore,
        denied_bindings: Vec<String>,
    ) -> CaptureResult<VaultDeletePlan> {
        // Deliberately narrower than sync: never delete an organization item,
        // an unfoldered login, or a login admitted only by include_personal_logins.
        if cipher.organization_id.is_some() || !cipher.collection_ids.is_empty() {
            return Err(capture_denied(
                "only personal items outside collections can be deleted",
            ));
        }
        let folder_id = cipher
            .folder_id
            .as_ref()
            .filter(|id| !id.is_empty() && bw.allowed_folder_ids.contains(id))
            .ok_or_else(|| {
                capture_denied("item must be in an explicitly allowed Bitwarden folder")
            })?;
        let kind = match cipher.cipher_type {
            CIPHER_TYPE_LOGIN => VaultItemKind::Login,
            CIPHER_TYPE_SECURE_NOTE => VaultItemKind::SecureNote,
            _ => {
                return Err(capture_denied(
                    "only Login and Secure Note items can be deleted",
                ));
            }
        };
        if cipher.reprompt != 0 {
            return Err(capture_denied(
                "cannot delete an item requiring master password reprompt",
            ));
        }
        let vault_id = logical_vault_id(cfg, LEGACY_STORE_VAULT);
        if [folder_id.as_str(), &cipher.revision_date, vault_id]
            .iter()
            .any(|s| s.is_empty() || !s.bytes().all(|c| c.is_ascii_graphic()))
        {
            return Err(capture_denied(
                "missing or unsafe Bitwarden approval metadata",
            ));
        }
        let (name, folder_name) = session.delete_names(cipher, folder_id)?;
        let rows = store.list_neutral_metadata(None).map_err(storage_error)?;
        let overlay_id = format!("{LEGACY_STORE_VAULT}:{}", self.item_id);
        let has_oauth_overlay = rows
            .iter()
            .any(|m| m.vault_id == OAUTH_OVERLAY_VAULT && m.item_id == overlay_id);
        let projected_item_count = rows
            .iter()
            .filter(|m| {
                !(m.vault_id == LEGACY_STORE_VAULT && m.item_id == self.item_id && is_mirror_row(m)
                    || self.permanent
                        && m.vault_id == OAUTH_OVERLAY_VAULT
                        && m.item_id == overlay_id)
            })
            .count();
        let backup_min_items = cfg
            .backup
            .as_ref()
            .and_then(|b| b.min_items)
            .unwrap_or_else(|| {
                cfg.capabilities
                    .iter()
                    .filter(|c| c.vault_item_id.is_some() && c.approval_tier != ApprovalTier::Deny)
                    .count()
            });
        let mut warnings = vec![
            "Deletion does not revoke upstream credentials or erase earlier immutable backups."
                .into(),
        ];
        if projected_item_count < backup_min_items {
            warnings.push(format!("Projected backup count {projected_item_count} is below backup.min_items ({backup_min_items})."));
        }
        if has_oauth_overlay {
            warnings.push(
                if self.permanent {
                    "Purge removes the local OAuth rotation overlay."
                } else {
                    "Trash preserves the local OAuth rotation overlay for restore."
                }
                .into(),
            );
        }
        if self.permanent && !cipher.attachments.is_empty() {
            warnings.push(format!(
                "Purge permanently deletes {} attachment(s).",
                cipher.attachments.len()
            ));
        }
        let mut plan = VaultDeletePlan {
            item_id: self.item_id.clone(),
            vault_id: vault_id.into(),
            name,
            kind,
            cipher_type: cipher.cipher_type,
            folder_id: folder_id.clone(),
            folder_name,
            revision_date: cipher.revision_date.clone(),
            already_trashed: cipher.deleted_date.is_some(),
            attachment_count: cipher.attachments.len(),
            has_oauth_overlay,
            permanent: self.permanent,
            denied_bindings,
            projected_item_count,
            backup_min_items,
            approval_cap_id: self.action().cap_id_str().into(),
            approval_target: String::new(),
            warnings,
        };
        plan.approval_target = approval_target(&plan)?;
        Ok(plan)
    }
}

impl WriteSession {
    fn delete_names(
        &self,
        cipher: &SyncCipher,
        folder_id: &str,
    ) -> CaptureResult<(String, Option<String>)> {
        let failed = || capture_denied("cannot decrypt Bitwarden item or folder name");
        let mut folders = self.sync.folders.iter().filter(|f| f.id == folder_id);
        let folder_name = folders
            .next()
            .map(|folder| {
                let bytes = self.user_key.decrypt(&folder.name).map_err(|_| failed())?;
                String::from_utf8(bytes.into_vec()).map_err(|_| failed())
            })
            .transpose()?;
        if folders.next().is_some() {
            return Err(capture_denied("ambiguous Bitwarden folder"));
        }
        // decrypt_sync is the public v1/v2 decoder. Give it only this authorized
        // personal item. Its normal mirror filter skips items already in Trash.
        let mut copy = cipher.clone();
        copy.deleted_date = None;
        let one = SyncResponse {
            profile: self.sync.profile.clone(),
            folders: vec![],
            collections: vec![],
            ciphers: vec![copy],
        };
        let options = SyncOptions {
            allowed_folder_ids: HashSet::from([folder_id.into()]),
            ..Default::default()
        };
        let decrypted =
            latch_bitwarden::decrypt_sync(&one, &self.user_key, &options).map_err(|_| failed())?;
        let item = decrypted
            .items
            .first()
            .filter(|item| !item.name.trim().is_empty())
            .ok_or_else(failed)?;
        Ok((item.name.clone(), folder_name))
    }
}

impl DaemonState {
    fn store_owner(&self) -> CaptureResult<StoreOwner> {
        self.vault_store
            .lock()
            .map_err(storage_error)?
            .as_ref()
            .map(Arc::downgrade)
            .ok_or_else(|| capture_error("vault is locked"))
    }

    fn with_delete_store<T>(
        &self,
        owner: &StoreOwner,
        f: impl FnOnce(&VaultStore) -> CaptureResult<T>,
    ) -> CaptureResult<T> {
        let slot = self.vault_store.lock().map_err(storage_error)?;
        let current = slot
            .as_ref()
            .filter(|s| owner.ptr_eq(&Arc::downgrade(s)))
            .ok_or_else(drift)?;
        let store = current.lock().map_err(storage_error)?;
        f(&store)
    }

    pub(crate) async fn vault_delete(
        self: &Arc<Self>,
        caller_uid: u32,
        request: DeleteRequest,
        dry_run: bool,
        token: Option<String>,
        wait: Option<u64>,
    ) -> CaptureResult<AdminResponsePayload> {
        latch_bitwarden::validate_cipher_id(&request.item_id)
            .map_err(|e| capture_denied(&e.to_string()))?;
        let token = if let Some(token) = token.filter(|_| !dry_run) {
            token
        } else {
            let inspection = request.inspect(self).await?;
            let plan = request.with_plan(self, &inspection, |_, plan| Ok(plan))?;
            if dry_run {
                return plan
                    .map(|(plan, _)| AdminResponsePayload::VaultDeletePlan(plan))
                    .ok_or_else(not_found);
            }
            let Some((plan, snapshot)) =
                plan.filter(|(plan, _)| request.permanent || !plan.already_trashed)
            else {
                // A stale preflight must not evict an item restored by a concurrent sync.
                let _write = self.vault_writes.lock().await;
                let fresh = request.inspect(self).await?;
                if !fresh.owner.ptr_eq(&inspection.owner) || fresh.account != inspection.account {
                    return Err(drift());
                }
                return self
                    .finish_existing(caller_uid, &request, fresh)
                    .map(AdminResponsePayload::VaultDeleted);
            };
            drop(inspection);
            let (request_id, expires_at) = self.begin_admin_approval(
                caller_uid,
                request.action(),
                plan.approval_target,
                Some(snapshot),
            )?;
            let Some(timeout) = wait else {
                return Ok(AdminResponsePayload::AdminApprovalPending {
                    request_id,
                    expires_at,
                });
            };
            self.wait_for_admin_approval(caller_uid, &request_id, timeout)
                .await?
                .0
        };

        // Dropping the RPC future on client EOF detaches this task. The writer
        // still owns confirmation, eviction, and the final durable audit event.
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let _write = state.vault_writes.lock().await;
            state
                .commit_delete(caller_uid, request, Zeroizing::new(token))
                .await
        })
        .await
        .map_err(|_| capture_error("vault deletion task interrupted"))?
        .map(AdminResponsePayload::VaultDeleted)
    }

    async fn commit_delete(
        &self,
        uid: u32,
        request: DeleteRequest,
        token: Zeroizing<String>,
    ) -> CaptureResult<VaultDeleteResult> {
        let live = request.inspect(self).await?;
        let intent = request.with_plan(self, &live, |store, plan| {
            let (plan, snapshot) = plan.ok_or_else(drift)?;
            if plan.already_trashed && !request.permanent {
                return Err(drift());
            }
            let key = self.consume_bound_admin_approval(
                uid,
                &token,
                request.action(),
                &plan.approval_target,
                Some(&snapshot),
            )?;
            let intent = Intent::new(uid, live.account.clone(), plan, Some(key));
            self.try_append_audit(intent.event("vault_delete_intent", DecisionCode::Ok))?;
            if let Err(error) = intent.record(store, true) {
                self.try_append_audit(
                    intent.event("vault_delete_complete", DecisionCode::BrokerDown),
                )?;
                return Err(error);
            }
            Ok(intent)
        })?;
        let Inspection { owner, session, .. } = live;
        let result = if request.permanent {
            session
                .client
                .delete_cipher_permanent(&request.item_id)
                .await
        } else {
            session.client.soft_delete_cipher(&request.item_id).await
        };
        // A proxy 404 can mask an active item, and a lost reply can mask a
        // successful mutation. Never infer absence from the HTTP status.
        let verified = match session.client.sync_strict().await {
            Ok(sync) if sync.profile.id == session.sync.profile.id => {
                confirmed(&sync, &intent.receipt).unwrap_or(false)
            }
            _ => false,
        };
        if !verified {
            self.try_append_audit(intent.event("vault_delete_complete", DecisionCode::BrokerDown))?;
            return Err(capture_error(
                "could not confirm Bitwarden deletion. Local state retained for reconciliation",
            ));
        }
        let outcome = match result {
            Ok(()) if request.permanent => VaultDeleteOutcome::PermanentlyDeleted,
            Ok(()) => VaultDeleteOutcome::Trashed,
            Err(BitwardenError::CipherNotFound(_)) => VaultDeleteOutcome::AlreadyDeletedRemotely,
            Err(_) => VaultDeleteOutcome::Reconciled,
        };
        self.finish_intent(&owner, intent, outcome)
    }

    fn finish_existing(
        &self,
        uid: u32,
        request: &DeleteRequest,
        inspection: Inspection,
    ) -> CaptureResult<VaultDeleteResult> {
        let (plan, existing) = request.with_plan(self, &inspection, |store, plan| {
            let pending = Intent::load(store)?
                .into_iter()
                .find(|i| i.matches(&inspection.account, &request.item_id, request.permanent));
            Ok((plan, pending))
        })?;
        let Inspection { owner, account, .. } = inspection;
        if let Some((plan, _)) = plan {
            if !plan.already_trashed || request.permanent {
                return Err(drift());
            }
            let intent = existing.unwrap_or_else(|| Intent::new(uid, account, plan, None));
            return self.finish_intent(&owner, intent, VaultDeleteOutcome::AlreadyTrashed);
        }
        if let Some(intent) = existing {
            return self.finish_intent(&owner, intent, VaultDeleteOutcome::Reconciled);
        }
        // A typo is never a successful deletion or authority to purge an overlay.
        self.evict_deleted(&owner, &request.item_id, false, false)?;
        Err(not_found())
    }

    fn evict_deleted(
        &self,
        owner: &StoreOwner,
        id: &str,
        permanent: bool,
        confirmed: bool,
    ) -> CaptureResult<(bool, bool)> {
        let mut invalidate = false;
        let result = self.with_delete_store(owner, |store| {
            let mirror = store
                .get_neutral_item(LEGACY_STORE_VAULT, id)
                .map_err(storage_error)?
                .is_some_and(|(meta, _)| is_mirror_row(&meta))
                && store
                    .delete_neutral_item(LEGACY_STORE_VAULT, id)
                    .map_err(storage_error)?;
            invalidate = mirror || confirmed;
            if invalidate {
                self.invalidate_access(Some((LEGACY_STORE_VAULT, id)));
                let affected = |snapshot: &Snapshot| snapshot.item_id == id;
                self.cancel_pending(|p| p.delete_snapshot.as_ref().is_some_and(affected));
                self.admin_approval_tokens
                    .lock()
                    .map_err(storage_error)?
                    .retain(|t| !t.delete_snapshot.as_ref().is_some_and(affected));
            }
            let overlay = permanent
                && store
                    .delete_neutral_item(OAUTH_OVERLAY_VAULT, &format!("{LEGACY_STORE_VAULT}:{id}"))
                    .map_err(storage_error)?;
            Ok((mirror, overlay))
        });
        // Even a failed overlay write must not leave the deleted mirror's
        // dynamic grants in service. Keep the intent until both steps succeed.
        if invalidate {
            self.rebuild_runtime_bindings().map_err(storage_error)?;
        }
        result
    }

    fn finish_intent(
        &self,
        owner: &StoreOwner,
        mut intent: Intent,
        outcome: VaultDeleteOutcome,
    ) -> CaptureResult<VaultDeleteResult> {
        let eviction = self.evict_deleted(
            owner,
            &intent.receipt.item_id,
            intent.receipt.permanent,
            true,
        );
        let decision = if eviction.is_ok() {
            DecisionCode::Ok
        } else {
            DecisionCode::BrokerDown
        };
        self.try_append_audit(intent.event("vault_delete_complete", decision))?;
        let (mirror, overlay) = eviction?;
        // A crash before this point leaves a receipt for the next strict sync.
        if intent.receipt.approving_key_id.is_some() {
            self.with_delete_store(owner, |store| intent.record(store, false))?;
        }
        intent.receipt.outcome = outcome;
        intent.receipt.mutated = matches!(
            outcome,
            VaultDeleteOutcome::Trashed | VaultDeleteOutcome::PermanentlyDeleted
        );
        intent.receipt.local_mirror_evicted = mirror;
        intent.receipt.oauth_overlay_evicted = overlay;
        Ok(intent.receipt)
    }

    // Both sync paths call this under vault_writes, after applying a strict snapshot.
    pub(super) fn reconcile_deletions(
        &self,
        sync: &SyncResponse,
        base_url: &str,
    ) -> CaptureResult<()> {
        let owner = self.store_owner()?;
        let pending = self.with_delete_store(&owner, Intent::load)?;
        let account = account_id(base_url, sync);
        for intent in pending {
            if intent.store_vault == LEGACY_STORE_VAULT
                && intent.account == account
                && confirmed(sync, &intent.receipt)?
            {
                self.finish_intent(&owner, intent, VaultDeleteOutcome::Reconciled)?;
            }
        }
        Ok(())
    }
}

impl Intent {
    fn new(
        caller_uid: u32,
        account: String,
        plan: VaultDeletePlan,
        approving_key_id: Option<String>,
    ) -> Self {
        Self {
            store_vault: LEGACY_STORE_VAULT.into(),
            account,
            caller_uid,
            created_unix: Utc::now().timestamp(),
            receipt: VaultDeleteResult {
                item_id: plan.item_id,
                vault_id: plan.vault_id,
                name: plan.name,
                kind: plan.kind,
                folder_id: plan.folder_id,
                folder_name: plan.folder_name,
                permanent: plan.permanent,
                outcome: VaultDeleteOutcome::Reconciled,
                mutated: false,
                local_mirror_evicted: false,
                oauth_overlay_evicted: false,
                denied_bindings: plan.denied_bindings,
                approving_key_id,
                warnings: plan.warnings,
            },
        }
    }
}
