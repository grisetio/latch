use super::*;
use crate::config::{UnsealMode, VaultProviderConfig};
use crate::validate_profile_name;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use latch_crypto::fleet::{
    FLEET_MANIFEST_VERSION, FleetReceiveKeypair, FleetSliceBinding, FleetSliceItem,
    FleetSliceManifest, MAX_FLEET_SLICE_BYTES, open_fleet_slice, parse_fleet_recipient_pubkey,
    seal_fleet_slice,
};
use latch_crypto::secret::{SecretBytes, SecretString};
use latch_crypto::store::NeutralItemMetadata;
use latch_protocol::{
    AdminResponsePayload, PropagateSliceItemSummary, SliceBindingInfo, VaultItemKind,
};
use latch_vault::{
    LOCAL_PROVIDER_META, NeutralField, NeutralItem, NeutralLogin, decode_row, encode_local_row,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use zeroize::Zeroizing;

const MAX_CONCURRENT_RECEIVE_SESSIONS: usize = 16;
const DEFAULT_RECEIVE_TTL_SECS: u64 = 180;
const MIN_RECEIVE_TTL_SECS: u64 = 30;
const MAX_RECEIVE_TTL_SECS: u64 = 300;
const MAX_APPROVAL_TARGET_CHARS: usize = 96;

type StoreOwner = Weak<Mutex<VaultStore>>;

pub(super) struct ReceiveSession {
    keypair: FleetReceiveKeypair,
    host: String,
    expires_at_unix: i64,
}

#[derive(Clone, PartialEq, Eq)]
struct SnapshotBinding {
    cap_id: String,
    store_vault: String,
    item_id: String,
    revision_date: String,
    projected_content_digest: [u8; 32],
}

#[derive(Clone)]
pub(super) struct PropagateSnapshot {
    owner: StoreOwner,
    target_host: String,
    target_name: Option<String>,
    remote_profile: Option<String>,
    receive_id: String,
    recipient_pubkey_b64: String,
    recipient_fingerprint: String,
    prune: bool,
    allow_shared_items: bool,
    bindings: Vec<SnapshotBinding>,
    plan_digest: String,
}

impl PartialEq for PropagateSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.owner.ptr_eq(&other.owner)
            && self.target_host == other.target_host
            && self.target_name == other.target_name
            && self.remote_profile == other.remote_profile
            && self.receive_id == other.receive_id
            && self.recipient_pubkey_b64 == other.recipient_pubkey_b64
            && self.recipient_fingerprint == other.recipient_fingerprint
            && self.prune == other.prune
            && self.allow_shared_items == other.allow_shared_items
            && self.bindings == other.bindings
            && self.plan_digest == other.plan_digest
    }
}

impl Eq for PropagateSnapshot {}

impl PropagateSnapshot {
    pub(super) fn references_item(&self, store_vault: &str, item_id: &str) -> bool {
        self.bindings
            .iter()
            .any(|b| b.store_vault == store_vault && b.item_id == item_id)
    }

    fn cap_ids(&self) -> CaptureResult<Vec<CapId>> {
        let mut caps = Vec::with_capacity(self.bindings.len());
        for binding in &self.bindings {
            let cap_id = CapId::new(binding.cap_id.clone())
                .map_err(|e| capture_error(&format!("invalid capability in snapshot: {e}")))?;
            caps.push(cap_id);
        }
        caps.sort();
        Ok(caps)
    }
}

pub(crate) struct PropagateRequest {
    pub target_host: Option<String>,
    pub target_name: Option<String>,
    pub remote_profile: Option<String>,
    pub receive_id: Option<String>,
    pub recipient_pubkey_b64: Option<String>,
    pub cap_ids: Vec<CapId>,
    pub prune: Option<bool>,
    pub allow_shared_items: Option<bool>,
    pub output_path: Option<String>,
    pub dry_run: bool,
    pub wait_secs: Option<u64>,
    pub request_id: Option<String>,
    pub approval_token: Option<String>,
}

struct ResolvedPropagateParams {
    target_host: String,
    target_name: Option<String>,
    remote_profile: Option<String>,
    receive_id: String,
    recipient_pubkey_b64: String,
    cap_ids: Vec<CapId>,
    prune: bool,
    allow_shared_items: bool,
}

fn resolve_fresh_params(req: &PropagateRequest) -> CaptureResult<ResolvedPropagateParams> {
    let target_host = req
        .target_host
        .clone()
        .ok_or_else(|| capture_denied("target_host is required for fleet propagation"))?;
    let receive_id = req
        .receive_id
        .clone()
        .ok_or_else(|| capture_denied("receive_id is required for fleet propagation"))?;
    let recipient_pubkey_b64 = req
        .recipient_pubkey_b64
        .clone()
        .ok_or_else(|| capture_denied("recipient_pubkey_b64 is required for fleet propagation"))?;
    Ok(ResolvedPropagateParams {
        target_host,
        target_name: req.target_name.clone(),
        remote_profile: req.remote_profile.clone(),
        receive_id,
        recipient_pubkey_b64,
        cap_ids: req.cap_ids.clone(),
        prune: req.prune.unwrap_or(true),
        allow_shared_items: req.allow_shared_items.unwrap_or(false),
    })
}

fn resolve_against_snapshot(
    req: &PropagateRequest,
    snapshot: &PropagateSnapshot,
) -> CaptureResult<ResolvedPropagateParams> {
    if let Some(target_host) = &req.target_host
        && *target_host != snapshot.target_host
    {
        return Err(capture_denied(
            "target_host conflicts with approved propagation snapshot",
        ));
    }
    if let Some(target_name) = &req.target_name
        && snapshot.target_name.as_deref() != Some(target_name.as_str())
    {
        return Err(capture_denied(
            "target_name conflicts with approved propagation snapshot",
        ));
    }
    if let Some(remote_profile) = &req.remote_profile
        && snapshot.remote_profile.as_deref() != Some(remote_profile.as_str())
    {
        return Err(capture_denied(
            "remote_profile conflicts with approved propagation snapshot",
        ));
    }
    if let Some(receive_id) = &req.receive_id
        && *receive_id != snapshot.receive_id
    {
        return Err(capture_denied(
            "receive_id conflicts with approved propagation snapshot",
        ));
    }
    if let Some(pubkey_b64) = &req.recipient_pubkey_b64 {
        let decoded = STANDARD
            .decode(pubkey_b64)
            .map_err(|_| capture_denied("invalid base64 recipient_pubkey_b64"))?;
        let (_, _, fp) = parse_fleet_recipient_pubkey(&decoded)
            .map_err(|_| capture_denied("invalid P-256 recipient_pubkey_b64"))?;
        if fp != snapshot.recipient_fingerprint {
            return Err(capture_denied(
                "recipient_pubkey_b64 conflicts with approved propagation snapshot",
            ));
        }
    }
    let snapshot_caps = snapshot.cap_ids()?;
    if !req.cap_ids.is_empty() {
        let mut sorted = req.cap_ids.clone();
        sorted.sort();
        for pair in sorted.windows(2) {
            if let [a, b] = pair
                && a == b
            {
                return Err(capture_denied(&format!(
                    "duplicate capability `{a}` in fleet propagation request"
                )));
            }
        }
        if sorted != snapshot_caps {
            return Err(capture_denied(
                "cap_ids conflict with approved propagation snapshot",
            ));
        }
    }
    if let Some(prune) = req.prune
        && prune != snapshot.prune
    {
        return Err(capture_denied(
            "prune conflicts with approved propagation snapshot",
        ));
    }
    if let Some(allow_shared_items) = req.allow_shared_items
        && allow_shared_items != snapshot.allow_shared_items
    {
        return Err(capture_denied(
            "allow_shared_items conflicts with approved propagation snapshot",
        ));
    }
    Ok(ResolvedPropagateParams {
        target_host: snapshot.target_host.clone(),
        target_name: snapshot.target_name.clone(),
        remote_profile: snapshot.remote_profile.clone(),
        receive_id: snapshot.receive_id.clone(),
        recipient_pubkey_b64: snapshot.recipient_pubkey_b64.clone(),
        cap_ids: snapshot_caps,
        prune: snapshot.prune,
        allow_shared_items: snapshot.allow_shared_items,
    })
}

struct PreparedPropagation {
    manifest: FleetSliceManifest,
    snapshot: PropagateSnapshot,
    items: Vec<PropagateSliceItemSummary>,
    shared_warnings: Vec<String>,
    approval_target: String,
    sorted_caps: Vec<CapId>,
    recipient_pubkey_bytes: [u8; 33],
}

fn fleet_storage_error<T>(_: T) -> (DecisionCode, String) {
    capture_error("fleet propagation state unavailable")
}

fn validate_wire_token(label: &str, value: &str, max_len: usize) -> CaptureResult<()> {
    if value.is_empty()
        || value.len() > max_len
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(capture_denied(&format!("invalid {label}")));
    }
    Ok(())
}

fn is_live_provider(cfg: &DaemonConfig, vault_id: Option<&str>) -> bool {
    let target_id = vault_id.unwrap_or_else(|| default_vault_id(cfg));
    cfg.vaults.iter().any(|provider| {
        provider.entry().0 == target_id
            && matches!(
                provider,
                VaultProviderConfig::Deadbolt { .. } | VaultProviderConfig::Exec { .. }
            )
    })
}

pub(super) fn is_fleet_eligible_capability(cfg: &DaemonConfig, cap: &CapabilityConfig) -> bool {
    if !matches!(cap.verb, CapVerb::Http | CapVerb::Exec | CapVerb::Ssh) {
        return false;
    }
    if cap.approval_tier == ApprovalTier::Deny
        || cap.state == PendingState::PendingOnboarding
        || cap.oauth_capture
        || cap.vault_item_id.is_none()
    {
        return false;
    }
    if is_live_provider(cfg, cap.vault_id.as_deref()) {
        return false;
    }
    let store_vault = binding_vault(cfg, cap.vault_id.as_deref());
    visible_store_vault(cfg, store_vault)
}

fn target_matches_host(target: &crate::config::FleetTargetConfig, target_host: &str) -> bool {
    if target.name == target_host || target.ssh_host == target_host {
        return true;
    }
    target
        .ssh_host
        .rsplit_once('@')
        .is_some_and(|(_, host)| host == target_host)
}

fn format_approval_target(
    target_host: &str,
    cap_count: usize,
    item_count: usize,
    recipient_fingerprint: &str,
    plan_digest: &str,
    allow_shared_items: bool,
) -> String {
    let fp8 = recipient_fingerprint
        .get(..8)
        .unwrap_or(recipient_fingerprint);
    let plan8 = plan_digest.get(..8).unwrap_or(plan_digest);
    let shared_marker = if allow_shared_items { " (shared)" } else { "" };
    let prefix = "fleet ";
    let suffix = format!(": {cap_count}c/{item_count}i {fp8} [{plan8}]{shared_marker}");
    let host_room = MAX_APPROVAL_TARGET_CHARS.saturating_sub(prefix.len() + suffix.len());
    let sanitized_host: String = target_host
        .chars()
        .take(host_room)
        .map(|c| match c {
            '"' | '\'' | '\\' => '?',
            '!'..='~' => c,
            _ => '?',
        })
        .collect();
    format!("{prefix}{sanitized_host}{suffix}")
}

#[derive(Default)]
struct ProjectedFieldsBuilder {
    username: Option<String>,
    password: Option<SecretString>,
    totp: Option<SecretString>,
    notes: Option<SecretString>,
    fields: Vec<NeutralField>,
    labels: BTreeSet<String>,
}

impl ProjectedFieldsBuilder {
    fn copy_username(&mut self, source: &NeutralItem) -> bool {
        if let Some(username) = source
            .login
            .as_ref()
            .and_then(|l| l.username.as_ref())
            .filter(|v| !v.is_empty())
        {
            self.username = Some(username.clone());
            self.labels.insert("username".to_owned());
            return true;
        }
        false
    }

    fn copy_password(&mut self, source: &NeutralItem) -> bool {
        if let Some(password) = source
            .login
            .as_ref()
            .and_then(|l| l.password.as_ref())
            .filter(|v| !v.is_empty())
        {
            self.password = Some(password.clone());
            self.labels.insert("password".to_owned());
            return true;
        }
        false
    }

    fn copy_totp(&mut self, source: &NeutralItem) -> bool {
        if let Some(totp) = source
            .login
            .as_ref()
            .and_then(|l| l.totp.as_ref())
            .filter(|v| !v.as_str().trim().is_empty())
        {
            self.totp = Some(totp.clone());
            self.labels.insert("totp".to_owned());
            return true;
        }
        false
    }

    fn copy_notes(&mut self, source: &NeutralItem) -> bool {
        if let Some(notes) = source.notes.as_ref().filter(|v| !v.is_empty()) {
            self.notes = Some(notes.clone());
            self.labels.insert("notes".to_owned());
            return true;
        }
        false
    }

    fn copy_custom_field(&mut self, source: &NeutralItem, name: &str) -> bool {
        let Some(field) = source.fields.iter().find(|f| f.name == name) else {
            return false;
        };
        if !self
            .fields
            .iter()
            .any(|existing| existing.name == field.name)
        {
            self.fields.push(field.clone());
        }
        self.labels.insert(format!("field:{}", field.name));
        true
    }

    fn copy_selected(&mut self, source: &NeutralItem, selected: SelectedSecretField<'_>) -> bool {
        match selected {
            SelectedSecretField::Username => self.copy_username(source),
            SelectedSecretField::Password => self.copy_password(source),
            SelectedSecretField::Notes => self.copy_notes(source),
            SelectedSecretField::Custom(name) => self.copy_custom_field(source, name),
        }
    }

    fn copy_extract_secret(&mut self, source: &NeutralItem, field_name: Option<&str>) -> bool {
        let Some((selected, value)) = select_secret_field(source, field_name) else {
            return false;
        };
        if value.trim().is_empty() {
            return false;
        }
        self.copy_selected(source, selected)
    }

    fn copy_first_present_nonempty(&mut self, source: &NeutralItem, names: &[&str]) -> bool {
        for name in names {
            if let Some((selected, value)) = select_secret_field(source, Some(name)) {
                if value.trim().is_empty() {
                    return false;
                }
                return self.copy_selected(source, selected);
            }
        }
        false
    }

    fn copy_first_nonempty(&mut self, source: &NeutralItem, names: &[&str]) -> bool {
        for name in names {
            if let Some((selected, value)) = select_secret_field(source, Some(name))
                && !value.trim().is_empty()
            {
                return self.copy_selected(source, selected);
            }
        }
        false
    }

    fn finish(self, source: &NeutralItem, store_vault: &str) -> (NeutralItem, Vec<String>) {
        let has_login = self.username.is_some() || self.password.is_some() || self.totp.is_some();
        let (kind, login) = if has_login {
            (
                VaultItemKind::Login,
                Some(NeutralLogin {
                    username: self.username,
                    password: self.password,
                    totp: self.totp,
                    uris: Vec::new(),
                    passkeys: Vec::new(),
                }),
            )
        } else {
            (VaultItemKind::SecureNote, None)
        };
        let projected = NeutralItem {
            item_id: source.item_id.clone(),
            vault_id: store_vault.to_owned(),
            name: source.name.clone(),
            kind,
            revision_date: source.revision_date.clone(),
            browser_fillable: false,
            login,
            notes: self.notes,
            fields: self.fields,
            provider_meta: LOCAL_PROVIDER_META.to_vec(),
        };
        (projected, self.labels.into_iter().collect())
    }
}

fn project_item_for_capabilities(
    source: &NeutralItem,
    store_vault: &str,
    caps: &[&CapabilityConfig],
) -> CaptureResult<(NeutralItem, Vec<String>)> {
    project_item_for_capabilities_with_label(source, store_vault, caps, "source")
}

fn validate_incoming_item_for_capabilities(
    item: &NeutralItem,
    store_vault: &str,
    caps: &[&CapabilityConfig],
) -> CaptureResult<()> {
    project_item_for_capabilities_with_label(item, store_vault, caps, "incoming fleet slice")
        .map(|_| ())
}

fn validate_retained_capability_compatibility(
    existing: &NeutralItem,
    incoming: &NeutralItem,
    store_vault: &str,
    cap: &CapabilityConfig,
) -> CaptureResult<()> {
    let (_, incoming_labels) = project_item_for_capabilities_with_label(
        incoming,
        store_vault,
        &[cap],
        "incoming fleet slice",
    )?;
    if let Ok((_, existing_labels)) =
        project_item_for_capabilities_with_label(existing, store_vault, &[cap], "existing")
        && existing_labels != incoming_labels
    {
        return Err(capture_denied(&format!(
            "incoming fleet slice item `{}` changes selected secret fields for retained capability `{}`",
            incoming.item_id, cap.id
        )));
    }
    Ok(())
}

fn project_item_for_capabilities_with_label(
    source: &NeutralItem,
    store_vault: &str,
    caps: &[&CapabilityConfig],
    item_label: &str,
) -> CaptureResult<(NeutralItem, Vec<String>)> {
    let mut builder = ProjectedFieldsBuilder::default();
    for cap in caps {
        let missing = || {
            capture_denied(&format!(
                "{item_label} item `{}` is missing required secret field for capability `{}`",
                source.item_id, cap.id
            ))
        };
        match cap.verb {
            CapVerb::Exec => {
                if cap.vault_field.as_deref() == Some("totp") {
                    if let Some(totp) = source.login_totp().filter(|t| !t.is_empty()) {
                        if totp.trim().is_empty()
                            || TotpConfig::parse(totp).is_err()
                            || !builder.copy_totp(source)
                        {
                            return Err(missing());
                        }
                    } else if !builder.copy_extract_secret(source, Some("totp")) {
                        return Err(missing());
                    }
                } else if !builder.copy_extract_secret(source, cap.vault_field.as_deref()) {
                    return Err(missing());
                }
            }
            CapVerb::Ssh => {
                if !builder.copy_extract_secret(source, cap.vault_field.as_deref()) {
                    return Err(missing());
                }
            }
            CapVerb::Http => match &cap.auth_scheme {
                AuthScheme::None | AuthScheme::Custom(_) => {}
                AuthScheme::Bearer | AuthScheme::Header | AuthScheme::PlaceholderSwap => {
                    if !builder.copy_extract_secret(source, cap.vault_field.as_deref()) {
                        return Err(missing());
                    }
                }
                AuthScheme::Basic => {
                    if let Some(name) = cap.vault_field.as_deref().filter(|n| *n != "password") {
                        let Some((selected, raw)) = select_secret_field(source, Some(name)) else {
                            return Err(missing());
                        };
                        if raw.trim().is_empty()
                            || !raw.contains(':')
                            || !builder.copy_selected(source, selected)
                        {
                            return Err(missing());
                        }
                    } else {
                        let has_user = builder.copy_first_nonempty(source, &["username"]);
                        let has_pass = builder.copy_first_nonempty(source, &["password"]);
                        if !has_user && !has_pass {
                            return Err(missing());
                        }
                    }
                }
                AuthScheme::AwsSigV4 => {
                    if !builder.copy_first_present_nonempty(source, &["username", "access_key_id"])
                        || !builder
                            .copy_first_present_nonempty(source, &["password", "secret_access_key"])
                    {
                        return Err(missing());
                    }
                    let _ = builder.copy_first_present_nonempty(source, &["session_token"]);
                }
                AuthScheme::OciRsaSha256 => {
                    if !builder.copy_extract_secret(source, cap.vault_field.as_deref()) {
                        return Err(missing());
                    }
                    if cap.oci_key_id.is_none() {
                        let _ = builder.copy_first_present_nonempty(source, &["oci_key_id"]);
                    }
                }
                AuthScheme::GitHubApp => {
                    if !builder.copy_extract_secret(source, cap.vault_field.as_deref()) {
                        return Err(missing());
                    }
                    if cap.github_app_id.is_none() {
                        let _ = builder.copy_first_present_nonempty(source, &["app_id"]);
                    }
                    if cap.github_installation_id.is_none() {
                        let _ = builder.copy_first_present_nonempty(source, &["installation_id"]);
                    }
                }
                AuthScheme::TailscaleOAuth => {
                    if !builder.copy_first_present_nonempty(source, &["username", "client_id"])
                        || !builder
                            .copy_first_present_nonempty(source, &["password", "client_secret"])
                    {
                        return Err(missing());
                    }
                }
                AuthScheme::OAuth2ClientCredentials => {
                    if cap.oauth_token_url.is_none()
                        && !builder.copy_first_nonempty(source, &["token_url"])
                    {
                        return Err(missing());
                    }
                    if cap.oauth_client_id.is_none()
                        && !builder.copy_first_nonempty(source, &["username", "client_id"])
                    {
                        return Err(missing());
                    }
                    if !builder.copy_first_nonempty(source, &["password", "client_secret"]) {
                        return Err(missing());
                    }
                    if cap.oauth_scope.is_none() {
                        let _ = builder.copy_first_nonempty(source, &["scope"]);
                    }
                    if cap.oauth_audience.is_none() {
                        let _ = builder.copy_first_nonempty(source, &["audience"]);
                    }
                }
                AuthScheme::OAuth2AuthorizationCode => {
                    let has_refresh = builder.copy_first_nonempty(source, &["refresh_token"]);
                    let has_access = builder
                        .copy_first_nonempty(source, &["access_token", "password"])
                        || (!has_refresh && builder.copy_first_nonempty(source, &["notes"]));
                    let has_url = cap.oauth_token_url.is_some()
                        || builder.copy_first_nonempty(source, &["token_url"]);
                    if !has_access && (!has_refresh || !has_url) {
                        return Err(missing());
                    }
                    let _ = builder.copy_first_nonempty(source, &["expires_at"]);
                    let _ = builder.copy_first_nonempty(source, &["client_secret"]);
                    if cap.oauth_client_id.is_none() {
                        let _ = builder.copy_first_nonempty(source, &["username", "client_id"]);
                    }
                }
                AuthScheme::Mtls => {
                    if !builder.copy_first_nonempty(
                        source,
                        &["client_cert", "certificate", "cert", "notes"],
                    ) || !builder.copy_first_nonempty(
                        source,
                        &["client_key", "private_key", "key", "password"],
                    ) {
                        return Err(missing());
                    }
                }
            },
            CapVerb::Discover
            | CapVerb::BrowserFill
            | CapVerb::BrowserPasskey
            | CapVerb::BrowserCapture
            | CapVerb::BrowserSession
            | CapVerb::Generate
            | CapVerb::Reveal => {
                return Err(capture_denied(&format!(
                    "capability `{}` has ineligible verb `{}` for fleet propagation",
                    cap.id, cap.verb
                )));
            }
        }
    }
    Ok(builder.finish(source, store_vault))
}

fn write_fleet_slice_file(path: &Path, envelope: &[u8]) -> CaptureResult<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(latch_platform::O_NOFOLLOW_FLAG)
        .open(path)
        .map_err(|e| capture_error(&format!("cannot create fleet slice output file: {e}")))?;
    if let Err(e) = file.write_all(envelope).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(capture_error(&format!(
            "cannot write fleet slice output file: {e}"
        )));
    }
    Ok(())
}

fn read_fleet_slice_file(path: &Path) -> CaptureResult<Vec<u8>> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || !path.is_absolute() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(capture_denied(
            "fleet slice input_path must be an absolute path",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(latch_platform::O_NOFOLLOW_FLAG)
        .open(path)
        .map_err(|e| capture_denied(&format!("cannot open fleet slice input file: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| capture_denied(&format!("cannot stat fleet slice input file: {e}")))?;
    if !meta.is_file() {
        return Err(capture_denied(
            "fleet slice input_path must be a regular file",
        ));
    }
    let my_uid = latch_platform::current_uid();
    if meta.uid() != my_uid {
        return Err(capture_denied(
            "fleet slice input file must be owned by the current user",
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(capture_denied(
            "fleet slice input file must not be accessible to group or others",
        ));
    }
    if meta.len() > MAX_FLEET_SLICE_BYTES as u64 {
        return Err(capture_denied(
            "fleet slice input file exceeds 16 MiB maximum size",
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_FLEET_SLICE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| capture_denied(&format!("cannot read fleet slice input file: {e}")))?;
    if buf.len() > MAX_FLEET_SLICE_BYTES {
        return Err(capture_denied(
            "fleet slice input file exceeds 16 MiB maximum size",
        ));
    }
    Ok(buf)
}

impl DaemonState {
    pub(crate) fn slice_requirements(&self) -> CaptureResult<AdminResponsePayload> {
        let cfg = self.config.read().map_err(fleet_storage_error)?;
        let mut capabilities = Vec::new();
        let mut bindings = Vec::new();
        for cap in &cfg.capabilities {
            if !is_fleet_eligible_capability(&cfg, cap) {
                continue;
            }
            let Ok(cap_id) = CapId::new(cap.id.clone()) else {
                continue;
            };
            capabilities.push(cap_id.clone());
            bindings.push(SliceBindingInfo {
                cap_id,
                verb: cap.verb,
                vault_id: cap.vault_id.clone(),
                vault_item_id: cap.vault_item_id.clone(),
            });
        }
        capabilities.sort();
        bindings.sort_by(|a, b| a.cap_id.cmp(&b.cap_id));
        Ok(AdminResponsePayload::SliceRequirements {
            host: cfg.daemon.hostname.clone(),
            vault_backend: cfg.effective_vault_backend().as_str().to_owned(),
            unseal_mode: cfg.daemon.unseal_mode.map(|m| m.as_str().to_owned()),
            locked: self.is_locked(),
            capabilities,
            bindings,
        })
    }

    pub(crate) fn begin_slice_receive(
        &self,
        ttl_secs: Option<u64>,
    ) -> CaptureResult<AdminResponsePayload> {
        let cfg = self.config.read().map_err(fleet_storage_error)?.clone();
        if cfg.effective_vault_backend() != VaultBackend::Local {
            return Err(capture_denied(
                "fleet slice receive requires a local vault backend",
            ));
        }
        let host = cfg.daemon.hostname.clone();
        validate_wire_token("daemon.hostname", &host, 253)?;

        let ttl = ttl_secs
            .unwrap_or(DEFAULT_RECEIVE_TTL_SECS)
            .clamp(MIN_RECEIVE_TTL_SECS, MAX_RECEIVE_TTL_SECS);
        let now = Utc::now().timestamp();
        let expires_at =
            now.saturating_add(i64::try_from(ttl).unwrap_or(DEFAULT_RECEIVE_TTL_SECS as i64));

        let keypair = FleetReceiveKeypair::generate()
            .map_err(|e| capture_error(&format!("failed generating receive keypair: {e}")))?;
        let receive_id = format!(
            "rcv_{}",
            hex::encode(
                random_bytes::<16>()
                    .map_err(|e| capture_error(&format!("failed generating receive id: {e}")))?
            )
        );
        let recipient_pubkey_b64 = keypair.recipient_pubkey_b64();
        let recipient_fingerprint = keypair.fingerprint().to_owned();

        let mut capabilities = Vec::new();
        for cap in &cfg.capabilities {
            if is_fleet_eligible_capability(&cfg, cap)
                && let Ok(cap_id) = CapId::new(cap.id.clone())
            {
                capabilities.push(cap_id);
            }
        }
        capabilities.sort();

        {
            let mut sessions = self
                .fleet_receive_sessions
                .lock()
                .map_err(fleet_storage_error)?;
            sessions.retain(|_, s| s.expires_at_unix > now);
            if sessions.len() >= MAX_CONCURRENT_RECEIVE_SESSIONS {
                return Err(capture_denied(
                    "too many concurrent fleet receive sessions; retry after active sessions expire",
                ));
            }
            sessions.insert(
                receive_id.clone(),
                ReceiveSession {
                    keypair,
                    host: host.clone(),
                    expires_at_unix: expires_at,
                },
            );
        }

        Ok(AdminResponsePayload::SliceReceivePrepared {
            host,
            receive_id,
            recipient_pubkey_b64,
            recipient_fingerprint,
            expires_at,
            vault_backend: cfg.effective_vault_backend().as_str().to_owned(),
            unseal_mode: cfg.daemon.unseal_mode.map(|m| m.as_str().to_owned()),
            locked: self.is_locked(),
            capabilities,
        })
    }

    fn lookup_pending_propagate_snapshot(
        &self,
        caller_uid: u32,
        request_id: &str,
    ) -> CaptureResult<PropagateSnapshot> {
        let pending = self.pending_approvals.lock().map_err(fleet_storage_error)?;
        let Some(entry) = pending.get(request_id) else {
            return Err(capture_denied(&format!(
                "unknown approval request `{request_id}`"
            )));
        };
        if entry.caller_uid != caller_uid
            || !matches!(
                entry.kind,
                PendingApprovalKind::AdminAction {
                    action: DestructiveAction::PropagateSlice,
                    ..
                }
            )
        {
            return Err(capture_denied(
                "approval request does not match fleet propagation",
            ));
        }
        let Some(ApprovalSnapshot::FleetPropagate(snapshot)) = &entry.approval_snapshot else {
            return Err(capture_denied(
                "approval request is missing bound fleet propagation snapshot",
            ));
        };
        Ok(snapshot.clone())
    }

    fn lookup_token_propagate_snapshot(
        &self,
        caller_uid: u32,
        approval_token: &str,
    ) -> CaptureResult<PropagateSnapshot> {
        if approval_token.is_empty() {
            return Err(capture_denied("approval_token must not be empty"));
        }
        let presented_hash: [u8; 32] = Sha256::digest(approval_token.as_bytes()).into();
        let now = Utc::now().timestamp();
        let tokens = self
            .admin_approval_tokens
            .lock()
            .map_err(fleet_storage_error)?;
        let mut matched_idx = None;
        for (idx, row) in tokens.iter().enumerate() {
            let eq: bool = row.token_hash.ct_eq(&presented_hash).into();
            if eq {
                matched_idx = Some(idx);
            }
        }
        let Some(row) = matched_idx.and_then(|idx| tokens.get(idx)) else {
            return Err(capture_denied("invalid or unknown admin approval token"));
        };
        if row.consumed {
            return Err(capture_denied("admin approval token already consumed"));
        }
        if now >= row.expires_at_unix {
            return Err((
                DecisionCode::Expired,
                "admin approval token has expired".to_owned(),
            ));
        }
        if row.caller_uid != caller_uid || row.action != DestructiveAction::PropagateSlice {
            return Err(capture_denied(
                "admin approval token does not match requested action or target",
            ));
        }
        let Some(ApprovalSnapshot::FleetPropagate(snapshot)) = &row.approval_snapshot else {
            return Err(capture_denied(
                "admin approval token is missing bound fleet propagation snapshot",
            ));
        };
        Ok(snapshot.clone())
    }

    fn prepare_propagation(
        &self,
        req: &ResolvedPropagateParams,
        dry_run: bool,
    ) -> CaptureResult<PreparedPropagation> {
        validate_wire_token("target_host", &req.target_host, 253)?;
        if let Some(target_name) = &req.target_name {
            validate_wire_token("target_name", target_name, 128)?;
        }
        validate_wire_token("receive_id", &req.receive_id, 128)?;
        if let Some(profile) = &req.remote_profile {
            validate_profile_name(profile)
                .map_err(|e| capture_denied(&format!("invalid remote_profile: {e}")))?;
        }
        if req.cap_ids.is_empty() {
            return Err(capture_denied(
                "at least one capability must be specified for fleet propagation",
            ));
        }

        let decoded_pubkey = STANDARD
            .decode(&req.recipient_pubkey_b64)
            .map_err(|_| capture_denied("invalid base64 recipient_pubkey_b64"))?;
        let (_, recipient_pubkey_bytes, recipient_fingerprint) =
            parse_fleet_recipient_pubkey(&decoded_pubkey)
                .map_err(|_| capture_denied("invalid P-256 recipient_pubkey_b64"))?;
        let canonical_pubkey_b64 = STANDARD.encode(recipient_pubkey_bytes);

        let mut sorted_caps = req.cap_ids.clone();
        sorted_caps.sort();
        for pair in sorted_caps.windows(2) {
            if let [a, b] = pair
                && a == b
            {
                return Err(capture_denied(&format!(
                    "duplicate capability `{a}` in fleet propagation request"
                )));
            }
        }

        let cfg = self.config.read().map_err(fleet_storage_error)?;
        if let Some(target_name) = &req.target_name {
            let Some(target) = cfg.fleet_targets.iter().find(|t| t.name == *target_name) else {
                return Err(capture_denied(&format!(
                    "unknown configured [[fleet_targets]] entry `{target_name}`"
                )));
            };
            if !sorted_caps
                .iter()
                .all(|cap_id| target.capabilities.contains(cap_id))
            {
                return Err(capture_denied(&format!(
                    "requested capabilities exceed configured [[fleet_targets]] allowlist for `{target_name}`"
                )));
            }
            if req.allow_shared_items && !target.allow_shared_items {
                return Err(capture_denied(&format!(
                    "allow_shared_items exceeds configured [[fleet_targets]] policy for `{target_name}`"
                )));
            }
        } else {
            let matching_targets: Vec<&crate::config::FleetTargetConfig> = cfg
                .fleet_targets
                .iter()
                .filter(|t| {
                    target_matches_host(t, &req.target_host)
                        && (req.remote_profile.is_none()
                            || t.remote_profile.is_none()
                            || t.remote_profile == req.remote_profile)
                })
                .collect();
            if !matching_targets.is_empty() {
                let allowed = matching_targets.iter().any(|target| {
                    sorted_caps
                        .iter()
                        .all(|cap_id| target.capabilities.contains(cap_id))
                        && (!req.allow_shared_items || target.allow_shared_items)
                });
                if !allowed {
                    return Err(capture_denied(&format!(
                        "requested capabilities exceed configured [[fleet_targets]] allowlist for `{}`",
                        req.target_host
                    )));
                }
            }
        }

        let requested_set: HashSet<&str> = sorted_caps.iter().map(CapId::as_str).collect();
        let mut cap_entries: Vec<(&CapabilityConfig, String, String)> =
            Vec::with_capacity(sorted_caps.len());
        let mut item_to_caps: BTreeMap<(String, String), Vec<&CapabilityConfig>> = BTreeMap::new();

        for cap_id in &sorted_caps {
            let Some(cap) = cfg.capabilities.iter().find(|c| c.id == cap_id.as_str()) else {
                return Err((
                    DecisionCode::NoCapability,
                    format!("unknown capability `{cap_id}`"),
                ));
            };
            if !matches!(cap.verb, CapVerb::Http | CapVerb::Exec | CapVerb::Ssh) {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` verb `{}` is not eligible for fleet propagation",
                    cap.verb
                )));
            }
            if cap.approval_tier == ApprovalTier::Deny {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` is denied by policy"
                )));
            }
            if cap.state == PendingState::PendingOnboarding {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` is pending onboarding"
                )));
            }
            if cap.oauth_capture {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` uses oauth_capture and cannot be propagated"
                )));
            }
            if is_live_provider(&cfg, cap.vault_id.as_deref()) {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` uses a live vault provider and cannot be propagated"
                )));
            }
            let Some(item_id) = cap.vault_item_id.as_deref() else {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` is not bound to a vault item"
                )));
            };
            let store_vault = binding_vault(&cfg, cap.vault_id.as_deref());
            if !visible_store_vault(&cfg, store_vault) {
                return Err(capture_denied(&format!(
                    "capability `{cap_id}` references an inaccessible vault"
                )));
            }
            cap_entries.push((cap, store_vault.to_owned(), item_id.to_owned()));
            item_to_caps
                .entry((store_vault.to_owned(), item_id.to_owned()))
                .or_default()
                .push(cap);
        }

        let mut shared_warnings = Vec::new();
        let mut item_shared_caps: BTreeMap<(String, String), Vec<CapId>> = BTreeMap::new();
        for (store_vault, item_id) in item_to_caps.keys() {
            let mut conflicts: Vec<CapId> = Vec::new();
            for other in &cfg.capabilities {
                if requested_set.contains(other.id.as_str()) {
                    continue;
                }
                if other.vault_item_id.as_deref() == Some(item_id.as_str())
                    && binding_vault(&cfg, other.vault_id.as_deref()) == store_vault.as_str()
                    && let Ok(other_id) = CapId::new(other.id.clone())
                {
                    conflicts.push(other_id);
                }
            }
            for provider in &cfg.alias_providers {
                if provider.vault_item_id.as_deref() == Some(item_id.as_str())
                    && binding_vault(&cfg, provider.vault_id.as_deref()) == store_vault.as_str()
                {
                    shared_warnings.push(format!(
                        "item `{item_id}` is also bound to alias provider `{}`",
                        provider.id
                    ));
                }
            }
            conflicts.sort();
            conflicts.dedup();
            if !conflicts.is_empty() {
                let conflict_names: Vec<&str> = conflicts.iter().map(CapId::as_str).collect();
                shared_warnings.push(format!(
                    "item `{item_id}` is shared with out-of-slice capability {}",
                    conflict_names.join(", ")
                ));
                item_shared_caps.insert((store_vault.clone(), item_id.clone()), conflicts);
            }
        }
        if !shared_warnings.is_empty() && !req.allow_shared_items && !dry_run {
            return Err(capture_denied(&format!(
                "refusing to propagate shared vault item without --allow-shared-items: {}",
                shared_warnings.join("; ")
            )));
        }

        let slot = self.vault_store.lock().map_err(fleet_storage_error)?;
        let shared_store = slot
            .as_ref()
            .ok_or_else(|| capture_error("vault is locked; unlock latchd first"))?;
        let owner = Arc::downgrade(shared_store);
        let store = shared_store.lock().map_err(fleet_storage_error)?;

        let mut manifest_items = Vec::with_capacity(item_to_caps.len());
        let mut item_summaries = Vec::with_capacity(item_to_caps.len());
        let mut item_digests: BTreeMap<(String, String), (String, [u8; 32])> = BTreeMap::new();

        for ((store_vault, item_id), caps) in &item_to_caps {
            let Some((raw_meta, raw_plaintext)) = store
                .get_neutral_item(store_vault, item_id)
                .map_err(fleet_storage_error)?
            else {
                return Err((
                    DecisionCode::NoCapability,
                    format!("vault item `{item_id}` is missing from local vault store"),
                ));
            };
            let decoded = decode_row(&raw_meta, &raw_plaintext, store_vault).map_err(|e| {
                capture_denied(&format!("cannot decode source item `{item_id}`: {e}"))
            })?;
            if !access::in_scope(&cfg, &decoded) {
                return Err(capture_denied(&format!(
                    "source item `{item_id}` is outside allowed Bitwarden collection/folder scope"
                )));
            }

            let (projected, projected_fields) =
                project_item_for_capabilities(&decoded, store_vault, caps)?;
            let (projected_meta, projected_bytes) = encode_local_row(store_vault, &projected)
                .map_err(|e| {
                    capture_error(&format!("cannot encode projected item `{item_id}`: {e}"))
                })?;

            let mut item_hash = Sha256::new();
            let meta_json = serde_json::to_vec(&projected_meta).map_err(fleet_storage_error)?;
            item_hash.update((meta_json.len() as u64).to_be_bytes());
            item_hash.update(&meta_json);
            item_hash.update((projected_bytes.len() as u64).to_be_bytes());
            item_hash.update(projected_bytes.as_slice());
            let content_digest: [u8; 32] = item_hash.finalize().into();

            item_digests.insert(
                (store_vault.clone(), item_id.clone()),
                (projected_meta.revision_date.clone(), content_digest),
            );

            manifest_items.push(FleetSliceItem {
                meta: projected_meta,
                plaintext_b64: Zeroizing::new(STANDARD.encode(projected_bytes.as_slice())),
            });

            let mut item_caps: Vec<CapId> = caps
                .iter()
                .filter_map(|c| CapId::new(c.id.clone()).ok())
                .collect();
            item_caps.sort();
            item_summaries.push(PropagateSliceItemSummary {
                vault_id: store_vault.clone(),
                item_id: item_id.clone(),
                name: projected.name.clone(),
                capabilities: item_caps,
                projected_fields,
                shared_with_out_of_slice: item_shared_caps
                    .get(&(store_vault.clone(), item_id.clone()))
                    .cloned()
                    .unwrap_or_default(),
            });
        }

        let mut snapshot_bindings = Vec::with_capacity(cap_entries.len());
        let mut manifest_bindings = Vec::with_capacity(cap_entries.len());
        for (cap, store_vault, item_id) in cap_entries {
            let (revision_date, projected_content_digest) = item_digests
                .get(&(store_vault.clone(), item_id.clone()))
                .ok_or_else(|| capture_error("missing projected item digest"))?;
            snapshot_bindings.push(SnapshotBinding {
                cap_id: cap.id.clone(),
                store_vault: store_vault.clone(),
                item_id: item_id.clone(),
                revision_date: revision_date.clone(),
                projected_content_digest: *projected_content_digest,
            });
            manifest_bindings.push(FleetSliceBinding {
                cap_id: cap.id.clone(),
                vault_id: store_vault,
                item_id,
            });
        }

        let mut plan_hash = Sha256::new();
        plan_hash.update(b"latch-fleet-plan-v1\0");
        plan_hash.update((req.target_host.len() as u64).to_be_bytes());
        plan_hash.update(req.target_host.as_bytes());
        if let Some(target_name) = &req.target_name {
            plan_hash.update([1u8]);
            plan_hash.update((target_name.len() as u64).to_be_bytes());
            plan_hash.update(target_name.as_bytes());
        } else {
            plan_hash.update([0u8]);
        }
        if let Some(profile) = &req.remote_profile {
            plan_hash.update([1u8]);
            plan_hash.update((profile.len() as u64).to_be_bytes());
            plan_hash.update(profile.as_bytes());
        } else {
            plan_hash.update([0u8]);
        }
        plan_hash.update((req.receive_id.len() as u64).to_be_bytes());
        plan_hash.update(req.receive_id.as_bytes());
        plan_hash.update(recipient_fingerprint.as_bytes());
        plan_hash.update([u8::from(req.prune), u8::from(req.allow_shared_items)]);
        for b in &snapshot_bindings {
            plan_hash.update((b.cap_id.len() as u64).to_be_bytes());
            plan_hash.update(b.cap_id.as_bytes());
            plan_hash.update((b.store_vault.len() as u64).to_be_bytes());
            plan_hash.update(b.store_vault.as_bytes());
            plan_hash.update((b.item_id.len() as u64).to_be_bytes());
            plan_hash.update(b.item_id.as_bytes());
            plan_hash.update((b.revision_date.len() as u64).to_be_bytes());
            plan_hash.update(b.revision_date.as_bytes());
            plan_hash.update(b.projected_content_digest);
        }
        let plan_digest = hex::encode(plan_hash.finalize());

        let approval_target = format_approval_target(
            &req.target_host,
            sorted_caps.len(),
            manifest_items.len(),
            &recipient_fingerprint,
            &plan_digest,
            req.allow_shared_items,
        );

        let manifest = FleetSliceManifest {
            version: FLEET_MANIFEST_VERSION,
            source_host: cfg.daemon.hostname.clone(),
            target_host: req.target_host.clone(),
            receive_id: req.receive_id.clone(),
            prune: req.prune,
            capabilities: sorted_caps.iter().map(|c| c.as_str().to_owned()).collect(),
            bindings: manifest_bindings,
            items: manifest_items,
        };

        let snapshot = PropagateSnapshot {
            owner,
            target_host: req.target_host.clone(),
            target_name: req.target_name.clone(),
            remote_profile: req.remote_profile.clone(),
            receive_id: req.receive_id.clone(),
            recipient_pubkey_b64: canonical_pubkey_b64,
            recipient_fingerprint,
            prune: req.prune,
            allow_shared_items: req.allow_shared_items,
            bindings: snapshot_bindings,
            plan_digest,
        };

        Ok(PreparedPropagation {
            manifest,
            snapshot,
            items: item_summaries,
            shared_warnings,
            approval_target,
            sorted_caps,
            recipient_pubkey_bytes,
        })
    }

    pub(crate) async fn propagate_slice(
        self: &Arc<Self>,
        caller_uid: u32,
        req: PropagateRequest,
    ) -> CaptureResult<AdminResponsePayload> {
        if req.request_id.is_some() && req.approval_token.is_some() {
            return Err(capture_denied(
                "cannot specify both request_id and approval_token",
            ));
        }
        if req.dry_run {
            if req.request_id.is_some() || req.approval_token.is_some() {
                return Err(capture_denied(
                    "cannot combine dry_run with request_id or approval_token",
                ));
            }
            let params = resolve_fresh_params(&req)?;
            let prepared = self.prepare_propagation(&params, true)?;
            return Ok(AdminResponsePayload::PropagateSliceDryRun {
                target_host: params.target_host,
                capabilities: prepared.sorted_caps,
                items: prepared.items,
                shared_warnings: prepared.shared_warnings,
                plan_digest: prepared.snapshot.plan_digest,
                approval_target: prepared.approval_target,
            });
        }

        let needs_output_now =
            req.approval_token.is_some() || req.request_id.is_some() || req.wait_secs.is_some();
        let canonical_output = if let Some(path) = &req.output_path {
            Some(
                canonicalize_handover_output_path(Path::new(path))
                    .map_err(|e| capture_denied(&e))?,
            )
        } else if needs_output_now {
            return Err(capture_denied(
                "output_path is required when exporting a fleet slice",
            ));
        } else {
            None
        };

        let (resolved, token) = if let Some(tok) = req.approval_token.clone() {
            let bound = self.lookup_token_propagate_snapshot(caller_uid, &tok)?;
            let resolved = resolve_against_snapshot(&req, &bound)?;
            (resolved, Zeroizing::new(tok))
        } else if let Some(req_id) = req.request_id.clone() {
            let bound = self.lookup_pending_propagate_snapshot(caller_uid, &req_id)?;
            let resolved = resolve_against_snapshot(&req, &bound)?;
            let timeout = req.wait_secs.unwrap_or(120).clamp(1, 300);
            let (tok, _) = self
                .wait_for_admin_approval(caller_uid, &req_id, timeout)
                .await?;
            (resolved, Zeroizing::new(tok))
        } else {
            let resolved = resolve_fresh_params(&req)?;
            let prepared = self.prepare_propagation(&resolved, false)?;
            let plan_digest = prepared.snapshot.plan_digest.clone();
            let target = prepared.approval_target.clone();
            let receive_id = prepared.snapshot.receive_id.clone();
            let (request_id, expires_at) = self.begin_admin_approval(
                caller_uid,
                DestructiveAction::PropagateSlice,
                target.clone(),
                Some(ApprovalSnapshot::FleetPropagate(prepared.snapshot)),
            )?;
            let Some(wait) = req.wait_secs else {
                return Ok(AdminResponsePayload::PropagateSliceApprovalPending {
                    request_id,
                    receive_id,
                    target,
                    plan_digest,
                    expires_at,
                });
            };
            let (tok, _) = self
                .wait_for_admin_approval(caller_uid, &request_id, wait.clamp(1, 300))
                .await?;
            (resolved, Zeroizing::new(tok))
        };

        let output_path = canonical_output.ok_or_else(|| {
            capture_denied("output_path is required when exporting a fleet slice")
        })?;

        let _write_guard = self.vault_writes.lock().await;
        let prepared = self.prepare_propagation(&resolved, false)?;
        let approving_key_id = self.consume_bound_admin_approval(
            caller_uid,
            &token,
            DestructiveAction::PropagateSlice,
            &prepared.approval_target,
            Some(&ApprovalSnapshot::FleetPropagate(prepared.snapshot.clone())),
        )?;

        self.try_append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: DestructiveAction::PropagateSlice.cap_id_str().to_owned(),
            dest_host: Some(resolved.target_host.clone()),
            method: Some("PROPAGATE".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: Some(approving_key_id),
        })?;

        let item_count = prepared.manifest.items.len();
        let sealed = seal_fleet_slice(
            &prepared.recipient_pubkey_bytes,
            &resolved.receive_id,
            &resolved.target_host,
            &prepared.manifest,
        )
        .map_err(|e| capture_error(&format!("failed sealing fleet slice: {e}")))?;

        write_fleet_slice_file(&output_path, &sealed)?;

        Ok(AdminResponsePayload::PropagateSliceComplete {
            target_host: resolved.target_host,
            remote_profile: resolved.remote_profile,
            receive_id: resolved.receive_id,
            prune: resolved.prune,
            capabilities: prepared.sorted_caps,
            item_count,
            output_path: output_path.display().to_string(),
            plan_digest: prepared.snapshot.plan_digest,
        })
    }

    pub(crate) async fn import_slice(
        &self,
        caller_uid: u32,
        receive_id: &str,
        input_path: &Path,
        prune: Option<bool>,
        allow_ephemeral_unseal: bool,
    ) -> CaptureResult<AdminResponsePayload> {
        let _write_guard = self.vault_writes.lock().await;
        let cfg = self.config.read().map_err(fleet_storage_error)?.clone();
        if cfg.effective_vault_backend() != VaultBackend::Local {
            return Err(capture_denied(
                "fleet slice import requires a local vault backend",
            ));
        }
        validate_wire_token("receive_id", receive_id, 128)?;

        let now = Utc::now().timestamp();
        let session = {
            let mut sessions = self
                .fleet_receive_sessions
                .lock()
                .map_err(fleet_storage_error)?;
            sessions.retain(|_, s| s.expires_at_unix > now);
            sessions.remove(receive_id)
        };
        let Some(session) = session else {
            return Err(capture_denied(
                "unknown, already-used, or expired fleet receive session",
            ));
        };

        let envelope = read_fleet_slice_file(input_path)?;
        let manifest = open_fleet_slice(&session.keypair, receive_id, &session.host, &envelope)
            .map_err(|_| capture_denied("fleet slice decryption or authentication failed"))?;
        drop(session);

        let effective_prune = match prune {
            Some(requested) if requested != manifest.prune => {
                return Err(capture_denied(&format!(
                    "requested prune={requested} does not match authenticated fleet slice prune={}",
                    manifest.prune
                )));
            }
            Some(requested) => requested,
            None => manifest.prune,
        };

        if manifest.capabilities.is_empty() || manifest.bindings.is_empty() {
            return Err(capture_denied(
                "fleet slice manifest must include capabilities and bindings",
            ));
        }

        let mut target_caps: HashMap<&str, (&CapabilityConfig, &str)> = HashMap::new();
        for cap in &cfg.capabilities {
            if is_fleet_eligible_capability(&cfg, cap) {
                let store_vault = binding_vault(&cfg, cap.vault_id.as_deref());
                target_caps.insert(cap.id.as_str(), (cap, store_vault));
            }
        }

        let mut manifest_cap_set: HashSet<&str> = HashSet::new();
        let mut manifest_cap_ids: BTreeSet<CapId> = BTreeSet::new();
        for cap_name in &manifest.capabilities {
            if !manifest_cap_set.insert(cap_name.as_str()) {
                return Err(capture_denied(&format!(
                    "duplicate capability `{cap_name}` in fleet slice"
                )));
            }
            if !target_caps.contains_key(cap_name.as_str()) {
                return Err(capture_denied(&format!(
                    "target daemon does not allow capability `{cap_name}`"
                )));
            }
            let cap_id = CapId::new(cap_name.clone()).map_err(|e| {
                capture_denied(&format!(
                    "invalid capability `{cap_name}` in fleet slice: {e}"
                ))
            })?;
            manifest_cap_ids.insert(cap_id);
        }

        let mut allowed_item_keys: HashSet<(String, String)> = HashSet::new();
        let mut item_to_target_caps: BTreeMap<(String, String), Vec<&CapabilityConfig>> =
            BTreeMap::new();
        let mut bound_caps: HashSet<&str> = HashSet::new();
        for binding in &manifest.bindings {
            if !manifest_cap_set.contains(binding.cap_id.as_str()) {
                return Err(capture_denied(&format!(
                    "slice binding references undeclared capability `{}`",
                    binding.cap_id
                )));
            }
            let Some((cap, target_store_vault)) = target_caps.get(binding.cap_id.as_str()) else {
                return Err(capture_denied(&format!(
                    "target daemon does not allow capability `{}`",
                    binding.cap_id
                )));
            };
            if cap.vault_item_id.as_deref() != Some(binding.item_id.as_str()) {
                return Err(capture_denied(&format!(
                    "slice item `{}` does not match target binding for capability `{}`",
                    binding.item_id, binding.cap_id
                )));
            }
            let incoming_vault = canonical_store_vault(&cfg, &binding.vault_id);
            if incoming_vault != *target_store_vault {
                return Err(capture_denied(&format!(
                    "slice vault `{}` does not match target vault for capability `{}`",
                    binding.vault_id, binding.cap_id
                )));
            }
            bound_caps.insert(binding.cap_id.as_str());
            let key = ((*target_store_vault).to_owned(), binding.item_id.clone());
            allowed_item_keys.insert(key.clone());
            item_to_target_caps.entry(key).or_default().push(*cap);
        }
        if bound_caps.len() != manifest_cap_set.len() {
            return Err(capture_denied(
                "fleet slice declares capabilities without matching bindings",
            ));
        }

        let mut rows: Vec<(NeutralItemMetadata, SecretBytes)> =
            Vec::with_capacity(manifest.items.len());
        let mut decoded_incoming: Vec<(String, String, NeutralItem)> =
            Vec::with_capacity(manifest.items.len());
        let mut seen_items: HashSet<(String, String)> = HashSet::new();
        for item in &manifest.items {
            if item.meta.provider_meta_bytes != LOCAL_PROVIDER_META || item.meta.browser_fillable {
                return Err(capture_denied(
                    "fleet slice items must be non-browser-fillable local records",
                ));
            }
            let canonical_vault = canonical_store_vault(&cfg, &item.meta.vault_id).to_owned();
            let key = (canonical_vault.clone(), item.meta.item_id.clone());
            if !allowed_item_keys.contains(&key) {
                return Err(capture_denied(&format!(
                    "fleet slice item `{}` does not match any configured capability on target",
                    item.meta.item_id
                )));
            }
            if !seen_items.insert(key.clone()) {
                return Err(capture_denied(&format!(
                    "duplicate item `{}` in fleet slice",
                    item.meta.item_id
                )));
            }
            let mut decoded_vec = Zeroizing::new(Vec::new());
            if STANDARD
                .decode_vec(item.plaintext_b64.as_str(), &mut decoded_vec)
                .is_err()
            {
                return Err(capture_denied("invalid base64 item payload in fleet slice"));
            }
            let plaintext = SecretBytes::new(std::mem::take(&mut *decoded_vec));
            let mut normalized_meta = item.meta.clone();
            normalized_meta.vault_id = canonical_vault.clone();
            let decoded =
                decode_row(&normalized_meta, &plaintext, &canonical_vault).map_err(|_| {
                    capture_denied(&format!(
                        "malformed neutral payload for slice item `{}`",
                        item.meta.item_id
                    ))
                })?;
            if let Some(caps_for_item) = item_to_target_caps.get(&key) {
                validate_incoming_item_for_capabilities(&decoded, &canonical_vault, caps_for_item)?;
            }
            decoded_incoming.push((canonical_vault, item.meta.item_id.clone(), decoded));
            rows.push((normalized_meta, plaintext));
        }
        let source_host = manifest.source_host.clone();
        drop(manifest);

        if seen_items.len() != allowed_item_keys.len() {
            return Err(capture_denied(
                "fleet slice is missing one or more items referenced by bindings",
            ));
        }

        let current_active_caps = self
            .active_slice_caps
            .lock()
            .map_err(fleet_storage_error)?
            .clone();
        let existing_catalog_caps: HashSet<CapId> = if !effective_prune
            && current_active_caps.is_none()
            && cfg.daemon.unseal_mode != Some(UnsealMode::Ephemeral)
        {
            self.cap_table
                .lock()
                .map_err(fleet_storage_error)?
                .catalog()
                .into_iter()
                .map(|entry| entry.id)
                .collect()
        } else {
            HashSet::new()
        };

        let (report, unsealed, next_active_caps) = {
            let mut slot = self.vault_store.lock().map_err(fleet_storage_error)?;
            if let Some(shared_store) = slot.as_ref() {
                let store = shared_store.lock().map_err(fleet_storage_error)?;
                let next_active_caps = if effective_prune {
                    manifest_cap_ids.clone()
                } else if let Some(mut existing) = current_active_caps {
                    existing.extend(manifest_cap_ids.iter().cloned());
                    existing
                } else if cfg.daemon.unseal_mode == Some(UnsealMode::Ephemeral) {
                    manifest_cap_ids.clone()
                } else {
                    let pre_existing_keys: HashSet<(String, String)> = store
                        .list_neutral_metadata(None)
                        .map_err(fleet_storage_error)?
                        .into_iter()
                        .map(|m| (m.vault_id, m.item_id))
                        .collect();
                    let mut merged = manifest_cap_ids.clone();
                    for cap in &cfg.capabilities {
                        let Some(item_id) = cap.vault_item_id.as_deref() else {
                            continue;
                        };
                        let Ok(cap_id) = CapId::new(cap.id.clone()) else {
                            continue;
                        };
                        let store_vault = binding_vault(&cfg, cap.vault_id.as_deref());
                        if existing_catalog_caps.contains(&cap_id)
                            && is_fleet_eligible_capability(&cfg, cap)
                            && pre_existing_keys
                                .contains(&(store_vault.to_owned(), item_id.to_owned()))
                        {
                            merged.insert(cap_id);
                        }
                    }
                    merged
                };

                if !effective_prune {
                    for (canonical_vault, item_id, decoded_item) in &decoded_incoming {
                        let mut all_bound_caps: Vec<&CapabilityConfig> = Vec::new();
                        let mut retained_caps: Vec<&CapabilityConfig> = Vec::new();
                        for cap_id in &next_active_caps {
                            if let Some((cap, store_vault)) = target_caps.get(cap_id.as_str())
                                && *store_vault == canonical_vault.as_str()
                                && cap.vault_item_id.as_deref() == Some(item_id.as_str())
                            {
                                all_bound_caps.push(*cap);
                                if !manifest_cap_ids.contains(cap_id) {
                                    retained_caps.push(*cap);
                                }
                            }
                        }
                        if !all_bound_caps.is_empty() {
                            validate_incoming_item_for_capabilities(
                                decoded_item,
                                canonical_vault,
                                &all_bound_caps,
                            )?;
                        }
                        if !retained_caps.is_empty()
                            && let Some((existing_meta, existing_plaintext)) = store
                                .get_neutral_item(canonical_vault, item_id)
                                .map_err(fleet_storage_error)?
                        {
                            let existing_item =
                                decode_row(&existing_meta, &existing_plaintext, canonical_vault)
                                    .map_err(|_| {
                                        capture_denied(&format!(
                                            "cannot decode existing item `{item_id}` for retained capability check"
                                        ))
                                    })?;
                            for retained_cap in retained_caps {
                                validate_retained_capability_compatibility(
                                    &existing_item,
                                    decoded_item,
                                    canonical_vault,
                                    retained_cap,
                                )?;
                            }
                        }
                    }
                }

                let next_active_caps_json =
                    serde_json::to_vec(&next_active_caps).map_err(fleet_storage_error)?;
                let report = store
                    .reconcile_slice(
                        &rows,
                        effective_prune,
                        Some((SEALED_ACTIVE_SLICE_CAPS_KEY, &next_active_caps_json)),
                    )
                    .map_err(|e| capture_error(&format!("failed reconciling fleet slice: {e}")))?;
                (report, false, next_active_caps)
            } else {
                if cfg.daemon.unseal_mode != Some(UnsealMode::Ephemeral) || !allow_ephemeral_unseal
                {
                    return Err(capture_denied(
                        "vault is locked; ephemeral unseal requires daemon.unseal_mode = \"ephemeral\"",
                    ));
                }
                let mk = VaultMasterKey::generate()
                    .map_err(|e| capture_error(&format!("failed generating ephemeral key: {e}")))?;
                let store = VaultStore::open_in_memory(mk)
                    .map_err(|e| capture_error(&format!("failed opening ephemeral vault: {e}")))?;
                let next_active_caps = manifest_cap_ids;
                let next_active_caps_json =
                    serde_json::to_vec(&next_active_caps).map_err(fleet_storage_error)?;
                let report = store
                    .reconcile_slice(
                        &rows,
                        effective_prune,
                        Some((SEALED_ACTIVE_SLICE_CAPS_KEY, &next_active_caps_json)),
                    )
                    .map_err(|e| capture_error(&format!("failed reconciling fleet slice: {e}")))?;
                *slot = Some(Arc::new(Mutex::new(store)));
                (report, true, next_active_caps)
            }
        };
        drop(decoded_incoming);
        drop(rows);

        {
            let mut active = self.active_slice_caps.lock().map_err(fleet_storage_error)?;
            *active = Some(next_active_caps);
        }

        let active_rules = self
            .effective_catalog_rules(&cfg)
            .map_err(|e| capture_error(&format!("failed computing active slice rules: {e}")))?;
        let mut active_capabilities: Vec<CapId> =
            active_rules.iter().map(|rule| rule.id.clone()).collect();
        let active_cap_set: HashSet<CapId> = active_capabilities.iter().cloned().collect();
        active_capabilities.sort();

        if let Ok(mut oauth) = self.oauth_tokens.write() {
            oauth.clear();
        }
        if let Ok(mut cookies) = self.brokered_cookies.write() {
            cookies.clear();
        }
        if let Ok(mut table) = self.cap_table.lock() {
            table.revoke_leases_for_caps(|id| !active_cap_set.contains(id));
        }
        if let Ok(mut applied) = self.applied_policy.lock() {
            applied.runs.clear();
        }
        self.cancel_pending(|p| matches!(p.kind, PendingApprovalKind::CapabilityLease));
        self.cancel_totp(|_| true);

        self.rebuild_bindings(&cfg, Some(active_rules))
            .map_err(|e| capture_error(&format!("failed rebuilding runtime bindings: {e}")))?;

        self.try_append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: "admin".to_owned(),
            caller_uid,
            session_id: "admin".to_owned(),
            cap_id: "latch.admin.fleet_import".to_owned(),
            dest_host: Some(source_host),
            method: Some("IMPORT".to_owned()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: None,
            approving_key_id: None,
        })?;

        Ok(AdminResponsePayload::SliceImported {
            imported: report.imported,
            pruned: report.pruned,
            unsealed,
            active_capabilities,
        })
    }
}
