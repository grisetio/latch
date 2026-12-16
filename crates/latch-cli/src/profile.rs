//! First-class profile directory resolution and lifecycle operations
//! (`latch profile create|list|handover|destroy`) with hardware-signed approvals.
//! `latch profile start|stop` live in `service.rs` and share its service identity helpers.

use crate::client::{send_admin_request, send_agent_request};
use crate::service::uninstall_profile_service;
use latch_daemon::{
    BackupConfig, BackupKeyMode, BackupTargetConfig, DaemonConfig, StarterApprover, StarterSpec,
    StarterUnseal, StarterVault, VaultBackend, canonicalize_handover_output_path,
    format_handover_export_target, validate_age_recipient, validate_pq_age_recipient,
};
use latch_platform::paths::{
    PERSONAL_PROFILE_NAME, ProfilePaths, default_config_dir, default_runtime_dir,
    resolve_client_socket, validate_profile_name,
};
use latch_protocol::{
    AdminRequest, AdminResponsePayload, AgentRequest, AgentResponsePayload, DestructiveAction,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

pub const DEFAULT_PROFILE: &str = PERSONAL_PROFILE_NAME;

pub(crate) fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(format!("/tmp/latch-home-{}", latch_platform::current_uid()))
        })
}

pub(crate) fn config_dir_of(paths: &ProfilePaths) -> PathBuf {
    paths
        .config_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(default_config_dir)
}

/// Resolves the active `latch.toml` for `profile`: `--config`, then `LATCH_CONFIG` (for
/// `personal`), then the profile's standard path (`~/.config/latch/latch.toml` or
/// `~/.config/latch/profiles/<name>/latch.toml`, honoring `XDG_CONFIG_HOME`).
pub fn resolve_config_path(explicit: Option<&Path>, profile: &str) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let paths = ProfilePaths::for_profile(profile)?;
    if profile == DEFAULT_PROFILE {
        if let Ok(env_cfg) = std::env::var("LATCH_CONFIG")
            && !env_cfg.is_empty()
        {
            let p = PathBuf::from(env_cfg);
            if p.exists() {
                return Ok(p);
            }
        }
        if paths.config_file.exists() {
            return Ok(paths.config_file);
        }
        return Err(format!(
            "profile `{profile}` config not found (checked `LATCH_CONFIG` and `{}`); pass `--config <path>`",
            paths.config_file.display()
        ));
    }

    if paths.config_file.exists() {
        return Ok(paths.config_file);
    }
    Err(format!(
        "profile `{profile}` config not found at `{}`",
        paths.config_file.display()
    ))
}

pub fn discover_profile_names() -> Vec<String> {
    let mut names = vec![DEFAULT_PROFILE.to_owned()];
    let profiles_dir = default_config_dir().join("profiles");
    if let Ok(entries) = std::fs::read_dir(&profiles_dir) {
        let mut extra = Vec::new();
        for entry in entries.flatten() {
            if entry.file_type().ok().is_some_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
                && name != DEFAULT_PROFILE
                && validate_profile_name(name).is_ok()
            {
                extra.push(name.to_owned());
            }
        }
        extra.sort();
        names.extend(extra);
    }
    names
}

/// Requests, waits for, and atomically consumes a Tier 3 hardware-signed approval via `admin.sock`.
/// Never bypasses hardware approval; fails closed if denied, expired, or unreachable.
pub fn request_and_consume_hardware_approval(
    admin_sockets: &[PathBuf],
    action: DestructiveAction,
    target: &str,
    timeout_secs: u64,
) -> Result<(PathBuf, String), String> {
    let mut last_connect_err: Option<String> = None;

    for sock in admin_sockets {
        let req_resp = match send_admin_request(
            sock,
            AdminRequest::RequestAdminApproval {
                action,
                target: target.to_owned(),
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                last_connect_err = Some(e.to_string());
                continue;
            }
        };

        let request_id = match req_resp.payload {
            Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) => request_id,
            _ => {
                return Err(format!(
                    "hardware approval request rejected ({}): {}",
                    req_resp.code,
                    req_resp.message.as_deref().unwrap_or("unknown error")
                ));
            }
        };

        let wait_resp = send_admin_request(
            sock,
            AdminRequest::WaitAdminApproval {
                request_id,
                timeout_secs,
            },
        )
        .map_err(|e| format!("failed waiting for hardware approval: {e}"))?;

        let approval_token = match wait_resp.payload {
            Some(AdminResponsePayload::AdminApprovalGranted { approval_token, .. }) => {
                approval_token
            }
            _ => {
                return Err(format!(
                    "hardware approval not granted ({}): {}",
                    wait_resp.code,
                    wait_resp.message.as_deref().unwrap_or("denied or expired")
                ));
            }
        };

        let consume_resp = send_admin_request(
            sock,
            AdminRequest::ConsumeAdminApproval {
                approval_token,
                expected_action: action,
                expected_target: target.to_owned(),
            },
        )
        .map_err(|e| format!("failed consuming hardware approval: {e}"))?;

        return match consume_resp.payload {
            Some(AdminResponsePayload::AdminApprovalConsumed {
                approving_key_id, ..
            }) => Ok((sock.clone(), approving_key_id)),
            _ => Err(format!(
                "hardware approval verification failed ({}): {}",
                consume_resp.code,
                consume_resp.message.as_deref().unwrap_or("rejected")
            )),
        };
    }

    Err(format!(
        "cannot obtain hardware-signed approval (fail-closed): {}",
        last_connect_err.unwrap_or_else(|| "no reachable latchd admin socket".to_owned())
    ))
}

/// Requests and waits for a Tier 3 `HandoverExport` approval token (consumed inside `HandoverExport`).
pub fn request_handover_export_token(
    admin_sock: &Path,
    approval_target: &str,
    timeout_secs: u64,
) -> Result<(String, String), String> {
    let req_resp = send_admin_request(
        admin_sock,
        AdminRequest::RequestAdminApproval {
            action: DestructiveAction::HandoverExport,
            target: approval_target.to_owned(),
        },
    )
    .map_err(|e| format!("failed requesting handover export approval: {e}"))?;

    let request_id = match req_resp.payload {
        Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) => request_id,
        _ => {
            return Err(format!(
                "handover export approval request rejected ({}): {}",
                req_resp.code,
                req_resp.message.as_deref().unwrap_or("unknown error")
            ));
        }
    };

    let wait_resp = send_admin_request(
        admin_sock,
        AdminRequest::WaitAdminApproval {
            request_id,
            timeout_secs,
        },
    )
    .map_err(|e| format!("failed waiting for handover export approval: {e}"))?;

    match wait_resp.payload {
        Some(AdminResponsePayload::AdminApprovalGranted {
            approval_token,
            approving_key_id,
        }) => Ok((approval_token, approving_key_id)),
        _ => Err(format!(
            "handover export approval not granted ({}): {}",
            wait_resp.code,
            wait_resp.message.as_deref().unwrap_or("denied or expired")
        )),
    }
}

pub struct ProfileCreateArgs {
    pub name: String,
    pub backend: VaultBackend,
    pub bitwarden_url: Option<String>,
    pub bitwarden_email: Option<String>,
    pub backup_mode: Option<BackupKeyMode>,
    pub backup_recipient: Option<String>,
    pub ssh_targets: Vec<String>,
    pub rclone_targets: Vec<String>,
    pub local_targets: Vec<String>,
    /// Enrolled approval key directories (`keys_dirs`); empty inherits from `personal`.
    pub keys_dirs: Vec<PathBuf>,
    /// Relay approver socket (for example an external `elevation.sock`); `None` inherits the
    /// `personal` profile's approvers.
    pub approver_socket: Option<PathBuf>,
}

#[derive(Serialize)]
pub struct ProfileCreateSummary {
    pub profile: String,
    pub backend: String,
    pub config_path: String,
    pub data_dir: String,
    pub runtime_dir: String,
    pub reverse_proxy_addr: String,
    pub forward_proxy_addr: String,
    pub machine_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub(crate) fn generate_uuid_v4() -> Result<String, String> {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = latch_crypto::random_bytes::<16>()
        .map_err(|e| format!("failed generating device identifier: {e}"))?;
    let b6 = (b6 & 0x0f) | 0x40;
    let b8 = (b8 & 0x3f) | 0x80;
    Ok(format!(
        "{b0:02x}{b1:02x}{b2:02x}{b3:02x}-{b4:02x}{b5:02x}-{b6:02x}{b7:02x}-{b8:02x}{b9:02x}-{b10:02x}{b11:02x}{b12:02x}{b13:02x}{b14:02x}{b15:02x}"
    ))
}

pub fn profile_create(args: ProfileCreateArgs, json_mode: bool) -> Result<(), String> {
    validate_profile_name(&args.name)?;
    if args.name == DEFAULT_PROFILE {
        return Err("cannot create reserved `personal` profile with `profile create`".to_owned());
    }
    let paths = ProfilePaths::for_profile(&args.name)?;
    let config_dir = config_dir_of(&paths);
    if paths.config_file.exists() {
        return Err(format!(
            "profile `{}` already exists at `{}`",
            args.name,
            paths.config_file.display()
        ));
    }

    let vault = match args.backend {
        VaultBackend::Local => {
            if args.bitwarden_url.is_some() {
                return Err("`--bitwarden-url` is only valid with `--backend bitwarden`".to_owned());
            }
            if args.bitwarden_email.is_some() {
                return Err(
                    "`--bitwarden-email` is only valid with `--backend bitwarden`".to_owned(),
                );
            }
            StarterVault::Local
        }
        VaultBackend::Bitwarden => {
            let base_url = args.bitwarden_url.ok_or_else(|| {
                "`--backend bitwarden` requires `--bitwarden-url <URL>`".to_owned()
            })?;
            let email = args
                .bitwarden_email
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            StarterVault::Bitwarden {
                base_url,
                email,
                device_identifier: generate_uuid_v4()?,
            }
        }
    };

    let (rev_port, fwd_port) = allocate_profile_ports(&args.name);

    // Inherit key directories and approvers from the personal config when not supplied, so a
    // new profile is approved by the same enrolled hardware keys.
    let personal_cfg = resolve_config_path(None, DEFAULT_PROFILE)
        .ok()
        .and_then(|p| DaemonConfig::load_from_path(&p).ok());

    let keys_dirs = if args.keys_dirs.is_empty() {
        personal_cfg
            .as_ref()
            .map(|c| c.daemon.keys_dirs.clone())
            .unwrap_or_default()
    } else {
        args.keys_dirs
    };
    let explicit_approvers = args.approver_socket.map(|socket_path| {
        vec![StarterApprover::Relay {
            name: "relay".to_owned(),
            socket_path,
        }]
    });

    // Parse backup targets
    let mut targets = Vec::new();
    for spec in &args.ssh_targets {
        targets.push(parse_ssh_target(spec)?);
    }
    for spec in &args.rclone_targets {
        targets.push(parse_rclone_target(spec)?);
    }
    for spec in &args.local_targets {
        targets.push(parse_local_target(spec)?);
    }

    // Prepare crypto-shred key in memory only; persist it only after `DaemonConfig::starter`
    // validates the full profile config.
    let mut pending_crypto_shred_key: Option<(PathBuf, Zeroizing<String>)> = None;
    let backup_cfg = match args.backup_mode {
        Some(BackupKeyMode::CryptoShred) => {
            let (pubkey, secret_key_text) = generate_pq_age_keypair()?;
            validate_pq_age_recipient(&pubkey).map_err(|e| e.to_string())?;
            let key_path = paths.data_dir.join("profile.age.key");
            pending_crypto_shred_key = Some((key_path.clone(), secret_key_text));
            Some(BackupConfig {
                recipient: pubkey,
                min_items: None,
                key_mode: BackupKeyMode::CryptoShred,
                local_key_path: Some(key_path),
                targets,
            })
        }
        Some(BackupKeyMode::Personal) => {
            let recipient = args.backup_recipient.ok_or_else(|| {
                "`--backup-recipient <pq-key>` is required for `--backup-mode personal`".to_owned()
            })?;
            validate_pq_age_recipient(&recipient).map_err(|e| e.to_string())?;
            Some(BackupConfig {
                recipient,
                min_items: None,
                key_mode: BackupKeyMode::Personal,
                local_key_path: None,
                targets,
            })
        }
        None => {
            if let Some(recipient) = args.backup_recipient {
                validate_pq_age_recipient(&recipient).map_err(|e| e.to_string())?;
                Some(BackupConfig {
                    recipient,
                    min_items: None,
                    key_mode: BackupKeyMode::Personal,
                    local_key_path: None,
                    targets,
                })
            } else if !targets.is_empty() {
                return Err(
                    "backup targets require `--backup-mode crypto-shred` or `--backup-recipient <pq-key>`"
                        .to_owned(),
                );
            } else {
                None
            }
        }
    };

    let spec = StarterSpec {
        paths: paths.clone(),
        vault,
        approvers: explicit_approvers.clone().unwrap_or_default(),
        keys_dirs,
        proxy_ports: Some((rev_port, fwd_port)),
        allow_vault_browser_fill: true,
        enable_browser_socket: true,
        unseal: StarterUnseal::None,
        backup: backup_cfg.clone(),
    };
    let mut cfg = DaemonConfig::starter(spec).map_err(|e| e.to_string())?;
    if explicit_approvers.is_none()
        && let Some(inherited) = personal_cfg.as_ref().map(DaemonConfig::effective_approvers)
        && !inherited.is_empty()
    {
        cfg.approvers = inherited;
        cfg.validate().map_err(|e| e.to_string())?;
    }

    let toml_text =
        toml::to_string_pretty(&cfg).map_err(|e| format!("failed serializing latch.toml: {e}"))?;

    // Validation succeeded: now create 0700 directories and persist K_profile + latch.toml.
    create_dir_0700(&config_dir)?;
    create_dir_0700(&paths.data_dir)?;
    create_dir_0700(&paths.runtime_dir)?;

    let generated_crypto_shred_key_path =
        if let Some((key_path, secret_key_text)) = pending_crypto_shred_key.take() {
            write_file_0600_new(&key_path, secret_key_text.as_bytes())?;
            drop(secret_key_text);
            Some(key_path)
        } else {
            None
        };

    if let Err(err) = write_file_0600_atomic_new(&paths.config_file, toml_text.as_bytes()) {
        if let Some(key_path) = &generated_crypto_shred_key_path {
            let _ = overwrite_and_unlink(key_path);
        }
        return Err(err);
    }

    let reverse_proxy_addr = cfg
        .daemon
        .reverse_proxy_addr
        .map_or_else(|| format!("127.0.0.1:{rev_port}"), |a| a.to_string());
    let forward_proxy_addr = cfg
        .daemon
        .forward_proxy_addr
        .map_or_else(|| format!("127.0.0.1:{fwd_port}"), |a| a.to_string());
    let note = (args.backend == VaultBackend::Bitwarden
        && cfg.bitwarden.as_ref().is_some_and(|bw| bw.email.is_none()))
    .then(|| {
        "set `[bitwarden].email` in `latch.toml` before running `latch vault sync`".to_owned()
    });
    let summary = ProfileCreateSummary {
        profile: args.name.clone(),
        backend: args.backend.as_str().to_owned(),
        config_path: paths.config_file.display().to_string(),
        data_dir: paths.data_dir.display().to_string(),
        runtime_dir: paths.runtime_dir.display().to_string(),
        reverse_proxy_addr,
        forward_proxy_addr,
        machine_id: cfg.daemon.machine_id,
        backup_recipient: backup_cfg.as_ref().map(|b| b.recipient.clone()),
        local_key_path: generated_crypto_shred_key_path
            .as_ref()
            .map(|p| p.display().to_string()),
        note,
    };

    if json_mode {
        if let Ok(s) = serde_json::to_string_pretty(&summary) {
            println!("{s}");
        }
    } else {
        println!(
            "created profile `{}` (backend={}, config={}, ports={}/{})",
            summary.profile, summary.backend, summary.config_path, rev_port, fwd_port
        );
        if let Some(key_path) = &generated_crypto_shred_key_path {
            println!(
                "crypto-shred key saved (0600): {} — store an off-box recovery copy in Bitwarden if needed, and delete that copy upon offboarding.",
                key_path.display()
            );
        }
        if let Some(note) = &summary.note {
            println!("note: {note}");
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ProfileListEntry {
    profile: String,
    backend: String,
    config_path: Option<String>,
    running: bool,
    locked: Option<bool>,
}

pub fn profile_list(json_mode: bool) -> Result<(), String> {
    let names = discover_profile_names();
    let mut entries = Vec::with_capacity(names.len());

    for name in names {
        let cfg_path = resolve_config_path(None, &name).ok();
        let cfg_opt = cfg_path
            .as_deref()
            .and_then(|p| DaemonConfig::load_from_path(p).ok());
        let backend = cfg_opt
            .as_ref()
            .map(|c| c.effective_vault_backend().as_str().to_owned())
            .unwrap_or_else(|| "unknown".to_owned());
        let agent_sock = cfg_opt
            .as_ref()
            .map(|c| c.daemon.agent_socket.clone())
            .or_else(|| {
                ProfilePaths::for_profile(&name)
                    .ok()
                    .map(|p| p.agent_socket)
            });

        let (running, locked) = match agent_sock {
            Some(sock) if sock.exists() => {
                match send_agent_request(&sock, "cli-profile-list", AgentRequest::Status) {
                    Ok(resp) => match resp.payload {
                        Some(AgentResponsePayload::Status { locked, .. }) => (true, Some(locked)),
                        _ => (true, None),
                    },
                    Err(_) => (false, None),
                }
            }
            _ => (false, None),
        };

        entries.push(ProfileListEntry {
            profile: name,
            backend,
            config_path: cfg_path.map(|p| p.display().to_string()),
            running,
            locked,
        });
    }

    if json_mode {
        if let Ok(s) = serde_json::to_string_pretty(&entries) {
            println!("{s}");
        }
    } else {
        for e in &entries {
            let status = if !e.running {
                "stopped"
            } else if e.locked == Some(true) {
                "running (locked)"
            } else {
                "running (unlocked)"
            };
            println!(
                "{}\t{}\t{}\t{}",
                e.profile,
                e.backend,
                status,
                e.config_path.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(())
}

pub fn profile_handover(
    name: &str,
    admin_arg: &crate::SocketArg,
    explicit_config: Option<&Path>,
    export_to: Option<(&str, &Path)>,
    allow_classical_recipient: bool,
    json_mode: bool,
) -> Result<(), String> {
    validate_profile_name(name)?;
    let cfg_path = resolve_config_path(explicit_config, name).ok();
    let cfg_opt = cfg_path
        .as_deref()
        .and_then(|p| DaemonConfig::load_from_path(p).ok());
    let fallback_admin = ProfilePaths::for_profile(name)
        .map(|p| p.admin_socket)
        .unwrap_or_else(|_| default_runtime_dir().join("admin.sock"));
    let admin_sock = resolve_client_socket(
        name,
        admin_arg.cli_only(),
        admin_arg.env_personal(),
        cfg_opt.as_ref().map(|c| c.daemon.admin_socket.as_path()),
        &fallback_admin,
    );

    let manifest_resp = send_admin_request(&admin_sock, AdminRequest::HandoverManifest)
        .map_err(|e| format!("failed querying handover manifest: {e}"))?;
    let manifest = match manifest_resp.payload {
        Some(AdminResponsePayload::HandoverManifest(m)) => m,
        _ => {
            return Err(format!(
                "handover manifest failed ({}): {}",
                manifest_resp.code,
                manifest_resp.message.as_deref().unwrap_or("unknown error")
            ));
        }
    };

    let backup_inventory = backup_inventory(cfg_opt.as_ref(), name);

    let export_result = if let Some((recipient, out_path)) = export_to {
        if allow_classical_recipient {
            validate_age_recipient(recipient).map_err(|e| e.to_string())?;
        } else {
            validate_pq_age_recipient(recipient).map_err(|e| e.to_string())?;
        }
        let canonical_out = canonicalize_handover_output_path(out_path)?;
        let approval_target = format_handover_export_target(recipient, &canonical_out);
        let (approval_token, approving_key_id) =
            request_handover_export_token(&admin_sock, &approval_target, 120)?;
        let exp_resp = send_admin_request(
            &admin_sock,
            AdminRequest::HandoverExport {
                approval_token,
                recipient_age_pubkey: recipient.to_owned(),
                output_path: canonical_out.display().to_string(),
                allow_classical_recipient,
            },
        )
        .map_err(|e| format!("failed exporting handover bundle: {e}"))?;
        match exp_resp.payload {
            Some(AdminResponsePayload::HandoverExported {
                output_path,
                items_exported,
                bytes_written,
            }) => Some(serde_json::json!({
                "output_path": output_path,
                "items_exported": items_exported,
                "bytes_written": bytes_written,
                "approving_key_id": approving_key_id,
            })),
            _ => {
                return Err(format!(
                    "handover export failed ({}): {}",
                    exp_resp.code,
                    exp_resp.message.as_deref().unwrap_or("unknown error")
                ));
            }
        }
    } else {
        None
    };

    if json_mode {
        let out = serde_json::json!({
            "manifest": manifest,
            "backup_inventory": backup_inventory.iter().map(|(v, _)| v).collect::<Vec<_>>(),
            "export": export_result,
        });
        if let Ok(s) = serde_json::to_string_pretty(&out) {
            println!("{s}");
        }
    } else {
        println!(
            "Handover manifest for profile `{}` (backend={}, items={}, capabilities={}, audit_entries={})",
            manifest.profile,
            manifest.backend,
            manifest.items.len(),
            manifest.capabilities.len(),
            manifest.audit_entries
        );
        println!("Audit head hash: {}", manifest.audit_head_hash);
        for item in &manifest.items {
            println!(
                "  item: {} [{}] kind={} fillable={} uris={} fields={}",
                item.name,
                item.id,
                item.kind.as_str(),
                item.browser_fillable,
                item.uris.join(","),
                item.field_names.join(",")
            );
        }
        for (_, line) in &backup_inventory {
            println!("{line}");
        }
        if let Some(exp) = &export_result {
            println!("Handover bundle exported: {exp}");
        }
    }
    Ok(())
}

pub fn profile_destroy(
    name: &str,
    admin_arg: &crate::SocketArg,
    explicit_config: Option<&Path>,
    dry_run: bool,
    json_mode: bool,
) -> Result<(), String> {
    validate_profile_name(name)?;
    if name == DEFAULT_PROFILE {
        return Err("refusing to destroy reserved `personal` profile".to_owned());
    }

    let paths = ProfilePaths::for_profile(name)?;
    let config_dir = config_dir_of(&paths);
    let cfg_path = explicit_config
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.config_file.clone());
    if explicit_config.is_some() && !cfg_path.exists() {
        return Err(format!(
            "explicit config `{}` does not exist",
            cfg_path.display()
        ));
    }
    let cfg_opt = if cfg_path.exists() {
        let cfg = DaemonConfig::load_from_path(&cfg_path).map_err(|e| e.to_string())?;
        if cfg.effective_profile() != name {
            return Err(format!(
                "config `{}` belongs to profile `{}`, not `{name}`",
                cfg_path.display(),
                cfg.effective_profile()
            ));
        }
        Some(cfg)
    } else {
        None
    };

    if cfg_opt.is_none()
        && !config_dir.exists()
        && !paths.data_dir.exists()
        && !paths.runtime_dir.exists()
    {
        return Err(format!("profile `{name}` does not exist"));
    }

    let backup_cfg = cfg_opt.as_ref().and_then(|c| c.backup.as_ref());
    let local_key_path = backup_cfg.and_then(|b| b.local_key_path.clone());
    let remote_targets: Vec<BackupTargetConfig> =
        backup_cfg.map(|b| b.targets.clone()).unwrap_or_default();
    let is_crypto_shred = backup_cfg.is_some_and(|b| b.key_mode == BackupKeyMode::CryptoShred);
    // Without the backup engine, remote backups could not be purged: refuse before asking
    // for an approval rather than leave a profile's backups behind.
    if !dry_run && !remote_targets.is_empty() && !cfg!(feature = "backup") {
        return Err(format!(
            "profile `{name}` has backup targets, but this latch was built without the `backup` feature; rebuild with it to destroy the profile and its backups"
        ));
    }

    let plan = serde_json::json!({
        "profile": name,
        "dry_run": dry_run,
        "config_dir": config_dir.display().to_string(),
        "data_dir": paths.data_dir.display().to_string(),
        "runtime_dir": paths.runtime_dir.display().to_string(),
        "local_key_path": local_key_path.as_ref().map(|p| p.display().to_string()),
        "remote_backup_targets": remote_targets.iter().map(|t| serde_json::json!({
            "name": t.name(),
            "type": t.kind_str(),
            "destination": t.destination_display(),
        })).collect::<Vec<_>>(),
    });

    if dry_run {
        if json_mode {
            if let Ok(s) = serde_json::to_string_pretty(&plan) {
                println!("{s}");
            }
        } else {
            println!("DRY RUN — profile `{name}` destruction plan (no changes made):");
            println!("  config_dir: {}", config_dir.display());
            println!("  data_dir: {}", paths.data_dir.display());
            println!("  runtime_dir: {}", paths.runtime_dir.display());
            if let Some(p) = &local_key_path {
                println!("  local_key_path (overwrite + unlink): {}", p.display());
            }
            for t in &remote_targets {
                println!(
                    "  remote backup target `{}` ({}): {}",
                    t.name(),
                    t.kind_str(),
                    t.destination_display()
                );
            }
        }
        return Ok(());
    }

    // Build ordered list of candidate admin sockets for Tier 3 hardware-signed approval:
    // 1. Explicit CLI `--admin-socket` if provided
    // 2. The profile's own `admin.sock`
    // 3. Fallback to the `personal` daemon's `admin.sock` (`LATCH_ADMIN_SOCKET` env or default) if the profile daemon is stopped.
    // NEVER bypasses hardware approval!
    let mut candidate_socks = Vec::new();
    if let Some(s) = admin_arg.cli_only() {
        candidate_socks.push(s.to_path_buf());
    }
    let profile_admin_sock = cfg_opt
        .as_ref()
        .map(|c| c.daemon.admin_socket.clone())
        .unwrap_or_else(|| paths.admin_socket.clone());
    if !candidate_socks.contains(&profile_admin_sock) {
        candidate_socks.push(profile_admin_sock.clone());
    }
    if let Some(s) = admin_arg.env_personal() {
        let env_personal = s.to_path_buf();
        if !candidate_socks.contains(&env_personal) {
            candidate_socks.push(env_personal);
        }
    }
    if let Ok(personal_paths) = ProfilePaths::for_profile(DEFAULT_PROFILE) {
        let personal_admin = resolve_config_path(None, DEFAULT_PROFILE)
            .ok()
            .and_then(|p| DaemonConfig::load_from_path(&p).ok())
            .map(|c| c.daemon.admin_socket)
            .unwrap_or(personal_paths.admin_socket);
        if !candidate_socks.contains(&personal_admin) {
            candidate_socks.push(personal_admin);
        }
    }

    let mut target_parts = vec![
        format!("profile:{name}"),
        format!("config={}", config_dir.display()),
        format!("data={}", paths.data_dir.display()),
        format!("runtime={}", paths.runtime_dir.display()),
    ];
    if let Some(p) = &local_key_path {
        target_parts.push(format!("key={}", p.display()));
    }
    if !remote_targets.is_empty() {
        let backups: Vec<String> = remote_targets
            .iter()
            .map(|t| format!("{}({})={}", t.name(), t.kind_str(), t.destination_display()))
            .collect();
        target_parts.push(format!("backups=[{}]", backups.join(", ")));
    }
    let approval_target = target_parts.join(" ");
    let (_approved_sock, approving_key_id) = request_and_consume_hardware_approval(
        &candidate_socks,
        DestructiveAction::DestroyProfile,
        &approval_target,
        120,
    )?;

    // 1. Stop profile daemon gracefully if running, then unload and remove its service definition
    if profile_admin_sock.exists() {
        let _ = send_admin_request(&profile_admin_sock, AdminRequest::Shutdown);
        std::thread::sleep(Duration::from_millis(150));
    }
    uninstall_profile_service(name)?;

    // 2. Purge every configured remote backup target for this profile
    let purged_remote_files = purge_remote_backups(name, &remote_targets)?;

    // 3. Overwrite and unlink local K_profile if present
    let mut key_shredded = false;
    if let Some(key_path) = &local_key_path
        && key_path.exists()
    {
        overwrite_and_unlink(key_path)?;
        key_shredded = true;
    }

    // 4. Remove local data/runtime/config directories
    let mut removed_paths = Vec::new();
    for dir in [
        paths.data_dir.clone(),
        paths.runtime_dir.clone(),
        config_dir,
    ] {
        if dir.exists() {
            std::fs::remove_dir_all(&dir)
                .map_err(|e| format!("failed removing `{}`: {e}", dir.display()))?;
            removed_paths.push(dir.display().to_string());
        }
    }

    if json_mode {
        let out = serde_json::json!({
            "profile": name,
            "destroyed": true,
            "approving_key_id": approving_key_id,
            "key_shredded": key_shredded,
            "purged_remote_files": purged_remote_files,
            "removed_paths": removed_paths,
        });
        if let Ok(s) = serde_json::to_string_pretty(&out) {
            println!("{s}");
        }
    } else {
        println!(
            "destroyed profile `{name}` (approved by key `{approving_key_id}`, purged {} remote backup files, removed {} local paths)",
            purged_remote_files.len(),
            removed_paths.len()
        );
        if is_crypto_shred {
            println!(
                "Reminder: if you saved an off-box recovery copy of K_profile in Bitwarden, delete it now to complete crypto-shredding."
            );
        }
    }
    Ok(())
}

/// Value-free backup inventory for `profile handover`: one JSON entry and one text line per
/// target. Empty when nothing is configured or the backup engine is not built in.
#[cfg(feature = "backup")]
fn backup_inventory(cfg: Option<&DaemonConfig>, name: &str) -> Vec<(serde_json::Value, String)> {
    let Some(b) = cfg
        .and_then(|c| c.backup.as_ref())
        .filter(|b| !b.targets.is_empty())
    else {
        return Vec::new();
    };
    latch_backup::list_profile_backups_on_targets(name, &b.targets)
        .unwrap_or_default()
        .into_iter()
        .map(|inv| {
            let line = format!(
                "  backup target `{}` ({}): {} stamps",
                inv.target_name,
                inv.target_type,
                inv.stamps.len()
            );
            (serde_json::to_value(&inv).unwrap_or_default(), line)
        })
        .collect()
}

#[cfg(not(feature = "backup"))]
fn backup_inventory(_cfg: Option<&DaemonConfig>, _name: &str) -> Vec<(serde_json::Value, String)> {
    Vec::new()
}

#[cfg(feature = "backup")]
fn purge_remote_backups(name: &str, targets: &[BackupTargetConfig]) -> Result<Vec<String>, String> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    latch_backup::purge_profile_backups_on_targets(name, targets)
}

#[cfg(not(feature = "backup"))]
fn purge_remote_backups(
    _name: &str,
    targets: &[BackupTargetConfig],
) -> Result<Vec<String>, String> {
    if targets.is_empty() {
        Ok(Vec::new())
    } else {
        Err("built without the `backup` feature; cannot purge remote backups".to_owned())
    }
}

fn overwrite_and_unlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = usize::try_from(meta.len()).unwrap_or(0).max(64);
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; len];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    std::fs::remove_file(path)
        .map_err(|e| format!("failed unlinking `{}`: {e}", path.display()))?;
    Ok(())
}

fn allocate_profile_ports(name: &str) -> (u16, u16) {
    let mut used_ports: HashSet<u16> = HashSet::new();
    for existing in discover_profile_names() {
        if let Ok(cfg_path) = resolve_config_path(None, &existing)
            && let Ok(cfg) = DaemonConfig::load_from_path(&cfg_path)
        {
            for addr in [cfg.daemon.reverse_proxy_addr, cfg.daemon.forward_proxy_addr]
                .into_iter()
                .flatten()
            {
                used_ports.insert(addr.port());
            }
        }
    }
    let digest = Sha256::digest(name.as_bytes());
    let seed = u16::from_be_bytes([
        digest.first().copied().unwrap_or(0),
        digest.get(1).copied().unwrap_or(0),
    ]);
    let mut port = 19_000u16.saturating_add((seed % 5_000).saturating_mul(2));
    for _ in 0..5_000 {
        if !used_ports.contains(&port) && !used_ports.contains(&(port + 1)) {
            return (port, port + 1);
        }
        port += 2;
        if port >= 29_000 {
            port = 19_000;
        }
    }
    (port, port + 1)
}

fn generate_pq_age_keypair() -> Result<(String, Zeroizing<String>), String> {
    let output = Command::new("age-keygen")
        .arg("-pq")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning `age-keygen -pq`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`age-keygen -pq` failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    let text = Zeroizing::new(
        String::from_utf8(output.stdout)
            .map_err(|_| "`age-keygen -pq` output was not valid UTF-8".to_owned())?,
    );
    let mut pubkey = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# public key:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                pubkey = Some(trimmed.to_owned());
                break;
            }
        }
    }
    let pubkey =
        pubkey.ok_or_else(|| "`age-keygen -pq` output missing `# public key:` line".to_owned())?;
    Ok((pubkey, text))
}

fn parse_ssh_target(spec: &str) -> Result<BackupTargetConfig, String> {
    let Some((name, dest)) = spec.split_once('=') else {
        return Err(format!(
            "invalid `--ssh-target `{spec}``: expected `name=host:remote_dir`"
        ));
    };
    let Some((host, remote_dir)) = dest.split_once(':') else {
        return Err(format!(
            "invalid `--ssh-target `{spec}``: expected `name=host:remote_dir`"
        ));
    };
    Ok(BackupTargetConfig::Ssh {
        name: name.to_owned(),
        host: host.to_owned(),
        remote_dir: remote_dir.to_owned(),
    })
}

fn parse_rclone_target(spec: &str) -> Result<BackupTargetConfig, String> {
    let Some((name, remote)) = spec.split_once('=') else {
        return Err(format!(
            "invalid `--rclone-target `{spec}``: expected `name=remote`"
        ));
    };
    Ok(BackupTargetConfig::Rclone {
        name: name.to_owned(),
        remote: remote.to_owned(),
    })
}

fn parse_local_target(spec: &str) -> Result<BackupTargetConfig, String> {
    let Some((name, path)) = spec.split_once('=') else {
        return Err(format!(
            "invalid `--local-target `{spec}``: expected `name=path`"
        ));
    };
    Ok(BackupTargetConfig::Local {
        name: name.to_owned(),
        path: PathBuf::from(path),
    })
}

pub(crate) fn create_dir_0700(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed creating directory `{}`: {e}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
        format!(
            "failed setting 0700 permissions on `{}`: {e}",
            dir.display()
        )
    })?;
    Ok(())
}

pub(crate) fn write_file_0600_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("failed creating `{}`: {e}", path.display()))?;
    let write_res = file
        .write_all(bytes)
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed writing `{}`: {e}", path.display()));
    if let Err(err) = write_res {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

/// Atomically installs a new `0600` file via a sibling temp file and `hard_link`, refusing
/// to overwrite an existing file or follow symlinks.
pub(crate) fn write_file_0600_atomic_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid path `{}`", path.display()))?;
    let suffix = latch_crypto::random_bytes::<8>()
        .map(hex::encode)
        .map_err(|e| format!("failed generating temp suffix: {e}"))?;
    let tmp = path.with_file_name(format!(".{file_name}.latch-tmp-{suffix}"));
    write_file_0600_new(&tmp, bytes)?;
    let link_res = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match link_res {
        Ok(()) => {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
            "`{}` already exists; refusing to overwrite",
            path.display()
        )),
        Err(e) => Err(format!("failed installing `{}`: {e}", path.display())),
    }
}
