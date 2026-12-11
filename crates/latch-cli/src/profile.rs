//! First-class profile directory resolution and lifecycle operations
//! (`latch profile create|list|handover|destroy`) with hardware-signed T3 approvals.

use crate::backup::{list_profile_backups_on_targets, purge_profile_backups_on_targets};
use crate::client::{default_runtime_dir, send_admin_request, send_agent_request};
use latch_daemon::{
    BackupConfig, BackupKeyMode, BackupTargetConfig, DaemonConfig, DaemonSection, VaultBackend,
    VaultConfig, canonicalize_handover_output_path, format_handover_export_target,
    validate_age_recipient, validate_pq_age_recipient, validate_profile_name,
};
use latch_protocol::{
    AdminRequest, AdminResponsePayload, AgentRequest, AgentResponsePayload, DestructiveAction, b64,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use zeroize::Zeroize as _;

pub const DEFAULT_PROFILE: &str = "personal";

#[derive(Clone, Debug)]
pub struct ProfilePaths {
    pub config_dir: PathBuf,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub agent_socket: PathBuf,
    pub betake_socket: PathBuf,
    pub admin_socket: PathBuf,
    pub ssh_agent_socket: PathBuf,
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(format!("/tmp/latch-home-{}", latch_platform::current_uid()))
        })
}

fn config_root() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("latch");
    }
    home_dir().join(".config/latch")
}

fn data_root() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("latch");
    }
    home_dir().join(".local/share/latch")
}

pub fn resolve_profile_paths(profile: &str) -> Result<ProfilePaths, String> {
    validate_profile_name(profile).map_err(|e| e.to_string())?;
    let (config_dir, data_dir, runtime_dir) = if profile == DEFAULT_PROFILE {
        (config_root(), data_root(), default_runtime_dir())
    } else {
        (
            config_root().join("profiles").join(profile),
            data_root().join("profiles").join(profile),
            default_runtime_dir().join("profiles").join(profile),
        )
    };
    let config_path = config_dir.join("latch.toml");
    let agent_socket = runtime_dir.join("agent.sock");
    let betake_socket = runtime_dir.join("betake.sock");
    let admin_socket = runtime_dir.join("admin.sock");
    let ssh_agent_socket = runtime_dir.join("ssh-agent.sock");
    Ok(ProfilePaths {
        config_dir,
        config_path,
        data_dir,
        runtime_dir,
        agent_socket,
        betake_socket,
        admin_socket,
        ssh_agent_socket,
    })
}

/// Resolves the active `latch.toml` config path for `profile`, falling back on macOS
/// to the deployed launchd plist when `--config` is omitted on `"personal"`.
pub fn resolve_config_path(explicit: Option<&Path>, profile: &str) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let paths = resolve_profile_paths(profile)?;
    if profile == DEFAULT_PROFILE {
        if let Ok(env_cfg) = std::env::var("LATCH_CONFIG")
            && !env_cfg.is_empty()
        {
            let p = PathBuf::from(env_cfg);
            if p.exists() {
                return Ok(p);
            }
        }
        if paths.config_path.exists() {
            return Ok(paths.config_path);
        }
        if let Some(plist_cfg) = find_macos_launchd_config_path() {
            return Ok(plist_cfg);
        }
        return Err(format!(
            "no config found for profile `{profile}` (checked `{}` and launchd plist); pass `--config <path>`",
            paths.config_path.display()
        ));
    }

    if paths.config_path.exists() {
        return Ok(paths.config_path);
    }
    Err(format!(
        "profile `{profile}` config not found at `{}`",
        paths.config_path.display()
    ))
}

fn find_macos_launchd_config_path() -> Option<PathBuf> {
    let agents_dir = home_dir().join("Library/LaunchAgents");
    let entries = std::fs::read_dir(&agents_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.contains("latchd") && name_str.ends_with(".plist")) {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(entry.path())
            && let Some(cfg_path) = extract_config_from_plist(&raw)
            && cfg_path.exists()
        {
            return Some(cfg_path);
        }
    }
    None
}

fn extract_config_from_plist(xml: &str) -> Option<PathBuf> {
    let mut lines = xml.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if (trimmed == "<string>--config</string>"
            || trimmed == "<string>-c</string>"
            || trimmed == "<key>LATCH_CONFIG</key>")
            && let Some(next_line) = lines.peek()
        {
            let next_trimmed = next_line.trim();
            if let Some(inner) = next_trimmed
                .strip_prefix("<string>")
                .and_then(|s| s.strip_suffix("</string>"))
                && !inner.is_empty()
            {
                return Some(PathBuf::from(inner));
            }
        }
        if let Some(rest) = trimmed.strip_prefix("<string>--config=")
            && let Some(val) = rest.strip_suffix("</string>")
            && !val.is_empty()
        {
            return Some(PathBuf::from(val));
        }
    }
    None
}

pub fn discover_profile_names() -> Vec<String> {
    let mut names = vec![DEFAULT_PROFILE.to_owned()];
    let profiles_dir = config_root().join("profiles");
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
    pub backup_mode: Option<BackupKeyMode>,
    pub backup_recipient: Option<String>,
    pub ssh_targets: Vec<String>,
    pub rclone_targets: Vec<String>,
    pub local_targets: Vec<String>,
    pub betake_profile: Option<PathBuf>,
    pub t3_elevation_socket: Option<PathBuf>,
    pub keys_dir: Option<PathBuf>,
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
}

pub fn profile_create(args: ProfileCreateArgs, json_mode: bool) -> Result<(), String> {
    validate_profile_name(&args.name).map_err(|e| e.to_string())?;
    if args.name == DEFAULT_PROFILE {
        return Err("cannot create reserved `personal` profile with `profile create`".to_owned());
    }
    let paths = resolve_profile_paths(&args.name)?;
    if paths.config_path.exists() {
        return Err(format!(
            "profile `{}` already exists at `{}`",
            args.name,
            paths.config_path.display()
        ));
    }

    let (rev_port, fwd_port) = allocate_profile_ports(&args.name);
    let hostname = current_hostname();
    let user = resolve_current_username()?;
    let machine_id_bytes: [u8; 32] =
        Sha256::digest(format!("{hostname}:{}", args.name).as_bytes()).into();
    let machine_id = b64::encode(&machine_id_bytes);

    // Inherit keys_dir / t3_elevation_socket from personal config when not explicitly supplied.
    let personal_cfg = resolve_config_path(None, DEFAULT_PROFILE)
        .ok()
        .and_then(|p| DaemonConfig::load_from_path(&p).ok());

    let keys_dir = args
        .keys_dir
        .or_else(|| personal_cfg.as_ref().map(|c| c.daemon.keys_dir.clone()))
        .unwrap_or_else(|| PathBuf::from(format!("/etc/t3-elevation/keys/{user}")));
    let t3_elevation_socket = args.t3_elevation_socket.or_else(|| {
        personal_cfg
            .as_ref()
            .and_then(|c| c.daemon.t3_elevation_socket.clone())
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

    // Create 0700 directories before potentially writing K_profile
    create_dir_0700(&paths.config_dir)?;
    create_dir_0700(&paths.data_dir)?;
    create_dir_0700(&paths.runtime_dir)?;

    let mut generated_crypto_shred_key_path: Option<PathBuf> = None;
    let backup_cfg = match args.backup_mode {
        Some(BackupKeyMode::CryptoShred) => {
            let (pubkey, mut secret_key_text) = generate_pq_age_keypair()?;
            validate_pq_age_recipient(&pubkey).map_err(|e| e.to_string())?;
            let key_path = paths.data_dir.join("profile.age.key");
            write_file_0600_new(&key_path, secret_key_text.as_bytes())?;
            secret_key_text.zeroize();
            generated_crypto_shred_key_path = Some(key_path.clone());
            Some(BackupConfig {
                recipient: pubkey,
                min_items: None,
                key_mode: BackupKeyMode::CryptoShred,
                local_key_path: Some(key_path),
                betake_profile_dir: args.betake_profile.clone(),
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
                betake_profile_dir: args.betake_profile.clone(),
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
                    betake_profile_dir: args.betake_profile.clone(),
                    targets,
                })
            } else if !targets.is_empty() || args.betake_profile.is_some() {
                return Err(
                    "backup targets or `--betake-profile` require `--backup-mode crypto-shred` or `--backup-recipient <pq-key>`"
                        .to_owned(),
                );
            } else {
                None
            }
        }
    };

    let reverse_proxy_addr: SocketAddr = format!("127.0.0.1:{rev_port}")
        .parse()
        .map_err(|e| format!("invalid reverse proxy addr: {e}"))?;
    let forward_proxy_addr: SocketAddr = format!("127.0.0.1:{fwd_port}")
        .parse()
        .map_err(|e| format!("invalid forward proxy addr: {e}"))?;

    let cfg = DaemonConfig {
        daemon: DaemonSection {
            agent_socket: paths.agent_socket.clone(),
            betake_socket: paths.betake_socket.clone(),
            admin_socket: paths.admin_socket.clone(),
            ssh_agent_socket: paths.ssh_agent_socket.clone(),
            reverse_proxy_addr,
            forward_proxy_addr,
            vault_db_path: paths.data_dir.join("vault.sqlite"),
            audit_log_path: paths.data_dir.join("audit.jsonl"),
            audit_head_path: paths.data_dir.join("audit.head"),
            keys_dir,
            backup_dir: None,
            user,
            hostname,
            machine_id: machine_id.clone(),
            t3_elevation_socket,
            betake_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            allow_non_root_keys_dir: false,
            allow_debugger_attach: false,
            allow_loopback_proxy_targets: false,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            betake_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: None,
            profile: Some(args.name.clone()),
            allow_vault_browser_fill: true,
            auto_sync_interval_secs: None,
        },
        vault: Some(VaultConfig {
            backend: args.backend,
        }),
        bitwarden: None,
        backup: backup_cfg.clone(),
        capabilities: Vec::new(),
    };
    cfg.validate().map_err(|e| e.to_string())?;

    let toml_text =
        toml::to_string_pretty(&cfg).map_err(|e| format!("failed serializing latch.toml: {e}"))?;
    write_file_0600_new(&paths.config_path, toml_text.as_bytes())?;

    let summary = ProfileCreateSummary {
        profile: args.name.clone(),
        backend: args.backend.as_str().to_owned(),
        config_path: paths.config_path.display().to_string(),
        data_dir: paths.data_dir.display().to_string(),
        runtime_dir: paths.runtime_dir.display().to_string(),
        reverse_proxy_addr: reverse_proxy_addr.to_string(),
        forward_proxy_addr: forward_proxy_addr.to_string(),
        machine_id,
        backup_recipient: backup_cfg.as_ref().map(|b| b.recipient.clone()),
        local_key_path: generated_crypto_shred_key_path
            .as_ref()
            .map(|p| p.display().to_string()),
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
            .or_else(|| resolve_profile_paths(&name).ok().map(|p| p.agent_socket));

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
    explicit_admin_sock: Option<&Path>,
    explicit_config: Option<&Path>,
    export_to: Option<(&str, &Path)>,
    allow_classical_recipient: bool,
    json_mode: bool,
) -> Result<(), String> {
    validate_profile_name(name).map_err(|e| e.to_string())?;
    let cfg_path = resolve_config_path(explicit_config, name).ok();
    let cfg_opt = cfg_path
        .as_deref()
        .and_then(|p| DaemonConfig::load_from_path(p).ok());
    let admin_sock = match explicit_admin_sock {
        Some(p) => p.to_path_buf(),
        None => cfg_opt
            .as_ref()
            .map(|c| c.daemon.admin_socket.clone())
            .unwrap_or_else(|| {
                resolve_profile_paths(name)
                    .map(|p| p.admin_socket)
                    .unwrap_or_else(|_| default_runtime_dir().join("admin.sock"))
            }),
    };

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

    let backup_inventory = match cfg_opt.as_ref().and_then(|c| c.backup.as_ref()) {
        Some(b) if !b.targets.is_empty() => {
            list_profile_backups_on_targets(name, &b.targets).unwrap_or_default()
        }
        _ => Vec::new(),
    };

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
            "backup_inventory": backup_inventory,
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
        for inv in &backup_inventory {
            println!(
                "  backup target `{}` ({}): {} stamps",
                inv.target_name,
                inv.target_type,
                inv.stamps.len()
            );
        }
        if let Some(exp) = &export_result {
            println!("Handover bundle exported: {exp}");
        }
    }
    Ok(())
}

pub fn profile_destroy(
    name: &str,
    explicit_admin_sock: Option<&Path>,
    explicit_config: Option<&Path>,
    dry_run: bool,
    json_mode: bool,
) -> Result<(), String> {
    validate_profile_name(name).map_err(|e| e.to_string())?;
    if name == DEFAULT_PROFILE {
        return Err("refusing to destroy reserved `personal` profile".to_owned());
    }

    let paths = resolve_profile_paths(name)?;
    let cfg_path = explicit_config
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.config_path.clone());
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
        && !paths.config_dir.exists()
        && !paths.data_dir.exists()
        && !paths.runtime_dir.exists()
    {
        return Err(format!("profile `{name}` does not exist"));
    }

    let backup_cfg = cfg_opt.as_ref().and_then(|c| c.backup.as_ref());
    let local_key_path = backup_cfg.and_then(|b| b.local_key_path.clone());
    let betake_profile_dir = backup_cfg.and_then(|b| b.betake_profile_dir.clone());
    let remote_targets: Vec<BackupTargetConfig> =
        backup_cfg.map(|b| b.targets.clone()).unwrap_or_default();
    let is_crypto_shred = backup_cfg.is_some_and(|b| b.key_mode == BackupKeyMode::CryptoShred);

    let plan = serde_json::json!({
        "profile": name,
        "dry_run": dry_run,
        "config_dir": paths.config_dir.display().to_string(),
        "data_dir": paths.data_dir.display().to_string(),
        "runtime_dir": paths.runtime_dir.display().to_string(),
        "local_key_path": local_key_path.as_ref().map(|p| p.display().to_string()),
        "betake_profile_dir": betake_profile_dir.as_ref().map(|p| p.display().to_string()),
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
            println!("  config_dir: {}", paths.config_dir.display());
            println!("  data_dir: {}", paths.data_dir.display());
            println!("  runtime_dir: {}", paths.runtime_dir.display());
            if let Some(p) = &local_key_path {
                println!("  local_key_path (overwrite + unlink): {}", p.display());
            }
            if let Some(p) = &betake_profile_dir {
                println!("  betake_profile_dir: {}", p.display());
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
    // 1. Explicit `--admin-socket` if provided
    // 2. The profile's own `admin.sock`
    // 3. Fallback to the `personal` daemon's `admin.sock` if the profile daemon is stopped.
    // NEVER bypasses hardware approval!
    let mut candidate_socks = Vec::new();
    if let Some(s) = explicit_admin_sock {
        candidate_socks.push(s.to_path_buf());
    }
    let profile_admin_sock = cfg_opt
        .as_ref()
        .map(|c| c.daemon.admin_socket.clone())
        .unwrap_or_else(|| paths.admin_socket.clone());
    if !candidate_socks.contains(&profile_admin_sock) {
        candidate_socks.push(profile_admin_sock.clone());
    }
    if let Ok(personal_paths) = resolve_profile_paths(DEFAULT_PROFILE) {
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
        format!("config={}", paths.config_dir.display()),
        format!("data={}", paths.data_dir.display()),
        format!("runtime={}", paths.runtime_dir.display()),
    ];
    if let Some(p) = &local_key_path {
        target_parts.push(format!("key={}", p.display()));
    }
    if let Some(p) = &betake_profile_dir {
        target_parts.push(format!("betake={}", p.display()));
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

    // 1. Stop profile daemon gracefully if running (and unload macOS launchd plist if present)
    if profile_admin_sock.exists() {
        let _ = send_admin_request(&profile_admin_sock, AdminRequest::Shutdown);
        std::thread::sleep(Duration::from_millis(150));
    }
    unload_profile_launchd_plist(name);

    // 2. Purge every configured remote backup target for this profile
    let purged_remote_files = if !remote_targets.is_empty() {
        purge_profile_backups_on_targets(name, &remote_targets)?
    } else {
        Vec::new()
    };

    // 3. Overwrite and unlink local K_profile if present
    let mut key_shredded = false;
    if let Some(key_path) = &local_key_path
        && key_path.exists()
    {
        overwrite_and_unlink(key_path)?;
        key_shredded = true;
    }

    // 4. Remove local data/runtime/config/paired betake directories
    let mut removed_paths = Vec::new();
    for dir in [
        Some(paths.data_dir.clone()),
        Some(paths.runtime_dir.clone()),
        Some(paths.config_dir.clone()),
        betake_profile_dir.clone(),
    ]
    .into_iter()
    .flatten()
    {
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

fn unload_profile_launchd_plist(name: &str) {
    #[cfg(target_os = "macos")]
    {
        let plist = home_dir().join(format!(
            "Library/LaunchAgents/io.griset.latchd.{name}.plist"
        ));
        if plist.exists() {
            let uid = latch_platform::current_uid();
            let _ = Command::new("launchctl")
                .args([
                    "bootout",
                    &format!("gui/{uid}"),
                    &plist.display().to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = std::fs::remove_file(&plist);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = name;
    }
}

fn allocate_profile_ports(name: &str) -> (u16, u16) {
    let mut used_ports: HashSet<u16> = HashSet::new();
    for existing in discover_profile_names() {
        if let Ok(cfg_path) = resolve_config_path(None, &existing)
            && let Ok(cfg) = DaemonConfig::load_from_path(&cfg_path)
        {
            used_ports.insert(cfg.daemon.reverse_proxy_addr.port());
            used_ports.insert(cfg.daemon.forward_proxy_addr.port());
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

fn resolve_current_username() -> Result<String, String> {
    for key in ["USER", "LOGNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_owned());
            }
        }
    }
    if let Ok(out) = Command::new("id")
        .arg("-un")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
        && let Ok(text) = String::from_utf8(out.stdout)
    {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    Err("unable to determine current username from USER, LOGNAME, or `id -un`".to_owned())
}

fn current_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME")
        && !h.trim().is_empty()
    {
        return h.trim().to_owned();
    }
    Command::new("hostname")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

fn generate_pq_age_keypair() -> Result<(String, String), String> {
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
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "`age-keygen -pq` output was not valid UTF-8".to_owned())?;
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

fn create_dir_0700(dir: &Path) -> Result<(), String> {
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

fn write_file_0600_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed creating `{}`: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("failed writing `{}`: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed syncing `{}`: {e}", path.display()))?;
    Ok(())
}
