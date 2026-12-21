use crate::client::send_admin_request;
use crate::{
    EXIT_DENIED, EXIT_ERROR, EXIT_OK, EXIT_USAGE, MAX_WAIT_SECS, admin_decision_exit_code,
    fail_broker_down, load_profile_config, print_json, terminal_safe,
};
use clap::Subcommand;
use latch_crypto::fleet::MAX_FLEET_SLICE_BYTES;
use latch_daemon::{FleetTargetConfig, validate_profile_name, validate_ssh_destination};
use latch_protocol::{AdminRequest, AdminResponse, AdminResponsePayload, CapId, DecisionCode};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[derive(Subcommand, Debug)]
pub(crate) enum FleetCommands {
    #[command(
        name = "target-spec",
        about = "Inspect this daemon's fleet slice requirements (read-only, value-free JSON)"
    )]
    TargetSpec,
    #[command(
        name = "prepare-receive",
        about = "Generate a single-use ephemeral receive keypair in local latchd and print receive metadata JSON"
    )]
    PrepareReceive {
        #[arg(
            long,
            value_name = "SECS",
            help = "Receive session TTL in seconds (clamped to 30..=300, default 180)"
        )]
        ttl_secs: Option<u64>,
    },
    #[command(
        about = "Read a sealed `LATCHFS1` fleet slice from stdin and import it into local latchd"
    )]
    Receive {
        #[arg(
            long,
            value_name = "ID",
            help = "Receive session ID from `latch fleet prepare-receive`"
        )]
        receive_id: String,
        #[arg(
            long,
            conflicts_with = "no_prune",
            help = "Require the incoming slice to prune unrelated local vault items"
        )]
        prune: bool,
        #[arg(
            long,
            conflicts_with = "prune",
            help = "Require the incoming slice to keep existing local vault items not in the slice"
        )]
        no_prune: bool,
    },
    #[command(
        about = "Propagate a hardware-approved, recipient-bound credential slice to a remote latchd over SSH"
    )]
    Propagate {
        #[arg(
            value_name = "TARGET",
            help = "Configured `[[fleet_targets]]` name or SSH destination (`[user@]host`)"
        )]
        target: String,
        #[arg(
            long,
            value_name = "HOST",
            help = "Override the SSH destination (`[user@]host`)"
        )]
        ssh_host: Option<String>,
        #[arg(
            long = "cap",
            value_name = "CAP",
            help = "Capability ID to propagate (repeatable)"
        )]
        caps: Vec<String>,
        #[arg(
            long,
            help = "Use the remote daemon's reported fleet-eligible capabilities"
        )]
        from_remote: bool,
        #[arg(
            long,
            value_name = "PROFILE",
            help = "Remote Latch profile name (`--profile`)"
        )]
        remote_profile: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Remote `admin.sock` path (`--admin-socket`)"
        )]
        remote_admin_socket: Option<String>,
        #[arg(
            long,
            value_name = "BIN",
            help = "Remote `latch` executable name or path (default `latch`)"
        )]
        remote_latch_bin: Option<String>,
        #[arg(
            long,
            help = "Keep existing items on the target that are not in this slice"
        )]
        no_prune: bool,
        #[arg(
            long,
            help = "Authorize propagating items that are also bound to out-of-slice capabilities"
        )]
        allow_shared_items: bool,
        #[arg(
            long,
            help = "Inspect the propagation plan without requesting approval or transferring secrets"
        )]
        dry_run: bool,
        #[arg(
            long,
            value_name = "SECS",
            help = "Seconds to wait for hardware approval (default 300; pass 0 to return pending request immediately)"
        )]
        wait: Option<u64>,
        #[arg(
            long,
            value_name = "ID",
            help = "Wait for and finish a pending propagation approval request"
        )]
        request_id: Option<String>,
        #[arg(
            long,
            value_name = "TOKEN",
            allow_hyphen_values = true,
            help = "Pre-approved single-use admin approval token"
        )]
        approval_token: Option<String>,
    },
}

pub(crate) fn quote_posix_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn validate_remote_arg(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "{label} must be non-empty and free of control characters"
        ));
    }
    Ok(())
}

pub(crate) fn build_remote_fleet_command(
    remote_latch_bin: &str,
    remote_profile: Option<&str>,
    remote_admin_socket: Option<&str>,
    subcommand_args: &[&str],
) -> Result<String, String> {
    validate_remote_arg("remote_latch_bin", remote_latch_bin)?;
    let mut parts: Vec<String> = Vec::with_capacity(subcommand_args.len() + 6);
    parts.push(quote_posix_arg(remote_latch_bin));
    if let Some(profile) = remote_profile {
        validate_profile_name(profile).map_err(|e| e.to_string())?;
        parts.push(quote_posix_arg("--profile"));
        parts.push(quote_posix_arg(profile));
    }
    if let Some(sock) = remote_admin_socket {
        validate_remote_arg("remote_admin_socket", sock)?;
        parts.push(quote_posix_arg("--admin-socket"));
        parts.push(quote_posix_arg(sock));
    }
    parts.push(quote_posix_arg("fleet"));
    for arg in subcommand_args {
        validate_remote_arg("fleet argument", arg)?;
        parts.push(quote_posix_arg(arg));
    }
    Ok(parts.join(" "))
}

pub(crate) fn build_ssh_args(ssh_host: &str, remote_cmd: &str) -> Result<Vec<String>, String> {
    validate_ssh_destination(ssh_host).map_err(|e| e.to_string())?;
    if remote_cmd.is_empty() || remote_cmd.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("remote command must be non-empty and free of control characters".to_owned());
    }
    Ok(vec![
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "-o".to_owned(),
        "StrictHostKeyChecking=yes".to_owned(),
        "--".to_owned(),
        ssh_host.to_owned(),
        remote_cmd.to_owned(),
    ])
}

fn run_ssh_capture_stdout(ssh_host: &str, remote_cmd: &str) -> Result<String, String> {
    let args = build_ssh_args(ssh_host, remote_cmd)?;
    let output = Command::new("ssh")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning ssh: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "remote ssh command failed ({}): {}",
            output.status,
            terminal_safe(detail)
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "remote ssh output was not valid UTF-8".to_owned())
}

fn run_ssh_pipe_stdin(ssh_host: &str, remote_cmd: &str, payload: &[u8]) -> Result<String, String> {
    let args = build_ssh_args(ssh_host, remote_cmd)?;
    let mut child = Command::new("ssh")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning ssh: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(payload);
        drop(stdin);
        if let Err(e) = write_res {
            let _ = child.wait();
            return Err(format!("failed piping fleet slice over ssh: {e}"));
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for ssh: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "remote ssh receive failed ({}): {}",
            output.status,
            terminal_safe(detail)
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| "remote ssh receive output was not valid UTF-8".to_owned())
}

fn make_private_tempdir() -> Result<tempfile::TempDir, String> {
    let dir = tempfile::Builder::new()
        .prefix("latch-fleet-")
        .tempdir()
        .map_err(|e| format!("failed creating private temp dir: {e}"))?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed hardening private temp dir permissions: {e}"))?;
    Ok(dir)
}

pub(crate) fn dispatch_fleet(
    action: FleetCommands,
    admin_sock: &Path,
    profile_name: &str,
    json_mode: bool,
) -> u8 {
    match action {
        FleetCommands::TargetSpec => {
            let resp = match send_admin_request(admin_sock, AdminRequest::SliceRequirements) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            print_json(&resp);
            admin_decision_exit_code(resp.code, resp.message.as_deref())
        }
        FleetCommands::PrepareReceive { ttl_secs } => {
            let resp = match send_admin_request(
                admin_sock,
                AdminRequest::BeginSliceReceive { ttl_secs },
            ) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            print_json(&resp);
            admin_decision_exit_code(resp.code, resp.message.as_deref())
        }
        FleetCommands::Receive {
            receive_id,
            prune,
            no_prune,
        } => {
            let prune_opt = if prune {
                Some(true)
            } else if no_prune {
                Some(false)
            } else {
                None
            };
            handle_receive(admin_sock, receive_id, prune_opt)
        }
        FleetCommands::Propagate {
            target,
            ssh_host,
            caps,
            from_remote,
            remote_profile,
            remote_admin_socket,
            remote_latch_bin,
            no_prune,
            allow_shared_items,
            dry_run,
            wait,
            request_id,
            approval_token,
        } => handle_propagate(
            admin_sock,
            profile_name,
            json_mode,
            PropagateCliArgs {
                target,
                ssh_host,
                caps,
                from_remote,
                remote_profile,
                remote_admin_socket,
                remote_latch_bin,
                no_prune,
                allow_shared_items,
                dry_run,
                wait,
                request_id,
                approval_token: approval_token.map(Zeroizing::new),
            },
        ),
    }
}

fn handle_receive(admin_sock: &Path, receive_id: String, prune: Option<bool>) -> u8 {
    let mut bytes = Vec::new();
    if let Err(e) = std::io::stdin()
        .take((MAX_FLEET_SLICE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
    {
        eprintln!("latch: failed reading fleet slice from stdin: {e}");
        return EXIT_ERROR;
    }
    if bytes.is_empty() {
        eprintln!("latch: fleet slice stdin was empty");
        return EXIT_USAGE;
    }
    if bytes.len() > MAX_FLEET_SLICE_BYTES {
        eprintln!("latch: fleet slice exceeds 16 MiB maximum size");
        return EXIT_DENIED;
    }

    let tmp_dir = match make_private_tempdir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("latch: {e}");
            return EXIT_ERROR;
        }
    };
    let slice_path = tmp_dir.path().join("slice.latchfs1");
    let write_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&slice_path)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()));
    drop(bytes);
    if let Err(e) = write_res {
        eprintln!("latch: failed writing temporary fleet slice file: {e}");
        return EXIT_ERROR;
    }

    let resp = match send_admin_request(
        admin_sock,
        AdminRequest::ImportSlice {
            receive_id,
            input_path: slice_path.display().to_string(),
            prune,
            allow_ephemeral_unseal: true,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            drop(tmp_dir);
            return fail_broker_down(&e.to_string());
        }
    };
    drop(tmp_dir);
    print_json(&resp);
    admin_decision_exit_code(resp.code, resp.message.as_deref())
}

struct PropagateCliArgs {
    target: String,
    ssh_host: Option<String>,
    caps: Vec<String>,
    from_remote: bool,
    remote_profile: Option<String>,
    remote_admin_socket: Option<String>,
    remote_latch_bin: Option<String>,
    no_prune: bool,
    allow_shared_items: bool,
    dry_run: bool,
    wait: Option<u64>,
    request_id: Option<String>,
    approval_token: Option<Zeroizing<String>>,
}

fn resolve_configured_fleet_target<'a>(
    targets: &'a [FleetTargetConfig],
    target_arg: &str,
    ssh_host_override: Option<&str>,
) -> Result<Option<&'a FleetTargetConfig>, String> {
    if let Some(exact) = targets.iter().find(|t| t.name == target_arg) {
        return Ok(Some(exact));
    }
    let effective_ssh_host = ssh_host_override.unwrap_or(target_arg);
    let matches: Vec<&FleetTargetConfig> = targets
        .iter()
        .filter(|t| t.ssh_host == effective_ssh_host)
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only)),
        many => {
            let names: Vec<&str> = many.iter().map(|t| t.name.as_str()).collect();
            Err(format!(
                "SSH destination `{}` matches multiple configured `[[fleet_targets]]` entries ({}); specify the target name explicitly",
                terminal_safe(effective_ssh_host),
                names.join(", ")
            ))
        }
    }
}

fn handle_propagate(
    admin_sock: &Path,
    profile_name: &str,
    json_mode: bool,
    args: PropagateCliArgs,
) -> u8 {
    let local_cfg = load_profile_config(profile_name);
    let configured = match local_cfg.as_ref() {
        Some(cfg) => match resolve_configured_fleet_target(
            &cfg.fleet_targets,
            &args.target,
            args.ssh_host.as_deref(),
        ) {
            Ok(found) => found,
            Err(e) => {
                eprintln!("latch: {e}");
                return EXIT_USAGE;
            }
        },
        None => None,
    };

    let ssh_host = args
        .ssh_host
        .or_else(|| configured.map(|t| t.ssh_host.clone()))
        .unwrap_or_else(|| args.target.clone());
    if let Err(e) = validate_ssh_destination(&ssh_host) {
        eprintln!("latch: {e}");
        return EXIT_USAGE;
    }

    let is_resume = args.request_id.is_some() || args.approval_token.is_some();
    let remote_profile = if is_resume {
        args.remote_profile
    } else {
        args.remote_profile
            .or_else(|| configured.and_then(|t| t.remote_profile.clone()))
    };
    let remote_admin_socket = args
        .remote_admin_socket
        .or_else(|| configured.and_then(|t| t.remote_admin_socket.clone()));
    let remote_latch_bin = args
        .remote_latch_bin
        .or_else(|| configured.and_then(|t| t.remote_latch_bin.clone()))
        .unwrap_or_else(|| "latch".to_owned());
    if args.request_id.is_some() && args.approval_token.is_some() {
        eprintln!("latch: cannot specify both `--request-id` and `--approval-token`");
        return EXIT_USAGE;
    }
    if is_resume && args.dry_run {
        eprintln!("latch: cannot combine `--dry-run` with `--request-id` or `--approval-token`");
        return EXIT_USAGE;
    }

    let target_name = configured.map(|t| t.name.clone());
    let (
        req_target_host,
        req_receive_id,
        req_pubkey_b64,
        recipient_fingerprint,
        cap_ids,
        req_prune,
        req_allow_shared_items,
    ) = if is_resume {
        let mut parsed_caps = Vec::with_capacity(args.caps.len());
        for raw in &args.caps {
            match CapId::new(raw.clone()) {
                Ok(id) => parsed_caps.push(id),
                Err(e) => {
                    eprintln!("latch: invalid capability `{}`: {e}", terminal_safe(raw));
                    return EXIT_USAGE;
                }
            }
        }
        (
            None,
            None,
            None,
            String::new(),
            parsed_caps,
            args.no_prune.then_some(false),
            args.allow_shared_items.then_some(true),
        )
    } else {
        let prune = if args.no_prune {
            false
        } else {
            configured.is_none_or(|t| t.prune)
        };
        let allow_shared_items =
            args.allow_shared_items || configured.is_some_and(|t| t.allow_shared_items);

        let prepare_cmd = match build_remote_fleet_command(
            &remote_latch_bin,
            remote_profile.as_deref(),
            remote_admin_socket.as_deref(),
            &["prepare-receive"],
        ) {
            Ok(cmd) => cmd,
            Err(e) => {
                eprintln!("latch: {e}");
                return EXIT_USAGE;
            }
        };
        let prepare_stdout = match run_ssh_capture_stdout(&ssh_host, &prepare_cmd) {
            Ok(out) => out,
            Err(e) => {
                eprintln!("latch: {e}");
                return EXIT_ERROR;
            }
        };
        let prepare_resp: AdminResponse = match serde_json::from_str(prepare_stdout.trim()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("latch: invalid JSON from remote `latch fleet prepare-receive`: {e}");
                return EXIT_ERROR;
            }
        };
        if !prepare_resp.ok || prepare_resp.code != DecisionCode::Ok {
            return admin_decision_exit_code(
                prepare_resp.code,
                prepare_resp
                    .message
                    .as_deref()
                    .map(terminal_safe)
                    .as_deref(),
            );
        }
        let Some(AdminResponsePayload::SliceReceivePrepared {
            host: remote_host,
            receive_id,
            recipient_pubkey_b64,
            recipient_fingerprint,
            capabilities: remote_caps,
            ..
        }) = prepare_resp.payload
        else {
            eprintln!("latch: unexpected reply from remote `latch fleet prepare-receive`");
            return EXIT_ERROR;
        };

        let cap_ids: Vec<CapId> = if !args.caps.is_empty() {
            let mut parsed = Vec::with_capacity(args.caps.len());
            for raw in &args.caps {
                match CapId::new(raw.clone()) {
                    Ok(id) => parsed.push(id),
                    Err(e) => {
                        eprintln!("latch: invalid capability `{}`: {e}", terminal_safe(raw));
                        return EXIT_USAGE;
                    }
                }
            }
            parsed
        } else if args.from_remote {
            remote_caps
        } else if let Some(target_cfg) = configured {
            target_cfg.capabilities.clone()
        } else {
            eprintln!(
                "latch: no capabilities specified; pass `--cap <CAP>`, `--from-remote`, or configure `[[fleet_targets]]`"
            );
            return EXIT_USAGE;
        };
        if cap_ids.is_empty() {
            eprintln!("latch: target capability set is empty");
            return EXIT_USAGE;
        }
        (
            Some(remote_host),
            Some(receive_id),
            Some(recipient_pubkey_b64),
            recipient_fingerprint,
            cap_ids,
            Some(prune),
            Some(allow_shared_items),
        )
    };

    let tmp_dir = match make_private_tempdir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("latch: {e}");
            return EXIT_ERROR;
        }
    };
    let out_path = tmp_dir.path().join("slice.latchfs1");

    let wait_secs = match args.wait {
        Some(0) => None,
        Some(s) => Some(s.clamp(1, MAX_WAIT_SECS)),
        None => {
            if args.dry_run || args.approval_token.is_some() {
                None
            } else {
                Some(MAX_WAIT_SECS)
            }
        }
    };

    let req = AdminRequest::PropagateSlice {
        target_host: req_target_host,
        target_name,
        remote_profile: remote_profile.clone(),
        receive_id: req_receive_id,
        recipient_pubkey_b64: req_pubkey_b64,
        cap_ids,
        prune: req_prune,
        allow_shared_items: req_allow_shared_items,
        output_path: (!args.dry_run).then(|| out_path.display().to_string()),
        dry_run: args.dry_run,
        wait_secs,
        request_id: args.request_id,
        approval_token: args.approval_token.map(|t| t.as_str().to_owned()),
    };

    let prop_resp = match send_admin_request(admin_sock, req) {
        Ok(r) => r,
        Err(e) => {
            drop(tmp_dir);
            return fail_broker_down(&e.to_string());
        }
    };

    match (prop_resp.code, &prop_resp.payload) {
        (
            DecisionCode::Ok,
            Some(AdminResponsePayload::PropagateSliceDryRun {
                target_host,
                capabilities,
                items,
                shared_warnings,
                plan_digest,
                approval_target,
            }),
        ) => {
            drop(tmp_dir);
            if json_mode {
                print_json(&prop_resp);
            } else {
                let fp8 = recipient_fingerprint
                    .get(..8)
                    .unwrap_or(&recipient_fingerprint);
                println!(
                    "dry-run fleet propagation to {} (recipient={fp8}, capabilities={}, items={})",
                    terminal_safe(target_host),
                    capabilities.len(),
                    items.len()
                );
                println!("plan_digest: {}", terminal_safe(plan_digest));
                println!("approval_target: {}", terminal_safe(approval_target));
                for item in items {
                    let caps_joined: Vec<&str> =
                        item.capabilities.iter().map(CapId::as_str).collect();
                    println!(
                        "  item={} name={} caps=[{}] fields=[{}]",
                        terminal_safe(&item.item_id),
                        terminal_safe(&item.name),
                        caps_joined.join(", "),
                        item.projected_fields.join(", ")
                    );
                }
                for warn in shared_warnings {
                    println!("  warning: {}", terminal_safe(warn));
                }
            }
            EXIT_OK
        }
        (
            DecisionCode::NeedsApproval,
            Some(AdminResponsePayload::PropagateSliceApprovalPending {
                request_id,
                receive_id,
                target,
                plan_digest,
                expires_at,
            }),
        ) => {
            drop(tmp_dir);
            if json_mode {
                print_json(&prop_resp);
            } else {
                println!(
                    "needs_approval request_id={} receive_id={} expires_at={} plan_digest={} target={}",
                    terminal_safe(request_id),
                    terminal_safe(receive_id),
                    expires_at,
                    terminal_safe(plan_digest),
                    terminal_safe(target)
                );
            }
            EXIT_DENIED
        }
        (
            DecisionCode::Ok,
            Some(AdminResponsePayload::PropagateSliceComplete {
                target_host,
                remote_profile: resolved_remote_profile,
                receive_id,
                prune,
                capabilities,
                item_count,
                output_path,
                plan_digest,
            }),
        ) => {
            let envelope = match std::fs::read(output_path) {
                Ok(b) => b,
                Err(e) => {
                    drop(tmp_dir);
                    eprintln!("latch: failed reading sealed fleet slice: {e}");
                    return EXIT_ERROR;
                }
            };
            drop(tmp_dir);

            let prune_flag = if *prune { "--prune" } else { "--no-prune" };
            let receive_args = ["receive", "--receive-id", receive_id.as_str(), prune_flag];
            let receive_cmd = match build_remote_fleet_command(
                &remote_latch_bin,
                resolved_remote_profile
                    .as_deref()
                    .or(remote_profile.as_deref()),
                remote_admin_socket.as_deref(),
                &receive_args,
            ) {
                Ok(cmd) => cmd,
                Err(e) => {
                    eprintln!("latch: {e}");
                    return EXIT_USAGE;
                }
            };
            let receive_stdout = match run_ssh_pipe_stdin(&ssh_host, &receive_cmd, &envelope) {
                Ok(out) => out,
                Err(e) => {
                    eprintln!("latch: {e}");
                    return EXIT_ERROR;
                }
            };
            let receive_resp: AdminResponse = match serde_json::from_str(receive_stdout.trim()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("latch: invalid JSON from remote `latch fleet receive`: {e}");
                    return EXIT_ERROR;
                }
            };
            if !receive_resp.ok || receive_resp.code != DecisionCode::Ok {
                if json_mode {
                    print_json(&receive_resp);
                }
                return admin_decision_exit_code(
                    receive_resp.code,
                    receive_resp
                        .message
                        .as_deref()
                        .map(terminal_safe)
                        .as_deref(),
                );
            }
            let Some(AdminResponsePayload::SliceImported {
                imported,
                pruned,
                unsealed,
                active_capabilities,
            }) = receive_resp.payload
            else {
                eprintln!("latch: unexpected reply from remote `latch fleet receive`");
                return EXIT_ERROR;
            };
            if json_mode {
                print_json(&serde_json::json!({
                    "target_host": target_host,
                    "ssh_host": ssh_host,
                    "plan_digest": plan_digest,
                    "capabilities": capabilities,
                    "item_count": item_count,
                    "imported": imported,
                    "pruned": pruned,
                    "unsealed": unsealed,
                    "active_capabilities": active_capabilities,
                }));
            } else {
                println!(
                    "propagated {} capabilities ({} items, imported={}, pruned={}, unsealed={}) to {}",
                    capabilities.len(),
                    item_count,
                    imported,
                    pruned,
                    unsealed,
                    terminal_safe(target_host)
                );
            }
            EXIT_OK
        }
        (code, _) => {
            drop(tmp_dir);
            if json_mode {
                print_json(&prop_resp);
            }
            admin_decision_exit_code(
                code,
                prop_resp.message.as_deref().map(terminal_safe).as_deref(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn posix_quoting_handles_metacharacters_and_single_quotes() {
        assert_eq!(quote_posix_arg(""), "''");
        assert_eq!(quote_posix_arg("simple"), "'simple'");
        assert_eq!(quote_posix_arg("a b"), "'a b'");
        assert_eq!(quote_posix_arg("it's"), "'it'\\''s'");
        assert_eq!(
            quote_posix_arg("$(rm -rf /); `id` $HOME"),
            "'$(rm -rf /); `id` $HOME'"
        );
    }

    #[test]
    fn build_remote_fleet_command_quotes_all_arguments_and_rejects_control_chars() -> TestResult {
        let cmd = build_remote_fleet_command(
            "/usr/local/bin/latch",
            Some("worker-prod"),
            Some("/run/latch/admin.sock"),
            &["receive", "--receive-id", "rcv_123", "--no-prune"],
        )?;
        assert_eq!(
            cmd,
            "'/usr/local/bin/latch' '--profile' 'worker-prod' '--admin-socket' '/run/latch/admin.sock' 'fleet' 'receive' '--receive-id' 'rcv_123' '--no-prune'"
        );

        assert!(build_remote_fleet_command("", None, None, &["prepare-receive"]).is_err());
        assert!(
            build_remote_fleet_command("latch", Some("bad/profile"), None, &["prepare-receive"])
                .is_err()
        );
        assert!(
            build_remote_fleet_command("latch", None, Some("/tmp/bad\nsock"), &["prepare-receive"])
                .is_err()
        );
        assert!(
            build_remote_fleet_command("latch", None, None, &["receive", "--receive-id", "a\0b"])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn build_ssh_args_enforces_hardened_flags_and_destination_validation() -> TestResult {
        let args = build_ssh_args("ops@worker-01.lan", "'latch' 'fleet' 'prepare-receive'")?;
        assert_eq!(
            args,
            vec![
                "-o",
                "BatchMode=yes",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "--",
                "ops@worker-01.lan",
                "'latch' 'fleet' 'prepare-receive'",
            ]
        );

        for bad_host in [
            "",
            "-oProxyCommand=id",
            "--evil",
            "host with spaces",
            "host\nnewline",
            "host\tTab",
            "host\0nul",
        ] {
            assert!(
                build_ssh_args(bad_host, "'latch' 'fleet' 'prepare-receive'").is_err(),
                "bad ssh host must be rejected: {bad_host:?}"
            );
        }
        assert!(build_ssh_args("worker.lan", "").is_err());
        assert!(build_ssh_args("worker.lan", "cmd\nwith\nnewline").is_err());
        Ok(())
    }

    #[test]
    fn resolve_configured_fleet_target_matches_name_unique_ssh_host_and_rejects_ambiguous()
    -> TestResult {
        let make_target = |name: &str, ssh_host: &str| FleetTargetConfig {
            name: name.to_owned(),
            ssh_host: ssh_host.to_owned(),
            capabilities: Vec::new(),
            remote_profile: None,
            remote_admin_socket: None,
            remote_latch_bin: None,
            prune: true,
            allow_shared_items: false,
        };
        let unique_targets = vec![make_target("lathe", "lathe-alias")];

        let by_name = resolve_configured_fleet_target(&unique_targets, "lathe", None)?;
        assert_eq!(by_name.map(|t| t.name.as_str()), Some("lathe"));

        let by_ssh_host = resolve_configured_fleet_target(&unique_targets, "lathe-alias", None)?;
        assert_eq!(by_ssh_host.map(|t| t.name.as_str()), Some("lathe"));

        let by_override =
            resolve_configured_fleet_target(&unique_targets, "other", Some("lathe-alias"))?;
        assert_eq!(by_override.map(|t| t.name.as_str()), Some("lathe"));

        let unmatched = resolve_configured_fleet_target(&unique_targets, "unknown-host", None)?;
        assert!(unmatched.is_none());

        let duplicate_targets = vec![
            make_target("lathe-prod", "lathe-alias"),
            make_target("lathe-staging", "lathe-alias"),
        ];
        let exact_disambiguated =
            resolve_configured_fleet_target(&duplicate_targets, "lathe-prod", None)?;
        assert_eq!(
            exact_disambiguated.map(|t| t.name.as_str()),
            Some("lathe-prod")
        );

        let ambiguous = resolve_configured_fleet_target(&duplicate_targets, "lathe-alias", None);
        assert!(ambiguous.is_err());
        let err_msg = ambiguous.err().unwrap_or_default();
        assert!(err_msg.contains("lathe-prod"));
        assert!(err_msg.contains("lathe-staging"));
        Ok(())
    }
}
