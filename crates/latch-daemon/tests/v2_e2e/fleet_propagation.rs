use super::*;
use latch_daemon::{FleetTargetConfig, UnsealMode};
use latch_vault::decode_row;

fn make_http_cap(id: &str, item_id: &str, upstream_port: u16, prefix: &str) -> CapabilityConfig {
    CapabilityConfig {
        id: id.to_owned(),
        verb: CapVerb::Http,
        description: format!("HTTP capability {id}"),
        target: None,
        methods: vec!["GET".to_owned()],
        approval_tier: ApprovalTier::Auto,
        state: PendingState::Active,
        default_ttl_secs: 300,
        default_max_uses: None,
        vault_item_id: Some(item_id.to_owned()),
        vault_id: None,
        vault_field: None,
        service_prefix: Some(prefix.to_owned()),
        forward_mitm: false,
        scheme: "http".to_owned(),
        host: Some("127.0.0.1".to_owned()),
        port: Some(upstream_port),
        path_glob: "/**".to_owned(),
        slot_header: "Authorization".to_owned(),
        slot_body_field: None,
        allow_credential_minting: false,
        oauth_capture: false,
        oauth_token_url: None,
        oauth_scope: None,
        oauth_audience: None,
        oauth_client_id: None,
        block_redirects: false,
        allow_private_ip: true,
        max_request_body_bytes: None,
        auth_scheme: AuthScheme::Bearer,
        base_url_env: Some("UPSTREAM_BASE_URL".to_owned()),
        placeholder_prefix: None,
        placeholder: None,
        header_prefix: None,
        oci_key_id: None,
        aws_region: None,
        aws_service: None,
        aws_allowed_regions: Vec::new(),
        aws_endpoint_override: None,
        github_app_id: None,
        github_installation_id: None,
        github_api_base: None,
        tailscale_api_base: None,
        env_var: None,
        ssh_allow_sshsig: false,
        ssh_allow_login: true,
        ssh_require_session_bind: true,
        ssh_allowed_host_keys_b64: Vec::new(),
        ssh_allow_forwarding: false,
        browser_fillable: false,
        cookie_domain: None,
        allowed_cookie_names: Vec::new(),
        upstream_base_path: String::new(),
    }
}

fn make_exec_cap(id: &str, item_id: &str, field: Option<&str>, env_var: &str) -> CapabilityConfig {
    let mut cap = make_http_cap(id, item_id, 0, id);
    cap.verb = CapVerb::Exec;
    cap.auth_scheme = AuthScheme::None;
    cap.service_prefix = None;
    cap.host = None;
    cap.port = None;
    cap.base_url_env = None;
    cap.vault_field = field.map(str::to_owned);
    cap.env_var = Some(env_var.to_owned());
    cap
}

async fn approve_admin_request(
    admin_sock: &Path,
    sk: &SigningKey,
    kid: &str,
    request_id: &str,
) -> TestResult<String> {
    let pending = rpc_admin(
        admin_sock,
        AdminRequest::GetPendingApproval {
            request_id: request_id.to_owned(),
        },
    )
    .await?;
    let Some(AdminResponsePayload::PendingApprovalPayload { payload_b64url, .. }) = pending.payload
    else {
        return Err(format!("expected PendingApprovalPayload, got {pending:?}").into());
    };
    let canonical_bytes = b64::decode(&payload_b64url).ok_or("invalid payload_b64url")?;
    let msg = signed_message(LATCH_CAPABILITY_CONTEXT, &canonical_bytes);
    let sig: DerSignature = sk.sign(&msg);
    let deliver = rpc_admin(
        admin_sock,
        AdminRequest::DeliverApproval {
            request_id: request_id.to_owned(),
            payload_b64url,
            response: ApprovalResponse {
                key_id: kid.to_owned(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        },
    )
    .await?;
    assert!(deliver.ok, "deliver failed: {deliver:?}");

    let waited = rpc_admin(
        admin_sock,
        AdminRequest::WaitAdminApproval {
            request_id: request_id.to_owned(),
            timeout_secs: 5,
        },
    )
    .await?;
    let Some(AdminResponsePayload::AdminApprovalGranted { approval_token, .. }) = waited.payload
    else {
        return Err(format!("expected AdminApprovalGranted, got {waited:?}").into());
    };
    Ok(approval_token)
}

#[tokio::test]
async fn fleet_e2e_propagation_ephemeral_unseal_projection_prune_and_replay() -> TestResult {
    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_auth);
    let upstream_app = Router::new().route(
        "/v1/check",
        get(move |headers: HeaderMap| {
            let seen = Arc::clone(&seen_clone);
            async move {
                if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
                    seen.lock().await.push(auth.to_owned());
                }
                (StatusCode::OK, "ok")
            }
        }),
    );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;

    let mut src_daemon_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_daemon_sec.hostname = "macbook.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Bitwarden,
        }),
        bitwarden: Some(BitwardenConfig {
            base_url: "https://vault.example".to_owned(),
            device_identifier: "src-dev".to_owned(),
            allowed_collection_ids: vec!["col-agents".to_owned()],
            allowed_folder_ids: Vec::new(),
            capture_folder_id: None,
            login_folder_id: None,
            include_personal_logins: false,
            email: None,
            api_client_id: None,
            test_kdf_policy: true,
        }),
        backup: None,
        capabilities: vec![
            make_http_cap("github.read", "item-gh", upstream_port, "github"),
            make_exec_cap("deploy.exec", "item-exec", Some("token"), "DEPLOY_TOKEN"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: vec![FleetTargetConfig {
            name: "worker-01.lan".to_owned(),
            ssh_host: "ops@worker-01.lan".to_owned(),
            capabilities: vec![CapId::new("github.read")?, CapId::new("deploy.exec")?],
            remote_profile: Some("personal".to_owned()),
            remote_admin_socket: None,
            remote_latch_bin: None,
            prune: true,
            allow_shared_items: false,
        }],
    };
    let src_mk = VaultMasterKey::generate()?;
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(src_mk))),
        Vec::new(),
    )
    .await?;

    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-gh".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: Some("org-1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        browser_fillable: true,
        name: "GitHub Service".to_owned(),
        notes: Some("DO-NOT-LEAK-NOTES".to_owned()),
        login: Some(DecryptedLogin {
            username: Some("octocat".to_owned()),
            password: Some("ghp_real_fleet_token".to_owned()),
            totp: Some("JBSWY3DPEHPK3PXP".to_owned()),
            uris: vec![DecryptedUri {
                uri: "https://github.com/login".to_owned(),
                match_type: Some(0),
            }],
            passkeys: vec![DecryptedPasskey {
                credential_id: "b64.AQID".to_owned(),
                rp_id: "github.com".to_owned(),
                user_handle: "b64.dXNlcg".to_owned(),
                private_key_pkcs8: "FAKE-PASSKEY-PEM".to_owned(),
                sign_count: 1,
                key_algorithm: Some("ECDSA".to_owned()),
                key_curve: Some("P-256".to_owned()),
            }],
        }),
        fields: vec![DecryptedField {
            name: "personal_recovery".to_owned(),
            value: "RECOVERY-DO-NOT-LEAK".to_owned(),
            field_type: 1,
        }],
    })?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-exec".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: Some("org-1".to_owned()),
        folder_id: None,
        collection_ids: vec!["col-agents".to_owned()],
        browser_fillable: false,
        name: "Deploy Token".to_owned(),
        notes: Some("EXTRA-EXEC-NOTES".to_owned()),
        login: None,
        fields: vec![
            DecryptedField {
                name: "token".to_owned(),
                value: "exec-secret-val".to_owned(),
                field_type: 1,
            },
            DecryptedField {
                name: "unused_secret".to_owned(),
                value: "UNUSED-DO-NOT-LEAK".to_owned(),
                field_type: 1,
            },
        ],
    })?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-personal-bank".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: true,
        name: "Personal Bank".to_owned(),
        notes: Some("BANK-SECRET".to_owned()),
        login: Some(DecryptedLogin {
            username: Some("alice".to_owned()),
            password: Some("bank-pw".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_daemon_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
    dst_daemon_sec.hostname = "worker-01.lan".to_owned();
    dst_daemon_sec.unseal_mode = Some(UnsealMode::Ephemeral);
    dst_daemon_sec.vault_db_path = dst_tmp.path().join("never-created/vault.sqlite");
    let dst_vault_path = dst_daemon_sec.vault_db_path.clone();

    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_daemon_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_http_cap("github.read", "item-gh", upstream_port, "github"),
            make_exec_cap("deploy.exec", "item-exec", Some("token"), "DEPLOY_TOKEN"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(dst_cfg, None, None, Vec::new()).await?;

    assert!(dst_daemon.state().is_locked());
    assert!(!dst_vault_path.exists());
    assert!(
        dst_daemon
            .state()
            .unlock_with_passphrase("anything")
            .is_err()
    );

    let reqs = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::SliceRequirements,
    )
    .await?;
    assert!(reqs.ok);
    let Some(AdminResponsePayload::SliceRequirements {
        host,
        vault_backend,
        unseal_mode,
        locked,
        capabilities,
        bindings,
    }) = reqs.payload
    else {
        return Err("expected SliceRequirements".into());
    };
    assert_eq!(host, "worker-01.lan");
    assert_eq!(vault_backend, "local");
    assert_eq!(unseal_mode.as_deref(), Some("ephemeral"));
    assert!(locked);
    assert_eq!(
        capabilities,
        vec![CapId::new("deploy.exec")?, CapId::new("github.read")?]
    );
    assert_eq!(bindings.len(), 2);

    let generic_req = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::RequestAdminApproval {
            action: DestructiveAction::PropagateSlice,
            target: "spoofed".to_owned(),
        },
    )
    .await?;
    assert!(!generic_req.ok);
    assert!(
        generic_req
            .message
            .as_deref()
            .is_some_and(|m| m.contains("PropagateSlice"))
    );

    let prepared = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    assert!(prepared.ok);
    let Some(AdminResponsePayload::SliceReceivePrepared {
        host: target_host,
        receive_id,
        recipient_pubkey_b64,
        ..
    }) = prepared.payload
    else {
        return Err("expected SliceReceivePrepared".into());
    };

    let dry = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(target_host.clone()),
            target_name: Some("worker-01.lan".to_owned()),
            remote_profile: Some("personal".to_owned()),
            receive_id: Some(receive_id.clone()),
            recipient_pubkey_b64: Some(recipient_pubkey_b64.clone()),
            cap_ids: vec![CapId::new("github.read")?, CapId::new("deploy.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: true,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert!(dry.ok, "dry-run failed: {dry:?}");
    let Some(AdminResponsePayload::PropagateSliceDryRun {
        items,
        shared_warnings,
        approval_target,
        ..
    }) = dry.payload
    else {
        return Err("expected PropagateSliceDryRun".into());
    };
    assert!(shared_warnings.is_empty());
    assert!(approval_target.len() <= 96);
    assert!(approval_target.starts_with("fleet worker-01.lan:"));
    let gh_summary = items
        .iter()
        .find(|i| i.item_id == "item-gh")
        .ok_or("missing item-gh")?;
    assert_eq!(gh_summary.projected_fields, vec!["password".to_owned()]);
    let exec_summary = items
        .iter()
        .find(|i| i.item_id == "item-exec")
        .ok_or("missing item-exec")?;
    assert_eq!(
        exec_summary.projected_fields,
        vec!["field:token".to_owned()]
    );

    let pending = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(target_host.clone()),
            target_name: Some("worker-01.lan".to_owned()),
            remote_profile: Some("personal".to_owned()),
            receive_id: Some(receive_id.clone()),
            recipient_pubkey_b64: Some(recipient_pubkey_b64.clone()),
            cap_ids: vec![CapId::new("github.read")?, CapId::new("deploy.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert_eq!(pending.code, DecisionCode::NeedsApproval);
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id,
        receive_id: pending_receive_id,
        ..
    }) = pending.payload
    else {
        return Err("expected PropagateSliceApprovalPending".into());
    };
    assert_eq!(pending_receive_id, receive_id);

    let approval_token =
        approve_admin_request(src_daemon.admin_socket_path(), &sk, &kid, &request_id).await?;

    let slice_file = src_tmp.path().join("slice-1.latchfs1");
    let sealed = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(target_host.clone()),
            target_name: Some("worker-01.lan".to_owned()),
            remote_profile: Some("personal".to_owned()),
            receive_id: Some(receive_id.clone()),
            recipient_pubkey_b64: Some(recipient_pubkey_b64.clone()),
            cap_ids: vec![CapId::new("github.read")?, CapId::new("deploy.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: Some(slice_file.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(approval_token),
        },
    )
    .await?;
    assert!(sealed.ok, "sealed failed: {sealed:?}");
    assert_eq!(
        std::fs::metadata(&slice_file)?.permissions().mode() & 0o777,
        0o600
    );
    let raw_slice = std::fs::read(&slice_file)?;
    assert!(raw_slice.starts_with(b"LATCHFS1"));
    assert!(
        !raw_slice
            .windows(b"ghp_real_fleet_token".len())
            .any(|w| w == b"ghp_real_fleet_token")
    );

    let imported = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id: receive_id.clone(),
            input_path: slice_file.display().to_string(),
            prune: Some(true),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(imported.ok, "import failed: {imported:?}");
    let Some(AdminResponsePayload::SliceImported {
        imported: imported_count,
        pruned,
        unsealed,
        active_capabilities,
    }) = imported.payload
    else {
        return Err("expected SliceImported".into());
    };
    assert_eq!(imported_count, 2);
    assert_eq!(pruned, 0);
    assert!(unsealed);
    assert_eq!(
        active_capabilities,
        vec![CapId::new("deploy.exec")?, CapId::new("github.read")?]
    );
    assert!(!dst_daemon.state().is_locked());
    assert!(!dst_vault_path.exists());

    let replay = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id,
            input_path: slice_file.display().to_string(),
            prune: Some(true),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(!replay.ok);

    {
        let slot = dst_daemon
            .state()
            .vault_store
            .lock()
            .map_err(|_| "poisoned")?;
        let store = slot
            .as_ref()
            .ok_or("missing store")?
            .lock()
            .map_err(|_| "poisoned")?;
        assert!(
            store
                .get_neutral_item("default", "item-personal-bank")?
                .is_none()
        );
        let (gh_meta, gh_pt) = store
            .get_neutral_item("default", "item-gh")?
            .ok_or("missing item-gh")?;
        assert!(!gh_meta.browser_fillable);
        let gh_item = decode_row(&gh_meta, &gh_pt, "default")?;
        assert!(gh_item.notes.is_none());
        assert!(gh_item.fields.is_empty());
        let login = gh_item.login.as_ref().ok_or("missing login")?;
        assert_eq!(
            login.password.as_ref().map(|p| p.as_str()),
            Some("ghp_real_fleet_token")
        );
        assert!(login.username.is_none());
        assert!(login.totp.is_none());
        assert!(login.uris.is_empty());
        assert!(login.passkeys.is_empty());

        let (exec_meta, exec_pt) = store
            .get_neutral_item("default", "item-exec")?
            .ok_or("missing item-exec")?;
        let exec_item = decode_row(&exec_meta, &exec_pt, "default")?;
        assert!(exec_item.notes.is_none());
        assert_eq!(exec_item.fields.len(), 1);
        assert_eq!(exec_item.fields[0].name, "token");
    }

    let exec_open = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("deploy.exec")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    let exec_env = released_exec_env(exec_open)?;
    assert_eq!(
        exec_env.env.get("DEPLOY_TOKEN").map(String::as_str),
        Some("exec-secret-val")
    );
    assert!(
        dst_daemon
            .state()
            .active_leases()
            .iter()
            .any(|l| l.cap_id.as_str() == "deploy.exec")
    );

    let mut http_stream = UnixStream::connect(dst_daemon.agent_socket_path()).await?;
    let open_line = encode_ndjson_line(&AgentEnvelope {
        v: 1,
        id: "agent-fleet-http".to_owned(),
        session_id: "fleet-http-session".to_owned(),
        request: AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("github.read")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::BaseUrl,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["curl".to_owned()],
            vault_id: None,
        },
    })?;
    http_stream.write_all(open_line.as_bytes()).await?;
    http_stream.flush().await?;
    let mut http_reader = BufReader::new(http_stream);
    let mut http_reply_line = String::new();
    http_reader.read_line(&mut http_reply_line).await?;
    let http_open: AgentResponse = decode_ndjson_line(&http_reply_line)?;
    let Some(AgentResponsePayload::RunOpened(opened_http)) = http_open.payload else {
        return Err(format!("expected RunOpened for github.read, got {http_open:?}").into());
    };
    let base_url = opened_http
        .env
        .get("UPSTREAM_BASE_URL")
        .ok_or("missing UPSTREAM_BASE_URL")?
        .clone();
    let resp = reqwest::Client::new()
        .get(format!("{base_url}/v1/check"))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        seen_auth.lock().await.as_slice(),
        &["Bearer ghp_real_fleet_token".to_owned()]
    );

    let prepared_2 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    let Some(AdminResponsePayload::SliceReceivePrepared {
        host: target_host_2,
        receive_id: receive_id_2,
        recipient_pubkey_b64: pubkey_2,
        ..
    }) = prepared_2.payload
    else {
        return Err("expected second SliceReceivePrepared".into());
    };
    let pending_2 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(target_host_2.clone()),
            target_name: Some("worker-01.lan".to_owned()),
            remote_profile: Some("personal".to_owned()),
            receive_id: Some(receive_id_2.clone()),
            recipient_pubkey_b64: Some(pubkey_2.clone()),
            cap_ids: vec![CapId::new("github.read")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: req_id_2,
        ..
    }) = pending_2.payload
    else {
        return Err("expected second PropagateSliceApprovalPending".into());
    };
    let token_2 =
        approve_admin_request(src_daemon.admin_socket_path(), &sk, &kid, &req_id_2).await?;
    let slice_file_2 = src_tmp.path().join("slice-2.latchfs1");
    let sealed_2 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(target_host_2),
            target_name: Some("worker-01.lan".to_owned()),
            remote_profile: Some("personal".to_owned()),
            receive_id: Some(receive_id_2.clone()),
            recipient_pubkey_b64: Some(pubkey_2),
            cap_ids: vec![CapId::new("github.read")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: Some(slice_file_2.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(token_2),
        },
    )
    .await?;
    assert!(sealed_2.ok);

    let imported_2 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id: receive_id_2,
            input_path: slice_file_2.display().to_string(),
            prune: Some(true),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(imported_2.ok, "refresh import failed: {imported_2:?}");
    let Some(AdminResponsePayload::SliceImported {
        imported: imp2,
        pruned: prn2,
        unsealed: uns2,
        active_capabilities: active2,
    }) = imported_2.payload
    else {
        return Err("expected second SliceImported".into());
    };
    assert_eq!(imp2, 1);
    assert_eq!(prn2, 1);
    assert!(!uns2);
    assert_eq!(active2, vec![CapId::new("github.read")?]);
    assert!(
        !dst_daemon
            .state()
            .active_leases()
            .iter()
            .any(|l| l.cap_id.as_str() == "deploy.exec")
    );
    let stale_run_resp = reqwest::Client::new()
        .get(format!("{base_url}/v1/check"))
        .send()
        .await?;
    assert_ne!(stale_run_resp.status(), StatusCode::OK);
    drop(http_reader);
    let removed_exec_attempt = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("deploy.exec")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    assert!(matches!(
        removed_exec_attempt.code,
        DecisionCode::NoCapability | DecisionCode::Denied
    ));
    let removed_req = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("deploy.exec")?,
            verb: CapVerb::Exec,
            purpose: "check pruned cap".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(removed_req.code, DecisionCode::NoCapability);

    let src_audit = rpc_admin(src_daemon.admin_socket_path(), AdminRequest::AuditVerify).await?;
    let dst_audit = rpc_admin(dst_daemon.admin_socket_path(), AdminRequest::AuditVerify).await?;
    assert!(src_audit.ok && dst_audit.ok);

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    upstream_task.abort();
    Ok(())
}

#[tokio::test]
async fn fleet_propagation_rejects_toctou_and_enforces_shared_item_authority() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys = tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&keys)?;

    let cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: base_daemon_section(tmp.path(), &keys, Some("personal")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("alpha.exec", "item-alpha", None, "ALPHA"),
            make_exec_cap("shared.read", "item-shared", None, "SHARED_R"),
            make_exec_cap("shared.write", "item-shared", None, "SHARED_W"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let mk = VaultMasterKey::generate()?;
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(mk))),
        Vec::new(),
    )
    .await?;

    let put_item = |id: &str, rev: &str, pw: &str| -> TestResult {
        daemon.state().store_vault_item(&VaultItem {
            id: id.to_owned(),
            cipher_type: 1,
            revision_date: rev.to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: false,
            name: id.to_owned(),
            notes: None,
            login: Some(DecryptedLogin {
                username: None,
                password: Some(pw.to_owned()),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            fields: Vec::new(),
        })?;
        Ok(())
    };
    put_item("item-alpha", "2026-12-20T00:00:00Z", "alpha-v1")?;
    put_item("item-beta", "2026-12-20T00:00:00Z", "beta-v1")?;
    put_item("item-shared", "2026-12-20T00:00:00Z", "shared-secret")?;

    let kp = latch_crypto::fleet::FleetReceiveKeypair::generate()?;
    let pubkey_b64 = kp.recipient_pubkey_b64();

    let dry_shared = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_shared".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("shared.read")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: true,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert!(dry_shared.ok);
    let Some(AdminResponsePayload::PropagateSliceDryRun {
        shared_warnings, ..
    }) = dry_shared.payload
    else {
        return Err("expected PropagateSliceDryRun".into());
    };
    assert!(shared_warnings.iter().any(|w| w.contains("shared.write")));

    let denied_shared = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_shared".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("shared.read")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert!(!denied_shared.ok);
    assert!(
        denied_shared
            .message
            .as_deref()
            .is_some_and(|m| m.contains("shared.write"))
    );

    let allowed_shared_pending = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_shared_ok".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("shared.read")?],
            prune: Some(true),
            allow_shared_items: Some(true),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: shared_req_id,
        target: shared_target,
        ..
    }) = allowed_shared_pending.payload
    else {
        return Err(format!("expected pending, got {allowed_shared_pending:?}").into());
    };
    assert!(shared_target.contains("(shared)"));
    let shared_tok =
        approve_admin_request(daemon.admin_socket_path(), &sk, &kid, &shared_req_id).await?;
    let shared_out = tmp.path().join("shared.latchfs1");
    let shared_done = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_shared_ok".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("shared.read")?],
            prune: Some(true),
            allow_shared_items: Some(true),
            output_path: Some(shared_out.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(shared_tok),
        },
    )
    .await?;
    assert!(shared_done.ok, "shared propagation failed: {shared_done:?}");

    let pending_toctou = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_toctou_1".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("alpha.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: toctou_req_1,
        ..
    }) = pending_toctou.payload
    else {
        return Err("expected pending for toctou 1".into());
    };
    let toctou_tok_1 =
        approve_admin_request(daemon.admin_socket_path(), &sk, &kid, &toctou_req_1).await?;
    put_item("item-alpha", "2026-12-20T00:00:00Z", "alpha-mutated")?;
    let toctou_out_1 = tmp.path().join("toctou-1.latchfs1");
    let toctou_fail_1 = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_toctou_1".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("alpha.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: Some(toctou_out_1.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(toctou_tok_1),
        },
    )
    .await?;
    assert!(!toctou_fail_1.ok);
    assert!(!toctou_out_1.exists());

    let pending_swap = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_toctou_2".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64.clone()),
            cap_ids: vec![CapId::new("alpha.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: toctou_req_2,
        ..
    }) = pending_swap.payload
    else {
        return Err("expected pending for toctou 2".into());
    };
    let toctou_tok_2 =
        approve_admin_request(daemon.admin_socket_path(), &sk, &kid, &toctou_req_2).await?;
    {
        let mut cfg_guard = daemon.state().config.write().map_err(|_| "poisoned")?;
        if let Some(cap) = cfg_guard
            .capabilities
            .iter_mut()
            .find(|c| c.id == "alpha.exec")
        {
            cap.vault_item_id = Some("item-beta".to_owned());
        }
    }
    let toctou_out_2 = tmp.path().join("toctou-2.latchfs1");
    let toctou_fail_2 = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("worker.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_toctou_2".to_owned()),
            recipient_pubkey_b64: Some(pubkey_b64),
            cap_ids: vec![CapId::new("alpha.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: Some(toctou_out_2.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(toctou_tok_2),
        },
    )
    .await?;
    assert!(!toctou_fail_2.ok);
    assert!(!toctou_out_2.exists());

    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_target_rejects_non_local_backend_and_locked_passphrase_unseal() -> TestResult {
    let bw_tmp = tempfile::tempdir()?;
    let bw_keys = bw_tmp.path().join("keys");
    std::fs::create_dir_all(&bw_keys)?;
    let bw_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: base_daemon_section(bw_tmp.path(), &bw_keys, Some("personal")),
        vault: Some(VaultConfig {
            backend: VaultBackend::Bitwarden,
        }),
        bitwarden: Some(BitwardenConfig {
            base_url: "https://vault.example".to_owned(),
            device_identifier: "bw-dev".to_owned(),
            allowed_collection_ids: Vec::new(),
            allowed_folder_ids: Vec::new(),
            capture_folder_id: None,
            login_folder_id: None,
            include_personal_logins: false,
            email: None,
            api_client_id: None,
            test_kdf_policy: true,
        }),
        backup: None,
        capabilities: vec![make_exec_cap("deploy.exec", "item-exec", None, "TOK")],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let bw_daemon = LatchDaemon::start(bw_cfg, None, None, Vec::new()).await?;
    let bw_begin = rpc_admin(
        bw_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    assert!(!bw_begin.ok);
    assert_eq!(
        bw_begin.message.as_deref(),
        Some("fleet slice receive requires a local vault backend")
    );
    let bw_import = rpc_admin(
        bw_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id: "rcv_any".to_owned(),
            input_path: "/tmp/nonexistent.latchfs1".to_owned(),
            prune: Some(true),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(!bw_import.ok);
    assert_eq!(
        bw_import.message.as_deref(),
        Some("fleet slice import requires a local vault backend")
    );
    bw_daemon.shutdown().await;

    let pp_tmp = tempfile::tempdir()?;
    let pp_keys = pp_tmp.path().join("keys");
    std::fs::create_dir_all(&pp_keys)?;
    let mut pp_sec = base_daemon_section(pp_tmp.path(), &pp_keys, Some("personal"));
    pp_sec.hostname = "passphrase-worker.lan".to_owned();
    pp_sec.unseal_mode = Some(UnsealMode::Passphrase);
    let pp_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: pp_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap("deploy.exec", "item-exec", None, "TOK")],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let pp_daemon = LatchDaemon::start(pp_cfg, None, None, Vec::new()).await?;
    assert!(pp_daemon.state().is_locked());

    let pp_prep = rpc_admin(
        pp_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    let Some(AdminResponsePayload::SliceReceivePrepared {
        host,
        receive_id,
        recipient_pubkey_b64,
        ..
    }) = pp_prep.payload
    else {
        return Err(format!("expected SliceReceivePrepared, got {pp_prep:?}").into());
    };
    let pubkey = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &recipient_pubkey_b64,
    )?;
    let neutral = latch_vault::NeutralItem {
        item_id: "item-exec".to_owned(),
        vault_id: "default".to_owned(),
        name: "Deploy".to_owned(),
        kind: VaultItemKind::Login,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        browser_fillable: false,
        login: Some(latch_vault::NeutralLogin {
            username: None,
            password: Some(latch_crypto::secret::SecretString::from("tok-val")),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        notes: None,
        fields: Vec::new(),
        provider_meta: latch_vault::LOCAL_PROVIDER_META.to_vec(),
    };
    let (meta, pt) = latch_vault::encode_local_row("default", &neutral)?;
    let manifest = latch_crypto::fleet::FleetSliceManifest {
        version: latch_crypto::fleet::FLEET_MANIFEST_VERSION,
        source_host: "macbook.lan".to_owned(),
        target_host: host.clone(),
        receive_id: receive_id.clone(),
        prune: true,
        capabilities: vec!["deploy.exec".to_owned()],
        bindings: vec![latch_crypto::fleet::FleetSliceBinding {
            cap_id: "deploy.exec".to_owned(),
            vault_id: "default".to_owned(),
            item_id: "item-exec".to_owned(),
        }],
        items: vec![latch_crypto::fleet::FleetSliceItem {
            meta,
            plaintext_b64: zeroize::Zeroizing::new(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                pt.as_slice(),
            )),
        }],
    };
    let sealed = latch_crypto::fleet::seal_fleet_slice(&pubkey, &receive_id, &host, &manifest)?;
    let slice_path = pp_tmp.path().join("pp.latchfs1");
    std::fs::write(&slice_path, &sealed)?;
    std::fs::set_permissions(&slice_path, std::fs::Permissions::from_mode(0o600))?;

    let pp_import = rpc_admin(
        pp_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id,
            input_path: slice_path.display().to_string(),
            prune: Some(true),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(!pp_import.ok);
    assert!(pp_daemon.state().is_locked());

    pp_daemon.shutdown().await;
    Ok(())
}

async fn deliver_admin_approval_only(
    admin_sock: &Path,
    sk: &SigningKey,
    kid: &str,
    request_id: &str,
) -> TestResult {
    let pending = rpc_admin(
        admin_sock,
        AdminRequest::GetPendingApproval {
            request_id: request_id.to_owned(),
        },
    )
    .await?;
    let Some(AdminResponsePayload::PendingApprovalPayload { payload_b64url, .. }) = pending.payload
    else {
        return Err(format!("expected PendingApprovalPayload, got {pending:?}").into());
    };
    let canonical_bytes = b64::decode(&payload_b64url).ok_or("invalid payload_b64url")?;
    let msg = signed_message(LATCH_CAPABILITY_CONTEXT, &canonical_bytes);
    let sig: DerSignature = sk.sign(&msg);
    let deliver = rpc_admin(
        admin_sock,
        AdminRequest::DeliverApproval {
            request_id: request_id.to_owned(),
            payload_b64url,
            response: ApprovalResponse {
                key_id: kid.to_owned(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        },
    )
    .await?;
    assert!(deliver.ok, "deliver failed: {deliver:?}");
    Ok(())
}

async fn propagate_between_daemons(
    src_admin: &Path,
    dst_admin: &Path,
    approver: (&SigningKey, &str),
    cap_ids: Vec<CapId>,
    prune: bool,
    allow_shared_items: bool,
    out_file: &Path,
) -> TestResult<AdminResponse> {
    let (sk, kid) = approver;
    let prep = rpc_admin(
        dst_admin,
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    let Some(AdminResponsePayload::SliceReceivePrepared {
        host,
        receive_id,
        recipient_pubkey_b64,
        ..
    }) = prep.payload
    else {
        return Err(format!("expected SliceReceivePrepared, got {prep:?}").into());
    };
    let pending = rpc_admin(
        src_admin,
        AdminRequest::PropagateSlice {
            target_host: Some(host),
            target_name: None,
            remote_profile: None,
            receive_id: Some(receive_id.clone()),
            recipient_pubkey_b64: Some(recipient_pubkey_b64),
            cap_ids,
            prune: Some(prune),
            allow_shared_items: Some(allow_shared_items),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending { request_id, .. }) =
        pending.payload
    else {
        return Err(format!("expected PropagateSliceApprovalPending, got {pending:?}").into());
    };
    deliver_admin_approval_only(src_admin, sk, kid, &request_id).await?;
    let sealed = rpc_admin(
        src_admin,
        AdminRequest::PropagateSlice {
            target_host: None,
            target_name: None,
            remote_profile: None,
            receive_id: None,
            recipient_pubkey_b64: None,
            cap_ids: Vec::new(),
            prune: None,
            allow_shared_items: None,
            output_path: Some(out_file.display().to_string()),
            dry_run: false,
            wait_secs: Some(5),
            request_id: Some(request_id),
            approval_token: None,
        },
    )
    .await?;
    assert!(sealed.ok, "seal failed: {sealed:?}");
    let import = rpc_admin(
        dst_admin,
        AdminRequest::ImportSlice {
            receive_id,
            input_path: out_file.display().to_string(),
            prune: None,
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    Ok(import)
}

#[tokio::test]
async fn fleet_s1_resume_by_request_id_and_approval_token_resolves_snapshot_and_rejects_conflicts()
-> TestResult {
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "src.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap(
            "deploy.exec",
            "item-exec",
            None,
            "DEPLOY_TOK",
        )],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-exec".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Deploy".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: None,
            password: Some("resume-secret".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
    dst_sec.hostname = "dst.lan".to_owned();
    dst_sec.unseal_mode = Some(UnsealMode::Ephemeral);
    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap(
            "deploy.exec",
            "item-exec",
            None,
            "DEPLOY_TOK",
        )],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(dst_cfg, None, None, Vec::new()).await?;

    let prep1 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    let Some(AdminResponsePayload::SliceReceivePrepared {
        host: dst_host,
        receive_id: rcv1,
        recipient_pubkey_b64: pk1,
        ..
    }) = prep1.payload
    else {
        return Err("expected SliceReceivePrepared".into());
    };
    let pend1 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(dst_host.clone()),
            target_name: None,
            remote_profile: None,
            receive_id: Some(rcv1.clone()),
            recipient_pubkey_b64: Some(pk1),
            cap_ids: vec![CapId::new("deploy.exec")?],
            prune: Some(false),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: req1,
        receive_id: pend_rcv1,
        ..
    }) = pend1.payload
    else {
        return Err("expected pending".into());
    };
    assert_eq!(pend_rcv1, rcv1);
    deliver_admin_approval_only(src_daemon.admin_socket_path(), &sk, &kid, &req1).await?;

    let slice1 = src_tmp.path().join("resume-req.latchfs1");
    let conflict = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: None,
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_different".to_owned()),
            recipient_pubkey_b64: None,
            cap_ids: Vec::new(),
            prune: None,
            allow_shared_items: None,
            output_path: Some(slice1.display().to_string()),
            dry_run: false,
            wait_secs: Some(5),
            request_id: Some(req1.clone()),
            approval_token: None,
        },
    )
    .await?;
    assert_eq!(conflict.code, DecisionCode::Denied);
    assert!(!slice1.exists());

    let resumed1 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: None,
            target_name: None,
            remote_profile: None,
            receive_id: None,
            recipient_pubkey_b64: None,
            cap_ids: Vec::new(),
            prune: None,
            allow_shared_items: None,
            output_path: Some(slice1.display().to_string()),
            dry_run: false,
            wait_secs: Some(5),
            request_id: Some(req1),
            approval_token: None,
        },
    )
    .await?;
    assert!(resumed1.ok, "resume by request_id failed: {resumed1:?}");
    let Some(AdminResponsePayload::PropagateSliceComplete {
        receive_id: out_rcv1,
        prune: out_prune1,
        ..
    }) = resumed1.payload
    else {
        return Err("expected PropagateSliceComplete".into());
    };
    assert_eq!(out_rcv1, rcv1);
    assert!(!out_prune1);

    let imp1 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id: out_rcv1,
            input_path: slice1.display().to_string(),
            prune: Some(out_prune1),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(imp1.ok, "import1 failed: {imp1:?}");

    let prep2 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    let Some(AdminResponsePayload::SliceReceivePrepared {
        receive_id: rcv2,
        recipient_pubkey_b64: pk2,
        ..
    }) = prep2.payload
    else {
        return Err("expected second SliceReceivePrepared".into());
    };
    let pend2 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(dst_host),
            target_name: None,
            remote_profile: None,
            receive_id: Some(rcv2.clone()),
            recipient_pubkey_b64: Some(pk2),
            cap_ids: vec![CapId::new("deploy.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: req2, ..
    }) = pend2.payload
    else {
        return Err("expected second pending".into());
    };
    let tok2 = approve_admin_request(src_daemon.admin_socket_path(), &sk, &kid, &req2).await?;

    let slice2 = src_tmp.path().join("resume-tok.latchfs1");
    let conflict_tok = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: None,
            target_name: None,
            remote_profile: None,
            receive_id: None,
            recipient_pubkey_b64: None,
            cap_ids: Vec::new(),
            prune: Some(false),
            allow_shared_items: None,
            output_path: Some(slice2.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(tok2.clone()),
        },
    )
    .await?;
    assert_eq!(conflict_tok.code, DecisionCode::Denied);

    let resumed2 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: None,
            target_name: None,
            remote_profile: None,
            receive_id: None,
            recipient_pubkey_b64: None,
            cap_ids: Vec::new(),
            prune: None,
            allow_shared_items: None,
            output_path: Some(slice2.display().to_string()),
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: Some(tok2),
        },
    )
    .await?;
    assert!(resumed2.ok, "resume by approval_token failed: {resumed2:?}");
    let Some(AdminResponsePayload::PropagateSliceComplete {
        receive_id: out_rcv2,
        prune: out_prune2,
        ..
    }) = resumed2.payload
    else {
        return Err("expected PropagateSliceComplete".into());
    };
    assert_eq!(out_rcv2, rcv2);
    assert!(out_prune2);

    let imp2 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id: out_rcv2,
            input_path: slice2.display().to_string(),
            prune: Some(out_prune2),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert!(imp2.ok, "import2 failed: {imp2:?}");

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_s2_and_s5_shared_item_activation_incremental_import_and_policy_reload() -> TestResult
{
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "src.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("shared.read", "item-shared", None, "SHARED_R"),
            make_exec_cap("shared.write", "item-shared", None, "SHARED_W"),
            make_exec_cap("other.exec", "item-other", None, "OTHER"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    for (id, pw) in [("item-shared", "shared-val"), ("item-other", "other-val")] {
        src_daemon.state().store_vault_item(&VaultItem {
            id: id.to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-20T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: false,
            name: id.to_owned(),
            notes: None,
            login: Some(DecryptedLogin {
                username: None,
                password: Some(pw.to_owned()),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            fields: Vec::new(),
        })?;
    }

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
    dst_sec.hostname = "dst.lan".to_owned();
    dst_sec.unseal_mode = Some(UnsealMode::Ephemeral);
    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("shared.read", "item-shared", None, "SHARED_R"),
            make_exec_cap("shared.write", "item-shared", None, "SHARED_W"),
            make_exec_cap("other.exec", "item-other", None, "OTHER"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(dst_cfg, None, None, Vec::new()).await?;

    let imp1 = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("shared.read")?],
        true,
        true,
        &src_tmp.path().join("s2-1.latchfs1"),
    )
    .await?;
    assert!(imp1.ok, "imp1 failed: {imp1:?}");
    let Some(AdminResponsePayload::SliceImported {
        active_capabilities,
        ..
    }) = imp1.payload
    else {
        return Err("expected SliceImported".into());
    };
    assert_eq!(active_capabilities, vec![CapId::new("shared.read")?]);

    let sibling_req = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("shared.write")?,
            verb: CapVerb::Exec,
            purpose: "check unapproved sibling".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(sibling_req.code, DecisionCode::NoCapability);

    let imp2 = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("other.exec")?],
        false,
        false,
        &src_tmp.path().join("s2-2.latchfs1"),
    )
    .await?;
    assert!(imp2.ok, "imp2 failed: {imp2:?}");
    let Some(AdminResponsePayload::SliceImported {
        active_capabilities: active2,
        ..
    }) = imp2.payload
    else {
        return Err("expected second SliceImported".into());
    };
    assert_eq!(
        active2,
        vec![CapId::new("other.exec")?, CapId::new("shared.read")?]
    );

    let sibling_after_inc = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("shared.write")?,
            verb: CapVerb::Exec,
            purpose: "check unapproved sibling after incremental".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(sibling_after_inc.code, DecisionCode::NoCapability);

    let imp3 = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("other.exec")?],
        true,
        false,
        &src_tmp.path().join("s5-prune.latchfs1"),
    )
    .await?;
    assert!(imp3.ok, "imp3 failed: {imp3:?}");

    let reloaded = rpc_admin(dst_daemon.admin_socket_path(), AdminRequest::PolicyReload).await?;
    assert!(reloaded.ok, "policy reload failed: {reloaded:?}");

    let catalog = rpc_agent(dst_daemon.agent_socket_path(), AgentRequest::Catalog).await?;
    let Some(AgentResponsePayload::Catalog { entries }) = catalog.payload else {
        return Err("expected Catalog".into());
    };
    let catalog_ids: Vec<String> = entries
        .into_iter()
        .map(|e| e.id.as_str().to_owned())
        .collect();
    assert_eq!(catalog_ids, vec!["other.exec".to_owned()]);

    let pruned_req = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("shared.read")?,
            verb: CapVerb::Exec,
            purpose: "check pruned cap after policy reload".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(pruned_req.code, DecisionCode::NoCapability);

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_s3_and_s7_projection_fails_closed_on_empty_password_and_import_validates_target_fields()
-> TestResult {
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "src.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("empty.pw", "item-empty-pw", None, "EMPTY_PW"),
            make_exec_cap("api.exec", "item-api", Some("api_token"), "API_TOK"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-empty-pw".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Empty Password Login".to_owned(),
        notes: Some("fallback-note".to_owned()),
        login: Some(DecryptedLogin {
            username: Some("user".to_owned()),
            password: Some(String::new()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-api".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "API Token".to_owned(),
        notes: None,
        login: None,
        fields: vec![DecryptedField {
            name: "api_token".to_owned(),
            value: "source-api-secret".to_owned(),
            field_type: 1,
        }],
    })?;

    let kp = latch_crypto::fleet::FleetReceiveKeypair::generate()?;
    let empty_pw_dry = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("dst.lan".to_owned()),
            target_name: None,
            remote_profile: None,
            receive_id: Some("rcv_s7".to_owned()),
            recipient_pubkey_b64: Some(kp.recipient_pubkey_b64()),
            cap_ids: vec![CapId::new("empty.pw")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: true,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert_eq!(empty_pw_dry.code, DecisionCode::Denied);

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
    dst_sec.hostname = "dst.lan".to_owned();
    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap(
            "api.exec",
            "item-api",
            Some("other_token"),
            "API_TOK",
        )],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(
        dst_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    dst_daemon.state().store_vault_item(&VaultItem {
        id: "item-api".to_owned(),
        cipher_type: 2,
        revision_date: "2026-12-19T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Existing Working API Token".to_owned(),
        notes: None,
        login: None,
        fields: vec![DecryptedField {
            name: "other_token".to_owned(),
            value: "working-target-secret".to_owned(),
            field_type: 1,
        }],
    })?;

    let mismatch_import = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("api.exec")?],
        true,
        false,
        &src_tmp.path().join("s3-mismatch.latchfs1"),
    )
    .await?;
    assert_eq!(mismatch_import.code, DecisionCode::Denied);

    let still_working = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("api.exec")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    let exec_env = released_exec_env(still_working)?;
    assert_eq!(
        exec_env.env.get("API_TOK").map(String::as_str),
        Some("working-target-secret")
    );

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_s4_authenticated_manifest_prune_rejects_mismatch_and_honors_default_none()
-> TestResult {
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "src.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap("cap.new", "item-new", None, "NEW_TOK")],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-new".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "New".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: None,
            password: Some("new-secret".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
    dst_sec.hostname = "dst.lan".to_owned();
    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("cap.new", "item-new", None, "NEW_TOK"),
            make_exec_cap("cap.keep", "item-keep", None, "KEEP_TOK"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(
        dst_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    dst_daemon.state().store_vault_item(&VaultItem {
        id: "item-keep".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-19T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Keep".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: None,
            password: Some("keep-secret".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let prep1 = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::BeginSliceReceive { ttl_secs: Some(60) },
    )
    .await?;
    let Some(AdminResponsePayload::SliceReceivePrepared {
        host,
        receive_id: rcv1,
        recipient_pubkey_b64: pk1,
        ..
    }) = prep1.payload
    else {
        return Err("expected SliceReceivePrepared".into());
    };
    let pend1 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some(host.clone()),
            target_name: None,
            remote_profile: None,
            receive_id: Some(rcv1.clone()),
            recipient_pubkey_b64: Some(pk1),
            cap_ids: vec![CapId::new("cap.new")?],
            prune: Some(false),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: false,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: req1, ..
    }) = pend1.payload
    else {
        return Err("expected pending".into());
    };
    deliver_admin_approval_only(src_daemon.admin_socket_path(), &sk, &kid, &req1).await?;
    let slice1 = src_tmp.path().join("s4-1.latchfs1");
    let sealed1 = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: None,
            target_name: None,
            remote_profile: None,
            receive_id: None,
            recipient_pubkey_b64: None,
            cap_ids: Vec::new(),
            prune: None,
            allow_shared_items: None,
            output_path: Some(slice1.display().to_string()),
            dry_run: false,
            wait_secs: Some(5),
            request_id: Some(req1),
            approval_token: None,
        },
    )
    .await?;
    assert!(sealed1.ok);

    let rejected = rpc_admin(
        dst_daemon.admin_socket_path(),
        AdminRequest::ImportSlice {
            receive_id: rcv1,
            input_path: slice1.display().to_string(),
            prune: Some(true),
            allow_ephemeral_unseal: true,
        },
    )
    .await?;
    assert_eq!(rejected.code, DecisionCode::Denied);
    {
        let slot = dst_daemon
            .state()
            .vault_store
            .lock()
            .map_err(|_| "poisoned")?;
        let store = slot
            .as_ref()
            .ok_or("missing store")?
            .lock()
            .map_err(|_| "poisoned")?;
        assert!(store.get_neutral_item("default", "item-keep")?.is_some());
        assert!(store.get_neutral_item("default", "item-new")?.is_none());
    }

    let imported = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("cap.new")?],
        false,
        false,
        &src_tmp.path().join("s4-2.latchfs1"),
    )
    .await?;
    assert!(imported.ok, "import with prune=None failed: {imported:?}");
    let Some(AdminResponsePayload::SliceImported {
        imported: imp_count,
        pruned,
        active_capabilities,
        ..
    }) = imported.payload
    else {
        return Err("expected SliceImported".into());
    };
    assert_eq!(imp_count, 1);
    assert_eq!(pruned, 0);
    assert_eq!(
        active_capabilities,
        vec![CapId::new("cap.keep")?, CapId::new("cap.new")?]
    );
    {
        let slot = dst_daemon
            .state()
            .vault_store
            .lock()
            .map_err(|_| "poisoned")?;
        let store = slot
            .as_ref()
            .ok_or("missing store")?
            .lock()
            .map_err(|_| "poisoned")?;
        assert!(store.get_neutral_item("default", "item-keep")?.is_some());
        assert!(store.get_neutral_item("default", "item-new")?.is_some());
    }

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_s6_target_name_enforces_configured_allowlist_across_ssh_alias_mismatch() -> TestResult
{
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let _ = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "macbook.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("allowed.exec", "item-a", None, "ALLOW_TOK"),
            make_exec_cap("disallowed.exec", "item-b", None, "DENY_TOK"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: vec![FleetTargetConfig {
            name: "lathe".to_owned(),
            ssh_host: "lathe-alias".to_owned(),
            capabilities: vec![CapId::new("allowed.exec")?],
            remote_profile: None,
            remote_admin_socket: None,
            remote_latch_bin: None,
            prune: true,
            allow_shared_items: false,
        }],
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    for (id, pw) in [("item-a", "a-secret"), ("item-b", "b-secret")] {
        src_daemon.state().store_vault_item(&VaultItem {
            id: id.to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-20T00:00:00Z".to_owned(),
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            browser_fillable: false,
            name: id.to_owned(),
            notes: None,
            login: Some(DecryptedLogin {
                username: None,
                password: Some(pw.to_owned()),
                totp: None,
                uris: Vec::new(),
                passkeys: Vec::new(),
            }),
            fields: Vec::new(),
        })?;
    }

    let kp = latch_crypto::fleet::FleetReceiveKeypair::generate()?;
    let rejected = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("lathe-nixos".to_owned()),
            target_name: Some("lathe".to_owned()),
            remote_profile: None,
            receive_id: Some("rcv_s6_1".to_owned()),
            recipient_pubkey_b64: Some(kp.recipient_pubkey_b64()),
            cap_ids: vec![CapId::new("allowed.exec")?, CapId::new("disallowed.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: true,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert_eq!(rejected.code, DecisionCode::Denied);

    let unknown_target = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("lathe-nixos".to_owned()),
            target_name: Some("nonexistent".to_owned()),
            remote_profile: None,
            receive_id: Some("rcv_s6_2".to_owned()),
            recipient_pubkey_b64: Some(kp.recipient_pubkey_b64()),
            cap_ids: vec![CapId::new("allowed.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: true,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert_eq!(unknown_target.code, DecisionCode::Denied);

    let allowed = rpc_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::PropagateSlice {
            target_host: Some("lathe-nixos".to_owned()),
            target_name: Some("lathe".to_owned()),
            remote_profile: None,
            receive_id: Some("rcv_s6_3".to_owned()),
            recipient_pubkey_b64: Some(kp.recipient_pubkey_b64()),
            cap_ids: vec![CapId::new("allowed.exec")?],
            prune: Some(true),
            allow_shared_items: Some(false),
            output_path: None,
            dry_run: true,
            wait_secs: None,
            request_id: None,
            approval_token: None,
        },
    )
    .await?;
    assert!(allowed.ok, "allowed target cap failed: {allowed:?}");

    src_daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_s2_persisted_active_slice_caps_enforced_after_restart_and_unlock() -> TestResult {
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "src.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("shared.read", "item-shared", None, "SHARED_R"),
            make_exec_cap("shared.write", "item-shared", None, "SHARED_W"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-shared".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Shared Disk Item".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: None,
            password: Some("disk-shared-secret".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let build_dst_cfg = || {
        let mut dst_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
        dst_sec.hostname = "dst-disk.lan".to_owned();
        DaemonConfig {
            config_version: 2,
            approvers: Vec::new(),
            vaults: Vec::new(),
            daemon: dst_sec,
            vault: Some(VaultConfig {
                backend: VaultBackend::Local,
            }),
            bitwarden: None,
            backup: None,
            capabilities: vec![
                make_exec_cap("shared.read", "item-shared", None, "SHARED_R"),
                make_exec_cap("shared.write", "item-shared", None, "SHARED_W"),
            ],
            alias_providers: Vec::new(),
            scoped_listeners: Vec::new(),
            fleet_targets: Vec::new(),
        }
    };

    let dst_mk = VaultMasterKey::generate()?;
    let dst_daemon = LatchDaemon::start(
        build_dst_cfg(),
        None,
        Some(Arc::new(MemoryUnsealer::new(dst_mk.clone()))),
        Vec::new(),
    )
    .await?;

    let imp = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("shared.read")?],
        true,
        true,
        &src_tmp.path().join("s2-disk.latchfs1"),
    )
    .await?;
    assert!(imp.ok, "disk import failed: {imp:?}");
    dst_daemon.shutdown().await;

    let dst_restarted = LatchDaemon::start(build_dst_cfg(), None, None, Vec::new()).await?;
    assert!(dst_restarted.state().is_locked());
    dst_restarted.state().unlock_with_master_key(dst_mk)?;
    assert!(!dst_restarted.state().is_locked());

    let catalog = rpc_agent(dst_restarted.agent_socket_path(), AgentRequest::Catalog).await?;
    let Some(AgentResponsePayload::Catalog { entries }) = catalog.payload else {
        return Err("expected Catalog after restart".into());
    };
    let catalog_ids: Vec<String> = entries
        .into_iter()
        .map(|e| e.id.as_str().to_owned())
        .collect();
    assert_eq!(catalog_ids, vec!["shared.read".to_owned()]);

    let sibling_req = rpc_agent(
        dst_restarted.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("shared.write")?,
            verb: CapVerb::Exec,
            purpose: "check unapproved sibling after restart".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(sibling_req.code, DecisionCode::NoCapability);

    let approved_run = rpc_agent(
        dst_restarted.agent_socket_path(),
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("shared.read")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    let exec_env = released_exec_env(approved_run)?;
    assert_eq!(
        exec_env.env.get("SHARED_R").map(String::as_str),
        Some("disk-shared-secret")
    );

    src_daemon.shutdown().await;
    dst_restarted.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fleet_s3_incremental_import_rejects_shared_item_clobber_and_preserves_existing_row()
-> TestResult {
    let src_tmp = tempfile::tempdir()?;
    let src_keys = src_tmp.path().join("keys");
    let (sk, kid) = setup_enrolled_key(&src_keys)?;
    let mut src_sec = base_daemon_section(src_tmp.path(), &src_keys, Some("personal"));
    src_sec.hostname = "src.lan".to_owned();
    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: src_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("cap.a", "item-shared", None, "CAP_A_TOK"),
            make_exec_cap("cap.b", "item-shared", Some("notes"), "CAP_B_TOK"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-shared".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Shared Password And Notes".to_owned(),
        notes: Some("cap-b-notes".to_owned()),
        login: Some(DecryptedLogin {
            username: None,
            password: Some("cap-a-password".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let dst_tmp = tempfile::tempdir()?;
    let dst_keys = dst_tmp.path().join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_sec = base_daemon_section(dst_tmp.path(), &dst_keys, Some("personal"));
    dst_sec.hostname = "dst.lan".to_owned();
    dst_sec.unseal_mode = Some(UnsealMode::Ephemeral);
    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![
            make_exec_cap("cap.a", "item-shared", None, "CAP_A_TOK"),
            make_exec_cap("cap.b", "item-shared", Some("notes"), "CAP_B_TOK"),
        ],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(dst_cfg, None, None, Vec::new()).await?;

    let imp_a = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("cap.a")?],
        true,
        true,
        &src_tmp.path().join("s3-cap-a.latchfs1"),
    )
    .await?;
    assert!(imp_a.ok, "initial cap.a import failed: {imp_a:?}");

    let run_a_before = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("cap.a")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    assert_eq!(
        released_exec_env(run_a_before)?
            .env
            .get("CAP_A_TOK")
            .map(String::as_str),
        Some("cap-a-password")
    );

    let imp_b = propagate_between_daemons(
        src_daemon.admin_socket_path(),
        dst_daemon.admin_socket_path(),
        (&sk, &kid),
        vec![CapId::new("cap.b")?],
        false,
        true,
        &src_tmp.path().join("s3-cap-b.latchfs1"),
    )
    .await?;
    assert_eq!(imp_b.code, DecisionCode::Denied);
    assert!(!imp_b.ok);

    let run_a_after = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("cap.a")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["env".to_owned()],
            vault_id: None,
        },
    )
    .await?;
    assert_eq!(
        released_exec_env(run_a_after)?
            .env
            .get("CAP_A_TOK")
            .map(String::as_str),
        Some("cap-a-password")
    );

    let cap_b_req = rpc_agent(
        dst_daemon.agent_socket_path(),
        AgentRequest::RequestApproval {
            cap_id: CapId::new("cap.b")?,
            verb: CapVerb::Exec,
            purpose: "check rejected incremental cap.b".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    assert_eq!(cap_b_req.code, DecisionCode::NoCapability);

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn non_fleet_repeated_unlock_preserves_active_http_run() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir_all(&keys_dir)?;
    let upstream_app = Router::new().route("/v1/check", get(|| async { (StatusCode::OK, "ok") }));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    let mut sec = base_daemon_section(tmp.path(), &keys_dir, Some("personal"));
    sec.allow_loopback_proxy_targets = true;
    sec.reverse_proxy_addr = Some("127.0.0.1:0".parse()?);
    let cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_http_cap("api.read", "item-api", upstream_port, "api")],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let mk = VaultMasterKey::generate()?;
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(mk.clone()))),
        Vec::new(),
    )
    .await?;
    daemon.state().store_vault_item(&VaultItem {
        id: "item-api".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "API".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: None,
            password: Some("api-secret".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let mut http_stream = UnixStream::connect(daemon.agent_socket_path()).await?;
    let open_line = encode_ndjson_line(&AgentEnvelope {
        v: 1,
        id: "agent-s11-http".to_owned(),
        session_id: "s11-http-session".to_owned(),
        request: AgentRequest::RunOpen {
            cap_ids: vec![CapId::new("api.read")?],
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::BaseUrl,
            env_refs: Vec::new(),
            lease_token: None,
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin: false,
            command: vec!["curl".to_owned()],
            vault_id: None,
        },
    })?;
    http_stream.write_all(open_line.as_bytes()).await?;
    let mut reader = BufReader::new(&mut http_stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let opened: AgentResponse = decode_ndjson_line(&resp_line)?;
    let Some(AgentResponsePayload::RunOpened(run_opened)) = opened.payload else {
        return Err(format!("expected RunOpened, got {opened:?}").into());
    };
    let base_url = run_opened
        .env
        .get("UPSTREAM_BASE_URL")
        .ok_or("missing UPSTREAM_BASE_URL")?
        .to_owned();

    let client = reqwest::Client::new();
    let before = client.get(format!("{base_url}/v1/check")).send().await?;
    assert_eq!(before.status(), reqwest::StatusCode::OK);

    daemon.state().unlock_with_master_key(mk)?;

    let after = client.get(format!("{base_url}/v1/check")).send().await?;
    assert_eq!(after.status(), reqwest::StatusCode::OK);

    drop(reader);
    drop(http_stream);
    daemon.shutdown().await;
    upstream_task.abort();
    Ok(())
}
