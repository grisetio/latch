use super::*;
use latch_crypto::totp::TotpConfig;
use latch_protocol::VaultItemListEntry;

const PASSWORD: &str = "synthetic-password";
const USER: &str = "synthetic-user";
const SEED: &str = "JBSWY3DPEHPK3PXP";
const SECRET: &str = "synthetic-hidden";
const INTERNAL: &str = "synthetic-internal";

fn login(id: &str) -> VaultItem {
    let mut item = fill_test_item(
        id,
        "https://Example.COM/PrivatePath",
        Some(USER),
        Some(PASSWORD),
        Some(SEED),
        None,
        &[("Key", SECRET), ("LaTcH.private", INTERNAL), ("empty", "")],
        false,
    );
    item.fields[0].field_type = 1;
    item.browser_fillable = false;
    item
}

fn note(id: &str, fields: &[(&str, &str)]) -> VaultItem {
    let mut item = fill_test_item(id, "", None, None, None, None, fields, false);
    item.cipher_type = 2;
    item.login = None;
    item.browser_fillable = false;
    item.notes = Some("private-note-body".to_owned());
    item
}

fn set_tier(item: &mut VaultItem, tier: &str) {
    item.fields.push(DecryptedField {
        name: "Latch.Approval_Tier".to_owned(),
        value: tier.to_owned(),
        field_type: 0,
    });
}

fn exec_cap(id: &str, item: &str, max_uses: Option<u32>) -> CapabilityConfig {
    let mut cap = static_browser_cap(id, item, None, ApprovalTier::SignedApproval);
    cap.verb = CapVerb::Exec;
    cap.browser_fillable = false;
    cap.default_max_uses = max_uses;
    cap.env_var = Some("TEST_TOKEN".to_owned());
    cap.vault_field = Some("password".to_owned());
    cap
}

fn approval(id: &str, max_uses: Option<u32>) -> TestResult<AgentRequest> {
    Ok(AgentRequest::RequestApproval {
        cap_id: CapId::new(id)?,
        verb: CapVerb::Exec,
        purpose: "test".to_owned(),
        host: None,
        methods: None,
        ttl_secs: None,
        max_uses,
    })
}

fn execute(id: &str, field: Option<&str>, env_var: Option<&str>) -> AgentRequest {
    release_request(None, Some(id), field, env_var, env_var.is_none())
}

fn check_secret(exec: &RedactedExecEnv, env: Option<&str>, expected: &str) {
    assert_eq!(exec.scrub_values, [expected]);
    if let Some(var) = env {
        assert_eq!(exec.env.len(), 1);
        assert_eq!(exec.env[var], expected);
        assert!(exec.stdin_secret.is_none());
    } else {
        assert!(exec.env.is_empty());
        assert_eq!(exec.stdin_secret.as_deref(), Some(expected));
    }
    assert!(!format!("{exec:?}").contains(expected));
}

fn check_redaction(text: &str) {
    for value in [
        PASSWORD,
        USER,
        SEED,
        SECRET,
        INTERNAL,
        "private-note-body",
        "private-argument",
        "PrivatePath",
    ] {
        assert!(!text.contains(value));
    }
}

async fn list(sock: &Path, query: Option<&str>) -> TestResult<Vec<VaultItemListEntry>> {
    let reply = rpc_agent(
        sock,
        AgentRequest::ListVaultItems {
            query: query.map(str::to_owned),
            refresh: true,
        },
    )
    .await?;
    check_redaction(&serde_json::to_string(&reply)?);
    let Some(AgentResponsePayload::VaultItems { items }) = reply.payload else {
        return Err("missing vault items".into());
    };
    Ok(items)
}

#[tokio::test]
async fn static_stdin_and_env_spend_the_signed_limit_shown_on_the_card() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let cards = Arc::new(Mutex::new(Vec::new()));
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        Arc::clone(&cards),
    )
    .await?;
    let daemon = browser_daemon(
        tmp.path(),
        vec![
            exec_cap("timed", "service", None),
            exec_cap("once", "service", Some(1)),
            exec_cap("three", "service", Some(3)),
        ],
    )
    .await?;
    let state = daemon.state();
    state.store_vault_item(&login("service"))?;
    let sock = daemon.agent_socket_path();
    for (id, requested, limit) in [
        ("timed", None, 100),
        ("once", Some(10), 1),
        ("three", None, 3),
        ("three", Some(2), 2),
        ("timed", Some(1), 1),
    ] {
        let reply = rpc_agent(sock, approval(id, requested)?).await?;
        let rid = reply.request_id.ok_or("no pending request")?;
        assert_eq!(
            state.pending_approvals.lock().map_err(|_| "poison")?[&rid].max_uses,
            Some(limit)
        );
        let grant = rpc_agent(
            sock,
            AgentRequest::WaitApproval {
                request_id: rid,
                timeout_secs: 10,
            },
        )
        .await?;
        let Some(AgentResponsePayload::LeaseGranted {
            lease,
            lease_token: Some(token),
        }) = grant.payload
        else {
            return Err("no signed lease".into());
        };
        assert_eq!(lease.remaining_uses, Some(limit));
        assert_eq!(
            cards
                .lock()
                .await
                .last()
                .ok_or("no card")?
                .capability
                .max_uses,
            limit
        );
        let cap = CapId::new(id)?;
        // Stdin delivery takes exactly one exec capability; env delivery opens a capability run.
        let request = |cap_ids, stdin| AgentRequest::RunOpen {
            cap_ids,
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::Auto,
            env_refs: Vec::new(),
            lease_token: Some(token.clone()),
            wait_timeout_secs: None,
            capture_id: None,
            item_id: None,
            field: None,
            env_var: None,
            stdin,
            command: vec!["demo".to_owned()],
            vault_id: None,
        };
        for caps in [vec![], vec![cap.clone(), cap.clone()]] {
            assert_eq!(
                rpc_agent(sock, request(caps, true)).await?.code,
                DecisionCode::Denied
            );
        }
        for i in 0..limit {
            let stdin = i % 2 == 0;
            let response = rpc_agent(sock, request(vec![cap.clone()], stdin)).await?;
            check_secret(
                &released_exec_env(response)?,
                (!stdin).then_some("TEST_TOKEN"),
                PASSWORD,
            );
        }
        assert_eq!(
            rpc_agent(sock, request(vec![cap], true)).await?.code,
            DecisionCode::Expired
        );
        assert!(state.active_leases().is_empty());
    }
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn discovery_and_execution_share_the_static_service_and_item_policy_boundary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(
        tmp.path(),
        vec![
            service_proxy_cap("api.proxy", "proxy", "api.example.com"),
            exec_cap("exec.test", "exec", None),
            static_browser_cap("browser.test", "browser", None, ApprovalTier::Auto),
        ],
    )
    .await?;
    let state = daemon.state();
    let sock = daemon.agent_socket_path();
    let doctor = rpc_admin(daemon.admin_socket_path(), AdminRequest::Doctor).await?;
    assert_eq!(doctor.details["default_vault_exec_tier"], "signed_approval");
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
        cfg.alias_providers = serde_json::from_value(serde_json::json!([{
            "id": "test", "kind": "duckduckgo", "vault_item_id": "alias"
        }]))?;
    }
    state.reload_policy()?;
    for id in ["proxy", "exec", "browser", "alias"] {
        state.store_vault_item(&login(id))?;
        let reply = rpc_agent(sock, execute(id, None, None)).await?;
        assert_eq!(reply.code, DecisionCode::Denied);
        assert!(
            reply
                .message
                .is_some_and(|s| s.contains("configured capability ID"))
        );
    }
    let mut denied = login("blocked");
    set_tier(&mut denied, "auto");
    set_tier(&mut denied, "deny");
    state.store_vault_item(&denied)?;
    let mut unsupported = login("unsupported");
    unsupported.cipher_type = 3;
    state.store_vault_item(&unsupported)?;
    state.store_vault_item(&note("empty", &[("LaTch.secret", INTERNAL), ("key", "")]))?;
    for id in ["blocked", "unsupported", "empty", "missing"] {
        assert_eq!(
            rpc_agent(sock, execute(id, None, None)).await?.code,
            DecisionCode::Denied
        );
    }
    let mut item = login("visible");
    item.name = "Primary".to_owned();
    item.login.as_mut().ok_or("missing login")?.uris.extend([
        DecryptedUri::domain_default("https://example.com:8443/path"),
        DecryptedUri::domain_default("https://other.example.com"),
    ]);
    state.store_vault_item(&item)?;
    let mut saved = note("note", &[("token", SECRET), ("LATCH.other", INTERNAL)]);
    saved.revision_date = "2026-12-10T23:30:00-01:00".to_owned();
    state.store_vault_item(&saved)?;
    let items = list(sock, Some("  ")).await?;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].kind, VaultItemKind::SecureNote);
    assert_eq!(items[0].fields, ["field:token"]);
    assert_eq!(items[1].item_id, "visible");
    assert_eq!(items[1].approval_tier, ApprovalTier::Auto);
    assert_eq!(items[1].kind, VaultItemKind::Login);
    assert_eq!(
        items[1].fields,
        ["username", "password", "totp", "field:Key"]
    );
    assert_eq!(items[1].hosts, ["example.com", "other.example.com"]);
    for q in [" prIMARY ", "Other.Example", "/PRIVATEpath"] {
        assert_eq!(list(sock, Some(q)).await?, items[1..]);
    }
    assert!(list(sock, Some(PASSWORD)).await?.is_empty());
    assert!(state.active_leases().is_empty());
    for id in 0..51 {
        let mut row = note(&format!("note-{id:02}"), &[("value", SECRET)]);
        row.name = if id == 50 { "a" } else { "b" }.to_owned();
        state.store_vault_item(&row)?;
    }
    let bounded = list(sock, None).await?;
    assert_eq!(bounded.len(), 50);
    assert_eq!(bounded[0].item_id, "note");
    assert_eq!(bounded[1].item_id, "visible");
    assert_eq!(bounded[2].item_id, "note-50");
    assert_eq!(bounded[3].item_id, "note-00");
    assert_eq!(bounded[49].item_id, "note-46");
    check_redaction(&std::fs::read_to_string(tmp.path().join("audit.jsonl"))?);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn vault_fields_deliver_only_the_selected_value_and_reject_invalid_requests_before_prompting()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let _keys = setup_enrolled_key(&tmp.path().join("keys"))?;
    let _relay = UnixListener::bind(tmp.path().join("elevation.sock"))?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let state = daemon.state();
    let sock = daemon.agent_socket_path();
    state.store_vault_item(&login("test"))?;
    let mut broken = login("broken");
    let login = broken.login.as_mut().ok_or("missing login")?;
    login.totp = Some("invalid!seed".to_owned());
    login.password = Some(String::new());
    state.store_vault_item(&broken)?;
    state.store_vault_item(&note(
        "multi",
        &[
            ("key", SECRET),
            ("other", PASSWORD),
            ("latch.private", INTERNAL),
        ],
    ))?;
    state.store_vault_item(&note(
        "ambiguous",
        &[("token", SECRET), ("value", PASSWORD)],
    ))?;
    let mut invalid = vec![
        execute("", None, None),
        execute("test", None, Some("LD_PRELOAD")),
        execute("test", Some("field:key"), None),
        execute("test", Some("Key"), None),
        execute("test", Some("latch.private"), None),
        execute("test", Some("field:LaTcH.private"), None),
        execute("test", Some("field:empty"), None),
        execute("broken", None, None),
        execute("broken", Some("totp"), None),
        execute("ambiguous", None, None),
    ];
    for (var, stdin, command) in [
        (None, false, "test"),
        (Some("VAR"), true, "test"),
        (None, true, ""),
    ] {
        let mut req = execute("test", None, var);
        if let AgentRequest::RunOpen {
            stdin: mode,
            command: argv,
            ..
        } = &mut req
        {
            *mode = stdin;
            *argv = vec![command.to_owned()];
        }
        invalid.push(req);
    }
    for req in invalid {
        let result = rpc_agent(sock, req).await?;
        assert_eq!(result.code, DecisionCode::Denied);
        check_redaction(&serde_json::to_string(&result)?);
    }
    let ambiguous = rpc_agent(sock, execute("multi", None, None)).await?;
    assert_eq!(ambiguous.code, DecisionCode::Denied);
    let message = ambiguous.message.ok_or("no available fields")?;
    assert!(message.contains("field:key") && message.contains("field:other"));
    assert!(!message.contains("latch.private"));
    check_redaction(&message);
    assert!(
        state
            .pending_approvals
            .lock()
            .map_err(|_| "poison")?
            .is_empty()
    );
    assert!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .dynamic_rule_ids()
            .is_empty()
    );

    state
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .default_vault_exec_tier = ApprovalTier::Auto;
    state.reload_policy()?;
    state.store_vault_item(&note(
        "single",
        &[("LATCH.ignore", INTERNAL), ("key", SECRET), ("empty", "")],
    ))?;
    state.store_vault_item(&note("prefer", &[("other", PASSWORD), ("token", SECRET)]))?;
    for (id, field, var, expected) in [
        ("test", None, None, PASSWORD),
        ("test", Some("password"), Some("API_TOKEN"), PASSWORD),
        ("test", Some("field:Key"), Some("KEY"), SECRET),
        ("single", None, None, SECRET),
        ("prefer", None, Some("TOKEN"), SECRET),
        ("multi", Some("field:other"), None, PASSWORD),
    ] {
        check_secret(
            &released_exec_env(rpc_agent(sock, execute(id, field, var)).await?)?,
            var,
            expected,
        );
    }
    let username =
        released_exec_env(rpc_agent(sock, execute("test", Some("username"), None)).await?)?;
    assert_eq!(username.stdin_secret.as_deref(), Some(USER));
    assert!(username.env.is_empty() && username.scrub_values.is_empty());
    let before = chrono::Utc::now().timestamp();
    let response = released_exec_env(rpc_agent(sock, execute("test", Some("totp"), None)).await?)?;
    let after = chrono::Utc::now().timestamp();
    let code = response.stdin_secret.as_deref().ok_or("missing TOTP")?;
    let config = TotpConfig::parse(SEED)?;
    assert!(
        (before..=after).any(|time| config.generate_at(time as u64).as_deref().ok() == Some(code))
    );
    check_secret(&response, None, code);
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    check_redaction(&audit);
    assert!(
        audit
            .lines()
            .any(|line| line.contains("\"cap_id\":\"latch.vault_exec.test\"")
                && line.contains("\"dest_host\":\"test\"")
                && line.contains("\"method\":\"totp\"")
                && line.contains("\"decision\":\"ok\""))
    );
    assert!(state.catalog().is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn signed_execution_reuses_the_field_binding_and_rechecks_after_revoke_reload_or_lock()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let cards = Arc::new(Mutex::new(Vec::new()));
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        Arc::clone(&cards),
    )
    .await?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let state = daemon.state();
    let sock = daemon.agent_socket_path();
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .default_vault_exec_tier = ApprovalTier::Auto;
    state.reload_policy()?;
    let mut item = login("signed");
    item.name = "Demo\n\u{202e}Login".to_owned();
    set_tier(&mut item, "signed_approval");
    state.store_vault_item(&item)?;
    assert_eq!(
        list(sock, None).await?[0].approval_tier,
        ApprovalTier::SignedApproval
    );
    let mut signed = execute("signed", None, Some("KEY"));
    if let AgentRequest::RunOpen {
        wait_timeout_secs, ..
    } = &mut signed
    {
        *wait_timeout_secs = Some(10);
    }
    check_secret(
        &released_exec_env(rpc_agent(sock, signed.clone()).await?)?,
        Some("KEY"),
        PASSWORD,
    );
    item.login.as_mut().ok_or("no login")?.password = Some("rotated-password".to_owned());
    state.store_vault_item(&item)?;
    for _ in 0..8 {
        check_secret(
            &released_exec_env(rpc_agent(sock, execute("signed", Some("password"), None)).await?)?,
            None,
            "rotated-password",
        );
    }
    assert_eq!(state.active_leases()[0].remaining_uses, Some(91));
    assert!(state.catalog().is_empty());
    {
        let cards = cards.lock().await;
        assert_eq!(cards.len(), 1);
        let card = &cards[0].capability;
        assert_eq!(card.id.as_str(), "latch.vault_exec.signed");
        assert_eq!(
            card.target,
            "item=DemoLogin (signed) field=password mode=env:KEY cmd=demoprogram"
        );
        assert_eq!((card.max_uses, card.lease_ttl_secs), (100, 300));
    }
    // The count also covers a run grant whose connection latchd has not reaped yet.
    assert_eq!(state.active_leases().len(), 1);
    assert!(state.revoke_thread("agent-inspection") >= 1);
    assert!(state.active_leases().is_empty());
    assert_eq!(
        rpc_agent(sock, signed.clone()).await?.code,
        DecisionCode::Ok
    );
    assert_eq!(cards.lock().await.len(), 2);
    state.reload_policy()?;
    assert!(state.active_leases().is_empty());
    assert_eq!(
        rpc_agent(sock, signed.clone()).await?.code,
        DecisionCode::Ok
    );
    assert_eq!(cards.lock().await.len(), 3);
    let mut denied = item.clone();
    set_tier(&mut denied, "deny");
    state.store_vault_item(&denied)?;
    assert!(state.active_leases().is_empty());
    assert_eq!(
        rpc_agent(sock, signed.clone()).await?.code,
        DecisionCode::Denied
    );
    state.store_vault_item(&item)?;
    assert_eq!(
        rpc_agent(sock, signed.clone()).await?.code,
        DecisionCode::Ok
    );
    assert_eq!(cards.lock().await.len(), 4);
    state.lock_vault();
    assert!(state.active_leases().is_empty());
    assert!(
        state
            .cap_table
            .lock()
            .map_err(|_| "poison")?
            .dynamic_rule_ids()
            .is_empty()
    );
    assert_eq!(
        rpc_agent(sock, signed).await?.code,
        DecisionCode::BrokerDown
    );
    assert_eq!(
        rpc_agent(
            sock,
            AgentRequest::ListVaultItems {
                query: None,
                refresh: false
            }
        )
        .await?
        .code,
        DecisionCode::BrokerDown
    );
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    check_redaction(&audit);
    assert!(!audit.contains("rotated-password"));
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn pending_approval_is_field_and_session_bound_and_cannot_override_a_new_static_binding()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let _relay = UnixListener::bind(tmp.path().join("elevation.sock"))?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let state = daemon.state();
    let sock = daemon.agent_socket_path();
    let mut item = login("policy");
    set_tier(&mut item, "auto");
    state.store_vault_item(&item)?;
    assert_eq!(
        list(sock, None).await?[0].approval_tier,
        ApprovalTier::SignedApproval
    );
    let password = execute("policy", None, None);
    let custom = execute("policy", Some("field:Key"), None);
    let (first, retry) = tokio::join!(
        rpc_agent(sock, password.clone()),
        rpc_agent(sock, execute("policy", Some("password"), Some("KEY")))
    );
    let first = first?;
    assert_eq!(first.code, DecisionCode::NeedsApproval);
    assert_eq!(first.request_id, retry?.request_id);
    let rid = first.request_id.ok_or("missing request")?;
    let other = rpc_agent(sock, custom.clone())
        .await?
        .request_id
        .ok_or("no second field")?;
    let another = rpc_agent_as(sock, "other", password.clone())
        .await?
        .request_id
        .ok_or("no second session")?;
    assert_ne!(other, rid);
    assert_ne!(another, rid);
    assert_eq!(
        rpc_agent(sock, approval("latch.vault_exec.policy", None)?)
            .await?
            .code,
        DecisionCode::Denied
    );
    assert_eq!(
        state.pending_approvals.lock().map_err(|_| "poison")?.len(),
        3
    );
    let approve = |rid: &str| -> TestResult {
        let payload = state.pending_payload_bytes(rid).ok_or("no card")?;
        let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload));
        state.deliver_signed_approval(
            rid,
            &b64::encode(&payload),
            &ApprovalResponse {
                key_id: kid.clone(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        )?;
        Ok(())
    };
    approve(&rid)?;
    let granted = rpc_agent(
        sock,
        AgentRequest::WaitApproval {
            request_id: rid,
            timeout_secs: 1,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease_token: Some(token),
        ..
    }) = granted.payload
    else {
        return Err("missing vault execution token".into());
    };
    let with_token = |mut req: AgentRequest| {
        if let AgentRequest::RunOpen { lease_token, .. } = &mut req {
            *lease_token = Some(token.clone());
        }
        req
    };
    assert_ne!(
        rpc_agent(sock, with_token(custom.clone())).await?.code,
        DecisionCode::Ok
    );
    assert_ne!(
        rpc_agent_as(sock, "other", with_token(password.clone()))
            .await?
            .code,
        DecisionCode::Ok
    );
    check_secret(
        &released_exec_env(rpc_agent(sock, with_token(password.clone())).await?)?,
        None,
        PASSWORD,
    );
    assert_eq!(state.active_leases()[0].remaining_uses, Some(99));
    state.revoke_thread("other");
    assert!(approve(&another).is_err());
    assert_eq!(
        rpc_agent(sock, custom).await?.request_id.as_deref(),
        Some(other.as_str())
    );
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .capabilities
        .push(exec_cap("static", "policy", None));
    state.reload_policy()?;
    assert!(approve(&other).is_err());
    assert!(state.active_leases().is_empty());
    assert_eq!(
        rpc_agent(sock, with_token(password)).await?.code,
        DecisionCode::Denied
    );
    assert!(list(sock, None).await?.is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn bitwarden_refresh_and_item_misses_share_the_sync_rate_limit() -> TestResult {
    for discover_first in [true, false] {
        let tmp = tempfile::tempdir()?;
        let email = "test@example.com";
        let master = "synthetic-only-master";
        let (key, remote) = personal_write_fixture(email, master, "folder")?;
        let app = mock_write_api(Arc::clone(&remote));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let daemon = browser_daemon(tmp.path(), vec![]).await?;
        let sock = daemon.agent_socket_path();
        let state = daemon.state();
        {
            let mut cfg = state.config.write().map_err(|_| "poison")?;
            cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
            cfg.vault = Some(VaultConfig {
                backend: VaultBackend::Bitwarden,
            });
            cfg.bitwarden = Some(serde_json::from_value(serde_json::json!({
                "base_url":format!("http://{addr}"), "device_identifier":"vault-exec-test",
                "email":email, "allowed_folder_ids":["folder"], "test_kdf_policy":true
            }))?);
        }
        state
            .sync_bitwarden(
                Some(BitwardenSyncCredentials {
                    master_password: Some(master.to_owned()),
                    api_client_id: Some(API_ID.to_owned()),
                    api_client_secret: Some(API_SECRET.to_owned()),
                }),
                true,
            )
            .await?;
        let remote_item = |id: &str| -> TestResult<SyncCipher> {
            let mut item =
                personal_sync_cipher(&key, id, 1, Some(("https://example.com", None)), None)?;
            item.folder_id = Some("folder".to_owned());
            Ok(item)
        };
        remote
            .lock()
            .await
            .sync_response
            .ciphers
            .push(remote_item("fresh")?);
        let cached = rpc_agent(
            sock,
            AgentRequest::ListVaultItems {
                query: None,
                refresh: false,
            },
        )
        .await?;
        assert!(
            matches!(cached.payload, Some(AgentResponsePayload::VaultItems {items}) if items.is_empty())
        );
        if discover_first {
            assert_eq!(list(sock, None).await?[0].item_id, "fresh");
        }
        let reply = rpc_agent(sock, execute("fresh", None, None)).await?;
        check_secret(&released_exec_env(reply)?, None, "fresh-pw");
        remote
            .lock()
            .await
            .sync_response
            .ciphers
            .push(remote_item("newer")?);
        assert_eq!(list(sock, None).await?.len(), 1);
        assert_eq!(
            rpc_agent(sock, execute("newer", None, None)).await?.code,
            DecisionCode::Denied
        );
        daemon.shutdown().await;
        server.abort();
    }
    Ok(())
}
