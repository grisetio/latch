use super::*;
use latch_daemon::VaultProviderConfig;
use latch_protocol::BackupMaterial;
use latch_proxy::CredentialInjection;

fn login(id: &str, password: &str) -> VaultItem {
    fill_test_item(
        id,
        "https://example.com",
        Some("login"),
        Some(password),
        None,
        None,
        &[],
        false,
    )
}

#[tokio::test]
async fn implicit_vault_discovery_direct_and_uri_access_agree() -> TestResult {
    let local = tempfile::tempdir()?;
    check_implicit_vault(config(local.path())).await?;
    let bw = tempfile::tempdir()?;
    check_implicit_vault(bitwarden_config(bw.path(), "127.0.0.1:1234".parse()?)).await
}

async fn check_implicit_vault(mut cfg: DaemonConfig) -> TestResult {
    let backend = cfg.effective_vault_backend();
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    let daemon = start(cfg).await?;
    let mut item = login("X", "primary");
    if backend == VaultBackend::Bitwarden {
        item.folder_id = Some("personal".into());
    }
    daemon.state().store_vault_item(&item)?;
    let sock = daemon.agent_socket_path();
    let list = rpc_agent(
        sock,
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        },
    )
    .await?;
    let Some(AgentResponsePayload::VaultItems { items }) = list.payload else {
        return Err("list".into());
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].vault_id.as_deref(), Some("default"));
    let mut direct = BufReader::new(UnixStream::connect(sock).await?);
    let result = exchange(&mut direct, json!({
        "op":"run_open", "v":1, "id":"direct", "session_id":"same", "cap_ids":[],
        "item_id":items[0].item_id, "vault_id":items[0].vault_id, "stdin":true, "command":["test"]
    })).await?;
    assert_eq!(result["payload"]["exec_env"]["stdin_secret"], "primary");
    let mut lease = None;
    for uri in [
        "latch://default/X/password",
        "latch://X/password",
        &format!("latch://{}/X/password", backend.as_str()),
    ] {
        let mut wire = BufReader::new(UnixStream::connect(sock).await?);
        let result = exchange(
            &mut wire,
            json!({
                "op":"run_open", "v":1, "id":"ref", "session_id":"same", "cap_ids":[],
                "env_refs":[{"env_var":"VALUE", "secret_ref":uri}]
            }),
        )
        .await?;
        assert_eq!(result["code"], "ok", "{uri}: {:?}", result["message"]);
        assert_eq!(result["payload"]["exec_env"]["env"]["VALUE"], "primary");
        let id = result["payload"]["lease_ids"][0].as_str().ok_or("lease")?;
        assert_eq!(lease.get_or_insert_with(|| id.to_owned()), id);
    }
    daemon.shutdown().await;
    Ok(())
}

#[test]
fn primary_vault_names_cannot_shadow_other_providers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    for backend in [VaultBackend::Local, VaultBackend::Bitwarden] {
        cfg.vault = Some(VaultConfig { backend });
        for id in [backend.as_str(), "default"] {
            cfg.vaults = vec![VaultProviderConfig::Exec {
                id: id.into(),
                command: "/bin/false".into(),
                args: vec![],
                default: false,
            }];
            assert!(cfg.validate().is_err(), "exec named {id}");
            cfg.vaults = vec![VaultProviderConfig::Deadbolt {
                id: id.into(),
                socket_path: None,
                default: true,
            }];
            assert!(cfg.validate().is_err(), "deadbolt named {id}");
        }
    }
    cfg.vault = Some(VaultConfig {
        backend: VaultBackend::Local,
    });
    cfg.vaults = vec![VaultProviderConfig::Local {
        id: "default".into(),
        default: false,
    }];
    assert!(cfg.validate().is_err());
    cfg.vaults = vec![VaultProviderConfig::Local {
        id: "default".into(),
        default: true,
    }];
    cfg.validate()?;
    Ok(())
}

#[tokio::test]
async fn primary_vault_has_one_identity_for_references_items_and_discovery() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    cfg.vaults.push(VaultProviderConfig::Local {
        id: "other".into(),
        default: false,
    });
    cfg.vaults.push(VaultProviderConfig::Local {
        id: "work".into(),
        default: true,
    });
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&login("X", "primary"))?;
    // A literal row from a previous configuration must not shadow the alias.
    let db = shared_store(&daemon)?;
    latch_vault::write_local_row(
        &*db.lock().map_err(|_| "poison")?,
        "work",
        &login("X", "shadow").into(),
    )?;
    let sock = daemon.agent_socket_path();
    let mut refs = BufReader::new(UnixStream::connect(sock).await?);
    let result = exchange(
        &mut refs,
        json!({"op":"run_open","v":1,"id":"refs","session_id":"same",
        "cap_ids":[],"env_refs":[{"env_var":"VALUE","secret_ref":"latch://work/X/password"}]}),
    )
    .await?;
    assert_eq!(result["payload"]["exec_env"]["env"]["VALUE"], "primary");
    let mut direct = BufReader::new(UnixStream::connect(sock).await?);
    let result = exchange(
        &mut direct,
        json!({"op":"run_open","v":1,"id":"direct","session_id":"same",
        "cap_ids":[],"item_id":"X","vault_id":"work","stdin":true,"command":["test"]}),
    )
    .await?;
    assert_eq!(
        result["payload"]["exec_env"]["stdin_secret"], "primary",
        "{:?}",
        result["message"]
    );
    let list = rpc_agent(
        sock,
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        },
    )
    .await?;
    let Some(AgentResponsePayload::VaultItems { items }) = list.payload else {
        return Err("list".into());
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].vault_id.as_deref(), Some("work"));
    assert_eq!(items[0].item_id, "X");
    let request = browser_list("https://example.com", &["password"]);
    let list = daemon
        .state()
        .browser_list_for_origin(&request)
        .await
        .map_err(|e| e.message)?;
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].vault_id.as_deref(), Some("work"));
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn static_browser_and_passkey_approval_is_vault_specific() -> TestResult {
    let tmp = tempfile::tempdir()?;
    setup_enrolled_key(&tmp.path().join("keys"))?;
    let origin = "https://example.com";
    let mut cfg = config(tmp.path());
    let cap = static_browser_cap("site.fill", "shared-id", Some(origin), ApprovalTier::Auto);
    let mut sign = cap.clone();
    sign.id = "site.sign".into();
    sign.verb = CapVerb::BrowserPasskey;
    cfg.capabilities = vec![cap, sign];
    let daemon = start(cfg).await?;
    let item = fill_test_item(
        "shared-id",
        origin,
        Some("user"),
        Some("password"),
        None,
        Some("example.com"),
        &[],
        false,
    );
    daemon.state().store_vault_item(&item)?;
    let db = shared_store(&daemon)?;
    latch_vault::write_local_row(&*db.lock().map_err(|_| "poison")?, "work", &item.into())?;
    for field in ["password", "passkey"] {
        let items = browser_summaries(
            daemon.browser_socket_path().ok_or("browser")?,
            origin,
            &[field],
        )
        .await?;
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(
                item.requires_approval,
                item.vault_id.as_deref() == Some("work"),
                "{field}"
            );
        }
    }
    let mut fill = browser_fill(origin, "shared-id", &["password"]);
    fill.vault_id = Some("work".into());
    let result = daemon.state().browser_resolve_fill(42, &fill).await;
    assert!(
        matches!(result, ResolveFillResponse::Err(e) if e.code == FillFailureCode::NeedsApproval)
    );
    let sign = browser_passkey(&fill, "example.com");
    let result = daemon.state().browser_sign_passkey(42, &sign).await;
    assert!(
        matches!(result, SignPasskeyResponse::Err(e) if e.code == FillFailureCode::NeedsApproval)
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn named_service_and_alias_bindings_leave_same_id_in_primary_available() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.daemon.default_vault_exec_tier = ApprovalTier::Auto;
    for (id, default) in [("personal", true), ("work", false)] {
        cfg.vaults.push(VaultProviderConfig::Local {
            id: id.into(),
            default,
        });
    }
    let mut cap = static_browser_cap("tool.exec", "shared", None, ApprovalTier::Auto);
    cap.verb = CapVerb::Exec;
    cap.env_var = Some("WORK".into());
    cap.vault_id = Some("work".into());
    cfg.capabilities.push(cap);
    cfg.alias_providers.push(serde_json::from_value(json!({
        "kind":"duckduckgo", "id":"duck", "vault_id":"work", "vault_item_id":"alias"
    }))?);
    let daemon = start(cfg).await?;
    let db = shared_store(&daemon)?;
    for id in ["shared", "alias"] {
        daemon
            .state()
            .store_vault_item(&login(id, "personal-value"))?;
        latch_vault::write_local_row(
            &*db.lock().map_err(|_| "poison")?,
            "work",
            &login(id, "work-value").into(),
        )?;
    }
    daemon.state().rebuild_runtime_bindings()?;
    let sock = daemon.agent_socket_path();
    let result = rpc_agent(
        sock,
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        },
    )
    .await?;
    let Some(AgentResponsePayload::VaultItems { items }) = result.payload else {
        return Err("list".into());
    };
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|i| i.vault_id.as_deref() == Some("personal"))
    );
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let request = json!({
        "op":"run_open", "id":"service", "v":1, "session_id":"service", "cap_ids":["tool.exec"],
        "env_refs":[
            {"env_var":"PERSONAL", "secret_ref":"latch://personal/shared/password"},
            {"env_var":"OTHER", "secret_ref":"latch://personal/alias/password"}
        ]
    });
    let result = exchange(&mut wire, request).await?;
    assert_eq!(result["code"], "ok", "{:?}", result["message"]);
    let env = &result["payload"]["exec_env"]["env"];
    assert_eq!(env["WORK"], "work-value");
    assert_eq!(env["PERSONAL"], "personal-value");
    assert_eq!(env["OTHER"], "personal-value");
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn password_merge_preserves_bitwarden_never() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    cfg.daemon.default_browser_fill_tier = ApprovalTier::Auto;
    let daemon = start(cfg).await?;
    let mut item = login("local-1234", "before");
    item.login.as_mut().ok_or("login")?.uris[0].match_type = Some(5);
    daemon.state().store_vault_item(&item)?;
    daemon
        .state()
        .secret_set(
            1,
            item.id.clone(),
            None,
            vec![],
            None,
            Some("after".into()),
            None,
            None,
            BTreeMap::new(),
            None,
            false,
        )
        .map_err(|e| e.1)?;
    let origin = "https://example.com";
    assert!(
        browser_summaries(
            daemon.browser_socket_path().ok_or("browser")?,
            origin,
            &["password"]
        )
        .await?
        .is_empty()
    );
    assert!(matches!(
        daemon
            .state()
            .browser_resolve_fill(42, &browser_fill(origin, &item.id, &["password"]))
            .await,
        ResolveFillResponse::Err(_)
    ));
    let db = shared_store(&daemon)?;
    let saved = load_cached_item(&*db.lock().map_err(|_| "poison")?, &item.id)?.ok_or("item")?;
    let saved = saved.login.as_ref().ok_or("login")?;
    assert_eq!(saved.password.as_deref(), Some("after"));
    assert_eq!(saved.uris[0].match_type, Some(5));
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn basic_empty_password_has_identical_implicit_and_explicit_headers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let cap = loopback_cap(1234, AuthScheme::Basic);
    let mut explicit = cap.clone();
    explicit.id = "explicit".into();
    explicit.service_prefix = Some("explicit".into());
    explicit.vault_field = Some("password".into());
    cfg.capabilities = vec![cap, explicit];
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "login",
        "",
        Some("alice"),
        Some(""),
        None,
        None,
        &[],
        false,
    ))?;
    for route in ["svc", "explicit"] {
        let routing = daemon.state().proxy_routing.read().map_err(|_| "routes")?;
        let CredentialInjection::InjectHeader {
            header_name,
            prefix,
            secret,
            ..
        } = &routing.reverse_routes[route].injection
        else {
            return Err(format!("missing Basic injection for {route}").into());
        };
        assert_eq!(header_name, "Authorization");
        assert_eq!(format!("{prefix}{}", secret.as_str()), "Basic YWxpY2U6");
    }
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn basic_rejects_malformed_precomposed_field() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let mut cap = loopback_cap(1234, AuthScheme::Basic);
    cap.vault_field = Some("custom".into());
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "login",
        "",
        None,
        None,
        None,
        None,
        &[("custom", "missing-colon")],
        false,
    ))?;
    assert!(matches!(
        daemon
            .state()
            .proxy_routing
            .read()
            .map_err(|_| "routes")?
            .reverse_routes["svc"]
            .injection,
        CredentialInjection::None
    ));
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn sole_cancel_allows_terminal_approval_until_deadline() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let mut cfg = config(tmp.path());
    let cancel = r#"read -r request && printf '%s\n' '{"type":"cancel","reason":"FIDO2 token requires interactive PIN; run latch approve <request_id>"}'"#;
    cfg.approvers.push(ApproverConfig::Exec {
        name: "pin".into(),
        command: "/bin/sh".into(),
        args: vec!["-c".into(), cancel.into()],
    });
    let mut cap = service_proxy_cap("signed", "login", "api.example.com");
    cap.approval_tier = ApprovalTier::SignedApproval;
    cfg.capabilities.push(cap);
    let daemon = start(cfg).await?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let request = json!({
        "op":"run_open", "v":1, "id":"o", "cap_ids":["signed"],
        "session_id":"pin", "wait_timeout_secs":1
    });
    let pending = exchange(&mut wire, request).await?;
    assert_eq!(
        pending["code"], "needs_approval",
        "{:?}",
        pending["message"]
    );
    assert!(
        pending["message"]
            .as_str()
            .is_some_and(|s| s.contains("interactive PIN"))
    );
    let request_id = pending["request_id"].as_str().ok_or("id")?.to_owned();
    let timeout = rpc_agent_as(
        daemon.agent_socket_path(),
        "pin",
        AgentRequest::WaitApproval {
            request_id: request_id.clone(),
            timeout_secs: 1,
        },
    )
    .await?;
    assert!(
        timeout
            .message
            .is_some_and(|m| m.contains(&format!("latch approve {request_id}")))
    );
    let admin = daemon.admin_socket_path();
    let pending = rpc_admin(
        admin,
        AdminRequest::GetPendingApproval {
            request_id: request_id.clone(),
        },
    )
    .await?;
    let Some(AdminResponsePayload::PendingApprovalPayload { payload_b64url, .. }) = pending.payload
    else {
        return Err("missing approval".into());
    };
    let bytes = b64::decode(&payload_b64url).ok_or("payload")?;
    let signature: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &bytes));
    let delivered = rpc_admin(
        admin,
        AdminRequest::DeliverApproval {
            request_id,
            payload_b64url,
            response: ApprovalResponse {
                key_id: kid,
                alg: "es256-der".into(),
                signature: b64::encode(signature.as_bytes()),
                webauthn: None,
            },
        },
    )
    .await?;
    assert!(delivered.ok, "{:?}", delivered.message);
    daemon.shutdown().await;
    Ok(())
}

async fn approve_next(
    sock: &Path,
    wire: &mut Wire,
    req: &mut Value,
) -> TestResult<latch_protocol::LeaseSummary> {
    let pending = exchange(wire, req.clone()).await?;
    assert_eq!(
        pending["code"], "needs_approval",
        "{:?}",
        pending["message"]
    );
    let grant = rpc_agent_as(
        sock,
        req["session_id"].as_str().ok_or("session")?,
        AgentRequest::WaitApproval {
            request_id: pending["request_id"].as_str().ok_or("approval")?.into(),
            timeout_secs: 5,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease,
        lease_token: Some(token),
    }) = grant.payload
    else {
        return Err("lease".into());
    };
    req["lease_token"] = json!(token);
    Ok(lease)
}

async fn retry_dynamic(mixed: bool, route: bool) -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approval");
    let cards = Arc::new(Mutex::new(Vec::new()));
    let _stop = spawn_mock_relay(&socket, sk, kid, cards.clone()).await?;
    let mut cfg = config(tmp.path());
    cfg.approvers.push(relay(&socket));
    let mut auto = service_proxy_cap("auto", "static", "a.example.com");
    auto.service_prefix = Some("auto".into());
    auto.base_url_env = Some("STATIC_URL".into());
    cfg.capabilities.push(auto);
    let daemon = start(cfg).await?;
    daemon
        .state()
        .store_vault_item(&login("login", "dynamic-value"))?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut req = json!({"op":"run_open","v":1,"id":"o","session_id":"retry","cap_ids":[]});
    if mixed {
        req["cap_ids"] = json!(["auto"]);
    }
    let server = if route {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        req["adhoc_routes"] = json!([{
            "alias":"data", "upstream_url":origin, "auth_scheme":"bearer",
            "secret_ref":"latch://login/password", "base_url_env":"API_URL", "methods":["GET"]
        }]);
        let app = Router::new().route(
            "/data",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("Authorization")
                    .is_some_and(|h| h == "Bearer dynamic-value")
                {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        );
        Some(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }))
    } else {
        req["env_refs"] = json!([{"env_var":"VALUE","secret_ref":"latch://login/password"}]);
        None
    };
    let lease = approve_next(sock, &mut wire, &mut req).await?;
    for change in ["token", "session", "binding"] {
        let mut bad = req.clone();
        match change {
            "token" => bad["lease_token"] = json!(b64::encode(&[0x5a; 32])),
            "session" => bad["session_id"] = json!("foreign"),
            _ if route => bad["adhoc_routes"][0]["alias"] = json!("other"),
            _ => bad["env_refs"][0]["env_var"] = json!("OTHER"),
        }
        assert_eq!(
            exchange(&mut wire, bad).await?["code"],
            "denied",
            "{change}"
        );
    }
    let opened = exchange(&mut wire, req).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    assert!(
        opened["payload"]["lease_ids"]
            .as_array()
            .is_some_and(|ids| ids.contains(&json!(lease.lease_id)))
    );
    if let Some(server) = server {
        let base = opened["payload"]["env"]["API_URL"]
            .as_str()
            .ok_or("route URL")?;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(format!("{base}/data"))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        server.abort();
    } else {
        assert_eq!(
            opened["payload"]["exec_env"]["env"]["VALUE"],
            "dynamic-value"
        );
    }
    let used = daemon
        .state()
        .active_leases()
        .into_iter()
        .find(|l| l.lease_id == lease.lease_id)
        .ok_or("consumed the entire lease")?;
    assert_eq!(
        used.remaining_uses,
        lease.remaining_uses.map(|uses| uses - 1)
    );
    assert_eq!(cards.lock().await.len(), 1);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn route_retry_accepts_wait_lease() -> TestResult {
    retry_dynamic(false, true).await
}
#[tokio::test]
async fn mixed_route_retry_accepts_wait_lease() -> TestResult {
    retry_dynamic(true, true).await
}
#[tokio::test]
async fn mixed_env_retry_accepts_wait_lease() -> TestResult {
    retry_dynamic(true, false).await
}

async fn signed_run_fixture(path: &Path) -> TestResult<(DaemonHandle, oneshot::Sender<()>)> {
    let (sk, kid) = setup_enrolled_key(&path.join("keys"))?;
    let socket = path.join("approval");
    let stop = spawn_mock_relay(&socket, sk, kid, Arc::default()).await?;
    let mut cfg = config(path);
    cfg.approvers.push(relay(&socket));
    for (id, host) in [("first", "a.example.com"), ("second", "b.example.com")] {
        let mut cap = service_proxy_cap(id, id, host);
        cap.approval_tier = ApprovalTier::SignedApproval;
        cfg.capabilities.push(cap);
    }
    let mut exec = static_browser_cap("tool", "static", None, ApprovalTier::SignedApproval);
    exec.verb = CapVerb::Exec;
    exec.env_var = Some("STATIC_VALUE".into());
    cfg.capabilities.push(exec);
    let daemon = start(cfg).await?;
    daemon
        .state()
        .store_vault_item(&login("static", "static-value"))?;
    daemon
        .state()
        .store_vault_item(&login("login", "dynamic-value"))?;
    Ok((daemon, stop))
}

#[tokio::test]
async fn two_signed_static_routes_reuse_both_approved_leases() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (daemon, _stop) = signed_run_fixture(tmp.path()).await?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut req = json!({"op":"run_open", "v":1, "id":"o", "session_id":"retry", "cap_ids":["first","second"]});
    let first = approve_next(sock, &mut wire, &mut req).await?;
    let first_token = req["lease_token"].clone();
    let second = approve_next(sock, &mut wire, &mut req).await?;
    assert_eq!(first.cap_id.as_str(), "first");
    assert_eq!(second.cap_id.as_str(), "second");
    let opened = exchange(&mut wire, req.clone()).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    assert_eq!(
        opened["payload"]["lease_ids"],
        json!([first.lease_id, second.lease_id])
    );
    let proxy = url::Url::parse(opened["payload"]["proxy_url"].as_str().ok_or("proxy")?)?;
    let run = daemon
        .state()
        .run_registry
        .lookup_token(proxy.password().ok_or("token")?)
        .ok_or("run")?;
    assert_eq!(run.forward_routes[0].lease_token, first_token);
    assert_eq!(run.forward_routes[1].lease_token, req["lease_token"]);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn signed_static_exec_survives_env_ref_approval_retry() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (daemon, _stop) = signed_run_fixture(tmp.path()).await?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut req = json!({"op":"run_open", "v":1, "id":"o", "session_id":"retry", "cap_ids":["tool"],
        "env_refs":[{"env_var":"VALUE", "secret_ref":"latch://login/password"}]});
    let first = approve_next(sock, &mut wire, &mut req).await?;
    assert_eq!(first.cap_id.as_str(), "tool");
    assert_eq!(first.remaining_uses, Some(1));
    let second = approve_next(sock, &mut wire, &mut req).await?;
    let opened = exchange(&mut wire, req).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    assert_eq!(
        opened["payload"]["lease_ids"],
        json!([first.lease_id, second.lease_id])
    );
    assert_eq!(
        opened["payload"]["exec_env"]["env"],
        json!({"STATIC_VALUE":"static-value","VALUE":"dynamic-value"})
    );
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn two_signed_env_refs_spend_only_after_both_approvals() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (daemon, _stop) = signed_run_fixture(tmp.path()).await?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut req = json!({"op":"run_open", "v":1, "id":"o", "session_id":"retry", "cap_ids":[],
        "env_refs":[{"env_var":"FIRST", "secret_ref":"latch://login/username"},
                    {"env_var":"SECOND", "secret_ref":"latch://login/password"}]});
    let first = approve_next(sock, &mut wire, &mut req).await?;
    let second = approve_next(sock, &mut wire, &mut req).await?;
    let uses = || {
        daemon
            .state()
            .active_leases()
            .iter()
            .map(|l| l.remaining_uses)
            .collect::<Vec<_>>()
    };
    assert_eq!(uses(), [Some(100), Some(100)]);
    let opened = exchange(&mut wire, req).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    assert_eq!(
        opened["payload"]["lease_ids"],
        json!([first.lease_id, second.lease_id])
    );
    assert_eq!(uses(), [Some(99), Some(99)]);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn unrelated_write_preserves_reveal_approvals() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (daemon, _stop) = signed_run_fixture(tmp.path()).await?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let mut helper = json!({"op":"credential_helper", "v":1, "id":"c", "session_id":"retry",
        "protocol":"https", "host":"example.com", "username":"login"});
    let mut inject = json!({"op":"inject_prepare", "v":1, "id":"i", "session_id":"retry",
        "refs":["latch://login/password"], "output_path":tmp.path().join("settings")});
    approve_next(sock, &mut wire, &mut helper).await?;
    approve_next(sock, &mut wire, &mut inject).await?;
    daemon
        .state()
        .store_vault_item(&login("static", "changed"))?;
    for request in [helper, inject] {
        let response = exchange(&mut wire, request).await?;
        assert_eq!(response["code"], "ok", "{:?}", response["message"]);
    }
    let state = daemon.state();
    assert_eq!(state.active_leases().len(), 1);
    state
        .config
        .write()
        .map_err(|_| "config")?
        .daemon
        .default_credential_helper_tier = ApprovalTier::Deny;
    state.reload_policy()?;
    assert!(state.active_leases().is_empty());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn unrelated_write_preserves_env_and_route_approvals() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (daemon, _stop) = signed_run_fixture(tmp.path()).await?;
    let sock = daemon.agent_socket_path();
    let mut wire = BufReader::new(UnixStream::connect(sock).await?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let mut req = json!({"op":"run_open", "v":1, "id":"o", "session_id":"retry", "cap_ids":[],
        "env_refs":[{"env_var":"VALUE", "secret_ref":"latch://login/username"}],
        "adhoc_routes":[{"alias":"data", "upstream_url":origin, "auth_scheme":"bearer",
            "secret_ref":"latch://login/password", "base_url_env":"API_URL", "methods":["GET"]}]});
    let first = approve_next(sock, &mut wire, &mut req).await?;
    let second = approve_next(sock, &mut wire, &mut req).await?;
    let state = daemon.state();
    state
        .secret_set(
            1,
            "unrelated".into(),
            None,
            vec![],
            None,
            Some("other".into()),
            None,
            None,
            BTreeMap::new(),
            None,
            false,
        )
        .map_err(|e| e.1)?;
    let opened = exchange(&mut wire, req).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    assert_eq!(
        opened["payload"]["lease_ids"],
        json!([first.lease_id, second.lease_id])
    );
    assert_eq!(opened["payload"]["exec_env"]["env"]["VALUE"], "login");
    let base = opened["payload"]["env"]["API_URL"]
        .as_str()
        .ok_or("route URL")?;
    let app = Router::new().route(
        "/data",
        get(|headers: HeaderMap| async move {
            if headers
                .get("Authorization")
                .is_some_and(|h| h == "Bearer dynamic-value")
            {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            }
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder().no_proxy().build()?;
    let url = format!("{base}/data");
    assert_eq!(client.get(&url).send().await?.status(), StatusCode::OK);
    let mut denied = login("login", "dynamic-value");
    denied.fields.push(DecryptedField {
        name: "latch.approval_tier".into(),
        value: "deny".into(),
        field_type: 0,
    });
    state.store_vault_item(&denied)?;
    assert!(state.active_leases().is_empty());
    assert_eq!(
        client.get(&url).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

fn bitwarden_config(path: &Path, addr: std::net::SocketAddr) -> DaemonConfig {
    let mut cfg = config(path);
    cfg.vault = Some(VaultConfig {
        backend: VaultBackend::Bitwarden,
    });
    cfg.bitwarden = Some(BitwardenConfig {
        base_url: format!("http://{addr}"),
        device_identifier: "test".into(),
        allowed_collection_ids: vec![],
        allowed_folder_ids: vec!["personal".into()],
        capture_folder_id: None,
        login_folder_id: None,
        include_personal_logins: true,
        email: Some("sync@example.com".into()),
        api_client_id: None,
        test_kdf_policy: true,
    });
    cfg
}

fn sync_credentials() -> BitwardenSyncCredentials {
    BitwardenSyncCredentials {
        master_password: Some("fixture".into()),
        api_client_id: Some(API_ID.into()),
        api_client_secret: Some(API_SECRET.into()),
    }
}

fn recovery() -> BackupMaterial {
    BackupMaterial {
        raw_key_b64url: Some(b64::encode(&[0x42; 32])),
        passphrase: None,
    }
}

#[tokio::test]
async fn local_backup_rows_survive_bitwarden_pruning_and_mirror_rows_stay_mirror_rows() -> TestResult
{
    use latch_bitwarden::LEGACY_STORE_VAULT;
    let tmp = tempfile::tempdir()?;
    let (_, remote) = personal_write_fixture("sync@example.com", "fixture", "personal")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let daemon = start(bitwarden_config(tmp.path(), listener.local_addr()?)).await?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_write_api(remote)).await;
    });
    let mut local_item = login("local-aabb", "legacy-value");
    local_item.login.as_mut().ok_or("login")?.uris[0].match_type = None;
    let mut mirror_item = login("local-ccdd", "legacy-value");
    mirror_item.login.as_mut().ok_or("login")?.uris[0].match_type = Some(5);
    let mut v2_local_item = login("local-v2aa", "legacy-value");
    v2_local_item.login.as_mut().ok_or("login")?.uris[0].match_type = None;
    let mut v2_mirror_item = login("local-v2cc", "legacy-value");
    v2_mirror_item.login.as_mut().ok_or("login")?.uris[0].match_type = Some(5);
    let seal_raw = |snapshot: &[u8], nonce: [u8; 24]| -> TestResult<Vec<u8>> {
        let mut header = b"LATCHBK1".to_vec();
        header.push(1); // raw key mode
        header.extend_from_slice(&nonce);
        let ct = latch_crypto::xaes::encrypt(&[0x42; 32], &nonce, &header, snapshot)?;
        header.extend_from_slice(&ct);
        Ok(header)
    };
    let v1_record = |item: &VaultItem| -> TestResult<serde_json::Value> {
        use base64::Engine as _;
        Ok(serde_json::json!({
            "meta": {
                "item_id": item.id,
                "revision_date": item.revision_date,
                "org_id": item.organization_id,
                "folder_id": item.folder_id,
                "collection_ids": item.collection_ids,
                "browser_fillable": item.browser_fillable,
                "cipher_type": item.cipher_type,
            },
            "plaintext_b64": base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(item)?),
        }))
    };
    let v2_record = |item: &VaultItem| -> TestResult<serde_json::Value> {
        use base64::Engine as _;
        Ok(serde_json::json!({
            "meta": latch_bitwarden::mirror_row_metadata(item, LEGACY_STORE_VAULT),
            "plaintext_b64": base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(item)?),
        }))
    };
    let v1_snapshot = serde_json::to_vec(&serde_json::json!({
        "format_version": 1,
        "items": [v1_record(&local_item)?, v1_record(&mirror_item)?],
    }))?;
    let v2_snapshot = serde_json::to_vec(&serde_json::json!({
        "format_version": 2,
        "items": [v2_record(&v2_local_item)?, v2_record(&v2_mirror_item)?],
    }))?;
    let v1_backup = tmp.path().join("legacy-v1");
    let v2_backup = tmp.path().join("legacy-v2");
    std::fs::write(&v1_backup, seal_raw(&v1_snapshot, [0x11u8; 24])?)?;
    std::fs::write(&v2_backup, seal_raw(&v2_snapshot, [0x22u8; 24])?)?;
    let state = daemon.state();
    assert_eq!(state.import_backup(&v1_backup, &recovery())?, 2);
    assert_eq!(state.import_backup(&v2_backup, &recovery())?, 2);
    let local = |store: &VaultStore, id: &str| -> TestResult {
        let item = latch_vault::NeutralItem::from(login(id, "legacy-value"));
        latch_vault::write_local_row(store, LEGACY_STORE_VAULT, &item)?;
        Ok(())
    };
    let db = shared_store(&daemon)?;
    {
        let db = db.lock().map_err(|_| "poison")?;
        for id in ["local-aabb", "local-v2aa"] {
            assert_eq!(
                cached_neutral(&db, id)?.provider_meta,
                latch_vault::LOCAL_PROVIDER_META
            );
        }
        for id in ["local-ccdd", "local-v2cc"] {
            assert_ne!(
                cached_neutral(&db, id)?.provider_meta,
                latch_vault::LOCAL_PROVIDER_META
            );
        }
        local(&db, "local-eeff")?;
    }
    state.sync_bitwarden(Some(sync_credentials()), true).await?;
    local(&*db.lock().map_err(|_| "poison")?, "local-0011")?;
    state.sync_bitwarden(None, false).await?;
    {
        let db = db.lock().map_err(|_| "poison")?;
        for id in ["local-aabb", "local-v2aa", "local-eeff", "local-0011"] {
            let item = cached_neutral(&db, id)?;
            assert_eq!(item.provider_meta, latch_vault::LOCAL_PROVIDER_META);
            assert_eq!(
                item.login
                    .as_ref()
                    .and_then(|l| l.password.as_ref())
                    .map(|p| p.as_str()),
                Some("legacy-value")
            );
        }
        // The remote no longer holds the mirror rows, so the sync prunes them.
        for id in ["local-ccdd", "local-v2cc"] {
            assert!(db.get_neutral_item(LEGACY_STORE_VAULT, id)?.is_none());
        }
    }
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn two_capabilities_share_one_refresh_across_distinct_header_slots() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = config(tmp.path());
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let socket = tmp.path().join("approval");
    let _stop = spawn_mock_relay(&socket, sk, kid, Arc::default()).await?;
    cfg.approvers.push(relay(&socket));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut cap = loopback_cap(addr.port(), AuthScheme::OAuth2AuthorizationCode);
    cap.oauth_token_url = Some(format!("http://{addr}/token"));
    let mut other = cap.clone();
    other.id = "second".into();
    other.service_prefix = Some("second".into());
    other.base_url_env = Some("SECOND_URL".into());
    other.slot_header = "X-Api-Key".into();
    other.header_prefix = Some("Token ".into());
    other.approval_tier = ApprovalTier::SignedApproval;
    cfg.capabilities = vec![cap, other];
    let calls = Arc::new(Mutex::new(Vec::new()));
    let token = |State(calls): State<Arc<Mutex<Vec<String>>>>,
                 Form(form): Form<HashMap<String, String>>| async move {
        let mut calls = calls.lock().await;
        calls.push(form["refresh_token"].clone());
        if calls.len() != 1 || calls[0] != "rt-1" {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(Json(json!({
            "access_token":"shared-access", "refresh_token":"rt-2", "expires_in":3600
        })))
    };
    let data = |headers: HeaderMap| async move {
        if headers
            .get("Authorization")
            .is_some_and(|v| v == "Bearer shared-access")
        {
            "first"
        } else if headers
            .get("X-Api-Key")
            .is_some_and(|v| v == "Token shared-access")
        {
            "second"
        } else {
            "unexpected"
        }
    };
    let app = Router::new()
        .route("/token", post(token))
        .route("/data", get(data))
        .with_state(calls.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let daemon = start(cfg).await?;
    daemon.state().store_vault_item(&fill_test_item(
        "login",
        "",
        Some("client"),
        None,
        None,
        None,
        &[("refresh_token", "rt-1")],
        false,
    ))?;
    let mut wire = BufReader::new(UnixStream::connect(daemon.agent_socket_path()).await?);
    let request = json!({
        "op":"run_open", "id":"both", "v":1, "cap_ids":["service","second"],
        "session_id":"both", "wait_timeout_secs":3
    });
    let opened = exchange(&mut wire, request).await?;
    assert_eq!(opened["code"], "ok", "{:?}", opened["message"]);
    let client = reqwest::Client::builder().no_proxy().build()?;
    for (name, expected) in [("SERVICE_URL", "first"), ("SECOND_URL", "second")] {
        let base = opened["payload"]["env"][name].as_str().ok_or("url")?;
        let response = client.get(format!("{base}/data")).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await?, expected);
    }
    assert_eq!(*calls.lock().await, ["rt-1"]);
    let db = shared_store(&daemon)?;
    {
        let db = db.lock().map_err(|_| "poison")?;
        assert_eq!(db.list_neutral_metadata(None)?.len(), 1);
        let saved = cached_neutral(&db, "login")?;
        assert!(
            saved
                .fields
                .iter()
                .any(|f| f.name == "refresh_token" && f.value.as_str() == "rt-2")
        );
    }
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn bitwarden_sync_preserves_rotations_until_server_reauthorization() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (key, remote) = personal_write_fixture("sync@example.com", "fixture", "personal")?;
    let cipher = |refresh: &str| -> TestResult<SyncCipher> {
        let mut item =
            personal_sync_cipher(&key, "login", 1, Some(("https://example.com", None)), None)?;
        item.fields.push(latch_bitwarden::CipherField {
            name: Some(key.encrypt(b"refresh_token")?),
            value: Some(key.encrypt(refresh.as_bytes())?),
            field_type: 1,
        });
        item.fields.push(latch_bitwarden::CipherField {
            name: Some(key.encrypt(b"expires_at")?),
            value: Some(key.encrypt(b"1")?),
            field_type: 0,
        });
        Ok(item)
    };
    remote.lock().await.sync_response.ciphers = vec![cipher("rt-1")?];
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut cfg = bitwarden_config(tmp.path(), addr);
    let mut cap = loopback_cap(addr.port(), AuthScheme::OAuth2AuthorizationCode);
    cap.oauth_token_url = Some(format!("http://{addr}/token"));
    cfg.capabilities.push(cap);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    let token = move |Form(form): Form<HashMap<String, String>>| {
        let seen = seen.clone();
        async move {
            let mut seen = seen.lock().await;
            seen.push(form["refresh_token"].clone());
            let next = seen.len();
            Json(json!({
                "access_token":format!("at-{next}"),
                "refresh_token":format!("rt-{}", next+1),
                "expires_in":15
            }))
        }
    };
    let app = mock_write_api(remote.clone())
        .route("/token", post(token))
        .route("/data", get(|| async { StatusCode::OK }));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let daemon = start(cfg).await?;
    let state = daemon.state();
    state.sync_bitwarden(Some(sync_credentials()), true).await?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for next in 1..=4 {
        if next == 4 {
            remote.lock().await.sync_response.ciphers = vec![cipher("rt-manual")?];
        }
        if next > 1 {
            if next == 3 {
                state.sync_bitwarden(Some(sync_credentials()), true).await?;
                state.reload_policy()?;
            } else {
                state.sync_bitwarden(None, false).await?;
            }
            let db = shared_store(&daemon)?;
            let db = db.lock().map_err(|_| "poison")?;
            let overlays = db.list_neutral_metadata(Some("_latch_oauth_overlay"))?;
            if next == 4 {
                assert!(overlays.is_empty());
            } else {
                assert_eq!(overlays.len(), 1);
                assert_eq!(
                    overlays[0].provider_meta_bytes,
                    latch_vault::LOCAL_PROVIDER_META
                );
                let item = cached_neutral(&db, "login")?;
                let field = |name| {
                    item.fields
                        .iter()
                        .find(|f| f.name == name)
                        .map(|f| f.value.as_str())
                };
                assert_eq!(
                    field("access_token"),
                    Some(format!("at-{}", next - 1).as_str())
                );
                assert!(field("expires_at").ok_or("expiry")?.parse::<i64>()? > 1);
            }
        }
        let (_wire, base) = open_service(&daemon).await?;
        if next == 1 {
            let exchanger = || -> TestResult<_> {
                let routes = state.proxy_routing.read().map_err(|_| "routes")?;
                let CredentialInjection::OAuth2AuthorizationCode(exchange) =
                    &routes.reverse_routes["svc"].injection
                else {
                    return Err("missing exchanger".into());
                };
                Ok(Arc::clone(exchange))
            };
            let original = exchanger()?;
            let mut renamed = cipher("rt-1")?;
            renamed.name = Some(key.encrypt(b"Renamed grant")?);
            renamed.revision_date = "2026-12-12T10:00:00Z".into();
            renamed.notes = Some(key.encrypt(b"Unrelated notes")?);
            remote.lock().await.sync_response.ciphers = vec![renamed];
            state.sync_bitwarden(None, false).await?;
            assert!(Arc::ptr_eq(&original, &exchanger()?));
        }
        let response = client.get(format!("{base}/data")).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        if next < 4 {
            let db = shared_store(&daemon)?;
            let item = cached_neutral(&*db.lock().map_err(|_| "poison")?, "login")?;
            assert_eq!(item.name, "Renamed grant");
            assert_eq!(item.revision_date, "2026-12-12T10:00:00Z");
            assert_eq!(
                item.notes.as_ref().map(|n| n.as_str()),
                Some("Unrelated notes")
            );
        }
    }
    assert_eq!(*calls.lock().await, ["rt-1", "rt-2", "rt-3", "rt-manual"]);
    let backup = tmp.path().join("oauth");
    state.export_backup(&backup, &recovery())?;
    let other = tempfile::tempdir()?;
    let restored = start(config(other.path())).await?;
    assert_eq!(restored.state().import_backup(&backup, &recovery())?, 2);
    assert_eq!(
        restored
            .state()
            .handover_manifest()
            .await
            .map_err(|e| e.1)?
            .items
            .len(),
        1
    );
    let listed = rpc_agent(
        restored.agent_socket_path(),
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        },
    )
    .await?;
    let Some(AgentResponsePayload::VaultItems { items }) = listed.payload else {
        return Err("list".into());
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].item_id, "login");
    assert_eq!(restored.state().secret_list().map_err(|e| e.1)?.len(), 1);
    let mut direct = BufReader::new(UnixStream::connect(restored.agent_socket_path()).await?);
    let request = json!({
        "op":"run_open", "v":1, "id":"internal", "session_id":"internal", "cap_ids":[],
        "vault_id":"_latch_oauth_overlay", "item_id":"default:login", "field":"field:refresh_token",
        "stdin":true, "command":["test"]
    });
    assert_eq!(exchange(&mut direct, request).await?["code"], "denied");
    let db = shared_store(&restored)?;
    check_copy(&daemon, &*db.lock().map_err(|_| "poison")?)?;
    server.abort();
    restored.shutdown().await;
    daemon.shutdown().await;
    Ok(())
}
