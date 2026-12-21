use super::*;
use axum::routing::{get, post};
use latch_protocol::CaptureMetadataField;
use std::collections::HashSet;

fn save_capture_meta(
    id: &str,
    name: &str,
    field: Option<&str>,
    meta: &[(&str, &str)],
    drop_after: bool,
) -> AgentRequest {
    AgentRequest::CaptureSaveWithMeta {
        capture_id: id.to_owned(),
        name: name.to_owned(),
        field_name: field.map(str::to_owned),
        meta: meta
            .iter()
            .map(|(k, v)| CaptureMetadataField {
                name: (*k).to_owned(),
                value: (*v).to_owned(),
            })
            .collect(),
        drop_after,
        lease_token: None,
        wait_timeout_secs: None,
    }
}

#[tokio::test]
async fn capture_meta_validation_rejects_reserved_secret_duplicate_and_colliding_fields()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let agent = daemon.agent_socket_path();
    let id = capture_fixture(&daemon).await?;

    let long_value = "a".repeat(513);
    let long_sk = format!("sk-{}", "x".repeat(24));
    let long_npm = format!("npm_{}", "y".repeat(24));
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart123456";
    let rejected_cases: &[(&str, &[(&str, &str)])] = &[
        ("client_secret", &[("latch.approval_tier", "auto")]),
        ("client_secret", &[(" LaTCh.capture_id ", "cap_other")]),
        ("client_secret", &[("latch.browser_fillable", "true")]),
        ("client_secret", &[("latch.anything", "x")]),
        ("client_secret", &[("client_id", "")]),
        ("client_secret", &[("client_id", "   ")]),
        ("client_secret", &[("client_id", long_value.as_str())]),
        ("client_secret", &[("client_id\n", "k1")]),
        ("client_secret", &[("client_id", "k1\nk2")]),
        ("client_secret", &[("client_id", "k1\rk2")]),
        ("client_secret", &[("client_id", "k1\u{202e}k2")]),
        ("client_secret", &[("client_id", "k1"), ("client_id", "k2")]),
        (
            "client_secret",
            &[("client_id", "k1"), (" CLIENT_ID ", "k2")],
        ),
        ("client_secret", &[("client_secret", "k1")]),
        ("client_secret", &[("CLIENT_SECRET", "k1")]),
        ("client_id", &[("client_id", "k1")]),
        ("client_secret", &[("password", "not-allowed")]),
        ("client_secret", &[("totp", "not-allowed")]),
        ("client_secret", &[("notes", "not-allowed")]),
        ("client_secret", &[("value", "not-allowed")]),
        ("client_secret", &[("token", "not-allowed")]),
        (
            "client_secret",
            &[("token_url", "https://evil.example/tok")],
        ),
        ("client_secret", &[("private_key", "not-allowed")]),
        ("client_secret", &[("api_key", "not-allowed")]),
        ("client_secret", &[("session_id", "sess-123")]),
        ("client_secret", &[("arbitrary_blob", "anything")]),
        (
            "client_secret",
            &[(
                "client_id",
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP",
            )],
        ),
        (
            "client_secret",
            &[("client_id", "-----BEGIN PRIVATE KEY-----")],
        ),
        ("client_secret", &[("client_id", "tskey-client-secret-123")]),
        ("client_secret", &[("client_id", "ghp_secret1234567890")]),
        ("client_secret", &[("client_id", "sk_live_secret12345")]),
        ("client_secret", &[("client_id", long_sk.as_str())]),
        ("client_secret", &[("client_id", long_npm.as_str())]),
        ("client_secret", &[("client_id", "Bearer secret-token")]),
        ("client_secret", &[("client_id", jwt)]),
        (
            "client_secret",
            &[("description", "Authorization: Bearer secret-token")],
        ),
        (
            "client_secret",
            &[("description", "auth=Bearer example-token")],
        ),
        (
            "client_secret",
            &[("description", "auth=Basic dXNlcjpwYXNz")],
        ),
        (
            "client_secret",
            &[("description", "auth=Basic dXNlcjpwYXNz.")],
        ),
        (
            "client_secret",
            &[(
                "description",
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart123456.",
            )],
        ),
        (
            "client_secret",
            &[("description", "https://ghp_example@github.com/org/repo")],
        ),
        (
            "client_secret",
            &[("description", "https://alice:hunter2@github.com/org/repo")],
        ),
        (
            "client_secret",
            &[("description", "use Bearer embedded-secret-token")],
        ),
        (
            "client_secret",
            &[("description", "header Basic dXNlcjpwYXNz")],
        ),
        (
            "client_secret",
            &[("description", "token is ghp_secret1234567890")],
        ),
        (
            "client_secret",
            &[("description", "secret tskey-client-secret-123")],
        ),
        (
            "client_secret",
            &[(
                "description",
                "seed otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP",
            )],
        ),
        (
            "client_secret",
            &[(
                "description",
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart123456",
            )],
        ),
    ];
    for (field, meta) in rejected_cases {
        let reply = rpc_agent(
            agent,
            save_capture_meta(&id, "Rejected Note", Some(field), meta, true),
        )
        .await?;
        assert_eq!(
            reply.code,
            DecisionCode::Denied,
            "expected denied for field={field:?} meta={meta:?}, got {reply:?}"
        );
        let msg = reply.message.unwrap_or_default();
        assert!(!msg.contains("tskey-client-secret-123"));
        assert!(!msg.contains("ghp_secret1234567890"));
        assert!(!msg.contains("JBSWY3DPEHPK3PXP"));
        assert!(!msg.contains(jwt));
    }

    let too_many: Vec<(String, String)> = (0..17)
        .map(|i| (format!("extra_{i}_id"), format!("v{i}")))
        .collect();
    let too_many_refs: Vec<(&str, &str)> = too_many
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        rpc_agent(
            agent,
            save_capture_meta(&id, "Too Many", Some("client_secret"), &too_many_refs, true)
        )
        .await?
        .code,
        DecisionCode::Denied
    );
    assert_eq!(listed_captures(&daemon).await?.len(), 1);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn capture_meta_local_idempotency_and_tailscale_oauth_roundtrip() -> TestResult {
    let observed_form: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let observed_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let form_sink = Arc::clone(&observed_form);
    let auth_sink = Arc::clone(&observed_auth);
    let ts_app = Router::new()
        .route(
            "/api/v2/oauth/token",
            post(move |body: String| {
                let form_sink = Arc::clone(&form_sink);
                async move {
                    *form_sink.lock().await = Some(body);
                    axum::Json(serde_json::json!({
                        "access_token": "ts-access-minted-98765",
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                }
            }),
        )
        .route(
            "/api/v2/tailnet/-/devices",
            get(move |headers: HeaderMap| {
                let auth_sink = Arc::clone(&auth_sink);
                async move {
                    *auth_sink.lock().await = headers
                        .get("authorization")
                        .and_then(|h| h.to_str().ok())
                        .map(str::to_owned);
                    axum::Json(serde_json::json!({ "devices": ["node-1"] }))
                }
            }),
        );
    let ts_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ts_addr = ts_listener.local_addr()?;
    let ts_server = tokio::spawn(async move {
        let _ = axum::serve(ts_listener, ts_app).await;
    });

    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let agent = daemon.agent_socket_path();
    let state = daemon.state();
    let id = capture_fixture(&daemon).await?;

    let req = save_capture_meta(
        &id,
        "  Tailscale OAuth ",
        Some("client_secret"),
        &[("client_id", " k12345CNTRL "), ("username", "ops-bot")],
        false,
    );
    let first = rpc_agent(agent, req).await?;
    assert_eq!(first.code, DecisionCode::Ok, "{:?}", first.message);
    assert!(!serde_json::to_string(&first)?.contains(TEST_CAPTURE));
    let Some(AgentResponsePayload::CaptureSaved {
        ref item,
        ref field_name,
        ref backend,
        dropped: false,
    }) = first.payload
    else {
        return Err(format!("expected CaptureSaved, got {first:?}").into());
    };
    assert_eq!(item.name, "Tailscale OAuth");
    assert_eq!(field_name, "client_secret");
    assert_eq!(backend, "local");
    assert_eq!(
        item.field_names,
        [
            "client_secret",
            "client_id",
            "username",
            "latch.capture_id",
            "latch.captured_origin",
            "latch.captured_label",
        ]
    );

    let reordered = save_capture_meta(
        &id,
        "tailscale oauth",
        Some("client_secret"),
        &[("username", "ops-bot"), ("client_id", "k12345CNTRL")],
        false,
    );
    assert_eq!(rpc_agent(agent, reordered).await?.payload, first.payload);

    for bad_retry in [
        save_capture(&id, "Tailscale OAuth", Some("client_secret"), true),
        save_capture_meta(
            &id,
            "Tailscale OAuth",
            Some("client_secret"),
            &[("client_id", "k12345CNTRL")],
            true,
        ),
        save_capture_meta(
            &id,
            "Tailscale OAuth",
            Some("client_secret"),
            &[("client_id", "k99999CNTRL"), ("username", "ops-bot")],
            true,
        ),
        save_capture_meta(
            &id,
            "Tailscale OAuth",
            Some("client_secret"),
            &[
                ("client_id", "k12345CNTRL"),
                ("username", "ops-bot"),
                ("env", "prod"),
            ],
            true,
        ),
    ] {
        assert_eq!(
            rpc_agent(agent, bad_retry).await?.code,
            DecisionCode::Denied
        );
    }
    assert_eq!(listed_captures(&daemon).await?.len(), 1);

    let drop_retry = save_capture_meta(
        &id,
        "Tailscale OAuth",
        Some("client_secret"),
        &[("client_id", "k12345CNTRL"), ("username", "ops-bot")],
        true,
    );
    assert!(matches!(
        rpc_agent(agent, drop_retry).await?.payload,
        Some(AgentResponsePayload::CaptureSaved { item: ref existing, dropped: true, .. })
            if existing.id == item.id
    ));
    assert!(listed_captures(&daemon).await?.is_empty());

    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.daemon.allow_loopback_http = true;
        let mut cap = service_proxy_cap("tailscale.captured", &item.id, &ts_addr.ip().to_string());
        cap.target = Some(format!("http://{ts_addr}/api/v2/**"));
        cap.methods = vec!["GET".to_owned()];
        cap.default_max_uses = None;
        cap.service_prefix = Some("ts-cap".to_owned());
        cap.scheme = "http".to_owned();
        cap.port = Some(ts_addr.port());
        cap.auth_scheme = AuthScheme::TailscaleOAuth;
        cap.tailscale_api_base = Some(format!("http://{ts_addr}"));
        cap.validate()?;
        cfg.capabilities.push(cap);
    }
    state.reload_policy()?;

    let proxy_addr = daemon.reverse_proxy_addr().ok_or("missing reverse proxy")?;
    let lease_resp = rpc_agent(
        agent,
        AgentRequest::RequestApproval {
            cap_id: CapId::new("tailscale.captured")?,
            verb: CapVerb::Http,
            purpose: "list tailscale devices".to_owned(),
            host: None,
            methods: None,
            ttl_secs: None,
            max_uses: None,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease_token: Some(lease_token),
        ..
    }) = lease_resp.payload
    else {
        return Err(format!("expected lease grant, got {lease_resp:?}").into());
    };
    let client = reqwest::Client::new();
    let res = client
        .get(format!(
            "http://{proxy_addr}/ts-cap/api/v2/tailnet/-/devices"
        ))
        .header("x-latch-lease", &lease_token)
        .send()
        .await?;
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let body = res.text().await?;
    assert!(body.contains("node-1"), "{body}");
    let form = observed_form
        .lock()
        .await
        .clone()
        .ok_or("missing oauth exchange request")?;
    assert!(form.contains("grant_type=client_credentials"), "{form}");
    assert!(form.contains("client_id=k12345CNTRL"), "{form}");
    assert!(
        form.contains(&format!("client_secret={TEST_CAPTURE}")),
        "{form}"
    );
    assert_eq!(
        observed_auth.lock().await.as_deref(),
        Some("Bearer ts-access-minted-98765")
    );

    daemon.shutdown().await;
    ts_server.abort();
    Ok(())
}

#[tokio::test]
async fn capture_meta_bitwarden_fields_and_lost_reply_retry() -> TestResult {
    let email = "capture-meta@example.com";
    let master = "synthetic-master";
    let folder_id = "personal-notes";
    let (key, remote) = personal_write_fixture(email, master, folder_id)?;
    let app = mock_write_api(Arc::clone(&remote));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    let agent = daemon.agent_socket_path();
    let state = daemon.state();
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.vault = Some(VaultConfig {
            backend: VaultBackend::Bitwarden,
        });
        cfg.bitwarden = Some(BitwardenConfig {
            base_url: format!("http://{addr}"),
            device_identifier: "capture-meta-test".to_owned(),
            allowed_collection_ids: vec![],
            allowed_folder_ids: vec![folder_id.to_owned()],
            capture_folder_id: Some(folder_id.to_owned()),
            login_folder_id: None,
            include_personal_logins: false,
            email: Some(email.to_owned()),
            api_client_id: None,
            test_kdf_policy: true,
        });
    }
    let sync = rpc_admin(
        daemon.admin_socket_path(),
        AdminRequest::Sync {
            credentials: Some(BitwardenSyncCredentials {
                master_password: Some(master.to_owned()),
                api_client_id: Some(API_ID.to_owned()),
                api_client_secret: Some(API_SECRET.to_owned()),
            }),
            save_credentials: true,
        },
    )
    .await?;
    assert_eq!(sync.code, DecisionCode::Ok, "{:?}", sync.message);

    let id = capture_fixture(&daemon).await?;
    remote.lock().await.fail_after_create = true;
    let first_attempt = save_capture_meta(
        &id,
        "GitHub App",
        Some("private_key"),
        &[("installation_id", "67890"), ("app_id", "12345")],
        true,
    );
    assert_eq!(
        rpc_agent(agent, first_attempt).await?.code,
        DecisionCode::BrokerDown
    );
    assert_eq!(listed_captures(&daemon).await?.len(), 1);

    let changed_retry = save_capture_meta(
        &id,
        "GitHub App",
        Some("private_key"),
        &[("app_id", "12345"), ("installation_id", "99999")],
        true,
    );
    assert_eq!(
        rpc_agent(agent, changed_retry).await?.code,
        DecisionCode::Denied
    );
    assert_eq!(listed_captures(&daemon).await?.len(), 1);
    assert_eq!(remote.lock().await.cipher_posts.len(), 1);

    let matching_retry = save_capture_meta(
        &id,
        "github app",
        Some("private_key"),
        &[("app_id", "12345"), ("installation_id", "67890")],
        true,
    );
    let saved = rpc_agent(agent, matching_retry).await?;
    assert!(matches!(
        saved.payload,
        Some(AgentResponsePayload::CaptureSaved {
            ref item,
            ref backend,
            dropped: true,
            ..
        }) if item.id == "personal-copy-1" && backend == "bitwarden"
    ));
    assert!(listed_captures(&daemon).await?.is_empty());
    let st = remote.lock().await;
    assert_eq!(st.cipher_posts.len(), 1);
    let post = &st.cipher_posts[0];
    let decrypt = |v: &serde_json::Value| -> Result<String, Box<dyn std::error::Error>> {
        Ok(String::from_utf8(
            key.decrypt(v.as_str().ok_or("missing encrypted value")?)?
                .into_vec(),
        )?)
    };
    let fields = post["fields"].as_array().ok_or("missing fields")?;
    assert_eq!(fields.len(), 6);
    for (i, (name, value, expected_type)) in [
        ("private_key", TEST_CAPTURE, 1u8),
        ("app_id", "12345", 0u8),
        ("installation_id", "67890", 0u8),
        ("latch.capture_id", id.as_str(), 0u8),
        ("latch.captured_origin", CAPTURE_ORIGIN, 0u8),
        ("latch.captured_label", "demolabel", 0u8),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(decrypt(&fields[i]["name"])?, *name);
        assert_eq!(decrypt(&fields[i]["value"])?, *value);
        assert_eq!(fields[i]["type"], *expected_type);
    }

    daemon.shutdown().await;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn capture_meta_signed_approval_binds_metadata_and_fits_touch_id_prefix() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let _relay = UnixListener::bind(tmp.path().join("elevation.sock"))?;
    let daemon = browser_daemon(tmp.path(), Vec::new()).await?;
    signed_capture_policy(&daemon)?;
    let id = capture_fixture(&daemon).await?;
    let sock = daemon.agent_socket_path();
    let state = daemon.state();

    let plain = save_capture(&id, "Tailscale OAuth", Some("client_secret"), false);
    let meta_a = save_capture_meta(
        &id,
        "Tailscale OAuth",
        Some("client_secret"),
        &[("client_id", "k11111CNTRL"), ("env", "prod")],
        false,
    );
    let meta_a_reordered = save_capture_meta(
        &id,
        "Tailscale OAuth",
        Some("client_secret"),
        &[("env", "prod"), ("client_id", "k11111CNTRL")],
        false,
    );
    let meta_b = save_capture_meta(
        &id,
        "Tailscale OAuth",
        Some("client_secret"),
        &[("client_id", "k22222CNTRL"), ("env", "prod")],
        false,
    );

    let r_plain = rpc_agent(sock, plain.clone()).await?;
    let r_a = rpc_agent(sock, meta_a.clone()).await?;
    let r_a_dup = rpc_agent(sock, meta_a_reordered.clone()).await?;
    let r_b = rpc_agent(sock, meta_b.clone()).await?;
    assert_eq!(r_plain.code, DecisionCode::NeedsApproval);
    assert_eq!(r_a.code, DecisionCode::NeedsApproval);
    assert_eq!(r_b.code, DecisionCode::NeedsApproval);
    assert_eq!(r_a.request_id, r_a_dup.request_id);
    let rid_plain = r_plain.request_id.ok_or("missing plain rid")?;
    let rid_a = r_a.request_id.ok_or("missing meta_a rid")?;
    let rid_b = r_b.request_id.ok_or("missing meta_b rid")?;
    assert_eq!(
        HashSet::from([rid_plain.as_str(), rid_a.as_str(), rid_b.as_str()]).len(),
        3
    );

    let payload_bytes = state.pending_payload_bytes(&rid_a).ok_or("no card")?;
    let card = CapabilityApprovalPayload::from_canonical_bytes(&payload_bytes)?;
    let prefix: String = card.capability.target.chars().take(93).collect();
    assert!(prefix.contains(CAPTURE_ORIGIN), "{prefix}");
    assert!(prefix.contains("Tailscale OAuth"), "{prefix}");
    assert!(prefix.contains("(+2 meta: client_id, env)"), "{prefix}");
    assert!(!card.capability.target.contains("k11111CNTRL"));
    assert!(!card.capability.target.contains("prod"));
    assert!(!card.capability.target.contains(TEST_CAPTURE));

    let long_origin = "https://long-subdomain.capture.example.com";
    let long_req = CaptureSecretRequest {
        v: 1,
        id: "cap-long-1".to_owned(),
        origin: long_origin.to_owned(),
        frame_origin: long_origin.to_owned(),
        session_id: CAPTURE_SESSION.to_owned(),
        tab_id: "tab-2".to_owned(),
        label: Some("aws".to_owned()),
        value: TEST_CAPTURE.to_owned(),
    };
    let CaptureSecretResponse::Ok(long_cap) = rpc_browser(
        daemon.browser_socket_path().ok_or("browser sock")?,
        &BrowserRequest::CaptureSecret(long_req),
    )
    .await?
    else {
        return Err("long origin capture submit failed".into());
    };
    let long_save = save_capture_meta(
        &long_cap.capture_id,
        "Production AWS IAM Creds",
        Some("secret_access_key"),
        &[
            ("aws_access_key_id", "AKIAEXAMPLE123"),
            ("region", "us-east-1"),
        ],
        false,
    );
    let long_rid = rpc_agent(sock, long_save)
        .await?
        .request_id
        .ok_or("missing long approval rid")?;
    let long_bytes = state
        .pending_payload_bytes(&long_rid)
        .ok_or("no long card")?;
    let long_card = CapabilityApprovalPayload::from_canonical_bytes(&long_bytes)?;
    let long_prefix: String = long_card.capability.target.chars().take(93).collect();
    assert!(
        long_prefix.contains("https://long-subdomain"),
        "{long_prefix}"
    );
    assert!(long_prefix.contains("Production AWS"), "{long_prefix}");
    assert!(
        long_prefix.contains("(+2 meta: aws_access_key_id, region)"),
        "{long_prefix}"
    );
    assert!(!long_card.capability.target.contains("AKIAEXAMPLE123"));
    assert!(!long_card.capability.target.contains("us-east-1"));
    assert_eq!(
        rpc_agent(
            sock,
            AgentRequest::CaptureDrop {
                capture_id: long_cap.capture_id,
            }
        )
        .await?
        .code,
        DecisionCode::Ok
    );

    let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
    state.deliver_signed_approval(
        &rid_a,
        &b64::encode(&payload_bytes),
        &ApprovalResponse {
            key_id: kid,
            alg: "es256-der".to_owned(),
            signature: b64::encode(sig.as_bytes()),
            webauthn: None,
        },
    )?;
    let wait = rpc_agent(
        sock,
        AgentRequest::WaitApproval {
            request_id: rid_a,
            timeout_secs: 1,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease_token: Some(token),
        ..
    }) = wait.payload
    else {
        return Err("missing signed capture meta token".into());
    };

    let mut wrong_meta = meta_b;
    if let AgentRequest::CaptureSaveWithMeta { lease_token, .. } = &mut wrong_meta {
        *lease_token = Some(token.clone());
    }
    assert_eq!(
        rpc_agent(sock, wrong_meta).await?.code,
        DecisionCode::PathDenied
    );
    let mut wrong_plain = plain;
    if let AgentRequest::CaptureSave { lease_token, .. } = &mut wrong_plain {
        *lease_token = Some(token.clone());
    }
    assert_eq!(
        rpc_agent(sock, wrong_plain).await?.code,
        DecisionCode::PathDenied
    );
    let mut good = meta_a_reordered;
    if let AgentRequest::CaptureSaveWithMeta {
        lease_token,
        drop_after,
        ..
    } = &mut good
    {
        *lease_token = Some(token);
        *drop_after = true;
    }
    let ok = rpc_agent(sock, good).await?;
    assert!(matches!(
        ok.payload,
        Some(AgentResponsePayload::CaptureSaved { dropped: true, .. })
    ));
    assert!(listed_captures(&daemon).await?.is_empty());

    daemon.shutdown().await;
    Ok(())
}
