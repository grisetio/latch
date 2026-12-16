use super::*;
use bytes::Bytes;
use latch_daemon::AliasProviderConfig;
use latch_protocol::{
    ByteEncoding, EmailSpec, LoginIdentifierSlot, PasswordSpec, RandomPasswordSpec, SecretPreset,
    SecretSpec, UsernameSpec,
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

const ORIGIN: &str = "https://newsite.example";
const EMAIL: &str = "public.email@public.example";
const USER: &str = "public-handle";
const TOKEN: &str = "mock-1234abcdefgh-credential";
const TEMP: &str = "temporary-ddg-mock";
const OTP: &str = "simulated   words +&=?";

fn login(name: &str, origin: &str) -> AgentRequest {
    AgentRequest::GenerateLogin {
        origin: origin.to_owned(),
        name: name.to_owned(),
        username: Some(UsernameSpec::Literal {
            value: USER.to_owned(),
        }),
        email: Some(EmailSpec::Literal {
            value: EMAIL.to_owned(),
        }),
        login_with: LoginIdentifierSlot::Username,
        password: None,
        capture: false,
        resume: None,
        wait_timeout_secs: None,
        lease_token: None,
    }
}

fn secret(spec: SecretSpec) -> AgentRequest {
    AgentRequest::GenerateSecret {
        label: Some("generated".to_owned()),
        origin: None,
        spec: Some(spec),
        wait_timeout_secs: None,
        lease_token: None,
    }
}

fn alias(provider: Option<&str>) -> AgentRequest {
    AgentRequest::GenerateAlias {
        provider: provider.map(str::to_owned),
        origin: Some(ORIGIN.to_owned()),
        name: Some("quoted \"{{host}}\"".to_owned()),
        wait_timeout_secs: None,
        lease_token: None,
    }
}

fn configure(daemon: &DaemonHandle, providers: Value) -> TestResult {
    {
        let mut cfg = daemon.state().config.write().map_err(|_| "poison")?;
        cfg.daemon.allow_loopback_http = true;
        cfg.daemon.default_browser_fill_tier = ApprovalTier::Auto;
        cfg.alias_providers = serde_json::from_value(providers)?;
    }
    daemon.state().reload_policy()?;
    Ok(())
}

async fn check_fill(
    daemon: &DaemonHandle,
    reply: &AgentResponse,
    backend: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(AgentResponsePayload::LoginGenerated {
        item,
        origin,
        username,
        email: Some(email),
        fill_fields,
        backend: actual,
        browser_fill_enabled: true,
        password_bits,
        generation_id,
        ..
    }) = &reply.payload
    else {
        return Err(format!("login failed: {:?}", reply.message).into());
    };
    assert_eq!(actual, backend);
    assert_eq!(username, USER);
    assert!(generation_id.starts_with("gen_") && generation_id.len() == 36);
    assert!(item.browser_fillable && *password_bits >= 80);
    assert_eq!(item.kind, VaultItemKind::Login);
    assert!(item.field_names.iter().all(|n| n != "latch.approval_tier"));
    assert_eq!(fill_fields, &["username", "password", "field:email"]);
    let list = rpc_agent(
        daemon.agent_socket_path(),
        AgentRequest::ListOriginLogins {
            origin: origin.clone(),
            fields: fill_fields.clone(),
            refresh: false,
        },
    )
    .await?;
    assert!(
        matches!(list.payload,Some(AgentResponsePayload::OriginLogins {items,..}) if items.iter().any(|i| i.item_id == item.id))
    );
    let fill = browser_fill(
        origin,
        &item.id,
        &[
            "username",
            "password",
            "field:email",
            "field:latch.generation_id",
        ],
    );
    let ResolveFillResponse::Ok(ok) = daemon.state().browser_resolve_fill(42, &fill).await else {
        return Err("cannot immediately fill generated login".into());
    };
    assert_eq!(ok.values.username.as_deref(), Some(USER));
    assert_eq!(ok.values.custom.len(), 1);
    assert_eq!(&ok.values.custom["email"], email);
    let pw = ok.values.password.clone().ok_or("no password")?;
    assert_eq!(ok.scrub_values, [pw.as_str()]);
    assert!(!serde_json::to_string(reply)?.contains(&pw));
    let needles = daemon
        .state()
        .secret_registry
        .read()
        .map_err(|_| "poison")?
        .all_needles();
    assert!(needles.contains(&pw.as_bytes().to_vec()));
    for public in [USER, email] {
        assert!(!needles.contains(&public.as_bytes().to_vec()));
    }
    Ok(pw)
}

#[tokio::test]
async fn local_login_slots_capture_and_cleanup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    configure(&daemon, json!([]))?;
    let sock = daemon.agent_socket_path();
    let mut request = login("new site", "https://NewSite.example:443/");
    if let AgentRequest::GenerateLogin { capture, .. } = &mut request {
        *capture = true;
    }
    let reply = rpc_agent(sock, request.clone()).await?;
    let password = check_fill(&daemon, &reply, "local").await?;
    let Some(AgentResponsePayload::LoginGenerated {
        capture: Some(summary),
        origin,
        ..
    }) = reply.payload
    else {
        return Err("missing capture".into());
    };
    assert_eq!(origin, ORIGIN);
    assert_eq!(summary.remaining_uses, 32);
    for mode in [Some("SITE_PASSWORD"), None] {
        let env = released_exec_env(
            rpc_agent(
                sock,
                exec_capture(&summary.capture_id, mode, mode.is_none()),
            )
            .await?,
        )?;
        assert_eq!(env.scrub_values, [password.as_str()]);
        assert_eq!(
            env.stdin_secret
                .as_ref()
                .or_else(|| env.env.get("SITE_PASSWORD")),
            Some(&password)
        );
    }
    assert_eq!(rpc_agent(sock, request).await?.code, DecisionCode::Denied);
    assert_eq!(listed_captures(&daemon).await?.len(), 1);
    daemon.state().revoke_thread(CAPTURE_SESSION);
    assert!(listed_captures(&daemon).await?.is_empty());
    for only in [false, true] {
        let site = format!("https://slot-{only}.example");
        let mut request = login(&format!("slot-{only}"), &site);
        if let AgentRequest::GenerateLogin {
            username,
            login_with,
            capture,
            ..
        } = &mut request
        {
            *capture = true;
            if only {
                *username = None;
            } else {
                *login_with = LoginIdentifierSlot::Email;
            }
        }
        let reply = rpc_agent(sock, request).await?;
        let Some(AgentResponsePayload::LoginGenerated { item, .. }) = reply.payload else {
            return Err("slot failure".into());
        };
        let request = browser_fill(
            &site,
            &item.id,
            &["username", "field:username", "field:email"],
        );
        let ResolveFillResponse::Ok(fill) = daemon.state().browser_resolve_fill(42, &request).await
        else {
            return Err("identifier fill failed".into());
        };
        assert_eq!(fill.values.username.as_deref(), Some(EMAIL));
        assert_eq!(
            fill.values.custom.get("username").map(String::as_str),
            (!only).then_some(USER)
        );
        assert!(!fill.values.custom.contains_key("email"));
        assert!(fill.scrub_values.is_empty());
    }
    assert_eq!(listed_captures(&daemon).await?.len(), 2);
    daemon.state().lock_vault();
    daemon.state().unlock_with_master_key(
        daemon
            .state()
            .unsealer
            .as_ref()
            .ok_or("test key")?
            .unseal()?,
    )?;
    assert!(listed_captures(&daemon).await?.is_empty());
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains(ORIGIN) && audit.contains("latch.generate.login"));
    assert!(!audit.contains(EMAIL) && !audit.contains(&password));
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn anti_shadowing_approval_is_target_bound_single_use_and_revoked_on_reload() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        Arc::clone(&observed),
    )
    .await?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let sock = daemon.agent_socket_path();
    assert_eq!(
        rpc_agent(sock, login("one", ORIGIN)).await?.code,
        DecisionCode::Ok
    );
    assert_eq!(
        rpc_agent(sock, login("duplicate username", ORIGIN))
            .await?
            .code,
        DecisionCode::Denied
    );
    let mut req = login("two", ORIGIN);
    if let AgentRequest::GenerateLogin { username, .. } = &mut req {
        *username = Some(UsernameSpec::Handle { length: None });
    }
    let pending = rpc_agent(sock, req.clone()).await?;
    assert_eq!(pending.code, DecisionCode::NeedsApproval);
    let wait = AgentRequest::WaitApproval {
        request_id: pending.request_id.ok_or("no approval id")?,
        timeout_secs: 5,
    };
    let Some(AgentResponsePayload::LeaseGranted {
        lease,
        lease_token: Some(token),
    }) = rpc_agent(sock, wait).await?.payload
    else {
        return Err("approval failed".into());
    };
    assert_eq!(lease.remaining_uses, Some(1));
    assert!(daemon.state().catalog().is_empty());
    let spoof = AgentRequest::RequestApproval {
        cap_id: lease.cap_id.clone(),
        verb: CapVerb::Generate,
        purpose: String::new(),
        host: None,
        methods: None,
        ttl_secs: None,
        max_uses: None,
    };
    assert_eq!(rpc_agent(sock, spoof).await?.code, DecisionCode::Denied);
    daemon.state().rebuild_runtime_bindings()?;
    if let AgentRequest::GenerateLogin { lease_token, .. } = &mut req {
        *lease_token = Some(token);
    }
    let mut changed = req.clone();
    if let AgentRequest::GenerateLogin { capture, .. } = &mut changed {
        *capture = true;
    }
    assert_ne!(rpc_agent(sock, changed).await?.code, DecisionCode::Ok);
    assert_eq!(rpc_agent(sock, req.clone()).await?.code, DecisionCode::Ok);
    assert!(daemon.state().active_leases().is_empty());
    if let AgentRequest::GenerateLogin {
        name,
        lease_token,
        wait_timeout_secs,
        ..
    } = &mut req
    {
        *name = "three".to_owned();
        *lease_token = None;
        *wait_timeout_secs = Some(5);
    }
    assert_eq!(rpc_agent(sock, req.clone()).await?.code, DecisionCode::Ok);
    if let AgentRequest::GenerateLogin {
        name,
        wait_timeout_secs,
        ..
    } = &mut req
    {
        *name = "four".to_owned();
        *wait_timeout_secs = None;
    }
    let pending = rpc_agent(sock, req.clone()).await?;
    let wait = AgentRequest::WaitApproval {
        request_id: pending.request_id.ok_or("no reload id")?,
        timeout_secs: 5,
    };
    assert_eq!(rpc_agent(sock, wait).await?.code, DecisionCode::Ok);
    assert_eq!(daemon.state().active_leases().len(), 1);
    daemon
        .state()
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .generate_login_approval_tier = ApprovalTier::Deny;
    daemon.state().reload_policy()?;
    assert!(daemon.state().active_leases().is_empty());
    assert_eq!(rpc_agent(sock, req).await?.code, DecisionCode::Denied);
    let cards = observed.lock().await.clone();
    assert_eq!(cards.len(), 3);
    assert!(cards.iter().all(|p| p.capability.target.contains(ORIGIN)
        && !p.capability.target.contains(EMAIL)
        && p.capability.max_uses == 1));
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn secrets_are_blind_captures_with_floors_and_save_support() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let sock = daemon.agent_socket_path();
    for spec in [
        SecretSpec::Bytes {
            bytes: Some(15),
            encoding: ByteEncoding::Hex,
        },
        SecretSpec::Random(RandomPasswordSpec {
            length: Some(13),
            symbols: Some(false),
            ..Default::default()
        }),
        SecretSpec::Passphrase(latch_protocol::PassphraseSpec {
            words: Some(6),
            ..Default::default()
        }),
    ] {
        assert_eq!(
            rpc_agent(sock, secret(spec)).await?.code,
            DecisionCode::Denied
        );
    }
    let mut specs = vec![
        SecretSpec::Random(RandomPasswordSpec::default()),
        SecretSpec::Passphrase(Default::default()),
        SecretSpec::Bytes {
            bytes: Some(16),
            encoding: ByteEncoding::Hex,
        },
        SecretSpec::Bytes {
            bytes: Some(16),
            encoding: ByteEncoding::Base64url,
        },
    ];
    specs.extend(
        [
            SecretPreset::Default,
            SecretPreset::Strong,
            SecretPreset::Alnum,
            SecretPreset::Legacy16,
            SecretPreset::Passphrase,
            SecretPreset::Token,
        ]
        .into_iter()
        .map(|preset| SecretSpec::Preset { preset }),
    );
    for (i, spec) in specs.into_iter().enumerate() {
        let reply = rpc_agent(sock, secret(spec)).await?;
        let wire = serde_json::to_string(&reply)?;
        let Some(AgentResponsePayload::SecretGenerated {
            capture,
            entropy_bits,
            ..
        }) = reply.payload
        else {
            return Err(format!("secret failed: {:?}", reply.message).into());
        };
        assert!(
            entropy_bits >= 80 && capture.remaining_uses == 32 && capture.remaining_ttl_secs <= 600
        );
        let exec = released_exec_env(
            rpc_agent(sock, exec_capture(&capture.capture_id, None, true)).await?,
        )?;
        let value = exec.stdin_secret.as_deref().ok_or("no stdin")?;
        assert!(!wire.contains(value));
        if i == 2 {
            assert_eq!(hex::decode(value)?.len(), 16);
        }
        if i == 3 {
            assert_eq!(b64::decode(value).ok_or("bad encoding")?.len(), 16);
        }
        let save = save_capture(
            &capture.capture_id,
            &format!("note-{i}"),
            Some("token"),
            true,
        );
        let saved = rpc_agent(sock, save).await?;
        assert!(!serde_json::to_string(&saved)?.contains(value));
        assert!(matches!(
            saved.payload,
            Some(AgentResponsePayload::CaptureSaved { dropped: true, .. })
        ));
    }
    assert!(listed_captures(&daemon).await?.is_empty());
    daemon.shutdown().await;
    Ok(())
}

struct AliasMock {
    base: String,
    calls: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for AliasMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn alias_mock_reply(
    State(calls): State<Arc<AtomicUsize>>,
    method: http::Method,
    uri: http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let n = calls.fetch_add(1, Ordering::SeqCst);
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    if matches!(
        uri.path(),
        "/api/auth/loginlink" | "/api/auth/login" | "/api/email/dashboard" | "/api/email/addresses"
    ) {
        assert_eq!(
            headers
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok()),
            Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0"
            )
        );
    }
    let json = serde_json::from_slice::<Value>(&body).ok();
    if method == http::Method::GET && body.is_empty() {
        return match (uri.path(), uri.query(), auth) {
            ("/api/auth/loginlink", Some("user=test_user"), None) => StatusCode::OK.into_response(),
            ("/api/auth/login", Some("user=test_user&otp=simulated+words+%2B%26%3D%3F"), None) => {
                Json(json!({"token":TEMP})).into_response()
            }
            ("/api/email/dashboard", None, Some(token)) if token == format!("Bearer {TEMP}") => {
                Json(json!({"user":{"access_token":TOKEN}})).into_response()
            }
            ("/api/auth/login", Some("user=test_user&otp=reject"), None) => (
                StatusCode::TEMPORARY_REDIRECT,
                [("location", "/unexpected"), ("x-sensitive", TEMP)],
                TOKEN,
            )
                .into_response(),
            ("/api/auth/login", Some("user=test_user&otp=synthetic_invalid"), None) => {
                Json(json!({"token":format!("{TEMP}\n")})).into_response()
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        };
    }
    let bearer = format!("Bearer {TOKEN}");
    let valid = match uri.path() {
        "/api/email/addresses" => body.is_empty() && auth == Some(&bearer),
        "/api/alias/random/new" => {
            headers.get("authentication").is_some_and(|v| v == TOKEN)
                && json == Some(json!({"note":""}))
        }
        "/api/v1/aliases" => {
            auth == Some(&bearer)
                && headers
                    .get("x-requested-with")
                    .is_some_and(|v| v == "XMLHttpRequest")
                && json == Some(json!({"format":"random_characters","domain":"addy.example"}))
        }
        "/api/v1/relayaddresses/" => {
            auth == Some(format!("Token {TOKEN}").as_str()) && json == Some(json!({"enabled":true}))
        }
        "/jmap" => {
            auth == Some(&bearer)
                && json.as_ref().is_some_and(|v| {
                    v["methodCalls"][0][0] == "MaskedEmail/set"
                        && v["methodCalls"][0][1]["accountId"] == "account"
                        && v["methodCalls"][0][1]["create"]["latch0"].is_object()
                })
        }
        "/custom" => {
            method == http::Method::PUT
                && headers.get("x-api").is_some_and(|v| v == TOKEN)
                && headers.get("x-test").is_some_and(|v| v == "yes")
                && json
                    == Some(
                        json!({"origin":ORIGIN,"name":"quoted \"{{host}}\"","host":"newsite.example"}),
                    )
        }
        _ => auth == Some(&bearer),
    };
    if !valid || (uri.path() != "/custom" && method != http::Method::POST) {
        return (StatusCode::BAD_REQUEST, "unexpected request").into_response();
    }
    let value = match uri.path() {
        "/api/email/addresses" => json!({"address":format!("generated{n}")}),
        "/api/alias/random/new" => json!({"alias":"simple@sl.example"}),
        "/api/v1/aliases" => json!({"data":{"email":"addy@addy.example"}}),
        "/api/v1/relayaddresses/" => json!({"full_address":"relay@mozmail.com"}),
        "/jmap" => {
            json!({"methodResponses":[["MaskedEmail/set",{"created":{"latch0":{"email":"mail@fastmail.com"}}},"latch0"]]})
        }
        "/custom" => json!({"alias/email":"local"}),
        "/wrong" => json!({"address":"value@unapproved.example"}),
        "/reflect" => json!({"address":"leak-abcdefgh@alias.example"}),
        "/large" => json!({"address":"looks-valid@alias.example","padding":"x".repeat(65536)}),
        "/redirect" => {
            return (
                StatusCode::TEMPORARY_REDIRECT,
                [("location", "/unexpected")],
                TOKEN,
            )
                .into_response();
        }
        "/error" => return (StatusCode::INTERNAL_SERVER_ERROR, TOKEN).into_response(),
        _ => json!({"address":"unexpected@alias.example"}),
    };
    Json(value).into_response()
}

impl AliasMock {
    async fn start() -> TestResult<Self> {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .fallback(alias_mock_reply)
            .with_state(calls.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { base, calls, task })
    }

    fn duck(&self) -> Value {
        json!({"id":"duck","kind":"duckduckgo","base_url":self.base,"vault_item_id":"provider","default":true})
    }

    fn http(&self, id: &str) -> Value {
        json!({"id":id,"kind":"http","url":format!("{}/{id}",self.base),"vault_item_id":"provider","response_json_pointer":"/address","allowed_domains":["alias.example"]})
    }
}

fn install_token(daemon: &DaemonHandle) -> TestResult {
    daemon.state().store_vault_item(&fill_test_item(
        "provider",
        "https://api.example",
        None,
        Some(TOKEN),
        None,
        None,
        &[],
        true,
    ))?;
    Ok(())
}

#[tokio::test]
async fn aliases_use_only_vault_credentials_and_validate_requests_and_replies() -> TestResult {
    let mock = AliasMock::start().await?;
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let sock = daemon.agent_socket_path();
    let mut custom = mock.http("custom");
    custom["method"] = json!("PUT");
    custom["auth_header"] = json!("X-Api");
    custom["auth_prefix"] = json!("");
    custom["extra_headers"] = json!({"X-Test":"yes"});
    custom["body_template"] =
        json!(r#"{"origin":"{{origin}}","host":"{{host}}","name":"{{name}}"}"#);
    custom["response_json_pointer"] = json!("/alias~1email");
    custom["address_suffix"] = json!("@alias.example");
    configure(
        &daemon,
        json!([
            mock.duck(),custom,
            {"id":"plus","kind":"plus_address","base_email":"base@local.example","include_site_hint":true},
            {"id":"catch","kind":"catchall","domain":"catch.example"},
            {"id":"sl","kind":"simplelogin","base_url":mock.base,"vault_item_id":"provider","allowed_domains":["sl.example"]},
            {"id":"addy","kind":"addy","domain":"addy.example","base_url":mock.base,"vault_item_id":"provider"},
            {"id":"relay","kind":"firefox_relay","base_url":mock.base,"vault_item_id":"provider"},
            {"id":"mail","kind":"fastmail","account_id":"account","base_url":format!("{}/jmap",mock.base),"vault_item_id":"provider"},
            mock.http("wrong"),mock.http("reflect"),mock.http("large"),mock.http("redirect"),mock.http("error")
        ]),
    )?;
    let Some(AgentResponsePayload::GenerateProviders {
        providers,
        min_password_bits: 80,
        min_password_length: 13,
        min_passphrase_words: 7,
        min_secret_bytes: 16,
        ..
    }) = rpc_agent(sock, AgentRequest::ListGenerateProviders)
        .await?
        .payload
    else {
        return Err("missing floors".into());
    };
    assert_eq!(
        providers[0].status_detail.as_deref(),
        Some("missing_vault_secret")
    );
    assert_eq!(providers[0].allowed_domains, ["duck.com"]);
    install_token(&daemon)?;
    let listing = rpc_agent(sock, AgentRequest::ListGenerateProviders).await?;
    assert!(!serde_json::to_string(&listing)?.contains(TOKEN));
    assert!(
        matches!(listing.payload,Some(AgentResponsePayload::GenerateProviders{providers,..}) if providers.iter().all(|p| p.ready))
    );
    assert!(
        daemon
            .state()
            .secret_registry
            .read()
            .map_err(|_| "poison")?
            .all_needles()
            .contains(&TOKEN.as_bytes().to_vec())
    );
    let token = browser_fill("https://api.example", "provider", &["password"]);
    assert!(
        matches!(daemon.state().browser_resolve_fill(42,&token).await,ResolveFillResponse::Err(e) if e.code==FillFailureCode::Forbidden)
    );
    for (id, domain) in [
        ("plus", "local.example"),
        ("catch", "catch.example"),
        ("duck", "duck.com"),
        ("custom", "alias.example"),
        ("sl", "sl.example"),
        ("addy", "addy.example"),
        ("relay", "mozmail.com"),
        ("mail", "fastmail.com"),
    ] {
        let reply = rpc_agent_as(sock, id, alias((id != "duck").then_some(id))).await?;
        let Some(AgentResponsePayload::AliasGenerated {
            address,
            external,
            provider,
        }) = reply.payload
        else {
            return Err(format!("provider {id} failed: {:?}", reply.message).into());
        };
        assert_eq!(provider, id);
        assert!(address.ends_with(&format!("@{domain}")));
        if id == "plus" {
            assert!(address.starts_with("base+newsite."));
        }
        assert_eq!(external, !matches!(id, "plus" | "catch"));
    }
    assert_eq!(mock.calls.load(Ordering::SeqCst), 6);
    for id in ["wrong", "reflect", "large", "redirect", "error"] {
        let reply = rpc_agent_as(sock, id, alias(Some(id))).await?;
        assert_ne!(reply.code, DecisionCode::Ok);
        let wire = serde_json::to_string(&reply)?;
        assert!(
            !wire.contains("abcdefgh")
                && !wire.contains("@")
                && !wire.contains("unexpected request")
        );
    }
    assert_eq!(mock.calls.load(Ordering::SeqCst), 11);
    assert_eq!(rpc_agent(sock, alias(None)).await?.code, DecisionCode::Ok);
    assert_eq!(
        rpc_agent(sock, alias(None)).await?.code,
        DecisionCode::Denied
    );
    let mut private = mock.http("private");
    private["url"] = json!("https://localhost:443/alias");
    configure(&daemon, json!([private]))?;
    daemon
        .state()
        .config
        .write()
        .map_err(|_| "poison")?
        .daemon
        .allow_loopback_http = false;
    let blocked = rpc_agent(sock, alias(Some("private"))).await?;
    assert!(
        blocked
            .message
            .as_deref()
            .is_some_and(|m| m.contains("connection blocked"))
    );
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("latch.generate.alias") && audit.contains("duck"));
    assert!(!audit.contains(TOKEN) && !audit.contains("@"));
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn provider_and_folder_configuration_fails_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let mut cfg = daemon.state().config.read().map_err(|_| "poison")?.clone();
    assert!(
        toml::from_str::<AliasProviderConfig>("id='duck'\nkind='duckduckgo'\napi_key='plaintext'")
            .is_err()
    );
    let base = json!({"id":"generic","kind":"http","vault_item_id":"vault","url":"https://alias.example","allowed_domains":["alias.example"],"response_json_pointer":"/address"});
    for (key, value) in [
        ("id", json!("Bad")),
        ("id", json!("_bad")),
        ("id", json!("x".repeat(33))),
        ("url", json!("http://alias.example")),
        ("url", json!("https://user@alias.example")),
        ("url", json!("https://alias.example/#x")),
        ("url", json!("https://10.1.1.2/")),
        ("url", json!("https://[::1]/")),
        ("url", json!("http://127.0.0.1/")),
        ("url", json!("https://alias.example/\r")),
        ("method", json!("GET")),
        ("vault_item_id", json!("")),
        ("expected_status", json!([200, 302])),
        ("response_json_pointer", json!("/a~2")),
        ("extra_headers", json!({"authorization":"key"})),
        ("extra_headers", json!({"x":"bad\nheader"})),
        ("auth_prefix", json!("bad\r")),
        ("allowed_domains", json!([])),
        ("allowed_domains", json!(["Bad.example"])),
        ("body_template", json!("{")),
        ("body_template", json!(r#"{"x":"{{token}}"}"#)),
        ("base_email", json!("a@b.example")),
    ] {
        let mut bad = base.clone();
        bad[key] = value;
        cfg.alias_providers = serde_json::from_value(json!([bad]))?;
        assert!(cfg.validate().is_err(), "accepted {key}");
    }
    for bad in [
        json!([base, base]),
        json!([{"id":"a","kind":"catchall","domain":"a.example","default":true},{"id":"b","kind":"catchall","domain":"b.example","default":true}]),
        json!([{"id":"a","kind":"plus_address","base_email":"not-email"}]),
        json!([{"id":"a","kind":"addy","vault_item_id":"id"}]),
        json!([{"id":"a","kind":"duckduckgo","vault_item_id":"id","url":"https://alias.example"}]),
    ] {
        cfg.alias_providers = serde_json::from_value(bad)?;
        assert!(cfg.validate().is_err());
    }
    cfg.alias_providers.clear();
    cfg.bitwarden = Some(serde_json::from_value(
        json!({"base_url":"https://vault.example","device_identifier":"test","login_folder_id":"new","allowed_folder_ids":["old"]}),
    )?);
    assert!(cfg.validate().is_err());
    cfg.bitwarden
        .as_mut()
        .ok_or("config")?
        .include_personal_logins = true;
    cfg.validate()?;
    daemon.shutdown().await;
    Ok(())
}

fn with_duck(name: &str, origin: &str) -> AgentRequest {
    let mut request = login(name, origin);
    if let AgentRequest::GenerateLogin { email, .. } = &mut request {
        *email = Some(EmailSpec::Provider { provider: None });
    }
    request
}

fn check_ddg_redaction(text: &str) {
    for secret in [TOKEN, TEMP, "simulated"] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn onboard_ddg_bitwarden_secure_note_survives_sync_and_mints_alias() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let state = daemon.state();
    let mock = AliasMock::start().await?;
    let (key, remote) = personal_write_fixture("test@example.com", "test-master", "notes")?;
    let app = mock_write_api(remote.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.vault = Some(VaultConfig {
            backend: VaultBackend::Bitwarden,
        });
        cfg.bitwarden = Some(serde_json::from_value(json!({
            "base_url":format!("http://{addr}"),"device_identifier":"ddg-test",
            "email":"test@example.com","allowed_folder_ids":["notes"],
            "capture_folder_id":"other","include_personal_logins":true,"test_kdf_policy":true
        }))?);
    }
    configure(&daemon, json!([]))?;
    state
        .sync_bitwarden(
            Some(BitwardenSyncCredentials {
                master_password: Some("test-master".to_owned()),
                api_client_id: Some(API_ID.to_owned()),
                api_client_secret: Some(API_SECRET.to_owned()),
            }),
            true,
        )
        .await?;

    let onboard = |otp: Option<&str>| {
        state.onboard_duckduckgo_with_base(
            &mock.base,
            42,
            " Test_User@DUCK.COM ",
            otp.map(|s| Zeroizing::new(s.to_owned())),
            None,
            None,
        )
    };
    let sent = onboard(None).await.map_err(|(_, msg)| msg)?;
    assert_eq!(
        serde_json::to_value(&sent)?,
        json!({"status":"otp_sent","username":"test_user"})
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    // Personal Login sync alone does not include notes.
    assert!(matches!(
        onboard(Some(OTP)).await,
        Err((DecisionCode::Denied, _))
    ));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .bitwarden
        .as_mut()
        .ok_or("config")?
        .capture_folder_id = Some("notes".to_owned());

    let saved = onboard(Some(OTP)).await.map_err(|(_, msg)| msg)?;
    check_ddg_redaction(&serde_json::to_string(&saved)?);
    let id = saved["item_id"].as_str().ok_or("missing ID")?;
    assert_eq!(
        serde_json::to_value(&saved)?,
        json!({
            "status":"saved", "username":"test_user", "item_id":"personal-copy-1",
            "name":"DuckDuckGo Email Protection", "field_name":"token", "backend":"bitwarden"
        })
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
    {
        let g = remote.lock().await;
        assert_eq!(g.cipher_posts.len(), 1);
        let post = &g.cipher_posts[0];
        check_ddg_redaction(&post.to_string());
        assert_eq!(post["type"], 2);
        assert_eq!(post["secureNote"]["type"], 0);
        assert_eq!(post["folderId"], "notes");
        assert!(post["login"].is_null());
        let field = &post["fields"][0];
        assert_eq!(field["type"], 1);
        for (ciphertext, expected) in [
            (&post["name"], "DuckDuckGo Email Protection"),
            (
                &post["notes"],
                "DuckDuckGo Email Protection API token for test_user@duck.com",
            ),
            (&field["name"], "token"),
            (&field["value"], TOKEN),
        ] {
            let encrypted = ciphertext.as_str().ok_or("missing encrypted value")?;
            assert!(encrypted.starts_with("2."));
            assert!(key.decrypt(encrypted)?.as_slice() == expected.as_bytes());
        }
    }
    {
        let registry = state.secret_registry.read().map_err(|_| "poison")?;
        assert!(
            registry
                .all_needles()
                .iter()
                .any(|value| value == TOKEN.as_bytes())
        );
    }
    // A cached duplicate fails before the OTP is spent.
    assert!(matches!(
        onboard(Some(OTP)).await,
        Err((DecisionCode::Denied, _))
    ));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
    // A fresh remote snapshot must catch duplicates missing from the mirror too.
    assert!(
        state
            .vault_store
            .lock()
            .map_err(|_| "poison")?
            .as_ref()
            .ok_or("locked")?
            .lock()
            .map_err(|_| "poison")?
            .delete_neutral_item(latch_bitwarden::LEGACY_STORE_VAULT, id)?
    );
    assert!(matches!(
        onboard(Some(OTP)).await,
        Err((DecisionCode::Denied, _))
    ));
    assert_eq!(remote.lock().await.cipher_posts.len(), 1);
    state.sync_bitwarden(None, false).await?;
    configure(
        &daemon,
        json!([{
            "id":"ddg", "kind":"duckduckgo", "vault_item_id":id, "vault_field":"token", "base_url":mock.base
        }]),
    )?;
    let reply = rpc_agent(daemon.agent_socket_path(), alias(Some("ddg"))).await?;
    check_ddg_redaction(&serde_json::to_string(&reply)?);
    assert!(
        matches!(reply.payload, Some(AgentResponsePayload::AliasGenerated { address, .. }) if address.ends_with("@duck.com"))
    );
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    check_ddg_redaction(&audit);
    assert!(audit.contains("admin_onboard_ddg_otp") && audit.contains("admin_onboard_ddg_saved"));
    daemon.shutdown().await;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn onboard_ddg_local_is_create_only_and_errors_stay_blind() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let state = daemon.state();
    let mock = AliasMock::start().await?;
    configure(&daemon, json!([]))?;
    let onboard = |otp: &str| {
        state.onboard_duckduckgo_with_base(
            &mock.base,
            42,
            "test_user",
            Some(Zeroizing::new(otp.to_owned())),
            Some(" Custom "),
            Some("api_key"),
        )
    };
    for otp in ["", "abc\tdef", "clé", &"x".repeat(257)] {
        assert!(onboard(otp).await.is_err());
    }
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    for otp in ["reject", "synthetic_invalid"] {
        let Err((_, msg)) = onboard(otp).await else {
            return Err("accepted invalid reply".into());
        };
        check_ddg_redaction(&msg);
        assert!(!msg.contains(otp));
    }
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    let saved = onboard(OTP).await.map_err(|(_, msg)| msg)?;
    check_ddg_redaction(&serde_json::to_string(&saved)?);
    assert_eq!(saved["backend"], "local");
    let id = saved["item_id"].as_str().ok_or("missing ID")?;
    assert!(id.starts_with("local-"));
    {
        let vault = state.vault_store.lock().map_err(|_| "poison")?;
        let vault = vault
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let item = cached_neutral(vault.as_deref().ok_or("locked")?, id)?;
        assert_eq!(item.kind, VaultItemKind::SecureNote);
        assert!(!item.browser_fillable && item.login.is_none());
        assert_eq!(item.name, "Custom");
        assert_eq!(item.fields[0].name, "api_key");
        assert!(item.fields[0].hidden);
        assert!(item.fields[0].value.as_str() == TOKEN);
    }
    for (user, name, field) in [
        ("test_user", " CUSTOM ", "api_key"),
        ("bad.user", "new", "token"),
        ("test_user", " LATCH.reserved", "token"),
        ("test_user", "new", "latch.key"),
        ("test_user", "new", "notes"),
        ("test_user", "item\n", "token"),
    ] {
        let reply = rpc_admin(
            daemon.admin_socket_path(),
            AdminRequest::AliasProviderOnboard(latch_protocol::AliasProviderOnboardRequest {
                provider_kind: "duckduckgo".into(),
                inputs: Default::default(),
                username: Some(user.to_owned()),
                otp: Some(OTP.to_owned()),
                item_name: Some(name.to_owned()),
                field_name: Some(field.to_owned()),
            }),
        )
        .await?;
        assert_eq!(reply.code, DecisionCode::Denied);
        check_ddg_redaction(&serde_json::to_string(&reply)?);
    }
    state.lock_vault();
    assert!(onboard(OTP).await.is_err());
    assert_eq!(mock.calls.load(Ordering::SeqCst), 4);
    check_ddg_redaction(&std::fs::read_to_string(tmp.path().join("audit.jsonl"))?);
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn onboard_ddg_rechecks_vault_after_exchange_without_blocking_writers() -> TestResult {
    use tokio::sync::Notify;
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    configure(&daemon, json!([]))?;
    let state = daemon.state();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = Router::new()
        .route(
            "/api/auth/login",
            get(|| async { Json(json!({"token":TEMP})) }),
        )
        .route(
            "/api/email/dashboard",
            get(
                |State((started, release)): State<(Arc<Notify>, Arc<Notify>)>| async move {
                    started.notify_one();
                    release.notified().await;
                    Json(json!({"user":{"access_token":TOKEN}}))
                },
            ),
        )
        .with_state((started.clone(), release.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    // Malformed OTP (control char) must fail upfront with Denied, never BrokerDown.
    let bad_otp = state
        .onboard_duckduckgo_with_base(
            &base,
            42,
            "test_user",
            Some(Zeroizing::new("bad\totp".to_owned())),
            Some("BadOTP"),
            None,
        )
        .await;
    assert_eq!(bad_otp.err().map(|(c, _)| c), Some(DecisionCode::Denied));

    for lock in [true, false] {
        let exchange = state.onboard_duckduckgo_with_base(
            &base,
            42,
            "test_user",
            Some(Zeroizing::new(OTP.to_owned())),
            Some("DDG"),
            None,
        );
        let other_writer = async {
            tokio::time::timeout(Duration::from_secs(3), started.notified()).await?;
            if lock {
                state.lock_vault();
                state
                    .unlock_with_master_key(state.unsealer.as_ref().ok_or("test key")?.unseal()?)?;
            } else {
                let set = AdminRequest::SecretSet {
                    name: "ddg".to_owned(),
                    kind: None,
                    uris: Vec::new(),
                    username: None,
                    password: None,
                    totp: None,
                    secret_value: Some("other value".to_owned()),
                    fields: BTreeMap::new(),
                    browser_fillable: None,
                    replace: false,
                };
                let response = tokio::time::timeout(
                    Duration::from_secs(3),
                    rpc_admin(daemon.admin_socket_path(), set),
                )
                .await??;
                assert_eq!(response.code, DecisionCode::Ok);
            }
            release.notify_one();
            TestResult::Ok(())
        };
        let (reply, writer) = tokio::join!(exchange, other_writer);
        writer?;
        assert!(matches!(reply, Err((DecisionCode::Denied, _))));
        let items = state.secret_list().map_err(|(_, msg)| msg)?;
        assert_eq!(items.len(), usize::from(!lock));
        assert!(
            state
                .secret_registry
                .read()
                .map_err(|_| "poison")?
                .all_needles()
                .iter()
                .all(|v| v != TOKEN.as_bytes())
        );
    }
    // Agent revoke_thread("admin") must NOT abort an in-flight admin onboarding.
    {
        let exchange = state.onboard_duckduckgo_with_base(
            &base,
            42,
            "test_user",
            Some(Zeroizing::new(OTP.to_owned())),
            Some("DDG Survives Revoke"),
            None,
        );
        let revoker = async {
            tokio::time::timeout(Duration::from_secs(3), started.notified()).await?;
            state.revoke_thread("admin");
            release.notify_one();
            TestResult::Ok(())
        };
        let (saved, revoked) = tokio::join!(exchange, revoker);
        revoked?;
        let saved = saved.map_err(|(_, m)| m)?;
        assert_eq!(saved.get("status"), Some(&json!("saved")));
    }
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn bitwarden_round_trip_retry_adoption_and_serialized_sync() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let agent = daemon.agent_socket_path();
    let state = daemon.state();
    let mock = AliasMock::start().await?;
    let (key, remote) = personal_write_fixture("test@example.com", "test-master", "logins")?;
    let app = mock_write_api(remote.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    {
        let mut cfg = state.config.write().map_err(|_| "poison")?;
        cfg.vault = Some(VaultConfig {
            backend: VaultBackend::Bitwarden,
        });
        cfg.bitwarden = Some(serde_json::from_value(json!({
            "base_url":format!("http://{addr}"),"device_identifier":"gen-test",
            "email":"test@example.com","allowed_folder_ids":["logins"],
            "capture_folder_id":"out-of-scope","test_kdf_policy":true
        }))?);
    }
    configure(&daemon, json!([mock.duck()]))?;
    state
        .sync_bitwarden(
            Some(BitwardenSyncCredentials {
                master_password: Some("test-master".to_owned()),
                api_client_id: Some(API_ID.to_owned()),
                api_client_secret: Some(API_SECRET.to_owned()),
            }),
            true,
        )
        .await?;
    install_token(&daemon)?;
    assert_eq!(
        rpc_agent(agent, with_duck("unsafe", ORIGIN)).await?.code,
        DecisionCode::Denied
    );
    state
        .config
        .write()
        .map_err(|_| "poison")?
        .bitwarden
        .as_mut()
        .ok_or("config")?
        .login_folder_id = Some("logins".to_owned());
    let reply = rpc_agent(agent, login("saved", ORIGIN)).await?;
    let password = check_fill(&daemon, &reply, "bitwarden").await?;
    {
        let g = remote.lock().await;
        let post = &g.cipher_posts[0];
        assert_eq!(post["type"], 1);
        assert!(post["secureNote"].is_null());
        assert_eq!(post["folderId"], "logins");
        assert!(!post.to_string().contains(&password));
        assert_eq!(
            key.decrypt(post["login"]["password"].as_str().ok_or("ciphertext")?)?
                .as_slice(),
            password.as_bytes()
        );
        assert_eq!(post["fields"][0]["type"], 1);
        assert_eq!(
            key.decrypt(post["fields"][0]["name"].as_str().ok_or("field")?)?
                .as_slice(),
            b"latch.generation_id"
        );
    }
    let mut weak = with_duck("weak", "https://weak.example");
    if let AgentRequest::GenerateLogin { password, .. } = &mut weak {
        *password = Some(PasswordSpec::Random(RandomPasswordSpec {
            length: Some(8),
            ..Default::default()
        }));
    }
    for request in [
        with_duck(" SAVED ", "https://different.example"),
        with_duck("another", ORIGIN),
        weak,
        with_duck("LATCH.internal", ORIGIN),
        with_duck("bad", "https://bad.example/path"),
    ] {
        assert_ne!(rpc_agent(agent, request).await?.code, DecisionCode::Ok);
    }
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);

    // One 500 happens before persistence, the other after. Only the former
    // should retry the POST, and neither should request a second alias.
    for (i, lost_reply) in [false, true].into_iter().enumerate() {
        let mut request = with_duck(&format!("retry-{i}"), &format!("https://retry-{i}.example"));
        {
            let mut g = remote.lock().await;
            g.fail_before_create = !lost_reply;
            g.fail_after_create = lost_reply;
        }
        let failed = rpc_agent(agent, request.clone()).await?;
        assert_eq!(failed.code, DecisionCode::BrokerDown);
        let id = failed
            .message
            .as_deref()
            .and_then(|m| m.split_once("generation_id="))
            .map(|(_, id)| id)
            .ok_or("missing retry id")?;
        assert!(id.starts_with("gen_") && id.len() == 36);
        assert_eq!(mock.calls.load(Ordering::SeqCst), i + 1);
        if lost_reply {
            if let AgentRequest::GenerateLogin { resume, .. } = &mut request {
                *resume = Some(id.to_owned());
            }
            assert_eq!(
                rpc_agent_as(agent, "wrong-owner", request.clone())
                    .await?
                    .code,
                DecisionCode::Denied
            );
            // The mirror can already contain the committed duplicate after sync.
            state.sync_bitwarden(None, false).await?;
        } else if let AgentRequest::GenerateLogin { name, .. } = &mut request {
            *name = "  RETRY-0 ".to_owned();
        }
        let retried = rpc_agent(agent, request.clone()).await?;
        check_fill(&daemon, &retried, "bitwarden").await?;
        assert!(
            matches!(&retried.payload,Some(AgentResponsePayload::LoginGenerated{
            generation_id,resumed:true,email:Some(email),..
        }) if generation_id==id && email==&format!("generated{i}@duck.com"))
        );
        assert_eq!(mock.calls.load(Ordering::SeqCst), i + 1);
        assert_eq!(remote.lock().await.cipher_posts.len(), i + 2);
        assert_eq!(rpc_agent(agent, request).await?.code, DecisionCode::Denied);
    }
    // Hold a pre-create sync response after snapshotting. No login can POST
    // or reach the mirror until that stale snapshot has been applied.
    let (started, waiting) = oneshot::channel();
    let (resume, release) = oneshot::channel();
    remote.lock().await.pause_sync = Some((started, release));
    let sync_state = state.clone();
    let sync =
        tokio::spawn(async move { sync_state.try_auto_sync_if_configured(Duration::ZERO).await });
    tokio::time::timeout(Duration::from_secs(5), waiting).await??;
    let reply = {
        let create = rpc_agent(agent, login("serialized", "https://serialized.example"));
        tokio::pin!(create);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut create)
                .await
                .is_err()
        );
        assert_eq!(remote.lock().await.cipher_posts.len(), 3);
        resume.send(()).map_err(|_| "sync lost")?;
        assert!(sync.await??);
        create.await?
    };
    check_fill(&daemon, &reply, "bitwarden").await?;
    state.sync_bitwarden(None, false).await?;
    check_fill(&daemon, &reply, "bitwarden").await?;
    assert_eq!(remote.lock().await.cipher_posts.len(), 4);
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(!audit.contains("@duck.com") && !audit.contains(TOKEN) && !audit.contains(&password));
    daemon.shutdown().await;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn quotas_cover_sessions_and_uids_and_reserve_before_creating() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let sock = daemon.agent_socket_path();
    let mock = AliasMock::start().await?;
    configure(
        &daemon,
        json!([mock.duck(),{"id":"local","kind":"catchall","domain":"local.example"}]),
    )?;
    install_token(&daemon)?;
    let token = secret(SecretSpec::Preset {
        preset: SecretPreset::Token,
    });
    for i in 0..30 {
        let session = if i < 8 {
            CAPTURE_SESSION.to_owned()
        } else {
            format!("secret-{i}")
        };
        assert_eq!(
            rpc_agent_as(sock, &session, token.clone()).await?.code,
            DecisionCode::Ok
        );
    }
    assert_eq!(
        rpc_agent_as(sock, "fresh", token.clone()).await?.code,
        DecisionCode::Denied
    );
    let mut full = with_duck("reserved", ORIGIN);
    if let AgentRequest::GenerateLogin { capture, .. } = &mut full {
        *capture = true;
    }
    assert_eq!(rpc_agent(sock, full).await?.code, DecisionCode::Denied);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        daemon.state().secret_list().map_err(|(_, msg)| msg)?.len(),
        1
    );
    daemon.state().revoke_thread(CAPTURE_SESSION);
    assert_eq!(rpc_agent(sock, token).await?.code, DecisionCode::Denied);
    for (op, limit) in [("login", 8), ("local", 32)] {
        let request = |name: &str| {
            if op == "login" {
                login(name, &format!("https://{name}.example"))
            } else {
                alias(Some("local"))
            }
        };
        for s in ["a", "b"] {
            for i in 0..limit {
                let reply = rpc_agent_as(sock, s, request(&format!("{s}-{i}"))).await?;
                assert_eq!(reply.code, DecisionCode::Ok, "{:?}", reply.message);
            }
            assert_eq!(
                rpc_agent_as(sock, s, request("session-limit")).await?.code,
                DecisionCode::Denied
            );
        }
        assert_eq!(
            rpc_agent_as(sock, "new-session", request("uid-limit"))
                .await?
                .code,
            DecisionCode::Denied
        );
    }
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn provider_tier_governs_aliases_and_logins_and_tokens_cannot_cross_operations() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay = spawn_mock_relay(
        &tmp.path().join("elevation.sock"),
        sk,
        kid,
        observed.clone(),
    )
    .await?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let sock = daemon.agent_socket_path();
    let mock = AliasMock::start().await?;
    let mut provider = mock.duck();
    provider["approval_tier"] = json!("signed_approval");
    provider["vault_field"] = json!("key");
    configure(&daemon, json!([provider]))?;
    let token_item = fill_test_item(
        "provider",
        "https://api.example",
        None,
        None,
        None,
        None,
        &[("key", TOKEN)],
        true,
    );
    daemon.state().store_vault_item(&token_item)?;
    let pending = rpc_agent(sock, alias(None)).await?;
    assert_eq!(pending.code, DecisionCode::NeedsApproval);
    let waited = rpc_agent(
        sock,
        AgentRequest::WaitApproval {
            request_id: pending.request_id.ok_or("no prompt")?,
            timeout_secs: 5,
        },
    )
    .await?;
    let Some(AgentResponsePayload::LeaseGranted {
        lease_token: Some(token),
        ..
    }) = waited.payload
    else {
        return Err("no token".into());
    };
    daemon.state().reload_policy()?;
    let mut req = with_duck("signup", ORIGIN);
    if let AgentRequest::GenerateLogin { lease_token, .. } = &mut req {
        *lease_token = Some(token.clone());
    }
    assert_ne!(rpc_agent(sock, req.clone()).await?.code, DecisionCode::Ok);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    let mut mint = alias(None);
    if let AgentRequest::GenerateAlias { lease_token, .. } = &mut mint {
        *lease_token = Some(token);
    }
    assert_eq!(rpc_agent(sock, mint.clone()).await?.code, DecisionCode::Ok);
    assert_ne!(rpc_agent(sock, mint).await?.code, DecisionCode::Ok);
    if let AgentRequest::GenerateLogin {
        lease_token,
        wait_timeout_secs,
        ..
    } = &mut req
    {
        *lease_token = None;
        *wait_timeout_secs = Some(5);
    }
    let reply = rpc_agent(sock, req).await?;
    check_fill(&daemon, &reply, "local").await?;
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    let cards = observed.lock().await.clone();
    assert_eq!(cards.len(), 2);
    assert!(
        cards
            .iter()
            .all(|c| c.capability.target.contains("provider=duck")
                && !c.capability.target.contains(TOKEN))
    );
    let _ = relay.send(());
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revocation_or_lock_while_waiting_for_an_alias_cancels_the_reserved_capture() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let state = daemon.state();
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let server_started = started.clone();
    let server_release = release.clone();
    let app = Router::new().route(
        "/api/email/addresses",
        post(move || {
            let started = server_started.clone();
            let release = server_release.clone();
            async move {
                started.notify_one();
                release.notified().await;
                Json(json!({"address":"reserved"}))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    configure(
        &daemon,
        json!([{"id":"duck","kind":"duckduckgo","base_url":base,"vault_item_id":"provider","default":true}]),
    )?;
    install_token(&daemon)?;
    let slots = || -> TestResult<usize> {
        let CaptureCheckResponse::Ok(check) = state.browser_capture_check(
            latch_platform::current_uid(),
            &check_request(CAPTURE_SESSION),
        ) else {
            return Err("capacity unavailable".into());
        };
        Ok(check.available_slots)
    };
    for lock in [false, true] {
        let mut req = with_duck("signup", ORIGIN);
        if let AgentRequest::GenerateLogin { capture, .. } = &mut req {
            *capture = true;
        }
        let cancel = async {
            tokio::time::timeout(Duration::from_secs(3), started.notified()).await?;
            assert_eq!(slots()?, 7);
            assert!(listed_captures(&daemon).await?.is_empty());
            if lock {
                state.lock_vault();
                state
                    .unlock_with_master_key(state.unsealer.as_ref().ok_or("test key")?.unseal()?)?;
            } else {
                state.revoke_thread(CAPTURE_SESSION);
            }
            assert_eq!(slots()?, 8);
            release.notify_one();
            TestResult::Ok(())
        };
        let (reply, cancelled) = tokio::join!(rpc_agent(daemon.agent_socket_path(), req), cancel);
        cancelled?;
        assert_eq!(reply?.code, DecisionCode::Denied);
        assert!(listed_captures(&daemon).await?.is_empty());
        assert_eq!(state.secret_list().map_err(|(_, msg)| msg)?.len(), 1);
    }
    server.abort();
    daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn unready_provider_and_exhausted_quota_fail_before_signed_approval() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let daemon = browser_daemon(tmp.path(), vec![]).await?;
    let sock = daemon.agent_socket_path();
    let mock = AliasMock::start().await?;
    let mut duck = mock.duck();
    duck["approval_tier"] = json!("signed_approval");
    configure(&daemon, json!([duck]))?;

    // Missing provider token must fail closed before requesting signed approval.
    assert_eq!(
        rpc_agent(sock, alias(None)).await?.code,
        DecisionCode::Denied
    );
    assert_eq!(
        rpc_agent(sock, with_duck("missing-tok", ORIGIN))
            .await?
            .code,
        DecisionCode::Denied
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);

    // Reject `domain` on providers that only accept `allowed_domains`.
    let bad_domain = configure(
        &daemon,
        json!([{"id":"sl","kind":"simplelogin","vault_item_id":"provider","domain":"simplelogin.com"}]),
    );
    assert!(bad_domain.is_err());

    // After exhausting the external burst limit (capacity 2), a signed-approval call
    // must fail immediately with Denied instead of prompting the user again.
    configure(&daemon, json!([mock.duck()]))?;
    install_token(&daemon)?;
    assert_eq!(rpc_agent(sock, alias(None)).await?.code, DecisionCode::Ok);
    assert_eq!(rpc_agent(sock, alias(None)).await?.code, DecisionCode::Ok);
    configure(&daemon, json!([duck]))?;
    assert_eq!(
        rpc_agent(sock, alias(None)).await?.code,
        DecisionCode::Denied
    );
    assert_eq!(
        rpc_agent(sock, with_duck("rate-limited", ORIGIN))
            .await?
            .code,
        DecisionCode::Denied
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);

    daemon.shutdown().await;
    Ok(())
}
