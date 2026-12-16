use super::*;
use crate::{OAuth2RotationCallback, OAuth2TokenUpdate};
use chrono::Utc;
use tokio::sync::mpsc;

struct Issuer {
    url: String,
    roots: Vec<Vec<u8>>,
    forms: mpsc::UnboundedReceiver<HashMap<String, String>>,
}

async fn issuer(replies: &'static [&'static str]) -> Result<Issuer, Box<dyn std::error::Error>> {
    let ca = SessionCa::generate()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(ca.server_config_for_host("127.0.0.1")?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("https://{}/token", listener.local_addr()?);
    let (tx, forms) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut replies = replies.iter().copied();
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let tx = tx.clone();
            let reply = replies.next();
            let svc = service_fn(move |req: Request<Incoming>| {
                let tx = tx.clone();
                async move {
                    if req.method() != Method::POST
                        || req.uri() != "/token"
                        || !req
                            .headers()
                            .get(CONTENT_TYPE)
                            .is_some_and(|v| v == "application/x-www-form-urlencoded")
                    {
                        return Ok::<_, hyper::Error>(error_response(
                            StatusCode::BAD_REQUEST,
                            "bad form",
                        ));
                    }
                    let body = req.into_body().collect().await?.to_bytes();
                    let _ = tx.send(url::form_urlencoded::parse(&body).into_owned().collect());
                    Ok(match reply {
                        Some(json) => Response::new(full_body(json)),
                        None => error_response(StatusCode::BAD_REQUEST, "unexpected exchange"),
                    })
                }
            });
            let _ = server_http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });
    Ok(Issuer {
        url,
        roots: vec![ca.ca_cert_pem().as_bytes().to_vec()],
        forms,
    })
}

fn verify_bearer(req: &Request<Incoming>, expected: &str) -> String {
    if req
        .headers()
        .get(AUTHORIZATION)
        .is_some_and(|v| v == &format!("Bearer {expected}"))
        && req
            .headers()
            .get(ACCEPT_ENCODING)
            .is_some_and(|v| v == "identity")
    {
        format!("verified {expected}")
    } else {
        "wrong upstream authorization or encoding".into()
    }
}

fn redacted(token: &str) -> (u16, String) {
    (200, format!("verified {}", "*".repeat(token.len())))
}

#[tokio::test]
async fn persisted_rotation_refreshes_in_a_new_exchanger() -> TestResult {
    // The first access token is already inside the 30-second refresh window.
    let mut issuer = issuer(&[
        r#"{"access_token":"first-access","expires_in":30,"refresh_token":"next-refresh"}"#,
        r#"{"access_token":"second-access","expires_in":3600}"#,
    ])
    .await?;
    let (save, mut saved) = mpsc::unbounded_channel::<OAuth2TokenUpdate>();
    let persist: OAuth2RotationCallback =
        Arc::new(move |update| save.send(update).map_err(|e| e.to_string()));
    let first = OAuth2AuthorizationCodeExchanger::new(
        None,
        None,
        Some("initial-refresh".into()),
        Some(issuer.url.clone()),
        None,
        None,
        &issuer.roots,
    )?
    .with_rotation_callback(persist);
    let before = Utc::now().timestamp();
    assert_eq!(first.get_access_token().await?.as_str(), "first-access");
    drop(first);

    let update = saved.try_recv()?;
    assert_eq!(update.access_token.as_str(), "first-access");
    assert!((before + 30..=Utc::now().timestamp() + 30).contains(&update.expires_at_unix));
    assert_eq!(update.refresh_token, Some("next-refresh".into()));
    let debug = format!("{update:?}");
    assert_eq!(debug.matches("[REDACTED]").count(), 2);
    assert!(!debug.contains("first-access") && !debug.contains("next-refresh"));

    let next = OAuth2AuthorizationCodeExchanger::new(
        Some(update.access_token),
        Some(update.expires_at_unix),
        update.refresh_token,
        Some(issuer.url),
        None,
        None,
        &issuer.roots,
    )?;
    assert_eq!(next.get_access_token().await?.as_str(), "second-access");
    for expected in ["initial-refresh", "next-refresh"] {
        assert_eq!(issuer.forms.try_recv()?["refresh_token"], expected);
    }
    assert!(issuer.forms.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn failed_rotation_write_is_retried_before_serving_the_cached_token() -> TestResult {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut issuer = issuer(&[r#"{"access_token":"fresh","refresh_token":"rotated"}"#]).await?;
    let fail_once = AtomicBool::new(true);
    let (save, mut saved) = mpsc::unbounded_channel();
    let exchanger = OAuth2AuthorizationCodeExchanger::new(
        None,
        None,
        Some("single-use".into()),
        Some(issuer.url),
        None,
        None,
        &issuer.roots,
    )?
    .with_rotation_callback(Arc::new(move |update| {
        if fail_once.swap(false, Ordering::Relaxed) {
            return Err("private vault details".into());
        }
        save.send(update).map_err(|e| e.to_string())
    }));

    assert!(matches!(
        exchanger.get_access_token().await,
        Err(ProxyError::TokenExchange(message))
            if message.contains("persist") && !message.contains("private vault details")
    ));
    assert_eq!(exchanger.get_access_token().await?.as_str(), "fresh");
    let update = saved.try_recv()?;
    assert_eq!(update.access_token.as_str(), "fresh");
    assert_eq!(update.refresh_token, Some("rotated".into()));
    assert_eq!(update.expires_at_unix, i64::MAX);
    assert_eq!(exchanger.get_access_token().await?.as_str(), "fresh");
    assert!(saved.try_recv().is_err());
    assert_eq!(issuer.forms.try_recv()?["refresh_token"], "single-use");
    assert!(issuer.forms.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn invalid_refresh_response_preserves_the_previous_refresh_token_for_retry() -> TestResult {
    let mut issuer = issuer(&[
        r#"{"access_token":"expired","expires_in":0,"refresh_token":"unusable"}"#,
        r#"{"access_token":"recovered"}"#,
    ])
    .await?;
    let exchanger = OAuth2AuthorizationCodeExchanger::new(
        None,
        None,
        Some("original".into()),
        Some(issuer.url),
        None,
        None,
        &issuer.roots,
    )?;
    assert!(matches!(
        exchanger.get_access_token().await,
        Err(ProxyError::TokenExchange(_))
    ));
    assert_eq!(exchanger.get_access_token().await?.as_str(), "recovered");
    for _ in 0..2 {
        assert_eq!(
            issuer.forms.try_recv()?,
            HashMap::from([
                ("grant_type".into(), "refresh_token".into()),
                ("refresh_token".into(), "original".into()),
            ])
        );
    }
    Ok(())
}

#[tokio::test]
async fn custom_header_stays_redacted_even_if_the_registry_is_cleared() -> TestResult {
    let state = shared_state(
        ProxyRoutingTable::default(),
        loopback(),
        TokenAuthorizer::new(vec![("oauth.api", LEASE_KEY)]),
    )?;
    let registry = state.secret_registry.clone();
    let app = axum::Router::new().route(
        "/echo",
        axum::routing::get(move |headers: HeaderMap| async move {
            if let Ok(mut reg) = registry.write() {
                reg.clear();
            }
            let value = headers
                .get("x-custom")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing");
            ([("x-echo", value.to_owned())], value.to_owned())
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut grant = grant();
    for token in ["short", "longer-access-token"] {
        let mut exchanger = OAuth2AuthorizationCodeExchanger::new(
            Some(token.into()),
            None,
            None,
            None,
            None,
            None,
            &[],
        )?;
        exchanger.header_name = "x-custom".into();
        exchanger.prefix = "Custom ".into();
        let mut route = bound_route("oauth.api", LEASE_KEY, port)?;
        route.policy.slot = InjectionSlot::Header("x-custom".into());
        route.injection = CredentialInjection::OAuth2AuthorizationCode(Arc::new(exchanger));
        grant.reverse_routes.insert(token.len().to_string(), route);
    }
    state.run_registry.register_run(grant);
    let proxy = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state).await?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for token in ["short", "longer-access-token"] {
        let url = format!(
            "http://{}/_run/{TOKEN}/{}/echo",
            proxy.local_addr,
            token.len()
        );
        let response = client.get(url).send().await?.error_for_status()?;
        let masked = format!("Custom {}", "*".repeat(token.len()));
        assert_eq!(response.headers()["x-echo"], masked);
        assert_eq!(response.text().await?, masked);
    }
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn client_credentials_share_one_exchange_across_reverse_and_run_mitm() -> TestResult {
    const ACCESS: &str = "minted-client-access-token";
    let mut issuer =
        issuer(&[r#"{"access_token":"minted-client-access-token","expires_in":3600}"#]).await?;
    let exchanger = OAuth2ClientCredentialsExchanger::new(
        issuer.url,
        "client",
        "secret&with=delimiters".into(),
        Some("read write".into()),
        Some("https://api.example/".into()),
        &issuer.roots,
    )?;
    assert!(!format!("{exchanger:?}").contains("secret&with"));
    let (upstream, tls) = https_upstream(|req| verify_bearer(req, ACCESS)).await?;
    let mut route = bound_route("oauth.api", LEASE_KEY, upstream.port())?;
    route.policy = http_rule("127.0.0.1", upstream.port(), "authorization");
    route.policy.scheme = "https".into();
    route.injection = CredentialInjection::OAuth2ClientCredentials(Arc::new(exchanger));
    let mut routing = ProxyRoutingTable::default();
    routing.reverse_routes.insert(
        "api".into(),
        reverse_route(
            "api",
            "oauth.api",
            route.policy.clone(),
            route.injection.clone(),
            false,
        )?,
    );
    let auth = TokenAuthorizer::new(vec![("oauth.api", LEASE_KEY)]);
    let mut state = shared_state(routing, loopback(), auth)?;
    Arc::get_mut(&mut state).ok_or("shared state")?.upstream_tls = tls;
    let mut grant = grant();
    grant.placeholders.push(marker(&route, "api", KEY));
    grant.forward_routes.push(route);
    state.run_registry.register_run(grant);
    let reverse = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let forward = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let mut client = tunnel(
        forward.local_addr,
        upstream,
        &state.session_ca,
        &proxy_auth(TOKEN),
    )
    .await?;
    let (rev, fwd) = tokio::join!(
        send(
            reverse.local_addr,
            "GET",
            "/api/models",
            &[
                ("Host", "localhost"),
                ("x-latch-lease", LEASE_KEY),
                ("Authorization", "overwritten")
            ]
        ),
        inner(
            &mut client,
            upstream,
            "GET",
            "/models",
            &[("Authorization", KEY)]
        ),
    );
    assert_eq!(rev?, redacted(ACCESS));
    assert_eq!(fwd?, redacted(ACCESS));
    assert_eq!(
        issuer.forms.try_recv()?,
        HashMap::from([
            ("grant_type".into(), "client_credentials".into()),
            ("client_id".into(), "client".into()),
            ("client_secret".into(), "secret&with=delimiters".into()),
            ("scope".into(), "read write".into()),
            ("audience".into(), "https://api.example/".into()),
        ])
    );
    assert!(issuer.forms.try_recv().is_err());
    assert!(
        state
            .secret_registry
            .read()
            .map_err(|_| "poisoned")?
            .all_needles()
            .contains(&ACCESS.as_bytes().to_vec())
    );
    reverse.shutdown().await;
    forward.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn authorization_code_refresh_rotates_and_redacts_on_run_reverse_and_global_mitm()
-> TestResult {
    let mut issuer = issuer(&[
        r#"{"access_token":"fresh-first","expires_in":30,"refresh_token":"rotated-refresh"}"#,
        r#"{"access_token":"fresh-second","expires_in":3600}"#,
    ])
    .await?;
    let exchanger = OAuth2AuthorizationCodeExchanger::new(
        Some("expired-access".into()),
        Some(1),
        Some("initial-refresh".into()),
        Some(issuer.url),
        Some("client".into()),
        Some("secret".into()),
        &issuer.roots,
    )?;
    let (upstream, tls) = https_upstream(|req| {
        let token = if req.uri() == "/first" {
            "fresh-first"
        } else {
            "fresh-second"
        };
        verify_bearer(req, token)
    })
    .await?;
    let mut route = bound_route("oauth.api", LEASE_KEY, upstream.port())?;
    route.policy = http_rule("127.0.0.1", upstream.port(), "authorization");
    route.policy.scheme = "https".into();
    route.injection = CredentialInjection::OAuth2AuthorizationCode(Arc::new(exchanger));
    let mut routing = ProxyRoutingTable::default();
    routing.forward_routes.push(ForwardRoute {
        cap_id: route.cap_id.clone(),
        verb: CapVerb::Http,
        policy: route.policy.clone(),
        injection: route.injection.clone(),
        oauth_capture: false,
        block_redirects: true,
        allow_private_ip: false,
        max_request_body_bytes: None,
    });
    let auth = TokenAuthorizer::new(vec![("oauth.api", LEASE_KEY)]);
    let mut state = shared_state(routing, loopback(), auth)?;
    Arc::get_mut(&mut state).ok_or("shared state")?.upstream_tls = tls;
    let mut grant = grant();
    grant.reverse_routes.insert("api".into(), route);
    state.run_registry.register_run(grant);
    let reverse = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let forward = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    assert_eq!(
        send(
            reverse.local_addr,
            "GET",
            &format!("/_run/{TOKEN}/api/first"),
            &[("Host", "localhost")]
        )
        .await?,
        redacted("fresh-first")
    );
    let mut client = tunnel(
        forward.local_addr,
        upstream,
        &state.session_ca,
        &format!("Bearer {LEASE_KEY}"),
    )
    .await?;
    for _ in 0..2 {
        assert_eq!(
            inner(&mut client, upstream, "GET", "/second", &[]).await?,
            redacted("fresh-second")
        );
    }
    for refresh in ["initial-refresh", "rotated-refresh"] {
        assert_eq!(
            issuer.forms.try_recv()?,
            HashMap::from([
                ("grant_type".into(), "refresh_token".into()),
                ("refresh_token".into(), refresh.into()),
                ("client_id".into(), "client".into()),
                ("client_secret".into(), "secret".into()),
            ])
        );
    }
    assert!(issuer.forms.try_recv().is_err());
    reverse.shutdown().await;
    forward.shutdown().await;
    Ok(())
}
