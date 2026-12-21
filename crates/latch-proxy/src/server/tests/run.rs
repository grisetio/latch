use super::*;
use sha2::{Digest as _, Sha256};

mod mtls;
mod oauth2;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const KEY: &str = "sk-ant-latch-abcdef0123456789abcdef0123456789";
const OTHER: &str = "sk-ant-latch-11111111111111111111111111111111";

fn grant() -> RunProxyGrant {
    RunProxyGrant {
        run_id: "run".into(),
        run_token_sha256: Sha256::digest(TOKEN).into(),
        session_id: "session".into(),
        caller_uid: 123,
        reverse_routes: HashMap::new(),
        forward_routes: Vec::new(),
        placeholders: Vec::new(),
    }
}

fn bound_route(
    cap: &str,
    lease: &str,
    port: u16,
) -> Result<RunBoundRoute, Box<dyn std::error::Error>> {
    let policy = http_rule("127.0.0.1", port, "x-api-key");
    Ok(RunBoundRoute {
        cap_id: CapId::new(cap)?,
        lease_token: lease.into(),
        injection: CredentialInjection::PlaceholderSwap {
            secret_id: "test".into(),
            placeholder: "static-override-me".into(),
            slot: policy.slot.clone(),
            secret: REAL_UPSTREAM_SECRET.into(),
        },
        policy,
        oauth_capture: false,
        block_redirects: true,
        allow_private_ip: false,
        max_request_body_bytes: None,
        upstream_base_path: String::new(),
    })
}

fn marker(route: &RunBoundRoute, key: &str, raw: &str) -> EphemeralPlaceholder {
    EphemeralPlaceholder {
        placeholder_sha256: Sha256::digest(raw).into(),
        placeholder_raw: raw.into(),
        cap_id: route.cap_id.clone(),
        route_key: key.into(),
        slot: route.policy.slot.clone(),
        lease_token: route.lease_token.clone(),
    }
}

fn loopback() -> SsrfPolicy {
    SsrfPolicy {
        allow_loopback: true,
        ..SsrfPolicy::default()
    }
}

#[test]
fn registry_revokes_exact_grants_and_sessions() -> TestResult {
    let registry = RunProxyRegistry::default();
    let mut first = grant();
    first
        .placeholders
        .push(marker(&bound_route("key.api", LEASE_KEY, 443)?, "key", KEY));
    registry.register_run(first.clone());
    let original = registry.lookup_token(TOKEN).ok_or("no grant")?;
    assert!(registry.lookup_token("wrong").is_none());
    assert!(registry.lookup_placeholder("run", KEY).is_some());
    assert!(registry.lookup_placeholder("run", OTHER).is_none());
    registry.register_run(first.clone());
    assert!(!registry.is_active(&original));
    for (id, session) in [("second", "session"), ("unrelated", "other")] {
        let mut next = first.clone();
        next.run_id = id.into();
        next.session_id = session.into();
        next.run_token_sha256 = Sha256::digest(id).into();
        registry.register_run(next);
    }
    assert_eq!(registry.revoke_session("session"), 2);
    assert!(registry.lookup_placeholder("run", KEY).is_none());
    assert!(registry.lookup_token(TOKEN).is_none());
    assert!(registry.lookup_token("unrelated").is_some());
    registry.clear();
    assert!(registry.lookup_token("unrelated").is_none());
    Ok(())
}

#[tokio::test]
async fn reverse_run_checks_slot_before_spending_and_strips_credentials() -> TestResult {
    let upstream = spawn_echo_upstream().await?;
    let route = bound_route("key.api", LEASE_KEY, upstream.port())?;
    let mut grant = grant();
    grant.placeholders.push(marker(&route, "key", KEY));
    grant.reverse_routes.insert("key".into(), route);
    let auth = TokenAuthorizer::new(vec![("key.api", LEASE_KEY)]);
    let state = shared_state(ProxyRoutingTable::default(), loopback(), auth.clone())?;
    state
        .secret_registry
        .write()
        .map_err(|_| "poisoned")?
        .clear();
    state.run_registry.register_run(grant);
    let proxy = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let addr = proxy.local_addr;
    let base = format!("/_run/{TOKEN}/key");
    let headers = [
        ("Host", "localhost"),
        ("x-api-key", KEY),
        ("x-latch-lease", "fake"),
        ("x-latch-session", "fake"),
    ];
    for tail in ["", "?q=a/b", "/echo?q=1"] {
        let (status, body) = send(addr, "GET", &format!("{base}{tail}"), &headers).await?;
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(json["api_key_is_real"], true);
        for value in [KEY, TOKEN, REAL_UPSTREAM_SECRET, "fake"] {
            assert!(!body.contains(value));
        }
    }
    {
        let seen = auth.seen.lock().map_err(|_| "poisoned")?;
        assert_eq!(seen.len(), 3);
        for (ctx, path) in seen.iter().zip(["/", "/?q=a/b", "/echo?q=1"]) {
            assert_eq!(ctx.canonical_url, format!("http://{upstream}{path}"));
            assert_eq!(ctx.session_id, "session");
            assert_eq!(ctx.caller_uid, Some(123));
            assert_eq!(ctx.verb, CapVerb::Http);
        }
    }

    for (uri, extra, body) in [
        (base.clone(), vec![], ""),
        (base.clone(), vec![("x-api-key", "static-override-me")], ""),
        (base.clone(), vec![("other", KEY)], ""),
        (base.clone(), vec![("x-api-key", KEY), ("other", KEY)], ""),
        (
            base.clone(),
            vec![("x-api-key", KEY), ("x-api-key", KEY)],
            "",
        ),
        (base.clone(), vec![("x-api-key", KEY)], KEY),
        (format!("{base}?leak={KEY}"), vec![("x-api-key", KEY)], ""),
        (
            format!("{base}?leak=%73{}", KEY.strip_prefix('s').ok_or("key")?),
            vec![("x-api-key", KEY)],
            "",
        ),
        ("/_run/unknown/key".into(), vec![("x-api-key", KEY)], ""),
        (
            format!("/_run/{TOKEN}/unknown"),
            vec![("x-api-key", KEY)],
            "",
        ),
    ] {
        let mut headers = vec![("Host", "localhost")];
        headers.extend(extra);
        let (status, message) = send_body(
            addr,
            "POST",
            &uri,
            &headers,
            Bytes::from_static(body.as_bytes()),
        )
        .await?;
        assert_eq!(status, 403, "{message}");
    }
    assert!(state.run_registry.revoke_run("run"));
    assert_eq!(send(addr, "GET", &base, &headers).await?.0, 403);
    assert_eq!(auth.seen().len(), 3);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn static_swap_requires_placeholder_before_authorization() -> TestResult {
    let upstream = spawn_echo_upstream().await?;
    let mut routing = ProxyRoutingTable::default();
    for (prefix, slot) in [
        ("header", InjectionSlot::Header("x-api-key".into())),
        ("body", InjectionSlot::BodyField("api_key".into())),
    ] {
        let mut route = bound_route("key.api", LEASE_KEY, upstream.port())?;
        route.policy.slot = slot.clone();
        if let CredentialInjection::PlaceholderSwap { slot: s, .. } = &mut route.injection {
            *s = slot;
        }
        routing.reverse_routes.insert(
            prefix.into(),
            reverse_route(prefix, "key.api", route.policy, route.injection, false)?,
        );
    }
    let auth = TokenAuthorizer::new(vec![("key.api", LEASE_KEY)]);
    let state = shared_state(routing, loopback(), auth.clone())?;
    let proxy = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state).await?;
    for uri in ["/header/echo", "/body/echo"] {
        let (status, msg) = send_body(
            proxy.local_addr,
            "POST",
            uri,
            &[
                ("Host", "localhost"),
                ("x-latch-lease", LEASE_KEY),
                ("Content-Type", "application/json"),
            ],
            Bytes::from_static(br#"{"api_key":"wrong"}"#),
        )
        .await?;
        assert_eq!(status, 403, "{msg}");
    }
    assert!(auth.seen().is_empty());
    proxy.shutdown().await;
    Ok(())
}

fn proxy_auth(token: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("latch:{token}")))
}

fn check_api_key(req: &Request<Incoming>) -> String {
    let headers = req.headers();
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if headers.contains_key(PROXY_AUTHORIZATION)
        || headers.contains_key("x-latch-lease")
        || headers.contains_key("x-latch-session")
    {
        "leaked proxy credentials"
    } else if key == Some(REAL_UPSTREAM_SECRET) {
        "read"
    } else if key == Some("other-upstream-secret") {
        "write"
    } else {
        "bad upstream credential"
    }
    .into()
}

async fn https_upstream(
    respond: fn(&Request<Incoming>) -> String,
) -> Result<(SocketAddr, Arc<ClientConfig>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream = listener.local_addr()?;
    let ca = SessionCa::generate()?;
    let tls = crate::build_upstream_tls_config(&[ca.ca_cert_pem().as_bytes().to_vec()])?;
    let acceptor = tokio_rustls::TlsAcceptor::from(ca.server_config_for_host("127.0.0.1")?);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let svc = service_fn(move |req: Request<Incoming>| async move {
                Ok::<_, Infallible>(Response::new(full_body(respond(&req))))
            });
            let _ = server_http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });
    Ok((upstream, tls))
}

async fn connect(
    addr: SocketAddr,
    upstream: SocketAddr,
    authorization: &str,
) -> Result<hyper::upgrade::Upgraded, Box<dyn std::error::Error>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let (mut client, conn) = client_http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let connect = Request::connect(upstream.to_string())
        .header(HOST, upstream.to_string())
        .header(PROXY_AUTHORIZATION, authorization)
        .body(Full::new(Bytes::new()))?;
    let resp = client.send_request(connect).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    Ok(hyper::upgrade::on(resp).await?)
}

async fn tunnel(
    addr: SocketAddr,
    upstream: SocketAddr,
    ca: &SessionCa,
    authorization: &str,
) -> Result<client_http1::SendRequest<Full<Bytes>>, Box<dyn std::error::Error>> {
    let stream = connect(addr, upstream, authorization).await?;
    let cfg = crate::build_upstream_tls_config(&[ca.ca_cert_pem().as_bytes().to_vec()])?;
    let tls = TlsConnector::from(cfg)
        .connect(ServerName::try_from("127.0.0.1")?, TokioIo::new(stream))
        .await?;
    let (client, conn) = client_http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

async fn inner(
    client: &mut client_http1::SendRequest<Full<Bytes>>,
    upstream: SocketAddr,
    method: &str,
    path: &str,
    headers: Headers<'_>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, upstream.to_string());
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = client
        .send_request(request.body(Full::new(Bytes::new()))?)
        .await?;
    let status = response.status().as_u16();
    let body = response.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8(body.to_vec())?))
}

#[tokio::test]
async fn run_base_path_is_prepended_only_in_reverse_mode() -> TestResult {
    let (upstream, tls) = https_upstream(|req| format!("{} {}", req.method(), req.uri())).await?;
    let auth = TokenAuthorizer::new(vec![("models.read", LEASE_KEY)]);
    let mut state = shared_state(ProxyRoutingTable::default(), loopback(), auth)?;
    Arc::get_mut(&mut state).ok_or("shared state")?.upstream_tls = tls;
    let mut grant = grant();
    let mut route = bound_route("models.read", LEASE_KEY, upstream.port())?;
    route.policy.scheme = "https".into();
    route.upstream_base_path = "/v1".into();
    route.injection = inject_header("x-api-key", "");
    grant.reverse_routes.insert("api".into(), route.clone());
    grant.forward_routes.push(route);
    state.run_registry.register_run(grant);

    let forward = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let reverse = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let mut client = tunnel(
        forward.local_addr,
        upstream,
        &state.session_ca,
        &proxy_auth(TOKEN),
    )
    .await?;
    let expected = (200, "GET /v1/models".to_owned());
    assert_eq!(
        inner(&mut client, upstream, "GET", "/v1/models", &[]).await?,
        expected
    );
    assert_eq!(
        send(
            reverse.local_addr,
            "GET",
            &format!("/_run/{TOKEN}/api/models"),
            &[("Host", "localhost")]
        )
        .await?,
        expected
    );
    forward.shutdown().await;
    reverse.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn run_mitm_checks_grant_per_request_and_debits_only_the_selected_route() -> TestResult {
    let (upstream, tls) = https_upstream(check_api_key).await?;
    for with_placeholders in [true, false] {
        let auth = TokenAuthorizer::new(vec![("dns.read", LEASE_KEY), ("dns.write", LEASE_HF)]);
        let mut state = shared_state(ProxyRoutingTable::default(), loopback(), auth.clone())?;
        Arc::get_mut(&mut state).ok_or("shared state")?.upstream_tls = tls.clone();
        let mut grant = grant();
        let mut read = bound_route("dns.read", LEASE_KEY, upstream.port())?;
        let mut write = bound_route("dns.write", LEASE_HF, upstream.port())?;
        read.policy.scheme = "https".into();
        write.policy.scheme = "https".into();
        write.injection = CredentialInjection::InjectHeader {
            secret_id: "write".into(),
            header_name: "x-api-key".into(),
            prefix: String::new(),
            secret: "other-upstream-secret".into(),
        };
        if with_placeholders {
            grant.placeholders.push(marker(&read, "read", KEY));
            grant.placeholders.push(marker(&write, "write", OTHER));
        } else {
            read.injection = inject_header("x-api-key", "");
            read.policy.methods = vec!["GET".into()];
            read.policy.path_glob = "/read/**".into();
            write.policy.methods = vec!["POST".into()];
            write.policy.path_glob = "/write/**".into();
        }
        grant.forward_routes = vec![write, read];
        state.run_registry.register_run(grant.clone());
        let proxy = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
        let basic = proxy_auth(TOKEN);
        let authority = "not-granted.test:443";
        assert_eq!(
            send(
                proxy.local_addr,
                "CONNECT",
                authority,
                &[("Host", authority), ("Proxy-Authorization", &basic)]
            )
            .await?
            .0,
            403
        );
        let mut client = tunnel(proxy.local_addr, upstream, &state.session_ca, &basic).await?;
        assert!(auth.seen().is_empty(), "CONNECT spent a lease");
        for wrong in ["127.0.0.1:1", "127.0.0.2:443"] {
            assert_eq!(
                inner(
                    &mut client,
                    wrong.parse()?,
                    "GET",
                    "/same",
                    &[("x-api-key", KEY)]
                )
                .await?
                .0,
                403
            );
        }
        if with_placeholders {
            for headers in [
                vec![],
                vec![("x-api-key", "static-override-me")],
                vec![("other", KEY)],
                vec![("x-api-key", KEY), ("other", OTHER)],
                vec![("x-api-key", KEY), ("other", KEY)],
            ] {
                assert_eq!(
                    inner(&mut client, upstream, "GET", "/same", &headers)
                        .await?
                        .0,
                    403
                );
            }
            assert_eq!(
                inner(
                    &mut client,
                    upstream,
                    "GET",
                    &format!("/same?q={KEY}"),
                    &[("x-api-key", KEY)]
                )
                .await?
                .0,
                403
            );
        } else {
            for (method, path) in [("GET", "/write/1"), ("POST", "/read/1"), ("GET", "/other")] {
                assert_eq!(
                    inner(&mut client, upstream, method, path, &[]).await?.0,
                    403
                );
            }
        }
        assert!(auth.seen().is_empty(), "invalid requests spent a lease");
        let (first, second) = if with_placeholders {
            (
                (
                    "GET",
                    "/same",
                    vec![
                        ("x-api-key", KEY),
                        ("x-latch-lease", "forged"),
                        ("x-latch-session", "forged"),
                    ],
                ),
                ("GET", "/same", vec![("x-api-key", OTHER)]),
            )
        } else {
            (("GET", "/read/1", vec![]), ("POST", "/write/1", vec![]))
        };
        for ((method, path, headers), expected) in [(&first, "read"), (&second, "write")] {
            assert_eq!(
                inner(&mut client, upstream, method, path, headers).await?,
                (200, expected.to_owned())
            );
        }
        assert_eq!(
            auth.seen(),
            [
                ("dns.read".into(), Some(LEASE_KEY.into())),
                ("dns.write".into(), Some(LEASE_HF.into())),
            ]
        );
        assert!(
            auth.seen
                .lock()
                .map_err(|_| "poisoned")?
                .iter()
                .all(|ctx| ctx.caller_uid == Some(123) && ctx.session_id == "session")
        );
        assert!(state.run_registry.revoke_run("run"));
        assert_eq!(
            inner(&mut client, upstream, first.0, first.1, &first.2)
                .await?
                .0,
            403
        );
        let authority = upstream.to_string();
        assert_eq!(
            send(
                proxy.local_addr,
                "CONNECT",
                &authority,
                &[("Host", &authority), ("Proxy-Authorization", &basic)]
            )
            .await?
            .0,
            403
        );
        state.run_registry.register_run(grant);
        assert_eq!(
            inner(&mut client, upstream, first.0, first.1, &first.2)
                .await?
                .0,
            403
        );
        assert_eq!(auth.seen().len(), 2);
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn global_forward_routes_choose_placeholder_then_method_and_path() -> TestResult {
    let (upstream, tls) = https_upstream(check_api_key).await?;
    let mut routing = ProxyRoutingTable::default();
    for (cap, method, path, key, secret) in [
        ("other.method", "POST", "/a", KEY, "wrong"),
        ("other.path", "GET", "/b", KEY, "wrong"),
        ("other.key", "GET", "/a", OTHER, "other-upstream-secret"),
        ("dns.read", "GET", "/a", KEY, REAL_UPSTREAM_SECRET),
    ] {
        let mut policy = http_rule("127.0.0.1", upstream.port(), "x-api-key");
        policy.scheme = "https".into();
        policy.methods = vec![method.into()];
        policy.path_glob = path.into();
        routing.forward_routes.push(ForwardRoute {
            cap_id: CapId::new(cap)?,
            verb: CapVerb::Http,
            injection: CredentialInjection::PlaceholderSwap {
                secret_id: cap.into(),
                placeholder: key.into(),
                slot: policy.slot.clone(),
                secret: secret.into(),
            },
            policy,
            oauth_capture: false,
            block_redirects: true,
            allow_private_ip: false,
            max_request_body_bytes: None,
        });
    }
    let auth = TokenAuthorizer::new(vec![("dns.read", LEASE_KEY), ("other.key", LEASE_KEY)]);
    let mut state = shared_state(routing, loopback(), auth.clone())?;
    Arc::get_mut(&mut state).ok_or("shared state")?.upstream_tls = tls;
    let proxy = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let mut client = tunnel(
        proxy.local_addr,
        upstream,
        &state.session_ca,
        &format!("Bearer {LEASE_KEY}"),
    )
    .await?;
    assert_eq!(inner(&mut client, upstream, "GET", "/a", &[]).await?.0, 403);
    for (key, result) in [(KEY, "read"), (OTHER, "write")] {
        assert_eq!(
            inner(&mut client, upstream, "GET", "/a", &[("x-api-key", key)]).await?,
            (200, result.into())
        );
    }
    assert_eq!(auth.seen().len(), 2);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn reverse_run_replaces_synthetic_credentials_for_each_signer() -> TestResult {
    use rsa::pkcs8::{EncodePrivateKey as _, LineEnding};

    let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024)?;
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    let oci = OciSignerConfig::from_pem("test/key", &pem)?;
    let public = oci.public_key();
    let app =
        axum::Router::new()
            .route(
                "/service/aws",
                axum::routing::get(|headers: HeaderMap| async move {
                    let result = crate::verify_sigv4_signature(
                        "signed-access-id",
                        "signing-key",
                        &Method::GET,
                        "/service/aws",
                        Some("q=1"),
                        &headers,
                        &[],
                    );
                    if result.is_ok_and(|scope| scope.region == "eu-west-2")
                        && !headers.contains_key("x-amz-security-token")
                    {
                        "verified"
                    } else {
                        "bad signature or synthetic credentials"
                    }
                }),
            )
            .route(
                "/service/oci",
                axum::routing::get(move |headers: HeaderMap| async move {
                    if crate::verify_oci_signature(
                        &public,
                        "test/key",
                        &Method::GET,
                        "/service/oci?q=1",
                        &headers,
                        &[],
                    )
                    .is_ok()
                    {
                        "verified"
                    } else {
                        "bad OCI signature"
                    }
                }),
            )
            .route(
                "/app/installations/1/access_tokens",
                axum::routing::post(|| async {
                    axum::Json(serde_json::json!({"token":"mock-github-token"}))
                }),
            )
            .route(
                "/api/v2/oauth/token",
                axum::routing::post(|| async {
                    axum::Json(serde_json::json!({"access_token":"mock-tailscale-token"}))
                }),
            )
            .route(
                "/service/{provider}",
                axum::routing::get(
                    |axum::extract::Path(provider): axum::extract::Path<String>,
                     headers: HeaderMap| async move {
                        let expected = format!("Bearer mock-{provider}-token");
                        if headers.get(AUTHORIZATION).is_some_and(|h| h == &expected) {
                            "verified"
                        } else {
                            "bad bearer"
                        }
                    },
                ),
            );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = || Some(format!("http://{upstream}"));
    let aws = AwsSignerConfig {
        access_key_id: "signed-access-id".into(),
        secret_access_key: "signing-key".into(),
        session_token: None,
        default_region: "us-east-1".into(),
        default_service: "s3".into(),
        allowed_regions: vec!["eu-west-2".into()],
        endpoint_override: base(),
    };
    let github = GitHubAppMinter::new("1", "1", &pem, base(), &[])?;
    let tailscale =
        TailscaleOAuthExchanger::new("client", "mock-client-secret".into(), base(), &[])?;
    let state = shared_state(
        ProxyRoutingTable::default(),
        loopback(),
        TokenAuthorizer::new(vec![("key.api", LEASE_KEY)]),
    )?;
    let proxy = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    for (provider, injection) in [
        ("aws", CredentialInjection::SignAws(aws)),
        ("oci", CredentialInjection::SignOci(oci)),
        ("github", CredentialInjection::GitHubApp(Arc::new(github))),
        (
            "tailscale",
            CredentialInjection::TailscaleOAuth(Arc::new(tailscale)),
        ),
    ] {
        let mut grant = grant();
        let mut route = bound_route("key.api", LEASE_KEY, upstream.port())?;
        route.policy.slot = InjectionSlot::Header("Authorization".into());
        route.upstream_base_path = "/service/".into();
        route.injection = injection;
        grant.placeholders.push(marker(&route, provider, KEY));
        grant.reverse_routes.insert(provider.into(), route);
        state.run_registry.register_run(grant);
        let auth = if provider == "aws" {
            format!(
                "AWS4-HMAC-SHA256 Credential={KEY}/20260101/eu-west-2/s3/aws4_request, SignedHeaders=host, Signature=dummy"
            )
        } else {
            format!("Bearer {KEY}")
        };
        let uri = format!("/_run/{TOKEN}/{provider}/{provider}?q=1");
        assert_eq!(
            send(proxy.local_addr, "GET", &uri, &[("Host", "localhost")])
                .await?
                .0,
            403
        );
        let mut headers = vec![("Host", "localhost"), ("Authorization", &auth)];
        if provider == "aws" {
            headers.push(("x-amz-security-token", "synthetic-session"));
        }
        let result = send(proxy.local_addr, "GET", &uri, &headers).await?;
        assert_eq!(result, (200, "verified".into()), "{provider}");
    }
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn session_revocation_closes_allowlisted_opaque_tunnel() -> TestResult {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream = listener.local_addr()?;
    let mut routing = ProxyRoutingTable {
        strict_mode: true,
        ..ProxyRoutingTable::default()
    };
    routing.allowlisted_tunnel_hosts.insert("127.0.0.1".into());
    let auth = TokenAuthorizer::new(Vec::new());
    let state = shared_state(routing, loopback(), auth.clone())?;
    state.run_registry.register_run(grant());
    let proxy = ForwardProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let mut client = TokioIo::new(connect(proxy.local_addr, upstream, &proxy_auth(TOKEN)).await?);
    let (mut peer, _) = listener.accept().await?;
    peer.write_all(b"ok").await?;
    let mut data = [0; 2];
    client.read_exact(&mut data).await?;
    assert_eq!(&data, b"ok");
    assert_eq!(state.run_registry.revoke_session("session"), 1);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut data)).await??,
        0
    );
    assert!(auth.seen().is_empty());
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revocation_during_body_upload_prevents_authorization() -> TestResult {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let mut grant = grant();
    let route = bound_route("key.api", LEASE_KEY, 1)?;
    grant.placeholders.push(marker(&route, "key", KEY));
    grant.reverse_routes.insert("key".into(), route);
    let auth = TokenAuthorizer::new(vec![("key.api", LEASE_KEY)]);
    let state = shared_state(ProxyRoutingTable::default(), loopback(), auth.clone())?;
    state.run_registry.register_run(grant);
    let proxy = ReverseProxyServer::bind("127.0.0.1:0".parse()?, state.clone()).await?;
    let mut client = BufReader::new(tokio::net::TcpStream::connect(proxy.local_addr).await?);
    let headers = format!(
        "POST /_run/{TOKEN}/key/echo HTTP/1.1\r\nHost: localhost\r\nx-api-key: {KEY}\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"
    );
    client.write_all(headers.as_bytes()).await?;
    let mut line = String::new();
    client.read_line(&mut line).await?;
    assert!(line.starts_with("HTTP/1.1 100 "), "{line}");
    line.clear();
    client.read_line(&mut line).await?;
    assert_eq!(line, "\r\n");
    state.run_registry.clear();
    client.write_all(b"data").await?;
    line.clear();
    client.read_line(&mut line).await?;
    assert!(line.starts_with("HTTP/1.1 403 "), "{line}");
    assert!(auth.seen().is_empty());
    proxy.shutdown().await;
    Ok(())
}

async fn duplex_request(
    state: Arc<ProxySharedState>,
    path: &str,
    headers: Headers<'_>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(serve_reverse_connection(state, server));
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(client)).await?;
    tokio::spawn(conn);
    let mut req = Request::get(path);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = sender
        .send_request(req.body(Full::new(Bytes::new()))?)
        .await?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn listener_scope_rejects_foreign_grants_and_caps_before_authorization() -> TestResult {
    const SCOPED_TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let upstream = spawn_echo_upstream().await?;
    let route = bound_route("key.api", LEASE_KEY, upstream.port())?;
    let mut primary_grant = grant();
    primary_grant.placeholders.push(marker(&route, "key", KEY));
    primary_grant
        .reverse_routes
        .insert("key".into(), route.clone());
    let mut scoped_grant = primary_grant.clone();
    scoped_grant.run_id = "scoped".into();
    scoped_grant.session_id = "scope:vm-1:session".into();
    scoped_grant.run_token_sha256 = Sha256::digest(SCOPED_TOKEN).into();
    let mut routing = ProxyRoutingTable::default();
    routing.reverse_routes.insert(
        "plain".into(),
        reverse_route(
            "plain",
            "key.api",
            route.policy.clone(),
            route.injection.clone(),
            false,
        )?,
    );
    let auth = TokenAuthorizer::new(vec![("key.api", LEASE_KEY)]);
    let primary = shared_state(routing, loopback(), auth.clone())?;
    primary.run_registry.register_run(primary_grant);
    primary.run_registry.register_run(scoped_grant);
    let allowed = Arc::new(RwLock::new(BTreeSet::from([CapId::new("key.api")?])));
    let scoped = Arc::new(ProxySharedState {
        run_registry: Arc::clone(&primary.run_registry),
        routing: Arc::clone(&primary.routing),
        secret_registry: Arc::new(RwLock::new(SecretRegistry::new())),
        oauth_tokens: Arc::clone(&primary.oauth_tokens),
        ssrf_policy: loopback(),
        upstream_tls: Arc::clone(&primary.upstream_tls),
        session_ca: Arc::clone(&primary.session_ca),
        authorizer: auth.clone(),
        oauth_capture_cb: None,
        listener_scope: Some("vm-1".into()),
        allowed_caps: Some(Arc::clone(&allowed)),
        scope_revocation: None,
        connection_drain: None,
    });
    let headers = [("Host", "localhost"), ("x-api-key", KEY)];

    let primary_path = format!("/_run/{TOKEN}/key/echo");
    let scoped_path = format!("/_run/{SCOPED_TOKEN}/key/echo");
    assert_eq!(
        duplex_request(scoped.clone(), &primary_path, &headers)
            .await?
            .0,
        403
    );
    assert_eq!(
        duplex_request(primary.clone(), &scoped_path, &headers)
            .await?
            .0,
        403
    );
    assert!(auth.seen().is_empty());

    let (status, body) = duplex_request(scoped.clone(), &scoped_path, &headers).await?;
    assert_eq!(status, 200, "{body}");
    {
        let seen = auth.seen.lock().map_err(|_| "poisoned")?;
        let ctx = seen.last().ok_or("authorized")?;
        assert_eq!(ctx.listener_scope.as_deref(), Some("vm-1"));
        assert_eq!(ctx.session_id, "scope:vm-1:session");
    }

    let plain = [
        ("Host", "localhost"),
        ("x-api-key", "static-override-me"),
        ("x-latch-lease", LEASE_KEY),
        ("x-latch-session", "primary-victim"),
    ];
    duplex_request(scoped.clone(), "/plain/echo", &plain).await?;
    {
        let seen = auth.seen.lock().map_err(|_| "poisoned")?;
        let ctx = seen.last().ok_or("authorized")?;
        assert_eq!(ctx.session_id, "scope:vm-1:primary-victim");
    }

    allowed.write().map_err(|_| "poisoned")?.clear();
    let before = auth.seen().len();
    assert_eq!(
        duplex_request(scoped.clone(), &scoped_path, &headers)
            .await?
            .0,
        403
    );
    assert_eq!(
        duplex_request(scoped.clone(), "/plain/echo", &plain)
            .await?
            .0,
        403
    );
    assert_eq!(auth.seen().len(), before);
    Ok(())
}

#[tokio::test]
async fn scoped_forward_proxy_enforces_scope_tunnel_policy_and_revocation() -> TestResult {
    const SCOPED_TOKEN: &str = "1122334455667788112233445566778811223344556677881122334455667788";
    const OTHER_SCOPE_TOKEN: &str =
        "8877665544332211887766554433221188776655443322118877665544332211";
    let (upstream, tls) = https_upstream(check_api_key).await?;
    let (private_upstream, _) = https_upstream(check_api_key).await?;
    let (tunnel_upstream, _) = https_upstream(check_api_key).await?;

    let mut allowed_route = bound_route("gh.read", LEASE_KEY, upstream.port())?;
    allowed_route.policy.scheme = "https".into();
    allowed_route.injection = inject_header("x-api-key", "");
    let mut private_route = bound_route("priv.read", LEASE_HF, private_upstream.port())?;
    private_route.policy.scheme = "https".into();
    private_route.injection = inject_header("x-api-key", "");

    let mut routing = ProxyRoutingTable {
        strict_mode: false,
        ..ProxyRoutingTable::default()
    };
    routing
        .allowlisted_tunnel_hosts
        .insert("127.0.0.1".to_owned());
    routing.forward_routes.push(ForwardRoute {
        cap_id: allowed_route.cap_id.clone(),
        verb: CapVerb::Http,
        policy: allowed_route.policy.clone(),
        injection: allowed_route.injection.clone(),
        oauth_capture: false,
        block_redirects: true,
        allow_private_ip: false,
        max_request_body_bytes: None,
    });
    routing.forward_routes.push(ForwardRoute {
        cap_id: private_route.cap_id.clone(),
        verb: CapVerb::Http,
        policy: private_route.policy.clone(),
        injection: private_route.injection.clone(),
        oauth_capture: false,
        block_redirects: true,
        allow_private_ip: false,
        max_request_body_bytes: None,
    });

    let auth = TokenAuthorizer::new(vec![("gh.read", LEASE_KEY), ("priv.read", LEASE_HF)]);
    let mut primary = shared_state(routing, loopback(), auth.clone())?;
    Arc::get_mut(&mut primary)
        .ok_or("shared state")?
        .upstream_tls = tls.clone();

    let mut primary_grant = grant();
    primary_grant.forward_routes = vec![allowed_route.clone()];
    let mut scoped_grant = primary_grant.clone();
    scoped_grant.run_id = "scoped-run".into();
    scoped_grant.session_id = "scope:vm-1:session".into();
    scoped_grant.run_token_sha256 = Sha256::digest(SCOPED_TOKEN).into();
    let mut other_grant = primary_grant.clone();
    other_grant.run_id = "other-run".into();
    other_grant.session_id = "scope:vm-2:session".into();
    other_grant.run_token_sha256 = Sha256::digest(OTHER_SCOPE_TOKEN).into();
    primary.run_registry.register_run(primary_grant);
    primary.run_registry.register_run(scoped_grant);
    primary.run_registry.register_run(other_grant);

    let allowed = Arc::new(RwLock::new(BTreeSet::from([CapId::new("gh.read")?])));
    let revocation = Arc::new(tokio::sync::watch::Sender::new(0u64));
    let scoped = Arc::new(ProxySharedState {
        run_registry: Arc::clone(&primary.run_registry),
        routing: Arc::clone(&primary.routing),
        secret_registry: Arc::new(RwLock::new(SecretRegistry::new())),
        oauth_tokens: Arc::clone(&primary.oauth_tokens),
        ssrf_policy: loopback(),
        upstream_tls: tls,
        session_ca: Arc::clone(&primary.session_ca),
        authorizer: auth.clone(),
        oauth_capture_cb: None,
        listener_scope: Some("vm-1".into()),
        allowed_caps: Some(Arc::clone(&allowed)),
        scope_revocation: Some(Arc::clone(&revocation)),
        connection_drain: None,
    });

    let proxy = ForwardProxyServer::bind("127.0.0.1:0".parse()?, scoped.clone()).await?;
    let primary_proxy = ForwardProxyServer::bind("127.0.0.1:0".parse()?, primary.clone()).await?;

    let scoped_basic = proxy_auth(SCOPED_TOKEN);
    let primary_basic = proxy_auth(TOKEN);
    let other_basic = proxy_auth(OTHER_SCOPE_TOKEN);
    let allowed_authority = upstream.to_string();
    let private_authority = private_upstream.to_string();
    let tunnel_authority = tunnel_upstream.to_string();

    for (addr, auth_hdr) in [
        (proxy.local_addr, primary_basic.as_str()),
        (proxy.local_addr, other_basic.as_str()),
        (primary_proxy.local_addr, scoped_basic.as_str()),
    ] {
        assert_eq!(
            send(
                addr,
                "CONNECT",
                &allowed_authority,
                &[
                    ("Host", &allowed_authority),
                    ("Proxy-Authorization", auth_hdr)
                ],
            )
            .await?
            .0,
            403
        );
    }

    for authority in [&private_authority, &tunnel_authority] {
        assert_eq!(
            send(
                proxy.local_addr,
                "CONNECT",
                authority,
                &[("Host", authority)],
            )
            .await?
            .0,
            403
        );
        assert_eq!(
            send(
                proxy.local_addr,
                "CONNECT",
                authority,
                &[("Host", authority), ("Proxy-Authorization", &scoped_basic)],
            )
            .await?
            .0,
            403
        );
    }
    let plain_tunnel_url = format!("http://{tunnel_authority}/probe");
    assert_eq!(
        send(
            proxy.local_addr,
            "GET",
            &plain_tunnel_url,
            &[("Host", &tunnel_authority)],
        )
        .await?
        .0,
        403
    );
    assert!(auth.seen().is_empty());

    let mut client = tunnel(
        proxy.local_addr,
        upstream,
        &scoped.session_ca,
        &scoped_basic,
    )
    .await?;
    assert_eq!(
        inner(&mut client, upstream, "GET", "/ok", &[]).await?,
        (200, "read".to_owned())
    );
    {
        let seen = auth.seen.lock().map_err(|_| "poisoned")?;
        let ctx = seen.last().ok_or("authorized")?;
        assert_eq!(ctx.listener_scope.as_deref(), Some("vm-1"));
        assert_eq!(ctx.session_id, "scope:vm-1:session");
    }

    allowed.write().map_err(|_| "poisoned")?.clear();
    scoped.run_registry.clear();
    revocation.send_modify(|v| *v = v.wrapping_add(1));

    let after = inner(&mut client, upstream, "GET", "/after", &[]).await;
    assert!(
        after.is_err() || after.is_ok_and(|(status, _)| status == 403),
        "expected closed connection or 403 after scope revocation"
    );
    assert_eq!(
        send(
            proxy.local_addr,
            "CONNECT",
            &allowed_authority,
            &[
                ("Host", &allowed_authority),
                ("Proxy-Authorization", &scoped_basic)
            ],
        )
        .await?
        .0,
        403
    );
    assert_eq!(
        send(
            proxy.local_addr,
            "CONNECT",
            &allowed_authority,
            &[("Host", &allowed_authority)],
        )
        .await?
        .0,
        403
    );

    proxy.shutdown().await;
    primary_proxy.shutdown().await;
    Ok(())
}
