use super::*;
use crate::{build_upstream_tls_config, build_upstream_tls_config_with_client_auth};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn only_the_mtls_route_presents_a_client_certificate() -> TestResult {
    let mut params = CertificateParams::new(Vec::new())?;
    params
        .distinguished_name
        .push(DnType::CommonName, "test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca_key = KeyPair::generate()?;
    let ca = params.self_signed(&ca_key)?;
    let roots = [ca.pem().into_bytes()];

    let mut params = CertificateParams::new(Vec::new())?;
    params
        .distinguished_name
        .push(DnType::CommonName, "test client");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = KeyPair::generate()?;
    let client = params.signed_by(&client_key, &ca, &ca_key)?;
    let tls_config = build_upstream_tls_config_with_client_auth(
        &roots,
        &client.pem(),
        &client_key.serialize_pem(),
    )?;
    let injection = CredentialInjection::Mtls {
        tls_config,
        cert_subject_hint: "test client".into(),
    };
    assert_eq!(format!("{injection:?}"), "Mtls(..)");

    let mut trusted_clients = RootCertStore::empty();
    trusted_clients.add(ca.der().clone())?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(trusted_clients)).build()?;
    let server_key = KeyPair::generate()?;
    let server =
        CertificateParams::new(vec!["127.0.0.1".into()])?.signed_by(&server_key, &ca, &ca_key)?;
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server.der().clone()],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let tls = acceptor.accept(tcp).await?;
        assert_eq!(
            tls.get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first()),
            Some(client.der()),
        );
        let svc = service_fn(|req: Request<Incoming>| async move {
            assert_eq!(req.headers()[ACCEPT_ENCODING], "identity");
            Ok::<_, Infallible>(Response::new(full_body("authenticated")))
        });
        server_http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(tls), svc)
            .await
            .map_err(std::io::Error::other)?;

        let (tcp, _) = listener.accept().await?;
        let failure = acceptor.accept(tcp).await.err().ok_or_else(|| {
            std::io::Error::other("unexpected client authentication on unrelated route")
        })?;
        assert!(
            matches!(
                failure
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::NoCertificatesPresented)
            ),
            "{failure}"
        );
        Ok::<_, std::io::Error>(())
    });

    let mut route = bound_route("mtls.api", LEASE_KEY, upstream.port())?;
    route.policy.scheme = "https".into();
    route.injection = injection;
    let mut grant = grant();
    grant.forward_routes.push(route.clone());
    let mut plaintext = route.clone();
    plaintext.policy.scheme = "http".into();
    grant.reverse_routes.insert("insecure".into(), plaintext);
    route.injection = CredentialInjection::None;
    grant.reverse_routes.insert("anonymous".into(), route);
    let auth = TokenAuthorizer::new(vec![("mtls.api", LEASE_KEY)]);
    let mut state = shared_state(ProxyRoutingTable::default(), loopback(), auth.clone())?;
    Arc::get_mut(&mut state).ok_or("shared state")?.upstream_tls =
        build_upstream_tls_config(&roots)?;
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
    assert_eq!(
        inner(
            &mut client,
            upstream,
            "GET",
            "/api",
            &[("Accept-Encoding", "gzip")]
        )
        .await?,
        (200, "authenticated".into())
    );
    for (prefix, status) in [("anonymous", 502), ("insecure", 403)] {
        let path = format!("/_run/{TOKEN}/{prefix}/api");
        let (actual, body) =
            send(reverse.local_addr, "GET", &path, &[("Host", "localhost")]).await?;
        assert_eq!(actual, status, "{body}");
    }
    server.await??;
    assert_eq!(auth.seen().len(), 2);
    forward.shutdown().await;
    reverse.shutdown().await;
    Ok(())
}
