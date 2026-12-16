//! Ephemeral per-session MITM CA (`rcgen` + `ring`) and upstream `rustls` client configuration.

use crate::ProxyError;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

// TrustAnchor omits the original certificate and signature. Keep the corresponding
// full certificates for clients that use a PEM file, and check them against the crate.
const PUBLIC_ROOTS_PEM: &str = include_str!("webpki-roots.pem");

/// Preserve the child's existing trust store and add this session's MITM CA.
pub fn build_combined_ca_bundle_pem(
    session_ca_pem: &str,
    existing_ssl_cert_file: Option<&Path>,
) -> String {
    #[cfg(target_os = "macos")]
    let system_bundles = ["/etc/ssl/cert.pem"];
    #[cfg(not(target_os = "macos"))]
    let system_bundles = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ];
    let roots = existing_ssl_cert_file
        .into_iter()
        .chain(system_bundles.map(Path::new))
        .find_map(|path| std::fs::read_to_string(path).ok());
    format!(
        "{}\n{}\n",
        roots.as_deref().unwrap_or(PUBLIC_ROOTS_PEM).trim_end(),
        session_ca_pem.trim()
    )
}

/// Ephemeral per-session CA used exclusively by the forward MITM proxy to terminate TLS
/// for configured injectable hosts.
pub struct SessionCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    leaf_cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl std::fmt::Debug for SessionCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCa")
            .field("ca_key", &"[REDACTED]")
            .finish()
    }
}

impl SessionCa {
    pub fn generate() -> Result<Self, ProxyError> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| ProxyError::Tls(format!("CA params failed: {e}")))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "latch ephemeral session CA");
        dn.push(DnType::OrganizationName, "latch");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ProxyError::Tls(format!("CA keygen failed: {e}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| ProxyError::Tls(format!("CA self-sign failed: {e}")))?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().clone();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_cert_der,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    /// Generates (or returns cached) a `rustls::ServerConfig` signed for the exact `host`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, ProxyError> {
        let normalized = host.trim_matches(['[', ']']).to_ascii_lowercase();
        if let Ok(cache) = self.leaf_cache.read()
            && let Some(cfg) = cache.get(&normalized)
        {
            return Ok(Arc::clone(cfg));
        }

        let mut leaf_params = CertificateParams::new(vec![normalized.clone()]).map_err(|e| {
            ProxyError::Tls(format!("leaf cert params failed for {normalized}: {e}"))
        })?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        leaf_params.distinguished_name = dn;
        leaf_params.is_ca = IsCa::NoCa;

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ProxyError::Tls(format!("leaf keygen failed: {e}")))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| ProxyError::Tls(format!("leaf sign failed: {e}")))?;

        let cert_chain = vec![leaf_cert.der().clone(), self.ca_cert_der.clone()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        #[expect(
            deprecated,
            reason = "ring crypto provider avoids aws-lc-rs C/cmake toolchain dependencies in offline Nix builds"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Tls(format!("rustls protocol versions failed: {e}")))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| ProxyError::Tls(format!("rustls server config failed: {e}")))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(server_cfg);

        if let Ok(mut cache) = self.leaf_cache.write() {
            cache.insert(normalized, Arc::clone(&cfg));
        }
        Ok(cfg)
    }
}

/// Builds an upstream `rustls::ClientConfig` trusting Mozilla WebPKI roots plus any
/// extra PEM root certificates (used for in-process TLS mock servers in tests).
pub fn build_upstream_tls_config(
    extra_roots_pem: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, ProxyError> {
    Ok(Arc::new(
        upstream_tls_builder(extra_roots_pem)?.with_no_client_auth(),
    ))
}

/// Build a route-specific client identity without changing upstream server verification.
pub fn build_upstream_tls_config_with_client_auth(
    extra_roots_pem: &[Vec<u8>],
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>, ProxyError> {
    let chain = CertificateDer::pem_slice_iter(client_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProxyError::Tls("invalid client certificate PEM".into()))?;
    if chain.is_empty() {
        return Err(ProxyError::Tls("empty client certificate chain".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes())
        .map_err(|_| ProxyError::Tls("invalid client private key PEM".into()))?;
    let config = upstream_tls_builder(extra_roots_pem)?
        .with_client_auth_cert(chain, key)
        .map_err(|_| ProxyError::Tls("invalid client certificate or private key".into()))?;
    Ok(Arc::new(config))
}

fn upstream_tls_builder(
    extra_roots_pem: &[Vec<u8>],
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, ProxyError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    for pem in extra_roots_pem {
        for cert_res in CertificateDer::pem_slice_iter(pem) {
            let cert = cert_res
                .map_err(|e| ProxyError::Tls(format!("invalid extra root PEM cert: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| ProxyError::Tls(format!("failed adding extra root cert: {e}")))?;
        }
    }

    #[expect(
        deprecated,
        reason = "ring crypto provider avoids aws-lc-rs C/cmake toolchain dependencies in offline Nix builds"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("rustls client versions failed: {e}")))?
        .with_root_certificates(roots))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_bundle_preserves_public_roots_and_appends_session_ca()
    -> Result<(), Box<dyn std::error::Error>> {
        let session = SessionCa::generate()?;
        let pem = build_combined_ca_bundle_pem(session.ca_cert_pem(), None);
        let mut certs =
            CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        assert_eq!(certs.pop().as_ref(), Some(session.ca_cert_der()));
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(certs);
        assert!(roots.roots.iter().any(|root| {
            webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .any(|public| root.subject_public_key_info == public.subject_public_key_info)
        }));

        let file = tempfile::NamedTempFile::new()?;
        let custom = SessionCa::generate()?;
        std::fs::write(file.path(), custom.ca_cert_pem().trim_end())?;
        let pem = build_combined_ca_bundle_pem(session.ca_cert_pem(), Some(file.path()));
        let certs =
            CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            certs,
            [custom.ca_cert_der().clone(), session.ca_cert_der().clone()]
        );
        Ok(())
    }

    #[test]
    fn fallback_pem_matches_locked_webpki_roots() -> Result<(), Box<dyn std::error::Error>> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(PUBLIC_ROOTS_PEM.as_bytes()) {
            roots.add(cert?)?;
        }
        assert_eq!(roots.len(), webpki_roots::TLS_SERVER_ROOTS.len());
        for (root, anchor) in roots.roots.iter().zip(webpki_roots::TLS_SERVER_ROOTS) {
            assert_eq!(root.subject, anchor.subject);
            assert_eq!(root.subject_public_key_info, anchor.subject_public_key_info);
        }
        Ok(())
    }

    #[test]
    fn client_auth_requires_a_matching_certificate_and_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let first = KeyPair::generate()?;
        let cert = CertificateParams::new(Vec::new())?
            .self_signed(&first)?
            .pem();
        let other = KeyPair::generate()?;
        for (pem, key) in [
            ("", first.serialize_pem()),
            (cert.as_str(), "invalid PEM".into()),
            (cert.as_str(), other.serialize_pem()),
        ] {
            assert!(matches!(
                build_upstream_tls_config_with_client_auth(&[], pem, &key),
                Err(ProxyError::Tls(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn generates_ephemeral_ca_and_leaf_server_configs() -> Result<(), Box<dyn std::error::Error>> {
        let ca = SessionCa::generate()?;
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        let _cfg1 = ca.server_config_for_host("api.github.com")?;
        let _cfg2 = ca.server_config_for_host("127.0.0.1")?;
        let _client = build_upstream_tls_config(&[ca.ca_cert_pem().as_bytes().to_vec()])?;
        Ok(())
    }
}
