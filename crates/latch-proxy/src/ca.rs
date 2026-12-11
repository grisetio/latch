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
use std::sync::{Arc, RwLock};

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
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("rustls client versions failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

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
