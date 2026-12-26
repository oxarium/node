//! TLS client configurations (rustls, ring, TLS 1.3 only).
//!
//! * **Join** ([`join_config`]): the agent does not trust the server yet. A
//!   custom verifier accepts the server only if its chain contains a CA
//!   certificate whose SubjectPublicKeyInfo SHA-256 equals the `--ca-pin`,
//!   and the full chain (signatures, validity, server name) verifies against
//!   that CA as the only trust anchor. The token is sent only afterwards.
//! * **mTLS** ([`mtls_config`]): every other call trusts only the stored
//!   fleet CA and presents the node certificate.
//! * **Wake API server** ([`wake_server_config`]): the node certificate
//!   (reloaded on renewal through [`NodeCertResolver`]) as server
//!   certificate; a client certificate chaining to the fleet CA is required
//!   (the caller then checks its service identity).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use std::sync::RwLock;

use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::identity::{self, IdentityError};

/// The *ring* provider: pure Rust + small C/asm core, builds statically for
/// musl without cmake. It has no post-quantum key exchange (rustls 0.23.48
/// deprecates it for that reason); see SECURITY.md.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// To object storage: HTTPS with the public web PKI roots that are compiled in, or plain HTTP where the
/// caller allows that.
pub(crate) fn web_connector() -> Result<HttpsConnector<HttpConnector>, rustls::Error> {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let tls = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    http.set_nodelay(true);
    let connector = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls).https_or_http().enable_http1();
    Ok(connector.wrap_connector(http))
}

/// Verifies the server against a CA identified only by its SPKI pin.
pub struct PinnedCaVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedCaVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCaVerifier").field("pin", &data_encoding::HEXLOWER.encode(&self.pin)).finish()
    }
}

impl PinnedCaVerifier {
    pub fn new(pin: [u8; 32]) -> Self {
        Self { pin, provider: provider() }
    }

    fn matches_pin(&self, cert: &CertificateDer<'_>) -> bool {
        match X509Certificate::from_der(cert.as_ref()) {
            Ok((_, parsed)) => Sha256::digest(parsed.public_key().raw).as_slice() == self.pin,
            Err(_) => false,
        }
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let anchor = intermediates.iter().find(|cert| self.matches_pin(cert)).ok_or_else(|| {
            rustls::Error::General(
                "the server's certificate chain does not contain the fleet CA matching --ca-pin".to_owned(),
            )
        })?;
        let mut roots = RootCertStore::empty();
        roots.add(anchor.clone().into_owned())?;
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(format!("cannot build the pinned verifier: {e}")))?;
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_error(e: rustls::Error) -> IdentityError {
    IdentityError(format!("TLS configuration: {e}"))
}

/// Client configuration for `POST /agent/v1/join`.
pub fn join_config(pin: [u8; 32]) -> Result<ClientConfig, IdentityError> {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCaVerifier::new(pin)))
        .with_no_client_auth();
    Ok(config)
}

/// Client configuration for every mTLS call: trusts only `ca_pem`, presents
/// `cert_pem` with `key_pem`.
pub fn mtls_config(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<ClientConfig, IdentityError> {
    let mut roots = RootCertStore::empty();
    for ca in identity::parse_cert_chain_pem(ca_pem)? {
        roots.add(ca).map_err(tls_error)?;
    }
    let chain = identity::parse_cert_chain_pem(cert_pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|_| IdentityError("invalid node key PEM".to_owned()))?;
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(tls_error)
}

/// The node certificate as a server certificate, replaceable at runtime.
pub struct NodeCertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl fmt::Debug for NodeCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeCertResolver")
    }
}

fn certified_key(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, IdentityError> {
    let chain = identity::parse_cert_chain_pem(cert_pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|_| IdentityError("invalid node key PEM".to_owned()))?;
    let signing = provider().key_provider.load_private_key(key).map_err(tls_error)?;
    Ok(Arc::new(CertifiedKey::new(chain, signing)))
}

impl NodeCertResolver {
    pub fn new(cert_pem: &str, key_pem: &str) -> Result<Self, IdentityError> {
        Ok(Self { current: RwLock::new(certified_key(cert_pem, key_pem)?) })
    }

    /// Installs a renewed certificate; new handshakes use it.
    pub fn set(&self, cert_pem: &str, key_pem: &str) -> Result<(), IdentityError> {
        let key = certified_key(cert_pem, key_pem)?;
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = key;
        Ok(())
    }
}

impl ResolvesServerCert for NodeCertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap_or_else(|p| p.into_inner()).clone())
    }
}

/// TLS 1.3 server configuration of the wake API: client certificates are
/// mandatory and must chain to the fleet CA.
pub fn wake_server_config(ca_pem: &str, resolver: Arc<NodeCertResolver>) -> Result<ServerConfig, IdentityError> {
    let mut roots = RootCertStore::empty();
    for ca in identity::parse_cert_chain_pem(ca_pem)? {
        roots.add(ca).map_err(tls_error)?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| IdentityError(format!("client verifier: {e}")))?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_debug_shows_only_the_pin() {
        let v = PinnedCaVerifier::new([1; 32]);
        assert!(format!("{v:?}").contains(&"01".repeat(32)));
    }

    #[test]
    fn mtls_config_rejects_garbage() {
        assert!(mtls_config("not a pem", "not a pem", "not a key").is_err());
    }
    // Pin matching, wrong pins and chains without the CA are exercised
    // end-to-end against the fake control plane in `tests/protocol.rs`.
}
