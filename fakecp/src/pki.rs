//! Fleet CA of the fake control plane (rcgen): CA, server and node
//! certificates as the contract describes them.

use std::net::IpAddr;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

pub type PkiResult<T> = Result<T, String>;

fn e(context: &str) -> impl Fn(rcgen::Error) -> String + '_ {
    move |err| format!("{context}: {err}")
}

pub struct Ca {
    pub cert_pem: String,
    pub key_pem: String,
}

impl Ca {
    pub fn generate() -> PkiResult<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(e("CA key"))?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "oxarium fleet CA (fake control plane)");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(3650);
        let cert = params.self_signed(&key).map_err(e("CA certificate"))?;
        Ok(Self { cert_pem: cert.pem(), key_pem: key.serialize_pem() })
    }

    fn issuer(&self) -> PkiResult<Issuer<'static, KeyPair>> {
        let key = KeyPair::from_pem(&self.key_pem).map_err(e("CA key"))?;
        Issuer::from_ca_cert_pem(&self.cert_pem, key).map_err(e("CA certificate"))
    }

    /// `sha256:<hex>` of the CA's DER SubjectPublicKeyInfo (the join pin).
    pub fn pin(&self) -> PkiResult<String> {
        let der = pem_to_der(&self.cert_pem)?;
        let (_, cert) = X509Certificate::from_der(&der).map_err(|err| format!("CA certificate: {err}"))?;
        Ok(format!("sha256:{}", data_encoding::HEXLOWER.encode(&Sha256::digest(cert.public_key().raw))))
    }

    /// Server certificate for the agent listener (returns cert PEM, key PEM).
    pub fn server_cert(&self, hosts: &[String]) -> PkiResult<(String, String)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(e("server key"))?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, hosts.first().map_or("fakecp", String::as_str));
        params.distinguished_name = dn;
        for host in hosts {
            match host.parse::<IpAddr>() {
                Ok(ip) => params.subject_alt_names.push(SanType::IpAddress(ip)),
                Err(_) => params.subject_alt_names.push(SanType::DnsName(
                    Ia5String::try_from(host.as_str()).map_err(|err| format!("host {host}: {err}"))?,
                )),
            }
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(30);
        let cert = params.signed_by(&key, &self.issuer()?).map_err(e("server certificate"))?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// Node certificate: the CSR's key, `CN=<node_id>`, SAN
    /// `urn:oxarium:node:<node_id>`; the CSR subject is ignored.
    pub fn node_cert(&self, csr_pem: &str, node_id: &str, ttl: Duration) -> PkiResult<String> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(e("CSR"))?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, node_id);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(format!("urn:oxarium:node:{node_id}")).map_err(|err| err.to_string())?,
        )];
        // Client auth to the agent listener, server auth for the wake API.
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        // Small clock-skew allowance, but never a noticeable part of short
        // test lifetimes (it would move the 2/3 renewal point).
        params.not_before = if ttl >= Duration::minutes(10) { now - Duration::minutes(1) } else { now };
        params.not_after = now + ttl;
        let cert = params.signed_by(&csr.public_key, &self.issuer()?).map_err(e("node certificate"))?;
        Ok(cert.pem())
    }
}

impl Ca {
    /// Service certificate for an instance with an identity:
    /// `CN=<instance_id>`, SAN `urn:oxarium:service:<identity>:<instance_id>`.
    pub fn service_cert(&self, csr_pem: &str, identity: &str, instance_id: &str, ttl: Duration) -> PkiResult<String> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(e("CSR"))?;
        self.service_cert_for(&csr.public_key, identity, instance_id, ttl)
    }

    /// A key and service certificate made here (test clients such as a
    /// fake DB router). Returns (cert PEM, key PEM).
    pub fn service_keypair(&self, identity: &str, instance_id: &str, ttl: Duration) -> PkiResult<(String, String)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(e("service key"))?;
        let cert = self.service_cert_for(&key, identity, instance_id, ttl)?;
        Ok((cert, key.serialize_pem()))
    }

    fn service_cert_for(
        &self,
        key: &impl rcgen::PublicKeyData,
        identity: &str,
        instance_id: &str,
        ttl: Duration,
    ) -> PkiResult<String> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, instance_id);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(format!("urn:oxarium:service:{identity}:{instance_id}"))
                .map_err(|err| err.to_string())?,
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        params.not_before = if ttl >= Duration::minutes(10) { now - Duration::minutes(1) } else { now };
        params.not_after = now + ttl;
        let cert = params.signed_by(key, &self.issuer()?).map_err(e("service certificate"))?;
        Ok(cert.pem())
    }
}

pub fn pem_to_der(pem: &str) -> PkiResult<Vec<u8>> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes()).map(|d| d.to_vec()).map_err(|err| format!("PEM: {err}"))
}

/// Node id from a client certificate (SAN `urn:oxarium:node:<id>`).
pub fn node_id_from_cert(der: &[u8]) -> Option<String> {
    id_from_cert(der, "urn:oxarium:node:")
}

/// Instance id from a database router's service certificate.
pub fn db_router_from_cert(der: &[u8]) -> Option<String> {
    id_from_cert(der, "urn:oxarium:service:db-router:")
}

fn id_from_cert(der: &[u8], kind: &str) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|name| match name {
        x509_parser::extensions::GeneralName::URI(uri) => uri.strip_prefix(kind).map(str::to_owned),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use x509_parser::extensions::GeneralName;

    use super::*;

    /// (EKU serverAuth, EKU clientAuth, SAN URIs, SAN DNS names) of a PEM.
    fn profile(pem: &str) -> (bool, bool, Vec<String>, usize) {
        let der = pem_to_der(pem).unwrap_or_default();
        let Ok((_, cert)) = X509Certificate::from_der(&der) else { return (false, false, vec![], 0) };
        let eku = cert.extended_key_usage().ok().flatten().map(|e| (e.value.server_auth, e.value.client_auth));
        let names = cert.subject_alternative_name().ok().flatten().map(|s| s.value.general_names.clone());
        let names = names.unwrap_or_default();
        let uris = names.iter().filter_map(|n| if let GeneralName::URI(u) = n { Some((*u).to_owned()) } else { None });
        let dns = names.iter().filter(|n| matches!(n, GeneralName::DNSName(_))).count();
        let (server, client) = eku.unwrap_or_default();
        (server, client, uris.collect(), dns)
    }

    fn csr() -> String {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string());
        key.and_then(|k| {
            CertificateParams::default()
                .serialize_request(&k)
                .map_err(|e| e.to_string())?
                .pem()
                .map_err(|e| e.to_string())
        })
        .unwrap_or_default()
    }

    #[test]
    fn node_and_service_certificates_follow_the_contract() {
        let ca = Ca::generate();
        assert!(ca.is_ok());
        let Ok(ca) = ca else { return };
        let node = ca.node_cert(&csr(), "0193e3e3-0000-7000-8000-000000000001", Duration::hours(1));
        assert_eq!(
            profile(&node.unwrap_or_default()),
            (true, true, vec!["urn:oxarium:node:0193e3e3-0000-7000-8000-000000000001".to_owned()], 0)
        );
        let service = ca.service_cert(&csr(), "db-router", "0193e3e3-0000-7000-8000-000000000002", Duration::hours(1));
        assert_eq!(
            profile(&service.unwrap_or_default()),
            (true, true, vec!["urn:oxarium:service:db-router:0193e3e3-0000-7000-8000-000000000002".to_owned()], 0)
        );
    }

    #[test]
    fn a_certificate_is_a_nodes_or_a_database_routers() {
        let id = "0193e3e3-0000-7000-8000-000000000001";
        let Ok(ca) = Ca::generate() else { panic!("no CA") };
        let ids = |cert: PkiResult<String>| {
            let der = cert.and_then(|pem| pem_to_der(&pem)).unwrap_or_default();
            (node_id_from_cert(&der), db_router_from_cert(&der))
        };
        let service = |identity: &str| ids(ca.service_cert(&csr(), identity, id, Duration::hours(1)));
        assert_eq!(ids(ca.node_cert(&csr(), id, Duration::hours(1))), (Some(id.to_owned()), None));
        assert_eq!(service("db-router"), (None, Some(id.to_owned())));
        assert_eq!(service("http-router"), (None, None));
    }
}
