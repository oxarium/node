//! Node identity: the local P-256 key, CSRs, certificate inspection and the
//! renewal schedule, plus the WireGuard key pair.
//!
//! The private keys are generated on the node and never leave it; they are
//! written 0600 through [`crate::state::write_atomic`] and never logged.

use std::fmt;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct IdentityError(pub String);

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IdentityError {}

fn err(msg: impl Into<String>) -> IdentityError {
    IdentityError(msg.into())
}

/// A freshly generated P-256 key (PKCS#8 PEM, zeroized on drop).
pub struct NodeKey {
    pem: Zeroizing<String>,
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeKey(<redacted>)")
    }
}

impl NodeKey {
    pub fn generate() -> Result<Self, IdentityError> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| err(format!("cannot generate the node key: {e}")))?;
        Ok(Self { pem: Zeroizing::new(key.serialize_pem()) })
    }

    pub fn from_pem(pem: String) -> Result<Self, IdentityError> {
        let pem = Zeroizing::new(pem);
        rcgen::KeyPair::from_pem(&pem).map_err(|e| err(format!("invalid node key: {e}")))?;
        Ok(Self { pem })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// `sha256:<hex>` of this key's SubjectPublicKeyInfo (to check that an
    /// issued certificate is for this key).
    pub fn spki_pin(&self) -> Result<String, IdentityError> {
        use rcgen::PublicKeyData;
        let key = rcgen::KeyPair::from_pem(&self.pem).map_err(|e| err(format!("invalid node key: {e}")))?;
        Ok(spki_pin(&key.subject_public_key_info()))
    }

    /// A PKCS#10 CSR for this key. The control plane ignores the subject and
    /// issues `CN=<node_id>`; we still put the hostname there for operators.
    pub fn csr_pem(&self, hostname: &str) -> Result<String, IdentityError> {
        let key = rcgen::KeyPair::from_pem(&self.pem).map_err(|e| err(format!("invalid node key: {e}")))?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|e| err(format!("cannot build the CSR: {e}")))?;
        let mut dn = rcgen::DistinguishedName::new();
        let cn: String = hostname.chars().filter(|c| c.is_ascii_graphic()).take(64).collect();
        dn.push(rcgen::DnType::CommonName, if cn.is_empty() { "oxarium-node".to_owned() } else { cn });
        params.distinguished_name = dn;
        let csr = params.serialize_request(&key).map_err(|e| err(format!("cannot sign the CSR: {e}")))?;
        csr.pem().map_err(|e| err(format!("cannot encode the CSR: {e}")))
    }
}

/// What the agent needs to know about a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    pub common_name: Option<String>,
    pub san_uris: Vec<String>,
    pub is_ca: bool,
    /// `sha256:<hex>` of the DER SubjectPublicKeyInfo.
    pub spki_pin: String,
}

impl CertInfo {
    /// Renewal point: 2/3 of the lifetime (contract), or the server's hint
    /// if that is earlier.
    pub fn renew_at(&self, server_hint: Option<OffsetDateTime>) -> OffsetDateTime {
        let lifetime = self.not_after - self.not_before;
        let two_thirds = self.not_before + lifetime * 2 / 3;
        match server_hint {
            Some(hint) if hint < two_thirds && hint > self.not_before => hint,
            _ => two_thirds,
        }
    }

    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.not_after
    }
}

/// Parses the first certificate of a PEM bundle.
pub fn parse_cert_pem(pem: &str) -> Result<(CertificateDer<'static>, CertInfo), IdentityError> {
    let der =
        CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| err(format!("invalid certificate PEM: {e}")))?;
    let info = cert_info(&der)?;
    Ok((der, info))
}

/// All certificates of a PEM bundle, in order.
pub fn parse_cert_chain_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, IdentityError> {
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    let certs = certs.map_err(|e| err(format!("invalid certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(err("no certificate in PEM"));
    }
    Ok(certs)
}

pub fn cert_info(der: &CertificateDer<'_>) -> Result<CertInfo, IdentityError> {
    let (_, cert) = X509Certificate::from_der(der.as_ref()).map_err(|e| err(format!("invalid certificate: {e}")))?;
    let validity = cert.validity();
    let not_before = OffsetDateTime::from_unix_timestamp(validity.not_before.timestamp())
        .map_err(|e| err(format!("invalid notBefore: {e}")))?;
    let not_after = OffsetDateTime::from_unix_timestamp(validity.not_after.timestamp())
        .map_err(|e| err(format!("invalid notAfter: {e}")))?;
    let common_name = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).map(str::to_owned);
    let mut san_uris = Vec::new();
    let mut is_ca = false;
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    if let GeneralName::URI(uri) = name {
                        san_uris.push((*uri).to_owned());
                    }
                }
            }
            ParsedExtension::BasicConstraints(bc) => is_ca = bc.ca,
            _ => {}
        }
    }
    Ok(CertInfo { not_before, not_after, common_name, san_uris, is_ca, spki_pin: spki_pin(cert.public_key().raw) })
}

/// `sha256:<hex>` of a DER SubjectPublicKeyInfo.
pub fn spki_pin(spki_der: &[u8]) -> String {
    format!("sha256:{}", data_encoding::HEXLOWER.encode(&Sha256::digest(spki_der)))
}

/// Parses `sha256:<64 hex>` (case-insensitive hex) into raw bytes.
pub fn parse_pin(pin: &str) -> Result<[u8; 32], IdentityError> {
    let hex = pin.strip_prefix("sha256:").ok_or_else(|| err("the CA pin must look like sha256:<64 hex digits>"))?;
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(hex.as_bytes())
        .map_err(|_| err("the CA pin must look like sha256:<64 hex digits>"))?;
    bytes.try_into().map_err(|_| err("the CA pin must be a SHA-256 (64 hex digits)"))
}

/// Canonical form of a pin (lower-case hex).
pub fn normalize_pin(pin: &str) -> Result<String, IdentityError> {
    Ok(format!("sha256:{}", data_encoding::HEXLOWER.encode(&parse_pin(pin)?)))
}

/// The node's WireGuard key pair (private key zeroized on drop).
pub struct WireguardKey {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl fmt::Debug for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireguardKey").field("public", &self.public_base64()).finish_non_exhaustive()
    }
}

impl WireguardKey {
    pub fn generate() -> Result<Self, IdentityError> {
        let mut private = Zeroizing::new([0u8; 32]);
        getrandom::fill(private.as_mut()).map_err(|e| err(format!("CSPRNG unavailable: {e}")))?;
        // Curve25519 clamping (what `wg genkey` stores).
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        Ok(Self::from_private(private))
    }

    fn from_private(private: Zeroizing<[u8; 32]>) -> Self {
        let secret = x25519_dalek::StaticSecret::from(*private);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        Self { private, public }
    }

    /// Parses the stored form (base64, like `wg genkey`).
    pub fn from_base64(text: &str) -> Result<Self, IdentityError> {
        let raw = Zeroizing::new(
            data_encoding::BASE64.decode(text.trim().as_bytes()).map_err(|_| err("invalid WireGuard key file"))?,
        );
        let private: [u8; 32] = raw.as_slice().try_into().map_err(|_| err("invalid WireGuard key length"))?;
        Ok(Self::from_private(Zeroizing::new(private)))
    }

    pub fn private_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(data_encoding::BASE64.encode(self.private.as_ref()))
    }

    pub fn private_bytes(&self) -> &[u8; 32] {
        &self.private
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_base64(&self) -> String {
        data_encoding::BASE64.encode(&self.public)
    }
}

/// Decodes a base64 WireGuard public key (exactly 32 bytes).
pub fn decode_wg_public_key(text: &str) -> Result<[u8; 32], IdentityError> {
    let raw = data_encoding::BASE64.decode(text.as_bytes()).map_err(|_| err("invalid base64 WireGuard key"))?;
    raw.try_into().map_err(|_| err("a WireGuard key must be 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_parsing() {
        let hex = "AB".repeat(32);
        let pin = format!("sha256:{hex}");
        assert_eq!(parse_pin(&pin).ok(), Some([0xab; 32]));
        assert_eq!(normalize_pin(&pin).ok(), Some(format!("sha256:{}", "ab".repeat(32))));
        assert!(parse_pin("sha256:abcd").is_err());
        assert!(parse_pin(&format!("sha1:{hex}")).is_err());
        assert!(parse_pin(&format!("sha256:{}", "zz".repeat(32))).is_err());
    }

    #[test]
    fn wireguard_key_roundtrip_matches_rfc7748() {
        // RFC 7748 §6.1 test vector (Alice).
        let private = data_encoding::HEXLOWER
            .decode(b"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap_or_default();
        let key = WireguardKey::from_base64(&data_encoding::BASE64.encode(&private)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            data_encoding::HEXLOWER.encode(&key.public_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let generated = WireguardKey::generate().unwrap_or_else(|e| panic!("{e}"));
        let again = WireguardKey::from_base64(&generated.private_base64()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(generated.public_bytes(), again.public_bytes());
        assert!(!format!("{generated:?}").contains(generated.private_base64().as_str()));
    }

    #[test]
    fn csr_is_parseable_and_key_redacted() {
        let key = NodeKey::generate().unwrap_or_else(|e| panic!("{e}"));
        let csr = key.csr_pem("ip-10-0-1-23").unwrap_or_else(|e| panic!("{e}"));
        assert!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert_eq!(format!("{key:?}"), "NodeKey(<redacted>)");
        let reloaded = NodeKey::from_pem(key.pem().to_owned()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(reloaded.pem(), key.pem());
    }

    #[test]
    fn renewal_at_two_thirds_or_earlier_hint() {
        let nb = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let info = CertInfo {
            not_before: nb,
            not_after: nb + time::Duration::hours(24),
            common_name: None,
            san_uris: vec![],
            is_ca: false,
            spki_pin: String::new(),
        };
        assert_eq!(info.renew_at(None), nb + time::Duration::hours(16));
        assert_eq!(info.renew_at(Some(nb + time::Duration::hours(12))), nb + time::Duration::hours(12));
        // A later hint is ignored: the 2/3 rule is the upper bound.
        assert_eq!(info.renew_at(Some(nb + time::Duration::hours(20))), nb + time::Duration::hours(16));
    }
}
