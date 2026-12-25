//! Whether a certificate leads back to an authority this computer trusts, and whether it was
//! revoked.
//!
//! The chain is built from the certificates on the token and the computer's own list of
//! authorities, and every signature in it is verified. Looking up revocation needs the
//! network, so it happens only when asked for.

use crate::i18n::tr;
use std::time::Duration;

use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::revocation_list::CertificateRevocationList;

use crate::certinfo;
use crate::dates::format_date;
use crate::der;
use crate::model::{curve_oid, Check, KeyAlgorithm, Level, CURVE_P256, CURVE_P384};

/// The longest chain that is followed.
const MAX_DEPTH: usize = 10;
/// Revocation lists larger than this are not read.
const MAX_CRL_BYTES: u64 = 40 * 1024 * 1024;

/// The authorities this computer trusts.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    roots: Vec<Root>,
    /// Where the list came from, for messages.
    pub source: String,
}

#[derive(Debug, Clone)]
struct Root {
    der: Vec<u8>,
    subject: Vec<u8>,
}

impl TrustStore {
    /// The system's list: `SSL_CERT_FILE` if set, else the bundle in one of the usual places.
    pub fn system() -> Self {
        let named = std::env::var("SSL_CERT_FILE").ok().filter(|p| !p.is_empty());
        let usual = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem"];
        for path in named.iter().map(String::as_str).chain(usual) {
            if let Ok(text) = std::fs::read_to_string(path) {
                let mut store = Self::from_pem(&text);
                if !store.roots.is_empty() {
                    store.source = path.to_string();
                    return store;
                }
            }
        }
        Self::default()
    }

    /// A list from PEM text with any number of certificates.
    pub fn from_pem(text: &str) -> Self {
        let roots = der::pem_blocks(text, "CERTIFICATE")
            .into_iter()
            .filter_map(|der| {
                let subject = X509Certificate::from_der(&der).ok().map(|(_, c)| c.subject().as_raw().to_vec())?;
                Some(Root { der, subject })
            })
            .collect();
        TrustStore { roots, source: String::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    fn contains(&self, der: &[u8]) -> bool {
        self.roots.iter().any(|r| r.der == der)
    }
}

/// How a chain ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEnd {
    /// At an authority this computer trusts.
    Trusted,
    /// At a self-signed authority this computer does not know.
    UntrustedRoot,
    /// The certificate itself is self-signed and is not a known authority.
    SelfSigned,
    /// The certificate of this issuer was not found.
    Incomplete(String),
    /// A signature in the chain is wrong; the text says which.
    Broken(String),
}

/// A certificate with the issuers found for it, the certificate itself first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub certificates: Vec<Vec<u8>>,
    /// A short name for each certificate.
    pub names: Vec<String>,
    pub end: ChainEnd,
    /// What is wrong with an issuer on the way (expired, not an authority).
    pub problems: Vec<String>,
    /// Signatures that could not be verified here because of their algorithm.
    pub unverified: Vec<String>,
}

fn short_name(cert: &X509Certificate<'_>) -> String {
    let first = |mut it: Box<dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue> + '_>| it.next().and_then(|a| a.as_str().ok()).map(str::to_string);
    first(Box::new(cert.subject().iter_common_name()))
        .or_else(|| first(Box::new(cert.subject().iter_organization())))
        .unwrap_or_else(|| cert.subject().to_string())
}

fn issuer_name(cert: &X509Certificate<'_>) -> String {
    let first = |mut it: Box<dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue> + '_>| it.next().and_then(|a| a.as_str().ok()).map(str::to_string);
    first(Box::new(cert.issuer().iter_common_name()))
        .or_else(|| first(Box::new(cert.issuer().iter_organization())))
        .unwrap_or_else(|| cert.issuer().to_string())
}

/// Whether `issuer` signed `cert`; `None` when the algorithm cannot be checked here.
fn signed_by(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Option<bool> {
    verify_signature(&certinfo::key_algorithm(issuer), &cert.signature_algorithm.algorithm.to_id_string(), cert.tbs_certificate.as_ref(), cert.signature_value.as_ref())
}

/// Checks an X.509 signature (on a certificate or a revocation list) against a public key.
/// `None` means the algorithm is not one that can be verified here.
pub fn verify_signature(key: &KeyAlgorithm, algorithm: &str, signed: &[u8], signature: &[u8]) -> Option<bool> {
    use sha2::Digest;
    let (digest, hash_oid): (Vec<u8>, &str) = match algorithm {
        "1.2.840.113549.1.1.5" => (sha1::Sha1::digest(signed).to_vec(), "1.3.14.3.2.26"),
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => (sha2::Sha256::digest(signed).to_vec(), "2.16.840.1.101.3.4.2.1"),
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => (sha2::Sha384::digest(signed).to_vec(), "2.16.840.1.101.3.4.2.2"),
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => (sha2::Sha512::digest(signed).to_vec(), "2.16.840.1.101.3.4.2.3"),
        _ => return None,
    };
    let rsa_signature = algorithm.starts_with("1.2.840.113549.1.1.");
    match key {
        KeyAlgorithm::Rsa { modulus, exponent } if rsa_signature => {
            let Ok(public) = rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(modulus), rsa::BigUint::from_bytes_be(exponent)) else { return Some(false) };
            let digest_info = der::seq(&[&der::seq(&[&der::oid(hash_oid), &der::null()]), &der::octet_string(&digest)]);
            Some(public.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &digest_info, signature).is_ok())
        }
        KeyAlgorithm::Ec { params, point } if !rsa_signature => {
            let size = match curve_oid(params).as_deref() {
                Some(CURVE_P256) => 32,
                Some(CURVE_P384) => 48,
                _ => return None,
            };
            let Some(raw) = ecdsa_raw(signature, size) else { return Some(false) };
            if size == 32 {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                let (Ok(key), Ok(signature)) = (p256::ecdsa::VerifyingKey::from_sec1_bytes(point), p256::ecdsa::Signature::from_slice(&raw)) else { return Some(false) };
                Some(key.verify_prehash(&digest, &signature).is_ok())
            } else {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                let (Ok(key), Ok(signature)) = (p384::ecdsa::VerifyingKey::from_sec1_bytes(point), p384::ecdsa::Signature::from_slice(&raw)) else { return Some(false) };
                Some(key.verify_prehash(&digest, &signature).is_ok())
            }
        }
        // The key is of another kind than the signature says: it cannot have made it.
        KeyAlgorithm::Rsa { .. } | KeyAlgorithm::Ec { .. } => Some(false),
        _ => None,
    }
}

/// The `r || s` form of a DER ECDSA signature, each half padded to `size` bytes.
fn ecdsa_raw(signature: &[u8], size: usize) -> Option<Vec<u8>> {
    let (outer, _) = der::read(signature).ok()?;
    let parts = outer.children().ok()?;
    if parts.len() != 2 {
        return None;
    }
    let mut raw = Vec::with_capacity(size * 2);
    for part in parts {
        let bytes = part.uint_bytes().ok()?;
        if bytes.len() > size {
            return None;
        }
        raw.extend(std::iter::repeat_n(0u8, size - bytes.len()));
        raw.extend_from_slice(bytes);
    }
    Some(raw)
}

/// Follows `leaf` to its issuers, looking among `others` (the certificates on the token) and
/// in the trust store.
pub fn build(leaf: &[u8], others: &[Vec<u8>], store: &TrustStore, now: i64) -> Chain {
    let mut chain = Chain { certificates: vec![leaf.to_vec()], names: Vec::new(), end: ChainEnd::Incomplete(String::new()), problems: Vec::new(), unverified: Vec::new() };
    let mut current = leaf.to_vec();
    loop {
        let Ok((_, cert)) = X509Certificate::from_der(&current) else {
            chain.end = ChainEnd::Broken(tr("A certificate in the chain cannot be read.").into());
            return chain;
        };
        let name = short_name(&cert);
        let depth = chain.names.len();
        chain.names.push(name.clone());
        if depth > 0 {
            if !cert.is_ca() {
                chain.problems.push(tr!("{name} is used as an issuer but is not a certificate authority.", name = name));
            }
            if now > cert.validity().not_after.timestamp() {
                chain.problems.push(tr!("The issuer certificate {name} expired on {date}.", date = format_date(cert.validity().not_after.timestamp()), name = name));
            } else if now < cert.validity().not_before.timestamp() {
                chain.problems.push(tr!("The issuer certificate {name} is not valid before {date}.", date = format_date(cert.validity().not_before.timestamp()), name = name));
            }
        }
        if store.contains(&current) {
            chain.end = ChainEnd::Trusted;
            return chain;
        }
        if cert.subject().as_raw() == cert.issuer().as_raw() {
            chain.end = match signed_by(&cert, &cert) {
                Some(false) => ChainEnd::Broken(tr!("{name} claims to be self-signed, but its signature is wrong.", name = name)),
                _ if depth == 0 && !cert.is_ca() => ChainEnd::SelfSigned,
                _ => ChainEnd::UntrustedRoot,
            };
            return chain;
        }
        if depth + 1 >= MAX_DEPTH {
            chain.end = ChainEnd::Broken(tr("The chain of issuers is too long to be real.").into());
            return chain;
        }

        // Issuers by name; one whose key made the signature wins.
        let wanted = cert.issuer().as_raw();
        let mut candidates: Vec<&[u8]> = Vec::new();
        for der in store.roots.iter().filter(|r| r.subject == wanted).map(|r| r.der.as_slice()).chain(others.iter().map(Vec::as_slice)) {
            if der != current.as_slice() && !chain.certificates.iter().any(|c| c == der) && !candidates.contains(&der) {
                candidates.push(der);
            }
        }
        let mut verified: Option<Vec<u8>> = None;
        let mut unverifiable: Option<Vec<u8>> = None;
        let mut named = false;
        for der in candidates {
            let Ok((_, issuer)) = X509Certificate::from_der(der) else { continue };
            if issuer.subject().as_raw() != wanted {
                continue;
            }
            named = true;
            match signed_by(&cert, &issuer) {
                Some(true) => {
                    verified = Some(der.to_vec());
                    break;
                }
                None if unverifiable.is_none() => unverifiable = Some(der.to_vec()),
                _ => {}
            }
        }
        let next = match (verified, unverifiable) {
            (Some(der), _) => der,
            (None, Some(der)) => {
                chain.unverified.push(name.clone());
                der
            }
            (None, None) if named => {
                chain.end = ChainEnd::Broken(tr!("The signature on {name} was not made by {issuer}: a certificate of that name is here, but with another key.", issuer = issuer_name(&cert), name = name));
                return chain;
            }
            (None, None) => {
                chain.end = ChainEnd::Incomplete(issuer_name(&cert));
                return chain;
            }
        };
        chain.certificates.push(next.clone());
        current = next;
    }
}

/// What the chain means for the certificate, as findings for the readiness list.
pub fn checks(chain: &Chain, is_ca: bool, others: &[Vec<u8>], store: &TrustStore) -> Vec<Check> {
    let mut checks = Vec::new();
    let path = chain.names.join(" ← ");
    let last = chain.names.last().cloned().unwrap_or_default();
    match &chain.end {
        ChainEnd::Trusted if chain.certificates.len() == 1 => checks.push(Check::new(Level::Ok, tr("Trusted authority"), tr("This certificate is among the authorities this computer trusts."))),
        ChainEnd::Trusted => checks.push(Check::new(Level::Ok, tr("Trusted issuer"), tr!("Every signature in the chain verifies and it ends at {last}, which this computer trusts: {path}.", last = last, path = path))),
        ChainEnd::UntrustedRoot if chain.certificates.len() == 1 => checks.push(Check::new(
            Level::Warn,
            tr("Not a trusted authority"),
            tr("This self-signed authority is not among those this computer trusts. Certificates it issued are accepted only by people who trust it themselves."),
        )),
        ChainEnd::UntrustedRoot => checks.push(Check::new(
            Level::Warn,
            tr("Issuer not trusted here"),
            tr!("The chain ends at {last}, which is not among the authorities this computer trusts: {path}. Recipients see a warning unless they trust that authority themselves.", last = last, path = path),
        )),
        ChainEnd::SelfSigned => checks.push(Check::new(Level::Warn, tr("Self-signed"), tr("Recipients will not trust this certificate unless they import it themselves."))),
        ChainEnd::Incomplete(issuer) => {
            let detail = if store.is_empty() {
                tr!("The certificate of {issuer} is not on the token, and this computer has no list of trusted authorities to look in.", issuer = issuer)
            } else {
                tr!("The certificate of {issuer} is neither on the token nor among this computer's trusted authorities, so the chain cannot be followed to its root.", issuer = issuer)
            };
            checks.push(Check::new(Level::Info, tr("Chain not complete"), detail));
        }
        ChainEnd::Broken(why) => checks.push(Check::new(Level::Fail, tr("Chain broken"), why.clone())),
    }
    for problem in &chain.problems {
        checks.push(Check::new(Level::Fail, tr("Problem with an issuer"), problem.clone()));
    }
    if !chain.unverified.is_empty() {
        checks.push(Check::new(
            Level::Info,
            tr("Signature not checked"),
            tr!("The signature on {0} uses an algorithm that is not verified here; the issuer was matched by name only.", chain.unverified.join(", ")),
        ));
    }
    // Mail programs send the issuers they find on the token along with signed mail.
    if !is_ca && chain.certificates.len() > 1 {
        let direct = &chain.certificates[1];
        let issuer = chain.names.get(1).cloned().unwrap_or_default();
        if others.contains(direct) {
            checks.push(Check::new(Level::Ok, tr("Issuer on the token"), tr!("The certificate of {issuer} is on the token, so it can be sent along with signed mail.", issuer = issuer)));
        } else {
            checks.push(Check::new(
                Level::Info,
                tr("Issuer not on the token"),
                tr!("The certificate of {issuer} is not on the token. Mail programs then need it from their own store to send the full chain.", issuer = issuer),
            ));
        }
    }
    checks
}

/// The `http` addresses of the revocation lists a certificate names.
fn crl_urls(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut urls = Vec::new();
    for extension in cert.extensions() {
        if let ParsedExtension::CRLDistributionPoints(points) = extension.parsed_extension() {
            for point in points.iter() {
                if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                    for name in names {
                        if let GeneralName::URI(uri) = name {
                            urls.push(uri.to_string());
                        }
                    }
                }
            }
        }
    }
    urls
}

/// Fetches a revocation list over plain HTTP, which is how authorities publish them (the list
/// is signed, so the transport need not be trusted).
pub fn fetch(url: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("http://") {
        return Err(tr!("only http addresses are fetched, not {url}", url = url));
    }
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20))).max_redirects(3).user_agent("hsm-manager").build().into();
    let mut response = agent.get(url).call().map_err(|e| e.to_string())?;
    response.body_mut().with_config().limit(MAX_CRL_BYTES).read_to_vec().map_err(|e| e.to_string())
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    &bytes[skip..]
}

/// Looks every certificate of the chain up in its issuer's revocation list, fetched with
/// `fetch`. The last certificate (the root) has no one above it to revoke it.
pub fn revocation(chain: &Chain, now: i64, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Vec<Check> {
    let mut checks = Vec::new();
    let count = chain.certificates.len();
    for (index, der_bytes) in chain.certificates.iter().enumerate() {
        let Ok((_, cert)) = X509Certificate::from_der(der_bytes) else { continue };
        let name = chain.names.get(index).cloned().unwrap_or_default();
        let is_root = cert.subject().as_raw() == cert.issuer().as_raw();
        if is_root || (index > 0 && index + 1 == count && chain.end == ChainEnd::Trusted) {
            continue;
        }
        let issuer = chain.certificates.get(index + 1).and_then(|d| X509Certificate::from_der(d).ok()).map(|(_, c)| c);
        checks.push(revocation_of(&cert, &name, issuer.as_ref(), now, fetch));
    }
    if checks.is_empty() {
        checks.push(Check::new(Level::Info, tr("Nothing to look up"), tr("A self-signed certificate has no issuer that could revoke it.")));
    }
    checks
}

fn revocation_of(cert: &X509Certificate<'_>, name: &str, issuer: Option<&X509Certificate<'_>>, now: i64, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Check {
    let urls = crl_urls(cert);
    if urls.is_empty() {
        return Check::new(Level::Info, tr!("{name}: no revocation list", name = name), tr("The certificate names no revocation list, so it cannot be looked up here."));
    }
    let mut failures: Vec<String> = Vec::new();
    for url in &urls {
        let data = match fetch(url) {
            Ok(data) => data,
            Err(error) => {
                failures.push(format!("{url}: {error}"));
                continue;
            }
        };
        // Lists are DER as a rule; some servers hand out PEM.
        let data = std::str::from_utf8(&data).ok().and_then(|text| der::pem_blocks(text, "X509 CRL").into_iter().next()).unwrap_or(data);
        let Ok((_, list)) = CertificateRevocationList::from_der(&data) else {
            failures.push(tr!("{url}: not a revocation list", url = url));
            continue;
        };
        if list.issuer().as_raw() != cert.issuer().as_raw() {
            failures.push(tr!("{url}: the list is from another issuer", url = url));
            continue;
        }
        let mut signature_note = "";
        match issuer {
            Some(issuer) => match verify_signature(&certinfo::key_algorithm(issuer), &list.signature_algorithm.algorithm.to_id_string(), list.tbs_cert_list.as_ref(), list.signature_value.as_ref()) {
                Some(true) => {}
                Some(false) => {
                    failures.push(tr!("{url}: the list's signature is wrong", url = url));
                    continue;
                }
                None => signature_note = tr(" Its signature uses an algorithm that is not verified here."),
            },
            None => signature_note = tr(" Its signature could not be verified, because the issuer's certificate is not at hand."),
        }
        let serial = strip_zeros(cert.raw_serial());
        if let Some(entry) = list.iter_revoked_certificates().find(|r| strip_zeros(r.raw_serial()) == serial) {
            let reason = entry.reason_code().map(|(_, code)| tr!(" Reason given: {code}.", code = code)).unwrap_or_default();
            return Check::new(
                Level::Fail,
                tr!("{name}: revoked", name = name),
                tr!("Its issuer revoked this certificate on {date}.{reason} It must not be used any more.{signature_note}", date = format_date(entry.revocation_date.timestamp()), reason = reason, signature_note = signature_note),
            );
        }
        let issued = format_date(list.last_update().timestamp());
        return match list.next_update() {
            Some(next) if next.timestamp() < now => Check::new(
                Level::Warn,
                tr!("{name}: revocation list out of date", name = name),
                tr!("The certificate is not on the list of {issued}, but that list should have been replaced by {date}.{signature_note}", date = format_date(next.timestamp()), issued = issued, signature_note = signature_note),
            ),
            _ => Check::new(
                if signature_note.is_empty() { Level::Ok } else { Level::Info },
                tr!("{name}: not revoked", name = name),
                tr!("Not on its issuer's revocation list of {issued} ({count} revoked certificates).{signature_note}", count = list.iter_revoked_certificates().count(), issued = issued, signature_note = signature_note),
            ),
        };
    }
    Check::new(Level::Unknown, tr!("{name}: could not be looked up", name = name), failures.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_halves_are_padded() {
        let signature = der::seq(&[&der::uint(&[1]), &der::uint(&[0x80, 2])]);
        let raw = ecdsa_raw(&signature, 4).unwrap();
        assert_eq!(raw, vec![0, 0, 0, 1, 0, 0, 0x80, 2]);
        assert!(ecdsa_raw(&signature, 1).is_none());
    }

    /// Fetches a real revocation list. Needs the network: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn fetches_a_real_list() {
        let data = fetch("http://crl.pki.goog/gsr1/gsr1.crl").unwrap();
        let (_, list) = CertificateRevocationList::from_der(&data).unwrap();
        assert!(list.issuer().to_string().contains("GlobalSign"));
        assert!(fetch("https://crl.pki.goog/gsr1/gsr1.crl").is_err());
    }

    #[test]
    fn unknown_algorithms_are_not_judged() {
        let key = KeyAlgorithm::Rsa { modulus: vec![1; 256], exponent: vec![1, 0, 1] };
        assert_eq!(verify_signature(&key, "1.2.840.113549.1.1.10", b"x", b"y"), None);
        // An EC signature cannot come from an RSA key.
        assert_eq!(verify_signature(&key, "1.2.840.10045.4.3.2", b"x", b"y"), Some(false));
    }
}
