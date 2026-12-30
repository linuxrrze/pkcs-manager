//! Whether a certificate leads back to an authority this computer trusts, and whether it was
//! revoked.
//!
//! The chain is built from the certificates on the token and the computer's own list of
//! authorities, and every signature in it is verified. Looking up revocation needs the
//! network, so it happens only when asked for.

use crate::i18n::tr;
use std::collections::HashSet;
use std::ffi::c_ulong;
use std::path::Path;
use std::time::Duration;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as P11Error, RvError};
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::revocation_list::CertificateRevocationList;
use x509_parser::signature_algorithm::RsaSsaPssParams;
use x509_parser::x509::{AlgorithmIdentifier, ReasonCode};

use crate::certinfo;
use crate::dates::format_date;
use crate::der;
use crate::modules;
use crate::ocsp;
use crate::model::{bit_length, curve_oid, ChainLink, Check, Finding, FoundIn, KeyAlgorithm, Level, CURVE_P256, CURVE_P384};

/// The longest chain that is followed.
const MAX_DEPTH: usize = 10;
/// How many of the addresses a certificate names for one purpose are tried.
const MAX_ADDRESSES: usize = 4;
/// The largest RSA key used for verifying. Roots with 8192 bits exist.
const MAX_RSA_BITS: usize = 16_384;
/// Signatures by smaller RSA keys prove nothing.
const MIN_RSA_BITS: usize = 512;
/// Answers larger than this are not read; revocation lists can be big.
const MAX_ANSWER_BYTES: u64 = 40 * 1024 * 1024;

/// Gets what is at an address; with a body, sends that as an OCSP question.
pub type Transport<'a> = &'a dyn Fn(&str, Option<&[u8]>) -> Result<Vec<u8>, String>;

/// The authorities this computer trusts.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    roots: Vec<Root>,
    /// Issuers downloaded before. They help to find the way to a root; nothing is trusted
    /// because of them.
    intermediates: Vec<Vec<u8>>,
    /// Those Windows has in its own list, which help in the same way.
    windows: Vec<Vec<u8>>,
    /// Where the list came from, for messages.
    pub source: String,
}

#[derive(Debug, Clone)]
struct Root {
    der: Vec<u8>,
    subject: Vec<u8>,
    /// The lists it is in.
    lists: Vec<FoundIn>,
}

impl Root {
    fn new(der: Vec<u8>, list: FoundIn) -> Option<Self> {
        let subject = X509Certificate::from_der(&der).ok().map(|(_, c)| c.subject().as_raw().to_vec())?;
        Some(Root { der, subject, lists: vec![list] })
    }
}

/// Mozilla's list of authorities, part of NSS (package `libnss3`), or of Firefox and
/// Thunderbird on Windows.
const MOZILLA_ROOTS: &str = if cfg!(windows) { "nssckbi.dll" } else { "libnssckbi.so" };
// NSS's own additions to PKCS#11 (`pkcs11n.h`)
const NSS: c_ulong = 0x8000_0000 | 0x4E53_4350;
/// CKO_NSS_TRUST
const NSS_TRUST: c_ulong = NSS + 3;
/// CKA_TRUST_EMAIL_PROTECTION
const NSS_TRUST_MAIL: c_ulong = NSS + 0x2000 + 11;
/// CKA_NSS_EMAIL_DISTRUST_AFTER
const NSS_MAIL_DISTRUST_AFTER: c_ulong = NSS + 36;
/// CKT_NSS_TRUSTED_DELEGATOR
const NSS_TRUSTED_AUTHORITY: c_ulong = NSS + 2;

impl TrustStore {
    /// The authorities named in `SSL_CERT_FILE` if that is set, else those of the system's
    /// bundle (on Windows, its store) and, as that has only the ones for web servers on Debian and Ubuntu, those
    /// Mozilla trusts for mail.
    pub fn system() -> Self {
        let mut store = Self::bundle();
        if std::env::var_os("SSL_CERT_FILE").is_some_and(|p| store.source.as_str() == p) {
            store.roots.iter_mut().for_each(|r| r.lists = vec![FoundIn::Named]);
            return store;
        }
        let module = modules::library_directories().iter().flat_map(|d| [d.join(MOZILLA_ROOTS), d.join("nss").join(MOZILLA_ROOTS)]).find(|p| p.is_file());
        // Without that list the bundle has to do: an error here is not worth a message.
        if let Some(mozilla) = module.and_then(|path| Self::mozilla(&path).ok()) {
            for root in mozilla.roots {
                match store.roots.iter_mut().find(|r| r.der == root.der) {
                    Some(known) => known.lists.push(FoundIn::Mozilla),
                    None => store.roots.push(root),
                }
            }
        }
        #[cfg(windows)]
        store.add_windows(crate::windows::intermediates(), certinfo::now());
        store
    }

    /// The authorities trusted for mail in Mozilla's list, which NSS ships as a PKCS#11 module.
    pub fn mozilla(module: &Path) -> Result<Self, cryptoki::error::Error> {
        let context = modules::open(module)?;
        // If it is in use already, whoever uses it also ends that.
        let ours = match context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) => true,
            Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => false,
            Err(e) => return Err(e),
        };
        let roots = Self::mail_roots(&context);
        if ours {
            let _ = context.finalize();
        }
        Ok(TrustStore { roots: roots?, source: module.to_string_lossy().to_string(), ..Default::default() })
    }

    fn mail_roots(context: &Pkcs11) -> Result<Vec<Root>, cryptoki::error::Error> {
        // cryptoki knows no classes of vendors, so this one is given as plain bytes.
        let nss_trust = [Attribute::VendorDefined((AttributeType::Class, NSS_TRUST.to_ne_bytes().to_vec()))];
        let mut roots = Vec::new();
        for slot in context.get_slots_with_token()? {
            let session = context.open_ro_session(slot)?;
            // What an authority is trusted for is in an object of its own, which names the
            // certificate by issuer and serial number.
            let mut trusted: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
            for object in session.find_objects(&nss_trust)? {
                let (mut issuer, mut serial, mut for_mail) = (Vec::new(), Vec::new(), false);
                for attribute in session.get_attributes(object, &[AttributeType::Issuer, AttributeType::SerialNumber, AttributeType::VendorDefined(NSS_TRUST_MAIL)])? {
                    match attribute {
                        Attribute::Issuer(der) => issuer = der,
                        Attribute::SerialNumber(der) => serial = der,
                        Attribute::VendorDefined((_, level)) => for_mail = level == NSS_TRUSTED_AUTHORITY.to_ne_bytes(),
                        _ => {}
                    }
                }
                if for_mail {
                    trusted.insert((issuer, serial));
                }
            }
            for object in session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])? {
                let (mut der, mut issuer, mut serial, mut ends) = (Vec::new(), Vec::new(), Vec::new(), false);
                for attribute in session.get_attributes(object, &[AttributeType::Value, AttributeType::Issuer, AttributeType::SerialNumber, AttributeType::VendorDefined(NSS_MAIL_DISTRUST_AFTER)])? {
                    match attribute {
                        Attribute::Value(value) => der = value,
                        Attribute::Issuer(value) => issuer = value,
                        Attribute::SerialNumber(value) => serial = value,
                        // One byte says "no"; a date, that what it issued later is not trusted.
                        Attribute::VendorDefined((_, date)) => ends = date.len() > 1,
                        _ => {}
                    }
                }
                if !ends && trusted.contains(&(issuer, serial)) {
                    roots.extend(Root::new(der, FoundIn::Mozilla));
                }
            }
        }
        Ok(roots)
    }

    fn bundle() -> Self {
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
        #[cfg(windows)]
        return TrustStore {
            roots: crate::windows::mail_roots().into_iter().filter_map(|der| Root::new(der, FoundIn::System)).collect(),
            source: "Windows".into(),
            ..Default::default()
        };
        #[cfg(not(windows))]
        Self::default()
    }

    /// A list from PEM text with any number of certificates.
    pub fn from_pem(text: &str) -> Self {
        let roots = der::pem_blocks(text, "CERTIFICATE")
            .into_iter()
            .filter_map(|der| Root::new(der, FoundIn::System))
            .collect();
        TrustStore { roots, ..Default::default() }
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// The names of the authorities.
    pub fn names(&self) -> Vec<String> {
        self.roots.iter().filter_map(|r| X509Certificate::from_der(&r.der).ok().map(|(_, c)| short_name(&c))).collect()
    }

    /// Adds certificates of issuers that are only to be looked in; returns those that are new.
    pub fn add_issuers(&mut self, found: impl IntoIterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
        let mut new = Vec::new();
        for der in found {
            let is_issuer = X509Certificate::from_der(&der).is_ok_and(|(_, c)| c.is_ca());
            if is_issuer && !self.contains(&der) && !self.intermediates.contains(&der) {
                self.intermediates.push(der.clone());
                new.push(der);
            }
        }
        new
    }

    /// Adds Windows' list of intermediate authorities. Expired ones only lead astray where
    /// there is a newer one of the same name.
    pub fn add_windows(&mut self, found: impl IntoIterator<Item = Vec<u8>>, now: i64) {
        for der in found {
            let is_useful = X509Certificate::from_der(&der).is_ok_and(|(_, c)| c.is_ca() && c.subject().as_raw() != c.issuer().as_raw() && c.validity().not_after.timestamp() >= now);
            if is_useful && !self.contains(&der) && !self.windows.contains(&der) {
                self.windows.push(der);
            }
        }
    }

    /// The lists a certificate is in, and whether it was downloaded.
    fn sources(&self, der: &[u8]) -> Vec<FoundIn> {
        let mut sources: Vec<FoundIn> = self.roots.iter().filter(|r| r.der == der).flat_map(|r| r.lists.iter().copied()).collect();
        sources.dedup();
        if self.intermediates.iter().any(|i| i == der) {
            sources.push(FoundIn::Downloaded);
        }
        if self.windows.iter().any(|i| i == der) {
            sources.push(FoundIn::WindowsIntermediate);
        }
        sources
    }

    pub(crate) fn contains(&self, der: &[u8]) -> bool {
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
        .map_or_else(|| certinfo::visible(&cert.subject().to_string()), |name| certinfo::visible(&name))
}

fn issuer_name(cert: &X509Certificate<'_>) -> String {
    let first = |mut it: Box<dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue> + '_>| it.next().and_then(|a| a.as_str().ok()).map(str::to_string);
    first(Box::new(cert.issuer().iter_common_name()))
        .or_else(|| first(Box::new(cert.issuer().iter_organization())))
        .map_or_else(|| certinfo::visible(&cert.issuer().to_string()), |name| certinfo::visible(&name))
}

/// Whether `issuer` signed `cert`; `None` when the algorithm cannot be checked here.
pub(crate) fn signed_by(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Option<bool> {
    // The algorithm stands in the signed part too, and must be the same there.
    if cert.signature_algorithm != cert.tbs_certificate.signature {
        return Some(false);
    }
    verify_signature(&certinfo::key_algorithm(issuer), &cert.signature_algorithm, cert.tbs_certificate.as_ref(), cert.signature_value.as_ref())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureHash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl SignatureHash {
    const ALL: [SignatureHash; 4] = [SignatureHash::Sha1, SignatureHash::Sha256, SignatureHash::Sha384, SignatureHash::Sha512];

    fn oid(self) -> &'static str {
        match self {
            SignatureHash::Sha1 => "1.3.14.3.2.26",
            SignatureHash::Sha256 => "2.16.840.1.101.3.4.2.1",
            SignatureHash::Sha384 => "2.16.840.1.101.3.4.2.2",
            SignatureHash::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            SignatureHash::Sha1 => sha1::Sha1::digest(data).to_vec(),
            SignatureHash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            SignatureHash::Sha384 => sha2::Sha384::digest(data).to_vec(),
            SignatureHash::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    fn pss(self, salt: usize) -> rsa::Pss {
        match self {
            SignatureHash::Sha1 => rsa::Pss::new_with_salt::<sha1::Sha1>(salt),
            SignatureHash::Sha256 => rsa::Pss::new_with_salt::<sha2::Sha256>(salt),
            SignatureHash::Sha384 => rsa::Pss::new_with_salt::<sha2::Sha384>(salt),
            SignatureHash::Sha512 => rsa::Pss::new_with_salt::<sha2::Sha512>(salt),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// RSA, PKCS#1 v1.5
    Rsa,
    RsaPss { salt: usize },
    Ecdsa,
}

/// How a signature was made; `None` for what cannot be verified here.
fn signature_scheme(algorithm: &AlgorithmIdentifier<'_>) -> Option<(Scheme, SignatureHash)> {
    Some(match algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.5" => (Scheme::Rsa, SignatureHash::Sha1),
        "1.2.840.113549.1.1.11" => (Scheme::Rsa, SignatureHash::Sha256),
        "1.2.840.113549.1.1.12" => (Scheme::Rsa, SignatureHash::Sha384),
        "1.2.840.113549.1.1.13" => (Scheme::Rsa, SignatureHash::Sha512),
        "1.2.840.10045.4.1" => (Scheme::Ecdsa, SignatureHash::Sha1),
        "1.2.840.10045.4.3.2" => (Scheme::Ecdsa, SignatureHash::Sha256),
        "1.2.840.10045.4.3.3" => (Scheme::Ecdsa, SignatureHash::Sha384),
        "1.2.840.10045.4.3.4" => (Scheme::Ecdsa, SignatureHash::Sha512),
        "1.2.840.113549.1.1.10" => {
            // What the parameters leave out has a default, which is SHA-1 for the hash.
            let parameters = RsaSsaPssParams::try_from(algorithm.parameters.as_ref()?).ok()?;
            let name = parameters.hash_algorithm_oid().to_id_string();
            let hash = SignatureHash::ALL.into_iter().find(|h| h.oid() == name)?;
            let mask = parameters.mask_gen_algorithm().ok()?;
            // Everyone uses the same hash for the mask, and the verifier knows no other way.
            if mask.mgf.to_id_string() != "1.2.840.113549.1.1.8" || mask.hash.to_id_string() != name || parameters.trailer_field() != 1 {
                return None;
            }
            (Scheme::RsaPss { salt: usize::try_from(parameters.salt_length()).ok()? }, hash)
        }
        _ => return None,
    })
}

/// Checks an X.509 signature (on a certificate, a revocation list or an OCSP answer) against a
/// public key. `None` means the algorithm is not one that can be verified here.
pub fn verify_signature(key: &KeyAlgorithm, algorithm: &AlgorithmIdentifier<'_>, signed: &[u8], signature: &[u8]) -> Option<bool> {
    let (scheme, hash) = signature_scheme(algorithm)?;
    let digest = hash.digest(signed);
    match key {
        KeyAlgorithm::Rsa { modulus, exponent } if scheme != Scheme::Ecdsa => {
            if bit_length(modulus) < MIN_RSA_BITS {
                return Some(false);
            }
            let Ok(public) = rsa::RsaPublicKey::new_with_max_size(rsa::BigUint::from_bytes_be(modulus), rsa::BigUint::from_bytes_be(exponent), MAX_RSA_BITS) else { return Some(false) };
            Some(match scheme {
                // More salt than fits into the signature cannot be right.
                Scheme::RsaPss { salt } => salt <= modulus.len() && public.verify(hash.pss(salt), &digest, signature).is_ok(),
                _ => {
                    let digest_info = der::seq(&[&der::seq(&[&der::oid(hash.oid()), &der::null()]), &der::octet_string(&digest)]);
                    public.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &digest_info, signature).is_ok()
                }
            })
        }
        KeyAlgorithm::Ec { params, point } if scheme == Scheme::Ecdsa => {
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
    let leaf_is_ca = X509Certificate::from_der(leaf).is_ok_and(|(_, c)| c.is_ca());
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
            if matches!(cert.key_usage(), Ok(Some(usage)) if !usage.value.key_cert_sign()) {
                chain.problems.push(tr!("{name} is used as an issuer but may not sign certificates.", name = name));
            }
            // How many authorities may stand between this one and the certificate
            if matches!(cert.basic_constraints(), Ok(Some(limits)) if limits.value.path_len_constraint.is_some_and(|most| depth - 1 > most as usize)) {
                chain.problems.push(tr!("{name} does not allow this many authorities below it.", name = name));
            }
            let for_mail = |usage: &x509_parser::extensions::ExtendedKeyUsage<'_>| usage.any || usage.email_protection;
            if !leaf_is_ca && matches!(cert.extended_key_usage(), Ok(Some(usage)) if !for_mail(usage.value)) {
                chain.problems.push(tr!("{name} may not issue certificates for mail.", name = name));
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
        for der in store.roots.iter().filter(|r| r.subject == wanted).map(|r| r.der.as_slice()).chain(others.iter().map(Vec::as_slice)).chain(store.intermediates.iter().chain(&store.windows).map(Vec::as_slice)) {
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

/// The certificates of a chain and where each was found; `others` are those on the token.
pub fn links(chain: &Chain, others: &[Vec<u8>], store: &TrustStore) -> Vec<ChainLink> {
    let link = |der: &Vec<u8>| {
        let mut sources = store.sources(der);
        if others.contains(der) {
            sources.insert(0, FoundIn::Token);
        }
        Some(ChainLink { der: der.clone(), info: certinfo::parse(der).ok()?, sources })
    };
    chain.certificates.iter().filter_map(link).collect()
}

/// What the chain means for the certificate, as findings for the readiness list.
pub fn checks(chain: &Chain, store: &TrustStore) -> Vec<Check> {
    let mut checks = Vec::new();
    let path = chain.names.join(" ← ");
    let last = chain.names.last().cloned().unwrap_or_default();
    match &chain.end {
        ChainEnd::Trusted if chain.certificates.len() == 1 => checks.push(Check::new(Level::Ok, tr("Trusted authority"), tr("This certificate is among the authorities this computer trusts."))),
        // Anyone can write a trusted name into a certificate: only the signature proves it.
        ChainEnd::Trusted if !chain.unverified.is_empty() => checks.push(Check::new(
            Level::Warn,
            tr("Issuer not proven"),
            tr!("The chain leads to {last} by name, which this computer trusts, but not every signature could be verified here: {path}.", last = last, path = path),
        )),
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
                tr!("The certificate of {issuer} was not found, and this computer has no list of trusted authorities to look in.", issuer = issuer)
            } else if chain.certificates.len() == 1 {
                tr!("The certificate of the issuer {issuer} is missing. It is probably an intermediate authority: the computer's lists of trusted authorities have only the roots above those, so it has to be downloaded or imported.", issuer = issuer)
            } else {
                tr!("The certificate of {issuer}, which issued {last}, is missing. It is not among this computer's trusted authorities either.", issuer = issuer, last = last)
            };
            let can_fetch = chain.certificates.last().and_then(|d| X509Certificate::from_der(d).ok()).is_some_and(|(_, c)| !access_urls(&c, ISSUER_CERTIFICATE).is_empty());
            let finding = if can_fetch { Finding::IssuerCanBeFetched } else { Finding::Other };
            checks.push(Check::new(Level::Info, tr("Chain not complete"), detail).finding(finding));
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
    for der in &chain.certificates {
        let Ok((_, cert)) = X509Certificate::from_der(der) else { continue };
        // Nobody relies on a root's signature on itself.
        let is_root = store.contains(der) || cert.subject().as_raw() == cert.issuer().as_raw();
        if !is_root && signature_scheme(&cert.signature_algorithm).is_some_and(|(_, hash)| hash == SignatureHash::Sha1) {
            checks.push(Check::new(Level::Warn, tr("Weak signature"), tr!("{name} is signed with SHA-1, which can be forged. Many programs no longer accept it.", name = short_name(&cert))));
        }
    }
    checks
}

/// Whether the token has the certificate of the issuer too: mail programs send the issuers
/// they find there along with signed mail.
pub fn issuer_on_token(chain: &Chain, is_ca: bool, others: &[Vec<u8>], store: &TrustStore) -> Vec<Check> {
    let mut checks = Vec::new();
    if !is_ca && chain.certificates.len() > 1 {
        let direct = &chain.certificates[1];
        let issuer = chain.names.get(1).cloned().unwrap_or_default();
        if others.contains(direct) {
            checks.push(Check::new(Level::Ok, tr("Issuer on the token"), tr!("The certificate of {issuer} is on the token, so it can be sent along with signed mail.", issuer = issuer)));
        } else {
            let finding = if store.intermediates.contains(direct) || store.windows.contains(direct) { Finding::IssuerCanBeStored } else { Finding::Other };
            checks.push(
                Check::new(
                    Level::Info,
                    tr("Issuer not on the token"),
                    tr!("The certificate of {issuer} is not on the token. Mail programs then need it from their own store to send the full chain.", issuer = issuer),
                )
                .finding(finding),
            );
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
    urls.truncate(MAX_ADDRESSES);
    urls
}

const OCSP_RESPONDER: &str = "1.3.6.1.5.5.7.48.1";
const ISSUER_CERTIFICATE: &str = "1.3.6.1.5.5.7.48.2";

/// The `http` addresses a certificate names for a service of its issuer.
fn access_urls(cert: &X509Certificate<'_>, service: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for extension in cert.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(access) = extension.parsed_extension() {
            for entry in access.accessdescs.iter().filter(|d| d.access_method.to_id_string() == service) {
                if let GeneralName::URI(uri) = &entry.access_location {
                    if uri.starts_with("http://") {
                        urls.push(uri.to_string());
                    }
                }
            }
        }
    }
    urls.truncate(MAX_ADDRESSES);
    urls
}

/// Gets something an issuer publishes, over plain HTTP as is the custom: lists, answers and
/// certificates are signed, so the transport need not be trusted.
pub fn send(url: &str, question: Option<&[u8]>) -> Result<Vec<u8>, String> {
    if !url.starts_with("http://") {
        return Err(tr!("only http addresses are fetched, not {url}", url = url));
    }
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20))).max_redirects(3).user_agent("pkcs11-manager").build().into();
    let mut response = match question {
        Some(question) => agent.post(url).content_type("application/ocsp-request").send(question),
        None => agent.get(url).call(),
    }
    .map_err(|e| e.to_string())?;
    response.body_mut().with_config().limit(MAX_ANSWER_BYTES).read_to_vec().map_err(|e| e.to_string())
}

/// Downloads the certificate of the issuer of `der` from where `der` says it is. It must bear
/// the issuer's name, be an authority, and have made the signature (as far as that can be
/// verified here).
fn fetch_issuer(der: &[u8], send: Transport<'_>) -> Result<Vec<u8>, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| tr("A certificate in the chain cannot be read.").to_string())?;
    let urls = access_urls(&cert, ISSUER_CERTIFICATE);
    if urls.is_empty() {
        return Err(tr!("The certificate of {name} does not say where its issuer's certificate can be downloaded.", name = short_name(&cert)));
    }
    let mut failures = Vec::new();
    for url in urls {
        match send(&url, None).and_then(|data| crate::backend::read_certificates(&data)) {
            Ok(found) => {
                let fits = |candidate: &Vec<u8>| {
                    X509Certificate::from_der(candidate).is_ok_and(|(_, issuer)| issuer.subject().as_raw() == cert.issuer().as_raw() && issuer.is_ca() && signed_by(&cert, &issuer) != Some(false))
                };
                match found.into_iter().find(fits) {
                    Some(issuer) => return Ok(issuer),
                    None => failures.push(tr!("{url}: not the certificate of the issuer", url = url)),
                }
            }
            Err(error) => failures.push(format!("{url}: {error}")),
        }
    }
    Err(tr!("The issuer's certificate could not be downloaded. {0}", failures.join("; ")))
}

/// A chain for which missing issuers were downloaded.
pub struct Completed {
    pub chain: Chain,
    /// The certificates that were neither on the token nor in the trust store.
    pub fetched: Vec<Vec<u8>>,
    /// Why the chain is still not complete.
    pub error: Option<String>,
}

/// Like [`build`], but downloads the issuers that are missing. That makes none of them trusted.
pub fn complete(leaf: &[u8], others: &[Vec<u8>], store: &TrustStore, now: i64, send: Transport<'_>) -> Completed {
    let mut known = others.to_vec();
    loop {
        let chain = build(leaf, &known, store, now);
        let fetched = known[others.len()..].to_vec();
        let last = match (&chain.end, chain.certificates.last()) {
            (ChainEnd::Incomplete(_), Some(last)) if fetched.len() < MAX_DEPTH => last,
            _ => return Completed { chain, fetched, error: None },
        };
        match fetch_issuer(last, send) {
            Ok(issuer) => known.push(issuer),
            Err(error) => return Completed { chain, fetched, error: Some(error) },
        }
    }
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    &bytes[skip..]
}

/// Looks up whether an issuer revoked a certificate of the chain, asking with `send`. The last certificate (the root) has no one above it to revoke it.
pub fn revocation(chain: &Chain, now: i64, send: Transport<'_>) -> Vec<Check> {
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
        checks.push(revocation_of(&cert, &name, issuer.as_ref(), now, send));
    }
    if checks.is_empty() {
        checks.push(Check::new(Level::Info, tr("Nothing to look up"), tr("A self-signed certificate has no issuer that could revoke it.")));
    }
    checks
}

/// Looks in the issuer's revocation list first: fetching it does not tell the issuer which
/// certificate is of interest. The OCSP responder is asked when the list settles nothing.
fn revocation_of(cert: &X509Certificate<'_>, name: &str, issuer: Option<&X509Certificate<'_>>, now: i64, send: Transport<'_>) -> Check {
    let lists = crl_urls(cert);
    let responders = access_urls(cert, OCSP_RESPONDER);
    if lists.is_empty() && responders.is_empty() {
        return Check::new(
            Level::Info,
            tr!("{name}: no revocation list", name = name),
            tr("The certificate names neither a revocation list nor an OCSP responder, so it cannot be looked up here."),
        );
    }
    let mut failures = Vec::new();
    let listed = match look_in_lists(&lists, cert, name, issuer, now, send) {
        Ok(check) if matches!(check.level, Level::Ok | Level::Fail) => return check,
        Ok(check) => Some(check),
        Err(why) => {
            failures = why;
            None
        }
    };
    for url in &responders {
        let Some(issuer) = issuer else {
            failures.push(tr!("{url}: cannot be asked without the issuer's certificate", url = url));
            continue;
        };
        match ask(url, cert, name, issuer, now, send) {
            Ok(check) => return check,
            Err(error) => failures.push(format!("{url}: {error}")),
        }
    }
    // A list that is out of date or could not be verified still says more than nothing.
    listed.unwrap_or_else(|| Check::new(Level::Unknown, tr!("{name}: could not be looked up", name = name), failures.join("; ")))
}

/// Asks one OCSP responder.
fn ask(url: &str, cert: &X509Certificate<'_>, name: &str, issuer: &X509Certificate<'_>, now: i64, send: Transport<'_>) -> Result<Check, String> {
    let question = ocsp::Question::new(cert, issuer);
    let answer = ocsp::read(&question, &send(url, Some(&question.to_der()))?, issuer, now)?;
    match answer.status {
        ocsp::Status::Good => Ok(Check::new(Level::Ok, tr!("{name}: not revoked", name = name), tr!("Its issuer's OCSP responder says so, as of {date}.", date = format_date(answer.as_of)))),
        ocsp::Status::Revoked { at, reason } => Ok(revoked(name, at, reason.map(ReasonCode), "")),
        ocsp::Status::Unknown => Err(tr("the responder does not know this certificate").into()),
    }
}

fn revoked(name: &str, at: i64, reason: Option<ReasonCode>, signature_note: &str) -> Check {
    let reason = reason.map(|code| tr!(" Reason given: {code}.", code = code)).unwrap_or_default();
    Check::new(
        Level::Fail,
        tr!("{name}: revoked", name = name),
        tr!("Its issuer revoked this certificate on {date}.{reason} It must not be used any more.{signature_note}", date = format_date(at), reason = reason, signature_note = signature_note),
    )
}

/// Whether a list says something about this certificate. An issuer may split its lists by
/// address or kind of certificate, and all bear its signature: one that is not for this
/// certificate must not pass for "not revoked".
fn covers(list: &CertificateRevocationList<'_>, cert: &X509Certificate<'_>) -> bool {
    let named: Vec<&GeneralName<'_>> = cert
        .extensions()
        .iter()
        .filter_map(|e| if let ParsedExtension::CRLDistributionPoints(points) = e.parsed_extension() { Some(points) } else { None })
        .flat_map(|points| points.iter())
        .filter_map(|p| if let Some(DistributionPointName::FullName(names)) = &p.distribution_point { Some(names) } else { None })
        .flatten()
        .collect();
    list.extensions().iter().all(|extension| match extension.parsed_extension() {
        ParsedExtension::IssuingDistributionPoint(scope) => {
            let kind_fits = if cert.is_ca() { !scope.only_contains_user_certs } else { !scope.only_contains_ca_certs };
            let address_fits = match &scope.distribution_point {
                None => true,
                Some(DistributionPointName::FullName(names)) => names.iter().any(|n| named.contains(&n)),
                Some(_) => false,
            };
            kind_fits && address_fits && !scope.indirect_crl && !scope.only_contains_attribute_certs && scope.only_some_reasons.is_none()
        }
        // Such as a list of changes only
        _ => !extension.critical,
    })
}

/// What the first usable list says, or why none was usable.
fn look_in_lists(urls: &[String], cert: &X509Certificate<'_>, name: &str, issuer: Option<&X509Certificate<'_>>, now: i64, send: Transport<'_>) -> Result<Check, Vec<String>> {
    let mut failures: Vec<String> = Vec::new();
    for url in urls {
        let data = match send(url, None) {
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
        if !covers(&list, cert) {
            failures.push(tr!("{url}: the list is not for this certificate", url = url));
            continue;
        }
        let mut signature_note = "";
        match issuer {
            Some(issuer) => match verify_signature(&certinfo::key_algorithm(issuer), &list.signature_algorithm, list.tbs_cert_list.as_ref(), list.signature_value.as_ref()) {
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
            return Ok(revoked(name, entry.revocation_date.timestamp(), entry.reason_code().map(|(_, code)| code), signature_note));
        }
        let issued = format_date(list.last_update().timestamp());
        return Ok(match list.next_update() {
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
        });
    }
    Err(failures)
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
        let data = send("http://crl.pki.goog/gsr1/gsr1.crl", None).unwrap();
        let (_, list) = CertificateRevocationList::from_der(&data).unwrap();
        assert!(list.issuer().to_string().contains("GlobalSign"));
        assert!(send("https://crl.pki.goog/gsr1/gsr1.crl", None).is_err());
    }

    #[test]
    fn unknown_algorithms_are_not_judged() {
        let key = KeyAlgorithm::Rsa { modulus: vec![1; 256], exponent: vec![1, 0, 1] };
        let verdict = |key: &KeyAlgorithm, algorithm: &[&[u8]]| verify_signature(key, &AlgorithmIdentifier::from_der(&der::seq(algorithm)).unwrap().1, b"x", b"y");
        let pss = der::oid("1.2.840.113549.1.1.10");
        let hash = |oid: &str| der::seq(&[&der::oid(oid), &der::null()]);
        let mask = |oid: &str| der::context(1, true, &der::seq(&[&der::oid("1.2.840.113549.1.1.8"), &hash(oid)]));
        let (sha256, sha512) = (SignatureHash::Sha256.oid(), SignatureHash::Sha512.oid());
        // Ed25519; PSS without parameters, with another hash for the mask, or one not known
        assert_eq!(verdict(&key, &[&der::oid("1.3.101.112")]), None);
        assert_eq!(verdict(&key, &[&pss]), None);
        assert_eq!(verdict(&key, &[&pss, &der::seq(&[&der::context(0, true, &hash(sha256)), &mask(sha512)])]), None);
        assert_eq!(verdict(&key, &[&pss, &der::seq(&[&der::context(0, true, &hash("1.2.3.4")), &mask("1.2.3.4")])]), None);
        // A salt of any length must do no harm.
        for salt in [vec![32], vec![1, 0], vec![0x7f, 0xff, 0xff, 0xff], vec![0xff, 0xff, 0xff, 0xff]] {
            let parameters = der::seq(&[&der::context(0, true, &hash(sha256)), &mask(sha256), &der::context(2, true, &der::uint(&salt))]);
            assert_eq!(verdict(&key, &[&pss, &parameters]), Some(false), "{salt:?}");
        }
        // Nor may a key that is none
        assert_eq!(verdict(&KeyAlgorithm::Rsa { modulus: vec![], exponent: vec![] }, &[&der::oid("1.2.840.113549.1.1.11"), &der::null()]), Some(false));
        // An EC signature cannot come from an RSA key.
        assert_eq!(verdict(&key, &[&der::oid("1.2.840.10045.4.3.2")]), Some(false));
    }

    /// Lists are asked for with GET, OCSP questions sent with POST and their proper type.
    #[test]
    fn questions_are_posted() {
        use std::io::{Read, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/ocsp", server.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for answer in ["list", "answer"] {
                let (mut stream, _) = server.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buffer).unwrap();
                    request.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&request).to_string();
                    if n == 0 || (text.starts_with("GET") && text.ends_with("\r\n\r\n")) || text.ends_with("question") {
                        seen.push(text);
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
            }
            seen
        });
        assert_eq!(send(&url, None).unwrap(), b"list");
        assert_eq!(send(&url, Some(b"question")).unwrap(), b"answer");
        let seen = served.join().unwrap();
        assert!(seen[0].starts_with("GET /ocsp "), "{seen:?}");
        assert!(seen[1].starts_with("POST /ocsp ") && seen[1].to_lowercase().contains("content-type: application/ocsp-request"), "{seen:?}");
    }
}
