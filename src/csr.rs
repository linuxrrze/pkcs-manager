//! Building PKCS#10 certificate requests whose signature comes from a key on the token.

use crate::i18n::tr;
use crate::der;
use crate::model::{curve_oid, CsrRequest, KeyAlgorithm, CURVE_P256, CURVE_P384, CURVE_P521, ED25519};

/// The hash used when signing with a key, chosen by its curve (RSA uses SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn for_key(key: &KeyAlgorithm) -> Hash {
        match key {
            KeyAlgorithm::Ec { params, .. } => match curve_oid(params).as_deref() {
                Some(CURVE_P384) => Hash::Sha384,
                Some(CURVE_P521) => Hash::Sha512,
                Some(CURVE_P256) => Hash::Sha256,
                Some("1.3.36.3.3.2.8.1.1.11") => Hash::Sha384,
                Some("1.3.36.3.3.2.8.1.1.13") => Hash::Sha512,
                _ => Hash::Sha256,
            },
            _ => Hash::Sha256,
        }
    }

    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    fn oid(&self) -> &'static str {
        match self {
            Hash::Sha256 => "2.16.840.1.101.3.4.2.1",
            Hash::Sha384 => "2.16.840.1.101.3.4.2.2",
            Hash::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }

    /// The `DigestInfo` that PKCS#1 v1.5 signs: what goes to `CKM_RSA_PKCS`.
    pub fn digest_info(&self, digest: &[u8]) -> Vec<u8> {
        der::seq(&[&der::seq(&[&der::oid(self.oid()), &der::null()]), &der::octet_string(digest)])
    }
}

/// The `SubjectPublicKeyInfo` of a public key.
pub fn spki(key: &KeyAlgorithm) -> Result<Vec<u8>, String> {
    match key {
        KeyAlgorithm::Rsa { modulus, exponent } => {
            let algorithm = der::seq(&[&der::oid("1.2.840.113549.1.1.1"), &der::null()]);
            let public = der::seq(&[&der::uint(modulus), &der::uint(exponent)]);
            Ok(der::seq(&[&algorithm, &der::bit_string(&public)]))
        }
        KeyAlgorithm::Ec { params, point } => {
            if point.is_empty() {
                return Err(tr("the token does not give out the public point of this key").into());
            }
            let algorithm = der::seq(&[&der::oid("1.2.840.10045.2.1"), params]);
            Ok(der::seq(&[&algorithm, &der::bit_string(point)]))
        }
        KeyAlgorithm::Ed25519 { public } => {
            if public.is_empty() {
                return Err(tr("the token does not give out the public point of this key").into());
            }
            Ok(der::seq(&[&der::seq(&[&der::oid(ED25519)]), &der::bit_string(public)]))
        }
        other => Err(tr!("certificate requests for {0} keys are not supported", other.describe())),
    }
}

/// The signature algorithm identifier for a key and hash.
fn signature_algorithm(key: &KeyAlgorithm, hash: Hash) -> Vec<u8> {
    match key {
        KeyAlgorithm::Rsa { .. } => {
            let oid = match hash {
                Hash::Sha256 => "1.2.840.113549.1.1.11",
                Hash::Sha384 => "1.2.840.113549.1.1.12",
                Hash::Sha512 => "1.2.840.113549.1.1.13",
            };
            der::seq(&[&der::oid(oid), &der::null()])
        }
        _ => {
            let oid = match hash {
                Hash::Sha256 => "1.2.840.10045.4.3.2",
                Hash::Sha384 => "1.2.840.10045.4.3.3",
                Hash::Sha512 => "1.2.840.10045.4.3.4",
            };
            der::seq(&[&der::oid(oid)])
        }
    }
}

fn rdn(oid: &str, value: Vec<u8>) -> Vec<u8> {
    der::set(&[&der::seq(&[&der::oid(oid), &value])])
}

/// The subject name of a request, most general part first.
pub fn subject_name(request: &CsrRequest) -> Result<Vec<u8>, String> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let country = request.country.trim().to_ascii_uppercase();
    if !country.is_empty() {
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(tr("The country must be a two-letter code such as DE.").into());
        }
        parts.push(rdn("2.5.4.6", der::printable(&country)));
    }
    for (oid, value) in [
        ("2.5.4.8", &request.state),
        ("2.5.4.7", &request.locality),
        ("2.5.4.10", &request.organization),
        ("2.5.4.11", &request.organizational_unit),
        ("2.5.4.3", &request.common_name),
    ] {
        let value = value.trim();
        if !value.is_empty() {
            parts.push(rdn(oid, der::utf8(value)));
        }
    }
    // One address in the name is enough; the alternative names hold them all.
    if let Some(email) = addresses(request)?.first() {
        parts.push(rdn("1.2.840.113549.1.9.1", der::ia5(email)));
    }
    if parts.is_empty() {
        return Err(tr("Give at least a name or an e-mail address.").into());
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Ok(der::seq(&refs))
}

fn validate_email(email: &str) -> Result<(), String> {
    let ok = email.is_ascii()
        && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.'));
    if ok {
        Ok(())
    } else {
        Err(tr!("“{email}” is not a usable e-mail address.", email = email))
    }
}

/// The e-mail addresses asked for, each once.
pub fn addresses(request: &CsrRequest) -> Result<Vec<&str>, String> {
    let mut found: Vec<&str> = Vec::new();
    for email in request.email.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|e| !e.is_empty()) {
        validate_email(email)?;
        if !found.iter().any(|f| f.eq_ignore_ascii_case(email)) {
            found.push(email);
        }
    }
    Ok(found)
}

/// The `subjectAltName` extension with every address; `None` if there is none.
fn alternative_names(request: &CsrRequest) -> Result<Option<Vec<u8>>, String> {
    let names: Vec<Vec<u8>> = addresses(request)?.iter().map(|email| der::context(1, false, email.as_bytes())).collect();
    if names.is_empty() {
        return Ok(None);
    }
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    Ok(Some(der::seq(&[&der::oid("2.5.29.17"), &der::octet_string(&der::seq(&refs))])))
}

/// The part of the request that is signed (`CertificationRequestInfo`).
pub fn request_info(request: &CsrRequest, key: &KeyAlgorithm) -> Result<Vec<u8>, String> {
    let subject = subject_name(request)?;
    let spki = spki(key)?;

    let mut extensions: Vec<Vec<u8>> = Vec::new();
    extensions.extend(alternative_names(request)?);
    if request.smime_extensions {
        // keyUsage (critical): digitalSignature, nonRepudiation, and keyEncipherment (RSA) or
        // keyAgreement (EC).
        let bits: &[u8] = if key.is_rsa() { &[0, 1, 2] } else { &[0, 1, 4] };
        extensions.push(der::seq(&[&der::oid("2.5.29.15"), &der::boolean(true), &der::octet_string(&der::named_bits(bits))]));
        // extendedKeyUsage: emailProtection, clientAuth
        let purposes = der::seq(&[&der::oid("1.3.6.1.5.5.7.3.4"), &der::oid("1.3.6.1.5.5.7.3.2")]);
        extensions.push(der::seq(&[&der::oid("2.5.29.37"), &der::octet_string(&purposes)]));
    }

    let attributes = if extensions.is_empty() {
        Vec::new()
    } else {
        let refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        // extensionRequest
        der::seq(&[&der::oid("1.2.840.113549.1.9.14"), &der::set(&[&der::seq(&refs)])])
    };

    Ok(der::seq(&[&der::small_int(0), &subject, &spki, &der::context(0, true, &attributes)]))
}

/// A time as X.509 writes it: `UTCTime` up to 2049, `GeneralizedTime` after.
fn x509_time(timestamp: i64) -> Result<Vec<u8>, String> {
    let t = time::OffsetDateTime::from_unix_timestamp(timestamp).map_err(|_| tr("The validity is out of range.").to_string())?;
    let rest = format!("{:02}{:02}{:02}{:02}{:02}Z", u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second());
    if (1950..2050).contains(&t.year()) {
        Ok(der::tlv(0x17, format!("{:02}{rest}", t.year() % 100).as_bytes()))
    } else if (2050..10000).contains(&t.year()) {
        Ok(der::tlv(0x18, format!("{:04}{rest}", t.year()).as_bytes()))
    } else {
        Err(tr("The validity is out of range.").into())
    }
}

/// The part of a self-signed certificate that is signed (`TBSCertificate`): the owner is
/// its own issuer. `serial` is the serial number's magnitude.
pub fn self_signed_info(request: &CsrRequest, key: &KeyAlgorithm, serial: &[u8], not_before: i64, not_after: i64) -> Result<Vec<u8>, String> {
    use sha1::Digest;
    let name = subject_name(request)?;
    let spki = spki(key)?;
    let hash = Hash::for_key(key);

    let mut extensions: Vec<Vec<u8>> = Vec::new();
    // basicConstraints (critical): not a certificate authority
    extensions.push(der::seq(&[&der::oid("2.5.29.19"), &der::boolean(true), &der::octet_string(&der::seq(&[]))]));
    // subjectKeyIdentifier: SHA-1 of the public key bits
    let key_bits = der::read(&spki).and_then(|(outer, _)| outer.children()).ok().and_then(|parts| parts.get(1).map(|bits| bits.content.get(1..).unwrap_or_default().to_vec())).unwrap_or_default();
    extensions.push(der::seq(&[&der::oid("2.5.29.14"), &der::octet_string(&der::octet_string(&sha1::Sha1::digest(&key_bits)))]));
    extensions.extend(alternative_names(request)?);
    if request.smime_extensions {
        let bits: &[u8] = if key.is_rsa() { &[0, 1, 2] } else { &[0, 1, 4] };
        extensions.push(der::seq(&[&der::oid("2.5.29.15"), &der::boolean(true), &der::octet_string(&der::named_bits(bits))]));
        let purposes = der::seq(&[&der::oid("1.3.6.1.5.5.7.3.4"), &der::oid("1.3.6.1.5.5.7.3.2")]);
        extensions.push(der::seq(&[&der::oid("2.5.29.37"), &der::octet_string(&purposes)]));
    }
    let refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();

    if not_after <= not_before {
        return Err(tr("The certificate must be valid for at least a day.").into());
    }
    let validity = der::seq(&[&x509_time(not_before)?, &x509_time(not_after)?]);
    Ok(der::seq(&[
        &der::context(0, true, &der::small_int(2)),
        &der::uint(serial),
        &signature_algorithm(key, hash),
        &name,
        &validity,
        &name,
        &spki,
        &der::context(3, true, &der::seq(&refs)),
    ]))
}

/// A raw ECDSA signature (`r || s`) as the DER structure X.509 uses.
pub fn ecdsa_signature_to_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(tr("the token returned an ECDSA signature of odd length").into());
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    Ok(der::seq(&[&der::uint(r), &der::uint(s)]))
}

/// The finished request (or certificate) from its signed part and the token's signature
/// (PKCS#1 v1.5 for RSA, raw `r || s` for EC).
pub fn assemble(request_info: &[u8], key: &KeyAlgorithm, hash: Hash, signature: &[u8]) -> Result<Vec<u8>, String> {
    let signature = if key.is_rsa() { signature.to_vec() } else { ecdsa_signature_to_der(signature)? };
    Ok(der::seq(&[request_info, &signature_algorithm(key, hash), &der::bit_string(&signature)]))
}

pub fn to_pem(csr: &[u8]) -> String {
    der::pem("CERTIFICATE REQUEST", csr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_needs_something() {
        assert!(subject_name(&CsrRequest::default()).is_err());
        let request = CsrRequest { common_name: "Ada".into(), country: "de".into(), ..Default::default() };
        let name = subject_name(&request).unwrap();
        let (outer, _) = der::read(&name).unwrap();
        assert_eq!(outer.children().unwrap().len(), 2);
    }

    #[test]
    fn rejects_bad_input() {
        let bad_country = CsrRequest { common_name: "Ada".into(), country: "Germany".into(), ..Default::default() };
        assert!(subject_name(&bad_country).is_err());
        let bad_mail = CsrRequest { common_name: "Ada".into(), email: "ada at example".into(), ..Default::default() };
        assert!(subject_name(&bad_mail).is_err());
    }

    #[test]
    fn several_addresses() {
        let request = |email: &str| CsrRequest { common_name: "Ada".into(), email: email.into(), ..Default::default() };
        assert_eq!(addresses(&request(" a@example.org, b@example.org;c@example.org  A@example.org ,")).unwrap(), vec!["a@example.org", "b@example.org", "c@example.org"]);
        assert!(addresses(&request("")).unwrap().is_empty());
        assert!(addresses(&request("a@example.org, b")).unwrap_err().contains("“b”"));
        assert!(alternative_names(&request(" ")).unwrap().is_none());
    }

    #[test]
    fn times_change_form_in_2050() {
        // 2049-12-31 23:59:59 and one second later
        assert_eq!(x509_time(2_524_607_999).unwrap(), der::tlv(0x17, b"491231235959Z"));
        assert_eq!(x509_time(2_524_608_000).unwrap(), der::tlv(0x18, b"20500101000000Z"));
    }

    #[test]
    fn self_signed_shape() {
        let request = CsrRequest { common_name: "Ada".into(), email: "ada@example.org".into(), smime_extensions: true, ..Default::default() };
        let key = KeyAlgorithm::Rsa { modulus: vec![0xc1; 256], exponent: vec![1, 0, 1] };
        let info = self_signed_info(&request, &key, &[0x80, 1], 1_700_000_000, 1_800_000_000).unwrap();
        let (outer, rest) = der::read(&info).unwrap();
        assert!(rest.is_empty());
        let parts = outer.children().unwrap();
        assert_eq!(parts.len(), 8);
        assert_eq!(parts[0].tag, 0xa0);
        assert_eq!(parts[1].content, &[0, 0x80, 1]); // the serial stays positive
        assert_eq!(parts[3].raw, parts[5].raw); // issuer and owner are the same
        assert_eq!(parts[7].tag, 0xa3);
        assert!(self_signed_info(&request, &key, &[1], 10, 10).is_err());
    }

    #[test]
    fn ecdsa_signature_shape() {
        let mut raw = vec![0u8; 64];
        raw[0] = 0x80;
        raw[63] = 1;
        let der = ecdsa_signature_to_der(&raw).unwrap();
        let (outer, _) = der::read(&der).unwrap();
        let parts = outer.children().unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].content.len(), 33); // sign byte added
        assert_eq!(parts[1].content, &[1]);
    }
}
