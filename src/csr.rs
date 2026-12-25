//! Building PKCS#10 certificate requests whose signature comes from a key on the token.

use crate::der;
use crate::model::{curve_oid, CsrRequest, KeyAlgorithm, CURVE_P256, CURVE_P384, CURVE_P521};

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
                return Err("the token does not give out the public point of this key".into());
            }
            let algorithm = der::seq(&[&der::oid("1.2.840.10045.2.1"), params]);
            Ok(der::seq(&[&algorithm, &der::bit_string(point)]))
        }
        other => Err(format!("certificate requests for {} keys are not supported", other.describe())),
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
            return Err("The country must be a two-letter code such as DE.".into());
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
    let email = request.email.trim();
    if !email.is_empty() {
        validate_email(email)?;
        parts.push(rdn("1.2.840.113549.1.9.1", der::ia5(email)));
    }
    if parts.is_empty() {
        return Err("Give at least a name or an e-mail address.".into());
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
        Err(format!("“{email}” is not a usable e-mail address."))
    }
}

/// The part of the request that is signed (`CertificationRequestInfo`).
pub fn request_info(request: &CsrRequest, key: &KeyAlgorithm) -> Result<Vec<u8>, String> {
    let subject = subject_name(request)?;
    let spki = spki(key)?;

    let mut extensions: Vec<Vec<u8>> = Vec::new();
    let email = request.email.trim();
    if !email.is_empty() {
        // subjectAltName: rfc822Name
        let names = der::seq(&[&der::context(1, false, email.as_bytes())]);
        extensions.push(der::seq(&[&der::oid("2.5.29.17"), &der::octet_string(&names)]));
    }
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

/// A raw ECDSA signature (`r || s`) as the DER structure X.509 uses.
pub fn ecdsa_signature_to_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err("the token returned an ECDSA signature of odd length".into());
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    Ok(der::seq(&[&der::uint(r), &der::uint(s)]))
}

/// The finished request from its signed part and the token's signature (PKCS#1 v1.5 for RSA,
/// raw `r || s` for EC).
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
