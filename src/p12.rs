//! Reading PKCS#12 files and the private keys inside them.

use crate::i18n::tr;
use p12_keystore::Pkcs12Archive;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroize;

use crate::certinfo;
use crate::der;
use crate::model::{CertInfo, KeyAlgorithm, OldEncryption};
use crate::p12_old;
use crate::trust::signed_by;

/// A private key in the clear, on its way to the token. Wiped when dropped.
pub enum PrivateKeyMaterial {
    Rsa {
        modulus: Vec<u8>,
        public_exponent: Vec<u8>,
        private_exponent: Vec<u8>,
        prime1: Vec<u8>,
        prime2: Vec<u8>,
        exponent1: Vec<u8>,
        exponent2: Vec<u8>,
        coefficient: Vec<u8>,
    },
    Ec {
        /// The curve as DER, as `CKA_EC_PARAMS` wants it.
        params: Vec<u8>,
        scalar: Vec<u8>,
        /// The public point, if the file names it.
        point: Option<Vec<u8>>,
    },
}

impl Drop for PrivateKeyMaterial {
    fn drop(&mut self) {
        let wipe = |v: &mut Vec<u8>| v.zeroize();
        match self {
            PrivateKeyMaterial::Rsa { private_exponent, prime1, prime2, exponent1, exponent2, coefficient, .. } => {
                for part in [private_exponent, prime1, prime2, exponent1, exponent2, coefficient] {
                    wipe(part);
                }
            }
            PrivateKeyMaterial::Ec { scalar, .. } => wipe(scalar),
        }
    }
}

/// A private key with its certificate and the issuers' certificates that came with it.
pub struct Identity {
    pub name: String,
    pub key: PrivateKeyMaterial,
    pub certificate: Vec<u8>,
    pub info: CertInfo,
    pub chain: Vec<Vec<u8>>,
}

/// A PKCS#8 `PrivateKeyInfo`.
pub fn parse_pkcs8(pkcs8: &[u8]) -> Result<PrivateKeyMaterial, String> {
    let (outer, _) = der::read(pkcs8)?;
    let parts = outer.expect(der::SEQUENCE)?.children()?;
    let [_, algorithm, key, ..] = parts.as_slice() else {
        return Err(tr("the private key has an unexpected structure").into());
    };
    let algorithm_parts = algorithm.children()?;
    let oid = algorithm_parts.first().map(|o| der::oid_to_string(o.content)).unwrap_or_default();
    let (inner, _) = der::read(key.expect(der::OCTET_STRING)?.content)?;
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            let fields = inner.children()?;
            if fields.len() < 9 {
                return Err(tr("the RSA private key is incomplete").into());
            }
            let field = |i: usize| fields[i].uint_bytes().map(<[u8]>::to_vec);
            Ok(PrivateKeyMaterial::Rsa {
                modulus: field(1)?,
                public_exponent: field(2)?,
                private_exponent: field(3)?,
                prime1: field(4)?,
                prime2: field(5)?,
                exponent1: field(6)?,
                exponent2: field(7)?,
                coefficient: field(8)?,
            })
        }
        "1.2.840.10045.2.1" => {
            let fields = inner.children()?;
            let scalar = fields.get(1).ok_or(tr("the EC private key is incomplete"))?.expect(der::OCTET_STRING)?.content.to_vec();
            // The curve is the algorithm's parameter, or else the key's own [0] field.
            let params = match algorithm_parts.get(1) {
                Some(p) if p.tag == der::OID => p.raw.to_vec(),
                _ => fields
                    .iter()
                    .find(|f| f.tag == 0xa0)
                    .and_then(|f| der::read(f.content).ok())
                    .map(|(curve, _)| curve.raw.to_vec())
                    .ok_or(tr("the EC private key does not name its curve"))?,
            };
            // [1] BIT STRING, whose first byte counts unused bits
            let point = fields.iter().find(|f| f.tag == 0xa1).and_then(|f| der::read(f.content).ok()).filter(|(bits, _)| bits.tag == der::BIT_STRING).and_then(|(bits, _)| bits.content.get(1..).map(<[u8]>::to_vec));
            Ok(PrivateKeyMaterial::Ec { params, scalar, point })
        }
        other => Err(tr!("private keys of type {other} cannot be imported (only RSA and EC)", other = other)),
    }
}

impl PrivateKeyMaterial {
    /// Whether this is the private half of `public`; `None` if that cannot be told.
    fn belongs_to(&self, public: &KeyAlgorithm) -> Option<bool> {
        match (self, public) {
            (PrivateKeyMaterial::Rsa { modulus, .. }, KeyAlgorithm::Rsa { modulus: other, .. }) => Some(modulus == other),
            (PrivateKeyMaterial::Ec { params, point, .. }, KeyAlgorithm::Ec { params: other_params, point: other }) => {
                if params != other_params {
                    return Some(false);
                }
                // A compressed point is another way to write it.
                point.as_ref().filter(|p| p.len() == other.len()).map(|p| p == other)
            }
            _ => Some(false),
        }
    }
}

/// What a PKCS#12 file holds: each private key with its certificate and chain, and the
/// certificates that belong to none of them.
pub struct Contents {
    pub identities: Vec<Identity>,
    pub others: Vec<Vec<u8>>,
    pub encryption: OldEncryption,
}

/// Whether the key of `issuer` can have signed `der`, as far as that can be verified here.
fn may_have_signed(issuer: &[u8], der: &[u8]) -> bool {
    let (Ok((_, issuer)), Ok((_, cert))) = (X509Certificate::from_der(issuer), X509Certificate::from_der(der)) else { return false };
    signed_by(&cert, &issuer) != Some(false)
}

/// Whether this is a PKCS#12 file, going by its content: a sequence that starts with version 3.
/// A certificate starts with another sequence, a PKCS#7 bundle with an object identifier.
pub fn is_pkcs12(data: &[u8]) -> bool {
    // Only the start is looked at: browsers write files whose outer length is left open.
    let after_header = match data {
        [der::SEQUENCE, length, rest @ ..] if *length <= 0x80 => rest,
        [der::SEQUENCE, length, rest @ ..] => rest.get(usize::from(length & 0x7f)..).unwrap_or_default(),
        _ => return false,
    };
    after_header.starts_with(&[der::INTEGER, 1, 3])
}

pub fn read(data: &[u8], password: &str) -> Result<Contents, String> {
    use p12_keystore::error::Error;
    let definite = der::to_definite(data);
    let data = definite.as_ref().map_or(data, |d| d.as_slice());
    let mut archive = Pkcs12Archive::from_pkcs12(data, password);
    let mut encryption = OldEncryption::No;
    // The password was right if the file was read, or if only its encryption is unknown: the
    // library verifies it first. The same goes for open lengths further inside (DerError). Should
    // that error be about the check itself, nothing is lost: files without one are read too.
    if matches!(archive, Ok(_) | Err(Error::UnsupportedEncryptionScheme | Error::DerError(_))) {
        if let Ok(converted) = p12_old::convert(data, password, archive.is_err()) {
            encryption = converted.encryption;
            if archive.is_err() {
                archive = Pkcs12Archive::from_pkcs12(&converted.data, password);
            }
        }
    }
    let archive = archive.map_err(|e| {
        if matches!(e, Error::UnsupportedEncryptionScheme) {
            return tr!("The file is encrypted in a way this program does not know. Convert it with OpenSSL, for example. ({text})", text = e);
        }
        let text = e.to_string();
        if text.to_lowercase().contains("mac") || text.to_lowercase().contains("password") || text.to_lowercase().contains("decrypt") {
            tr("The file could not be opened: wrong password, or the file is damaged.").to_string()
        } else {
            tr!("The PKCS#12 file could not be read: {text}", text = text)
        }
    })?;

    let certificates: Vec<(Vec<u8>, Option<Vec<u8>>, CertInfo)> = archive
        .certs
        .iter()
        .filter_map(|bag| {
            let der = bag.cert.as_der().to_vec();
            let info = certinfo::parse(&der).ok()?;
            Some((der, bag.local_key_id.clone(), info))
        })
        .collect();

    let mut identities = Vec::new();
    for bag in &archive.keys {
        let key = parse_pkcs8(bag.key.as_der())?;
        let key_id: Option<&[u8]> = bag.local_key_id.as_ref().map(|id| id.0.as_slice());

        // The key's certificate: the one with the same public key, else the one with the same
        // local key ID, else the only end-entity certificate of a file with one key.
        let belongs = |index: usize| key.belongs_to(&certificates[index].2.key_algorithm);
        let by_public_key = (0..certificates.len()).find(|i| belongs(*i) == Some(true));
        // Never one that is known to be for another key, whatever the file says
        let possible: Vec<usize> = (0..certificates.len()).filter(|i| belongs(*i).is_none()).collect();
        let by_id = || possible.iter().copied().find(|i| key_id.is_some() && certificates[*i].1.as_deref() == key_id);
        let only_leaf = || {
            let leaves: Vec<usize> = possible.iter().copied().filter(|i| !certificates[*i].2.is_ca).collect();
            (archive.keys.len() == 1 && leaves.len() == 1).then(|| leaves[0])
        };
        let Some(index) = by_public_key.or_else(by_id).or_else(only_leaf) else {
            return Err(tr("The file holds a private key without a matching certificate.").into());
        };
        let (certificate, _, info) = certificates[index].clone();

        // Walk up the issuers that came in the same file.
        let mut chain: Vec<Vec<u8>> = Vec::new();
        let mut current = info.clone();
        let mut current_der = certificate.clone();
        while !current.self_signed {
            let Some((der, _, issuer)) = certificates.iter().find(|(der, _, c)| c.subject_der == current.issuer_der && may_have_signed(der, &current_der)) else { break };
            if chain.contains(der) || *der == certificate {
                break;
            }
            chain.push(der.clone());
            current = issuer.clone();
            current_der = der.clone();
        }

        let name = bag
            .friendly_name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| display_name(&info));
        identities.push(Identity { name, key, certificate, info, chain });
    }

    let mut others: Vec<Vec<u8>> = Vec::new();
    for (der, _, _) in certificates {
        if !others.contains(&der) && !identities.iter().any(|i: &Identity| i.certificate == der || i.chain.contains(&der)) {
            others.push(der);
        }
    }
    Ok(Contents { identities, others, encryption })
}

/// A name for a certificate's objects on the token.
pub fn display_name(info: &CertInfo) -> String {
    if !info.common_name.is_empty() {
        info.common_name.clone()
    } else if let Some(email) = info.emails.first() {
        email.clone()
    } else {
        tr("Certificate").into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_told_apart() {
        assert!(is_pkcs12(&[0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0x30]));
        assert!(is_pkcs12(&[0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80]), "of open length");
        assert!(!is_pkcs12(&[0x30, 0x82, 0x01, 0x00, 0x30, 0x82]), "a certificate");
        assert!(!is_pkcs12(&[0x30, 0x80, 0x06, 0x09]), "a PKCS#7 bundle");
        for short in [&b"-----BEGIN"[..], &[], &[0x30], &[0x30, 0xff, 0x02]] {
            assert!(!is_pkcs12(short));
        }
    }

    #[test]
    fn keys_know_their_certificates() {
        let curve = der::oid(crate::model::CURVE_P256);
        let private = |point: Option<Vec<u8>>| PrivateKeyMaterial::Ec { params: curve.clone(), scalar: vec![1; 32], point };
        let public = |params: &[u8], byte: u8| KeyAlgorithm::Ec { params: params.to_vec(), point: vec![byte; 65] };
        assert_eq!(private(Some(vec![4; 65])).belongs_to(&public(&curve, 4)), Some(true));
        assert_eq!(private(Some(vec![4; 65])).belongs_to(&public(&curve, 5)), Some(false));
        assert_eq!(private(None).belongs_to(&public(&curve, 4)), None);
        assert_eq!(private(None).belongs_to(&public(&der::oid(crate::model::CURVE_P384), 4)), Some(false));
        assert_eq!(private(None).belongs_to(&KeyAlgorithm::Rsa { modulus: vec![1], exponent: vec![3] }), Some(false));
    }
}
