//! Reading PKCS#12 files and the private keys inside them.

use crate::i18n::tr;
use p12_keystore::Pkcs12Archive;

use crate::certinfo;
use crate::der;
use crate::model::{CertInfo, KeyAlgorithm};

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
    },
}

impl Drop for PrivateKeyMaterial {
    fn drop(&mut self) {
        let wipe = |v: &mut Vec<u8>| v.iter_mut().for_each(|b| *b = 0);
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
            Ok(PrivateKeyMaterial::Ec { params, scalar })
        }
        other => Err(tr!("private keys of type {other} cannot be imported (only RSA and EC)", other = other)),
    }
}

/// The identities in a PKCS#12 file: each private key with its certificate and chain.
pub fn read(data: &[u8], password: &str) -> Result<Vec<Identity>, String> {
    let archive = Pkcs12Archive::from_pkcs12(data, password).map_err(|e| {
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
        let by_public_key = certificates.iter().position(|(_, _, info)| match (&key, &info.key_algorithm) {
            (PrivateKeyMaterial::Rsa { modulus, .. }, KeyAlgorithm::Rsa { modulus: m, .. }) => modulus == m,
            _ => false,
        });
        let by_id = || certificates.iter().position(|(_, id, _)| key_id.is_some() && id.as_deref() == key_id);
        let only_leaf = || {
            let leaves: Vec<usize> = certificates.iter().enumerate().filter(|(_, (_, _, info))| !info.is_ca).map(|(i, _)| i).collect();
            (archive.keys.len() == 1 && leaves.len() == 1).then(|| leaves[0])
        };
        let Some(index) = by_public_key.or_else(by_id).or_else(only_leaf) else {
            return Err(tr("The file holds a private key without a matching certificate.").into());
        };
        let (certificate, _, info) = certificates[index].clone();

        // Walk up the issuers that came in the same file.
        let mut chain: Vec<Vec<u8>> = Vec::new();
        let mut current = info.clone();
        while !current.self_signed {
            let Some((der, _, issuer)) = certificates.iter().find(|(_, _, c)| c.subject_der == current.issuer_der) else { break };
            if chain.contains(der) || *der == certificate {
                break;
            }
            chain.push(der.clone());
            current = issuer.clone();
        }

        let name = bag
            .friendly_name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| display_name(&info));
        identities.push(Identity { name, key, certificate, info, chain });
    }

    if identities.is_empty() {
        return Err(tr("The file holds no private key.").into());
    }
    Ok(identities)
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
