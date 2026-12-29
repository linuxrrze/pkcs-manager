//! Public keys in the forms other programs take them in.

use crate::i18n::tr;
use base64::Engine;

use crate::csr;
use crate::der;
use crate::model::{curve_oid, KeyAlgorithm, CURVE_P256, CURVE_P384, CURVE_P521};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyFormat {
    /// `-----BEGIN PUBLIC KEY-----`
    Pem,
    /// The same `SubjectPublicKeyInfo`, binary.
    Der,
    /// One line as in `authorized_keys`.
    OpenSsh,
}

impl PublicKeyFormat {
    pub const ALL: [PublicKeyFormat; 3] = [PublicKeyFormat::Pem, PublicKeyFormat::OpenSsh, PublicKeyFormat::Der];

    pub fn extension(&self) -> &'static str {
        match self {
            PublicKeyFormat::Pem => "pem",
            PublicKeyFormat::Der => "der",
            PublicKeyFormat::OpenSsh => "pub",
        }
    }
}

/// The public key in `format`. `comment` ends an OpenSSH line.
pub fn export(key: &KeyAlgorithm, format: PublicKeyFormat, comment: &str) -> Result<Vec<u8>, String> {
    match format {
        PublicKeyFormat::Der => csr::spki(key).map_err(sentence),
        PublicKeyFormat::Pem => Ok(der::pem("PUBLIC KEY", &csr::spki(key).map_err(sentence)?).into_bytes()),
        PublicKeyFormat::OpenSsh => Ok(openssh(key, comment)?.into_bytes()),
    }
}

fn sentence(error: String) -> String {
    let mut text = error;
    if let Some(first) = text.get(..1) {
        text = first.to_uppercase() + &text[1..];
    }
    text + "."
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A non-negative number as SSH writes it: no leading zeros, but one if the top bit is set.
fn ssh_mpint(out: &mut Vec<u8>, magnitude: &[u8]) {
    let skip = magnitude.iter().take_while(|b| **b == 0).count();
    let trimmed = &magnitude[skip..];
    let mut bytes = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        bytes.push(0);
    }
    bytes.extend_from_slice(trimmed);
    ssh_string(out, &bytes);
}

/// The key as an `authorized_keys` line.
pub fn openssh(key: &KeyAlgorithm, comment: &str) -> Result<String, String> {
    let mut blob = Vec::new();
    let kind = match key {
        KeyAlgorithm::Rsa { modulus, exponent } => {
            ssh_string(&mut blob, b"ssh-rsa");
            ssh_mpint(&mut blob, exponent);
            ssh_mpint(&mut blob, modulus);
            "ssh-rsa".to_string()
        }
        KeyAlgorithm::Ec { params, point } => {
            let curve = match curve_oid(params).as_deref() {
                Some(CURVE_P256) => "nistp256",
                Some(CURVE_P384) => "nistp384",
                Some(CURVE_P521) => "nistp521",
                _ => return Err(tr!("OpenSSH has no form for {0} keys.", key.describe())),
            };
            if point.is_empty() {
                return Err(tr("The token does not give out the public point of this key.").into());
            }
            let kind = format!("ecdsa-sha2-{curve}");
            ssh_string(&mut blob, kind.as_bytes());
            ssh_string(&mut blob, curve.as_bytes());
            ssh_string(&mut blob, point);
            kind
        }
        KeyAlgorithm::Ed25519 { public } => {
            if public.is_empty() {
                return Err(tr("The token does not give out the public point of this key.").into());
            }
            ssh_string(&mut blob, b"ssh-ed25519");
            ssh_string(&mut blob, public);
            "ssh-ed25519".to_string()
        }
        other => return Err(tr!("OpenSSH has no form for {0} keys.", other.describe())),
    };
    let comment: String = comment.split_whitespace().collect::<Vec<_>>().join(" ");
    let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
    Ok(if comment.is_empty() { format!("{kind} {encoded}\n") } else { format!("{kind} {encoded} {comment}\n") })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_line() {
        let key = KeyAlgorithm::Rsa { modulus: vec![0x00, 0x80, 0x01], exponent: vec![0x01, 0x00, 0x01] };
        let line = openssh(&key, "Ada  Lovelace\n").unwrap();
        let mut parts = line.trim_end().splitn(3, ' ');
        assert_eq!(parts.next(), Some("ssh-rsa"));
        let blob = base64::engine::general_purpose::STANDARD.decode(parts.next().unwrap()).unwrap();
        assert_eq!(parts.next(), Some("Ada Lovelace"));
        // "ssh-rsa", e = 010001, n = 00 80 01 (sign byte kept, leading zero dropped first)
        assert_eq!(hex::encode(&blob), "000000077373682d7273610000000301000100000003008001");
    }

    #[test]
    fn unknown_curves_are_refused() {
        let key = KeyAlgorithm::Ec { params: der::oid("1.3.132.0.10"), point: vec![4; 65] };
        assert!(openssh(&key, "").is_err());
        assert!(export(&KeyAlgorithm::Unknown, PublicKeyFormat::Pem, "").is_err());
        assert!(openssh(&KeyAlgorithm::Ed25519 { public: vec![] }, "").is_err());
    }

    #[test]
    fn ed25519_as_others_write_it() {
        // The PEM is OpenSSL's, the line is OpenSSH's
        let key = KeyAlgorithm::Ed25519 { public: hex::decode("01b4d3f50f1c512f0c02a9b99bdc4ef62594d8f2da12130074e21fd2e7db0305").unwrap() };
        assert_eq!(openssh(&key, "").unwrap(), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAG00/UPHFEvDAKpuZvcTvYllNjy2hITAHTiH9Ln2wMF\n");
        let pem = String::from_utf8(export(&key, PublicKeyFormat::Pem, "").unwrap()).unwrap();
        assert_eq!(pem.replace('\n', ""), "-----BEGIN PUBLIC KEY-----MCowBQYDK2VwAyEAAbTT9Q8cUS8MAqm5m9xO9iWU2PLaEhMAdOIf0ufbAwU=-----END PUBLIC KEY-----");
    }
}
