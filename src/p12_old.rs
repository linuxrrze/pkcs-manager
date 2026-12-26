//! PKCS#12 files of older programs: their encryption (RFC 7292, appendix C) is outdated, and
//! OpenSSL 3 opens them only with `-legacy`. The PKCS#12 library reads just two of the six
//! methods. Here all of them are taken off, so that the library can read the rest.
//!
//! Such programs also leave lengths open (BER), which the library refuses. They may do so
//! inside the encrypted parts too, so for these files the newer encryption is taken off as well.

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::der::{self, Tlv};
use crate::model::OldEncryption;

type Secret = Zeroizing<Vec<u8>>;

const METHODS: &str = "1.2.840.113549.1.12.1.";
const PBES2: &str = "1.2.840.113549.1.5.13";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const DATA: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
/// The same limit as the library's: a file must not keep the computer busy for hours.
const MAX_ITERATIONS: usize = 1_000_000;

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Rc4(usize),
    /// Three keys, or two of which the first is used again
    TripleDes(usize),
    Rc2(usize),
    Newer,
}

impl Method {
    fn from_oid(oid: &str) -> Option<Method> {
        Some(match oid.strip_prefix(METHODS)? {
            "1" => Method::Rc4(16),
            "2" => Method::Rc4(5),
            "3" => Method::TripleDes(24),
            "4" => Method::TripleDes(16),
            "5" => Method::Rc2(16),
            "6" => Method::Rc2(5),
            _ => return None,
        })
    }

    /// 40 bits are found by trying them all.
    fn is_broken(self) -> bool {
        matches!(self, Method::Rc4(5) | Method::Rc2(5))
    }

    fn is_outdated(self) -> bool {
        !matches!(self, Method::TripleDes(24) | Method::Newer)
    }
}

/// A file without the old encryption, and what that means for who has the original.
pub struct Converted {
    /// It has no check of the password any more: that must have been verified before.
    pub data: Secret,
    pub encryption: OldEncryption,
}

struct Converter<'a> {
    password: &'a str,
    newer_too: bool,
    encryption: OldEncryption,
}

/// Takes the old encryption off `data`, which must have no open lengths on the outside any more
/// (`der::to_definite`). Parts with a newer one stay as they are, unless `newer_too`.
pub fn convert(data: &[u8], password: &str, newer_too: bool) -> Result<Converted, String> {
    let (file, _) = der::read(data)?;
    let parts = file.expect(der::SEQUENCE)?.children()?;
    let [version, content, ..] = parts.as_slice() else { return Err("no PKCS#12 file".into()) };
    let mut converter = Converter { password, newer_too, encryption: OldEncryption::No };
    let mut contents = Secret::default();
    let safe = plain_content(content)?.ok_or("the file is signed instead of protected by a password")?;
    // Only now: the check of the password covers these bytes as they are in the file.
    let safe = der::to_definite(safe)?;
    for part in der::read(&safe)?.0.expect(der::SEQUENCE)?.children()? {
        contents.extend_from_slice(&converter.content(&part)?);
    }
    let safe = data_content(&Zeroizing::new(der::tlv(der::SEQUENCE, &contents)));
    let mut whole = Secret::new(version.raw.to_vec());
    whole.extend_from_slice(&safe);
    Ok(Converted { data: Zeroizing::new(der::tlv(der::SEQUENCE, &whole)), encryption: converter.encryption })
}

/// The bytes in a ContentInfo of the type "data"; None for other types.
fn plain_content<'a>(info: &Tlv<'a>) -> Result<Option<&'a [u8]>, String> {
    let parts = info.expect(der::SEQUENCE)?.children()?;
    let [kind, content, ..] = parts.as_slice() else { return Ok(None) };
    if der::oid_to_string(kind.content) != DATA {
        return Ok(None);
    }
    Ok(Some(der::read(content.content)?.0.expect(der::OCTET_STRING)?.content))
}

/// The content of an implicitly tagged octet string, which may be in several pieces.
fn pieces(data: &Tlv<'_>) -> Result<Vec<u8>, String> {
    if data.tag & 0x20 == 0 {
        return Ok(data.content.to_vec());
    }
    Ok(data.children()?.iter().map(|p| p.expect(der::OCTET_STRING).map(|p| p.content)).collect::<Result<Vec<_>, _>>()?.concat())
}

fn data_content(content: &[u8]) -> Secret {
    let octets = Zeroizing::new(der::tlv(der::OCTET_STRING, content));
    let explicit = Zeroizing::new(der::context(0, true, &octets));
    Zeroizing::new(der::seq(&[&der::oid(DATA), &explicit]))
}

impl Converter<'_> {
    fn content(&mut self, info: &Tlv<'_>) -> Result<Secret, String> {
        if let Some(bags) = plain_content(info)? {
            return Ok(data_content(&self.bags(bags, false)?));
        }
        let unchanged = || Ok(Zeroizing::new(info.raw.to_vec()));
        let parts = info.children()?;
        let [kind, content, ..] = parts.as_slice() else { return unchanged() };
        if der::oid_to_string(kind.content) != ENCRYPTED_DATA {
            return unchanged();
        }
        let encrypted = der::read(content.content)?.0.expect(der::SEQUENCE)?.children()?;
        let inner = encrypted.get(1).ok_or("the encrypted data is incomplete")?.children()?;
        let [_, algorithm, data, ..] = inner.as_slice() else { return unchanged() };
        let Some((method, bags)) = self.decrypt(algorithm, &pieces(data)?)? else { return unchanged() };
        self.note(method, false);
        Ok(data_content(&self.bags(&bags, method.is_broken())?))
    }

    /// `exposed`: what surrounds the bags does not protect them.
    fn bags(&mut self, bags: &[u8], exposed: bool) -> Result<Secret, String> {
        let mut out = Secret::default();
        let bags = der::to_definite(bags)?;
        for bag in der::read(&bags)?.0.expect(der::SEQUENCE)?.children()? {
            let parts = bag.children()?;
            let [kind, value, attributes @ ..] = parts.as_slice() else { return Err("a bag is incomplete".into()) };
            let kind = der::oid_to_string(kind.content);
            if kind == KEY_BAG && exposed {
                self.encryption = OldEncryption::KeyExposed;
            }
            let decrypted = if kind == SHROUDED_KEY_BAG {
                let key = der::read(value.content)?.0.children()?;
                let [algorithm, data, ..] = key.as_slice() else { return Err("a private key is incomplete".into()) };
                self.decrypt(algorithm, data.content)?
            } else {
                None
            };
            let Some((method, key)) = decrypted else {
                out.extend_from_slice(bag.raw);
                continue;
            };
            self.note(method, true);
            let mut content = Secret::new(der::oid(KEY_BAG));
            content.extend_from_slice(&Zeroizing::new(der::context(0, true, &der::to_definite(&key)?)));
            for attribute in attributes {
                content.extend_from_slice(attribute.raw);
            }
            out.extend_from_slice(&Zeroizing::new(der::tlv(der::SEQUENCE, &content)));
        }
        Ok(Zeroizing::new(der::tlv(der::SEQUENCE, &out)))
    }

    fn note(&mut self, method: Method, key: bool) {
        if key && method.is_broken() {
            self.encryption = OldEncryption::KeyExposed;
        } else if method.is_outdated() && self.encryption == OldEncryption::No {
            self.encryption = OldEncryption::Outdated;
        }
    }

    /// The plain content, if it was encrypted by one of the old methods.
    fn decrypt(&self, algorithm: &Tlv<'_>, data: &[u8]) -> Result<Option<(Method, Secret)>, String> {
        let parts = algorithm.children()?;
        let [oid, parameters, ..] = parts.as_slice() else { return Ok(None) };
        let oid = der::oid_to_string(oid.content);
        if oid == PBES2 && self.newer_too {
            return Ok(self.decrypt_newer(algorithm.raw, data)?.map(|plain| (Method::Newer, plain)));
        }
        let Some(method) = Method::from_oid(&oid) else { return Ok(None) };
        let parameters = parameters.children()?;
        let [salt, iterations, ..] = parameters.as_slice() else { return Err("the encryption's parameters are incomplete".into()) };
        let salt = salt.expect(der::OCTET_STRING)?.content;
        let iterations = iterations.uint_bytes()?;
        let count = iterations.iter().fold(0usize, |n, b| n.saturating_mul(256).saturating_add(usize::from(*b)));
        if !(1..=MAX_ITERATIONS).contains(&count) || salt.is_empty() || salt.len() > 1024 {
            return Err("the encryption's parameters are out of range".into());
        }
        let derive = |purpose: u8, length: usize| derive(self.password, salt, count, purpose, length);
        let plain = match method {
            Method::Newer => return Ok(None),
            Method::Rc4(length) => rc4(&derive(1, length), data),
            Method::Rc2(length) => unchain::<rc2::Rc2>(&derive(1, length), &derive(2, 8), data)?,
            Method::TripleDes(length) => {
                let mut key = derive(1, length);
                if length == 16 {
                    let first = Zeroizing::new(key[..8].to_vec());
                    key.extend_from_slice(&first);
                }
                unchain::<des::TdesEde3>(&key, &derive(2, 8), data)?
            }
        };
        Ok(Some((method, plain)))
    }

    fn decrypt_newer(&self, algorithm: &[u8], data: &[u8]) -> Result<Option<Secret>, String> {
        let scheme = pkcs5::EncryptionScheme::try_from(algorithm).map_err(|e| e.to_string())?;
        match scheme.pbes2().and_then(|p| p.kdf.pbkdf2()) {
            Some(kdf) if kdf.iteration_count as usize <= MAX_ITERATIONS => {}
            Some(_) => return Err("the encryption's parameters are out of range".into()),
            None => return Ok(None),
        }
        scheme.decrypt(self.password, data).map(|plain| Some(Zeroizing::new(plain))).map_err(|e| e.to_string())
    }
}

fn unchain<C: KeyInit + BlockCipherDecrypt>(key: &[u8], start: &[u8], data: &[u8]) -> Result<Secret, String> {
    let cipher = cbc::Decryptor::<C>::new_from_slices(key, start).map_err(|e| e.to_string())?;
    cipher.decrypt_padded_vec::<Pkcs7>(data).map(Zeroizing::new).map_err(|e| e.to_string())
}

fn rc4(key: &[u8], data: &[u8]) -> Secret {
    let mut state: Zeroizing<Vec<u8>> = Zeroizing::new((0..=255).collect());
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
        state.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut out = Secret::new(Vec::with_capacity(data.len()));
    for byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(state[usize::from(i)]);
        state.swap(usize::from(i), usize::from(j));
        let mask = state[usize::from(state[usize::from(i)].wrapping_add(state[usize::from(j)]))];
        out.push(byte ^ mask);
    }
    out
}

/// Key material from a password, RFC 7292, appendix B.2, with SHA-1. `purpose` is 1 for a key
/// and 2 for the first block.
fn derive(password: &str, salt: &[u8], iterations: usize, purpose: u8, length: usize) -> Secret {
    const BLOCK: usize = 64;
    let utf16 = Zeroizing::new(password.encode_utf16().chain([0]).flat_map(u16::to_be_bytes).collect::<Vec<u8>>());
    let mut input = Secret::default();
    for part in [salt, utf16.as_slice()] {
        input.extend(part.iter().cycle().take(part.len().div_ceil(BLOCK) * BLOCK));
    }
    let mut out = Secret::default();
    loop {
        let mut hash = Zeroizing::new(<[u8; 20]>::from(Sha1::new().chain_update([purpose; BLOCK]).chain_update(&*input).finalize()));
        for _ in 1..iterations {
            *hash = Sha1::digest(*hash).into();
        }
        out.extend_from_slice(&*hash);
        if out.len() >= length {
            out.truncate(length);
            return out;
        }
        // Each block of the input plus the repeated hash plus one
        for block in input.chunks_mut(BLOCK) {
            let mut carry = 1u16;
            for (i, byte) in block.iter_mut().enumerate().rev() {
                carry += u16::from(*byte) + u16::from(hash[i % hash.len()]);
                *byte = carry as u8;
                carry >>= 8;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p12;

    const PASSWORD: &str = "Gehäim";

    #[test]
    fn files_of_older_programs_are_read() {
        use OldEncryption::*;
        let files: [(&str, &[u8], OldEncryption); 10] = [
            ("RC4-128", include_bytes!("../tests/data/p12/rc4-128.p12"), Outdated),
            ("RC4-40", include_bytes!("../tests/data/p12/rc4-40.p12"), KeyExposed),
            ("RC2-128", include_bytes!("../tests/data/p12/rc2-128.p12"), Outdated),
            ("two-key 3DES", include_bytes!("../tests/data/p12/2des.p12"), Outdated),
            ("RC2-40, but 3DES for the key", include_bytes!("../tests/data/p12/rc2-40.p12"), Outdated),
            ("3DES", include_bytes!("../tests/data/p12/3des.p12"), No),
            ("RC4-40, but AES for the key", include_bytes!("../tests/data/p12/mixed.p12"), Outdated),
            ("open lengths outside", include_bytes!("../tests/data/p12/open-3des.p12"), No),
            ("open lengths outside, AES", include_bytes!("../tests/data/p12/open-modern.p12"), No),
            ("open lengths everywhere, RC4-40", include_bytes!("../tests/data/p12/open-everywhere.p12"), KeyExposed),
        ];
        let mut keys = Vec::new();
        for (name, data, encryption) in files {
            for wrong in ["", "wrong"] {
                assert!(p12::read(data, wrong).err().is_some_and(|e| e.contains("wrong password")), "{name}");
            }
            let contents = p12::read(data, PASSWORD).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(contents.encryption, encryption, "{name}");
            assert_eq!((contents.identities.len(), contents.identities[0].chain.len(), contents.others.len()), (1, 1, 0), "{name}");
            assert_eq!(contents.identities[0].name, "Old Test", "{name}");
            let p12::PrivateKeyMaterial::Ec { scalar, .. } = &contents.identities[0].key else { panic!("{name}: an EC key") };
            keys.push(scalar.clone());
        }
        assert!(keys.iter().all(|k| *k == keys[0]), "the same key in all of them");
    }

    #[test]
    fn damaged_files_do_no_harm() {
        let files: [&[u8]; 2] = [include_bytes!("../tests/data/p12/rc4-40.p12"), include_bytes!("../tests/data/p12/open-everywhere.p12")];
        let convert = |data: &[u8], password| der::to_definite(data).and_then(|data| convert(&data, password, true));
        for data in files {
            assert!(convert(data, PASSWORD).is_ok());
            for end in 0..data.len() {
                let _ = convert(&data[..end], PASSWORD);
            }
            for i in 0..data.len() {
                let mut damaged = data.to_vec();
                damaged[i] ^= 0x15;
                let _ = convert(&damaged, "x");
            }
        }
    }

    #[test]
    fn rc4_is_right() {
        assert_eq!(*rc4(b"Key", b"Plaintext"), hex::decode("bbf316e8d940af0ad3").unwrap());
    }
}
