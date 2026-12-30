//! The user's own certificates in Windows' certificate store, beside the tokens: looking at
//! them, importing, renaming and deleting. Their private keys are never used or read here.
//! Elsewhere there is no such store.

use crate::backend::{read_file, same_public_key, Imported};
use crate::certinfo::{self, KeyPresence};
use crate::i18n::tr;
use crate::model::{newest_first, CertEntry, Check, FoundIn, KeyAlgorithm, Level, OpenedFile, TokenSummary, TokenView, Verdict};
use crate::p12;
use crate::trust::{self, ChainEnd, TrustStore};

/// Stands for the store where a token has the number of its slot.
pub const SLOT: u64 = u64::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub der: Vec<u8>,
    /// The name Windows shows for it, which may be empty.
    pub name: String,
    /// The private key Windows knows for it.
    pub key: Option<Key>,
}

/// Where Windows has a private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The program that keeps it.
    pub provider: String,
    /// The key's name there.
    pub container: String,
}

/// Windows' own keepers of keys in files. A key anywhere else may be the one on a smartcard,
/// which must not go because its certificate here does.
const IN_FILES: &[&str] = &[
    "Microsoft Software Key Storage Provider",
    "Microsoft Base Cryptographic Provider v1.0",
    "Microsoft Strong Cryptographic Provider",
    "Microsoft Enhanced Cryptographic Provider v1.0",
    "Microsoft Enhanced RSA and AES Cryptographic Provider",
    "Microsoft RSA SChannel Cryptographic Provider",
];

/// The lists a certificate without a key can go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The user's own certificates
    Personal,
    /// The intermediate authorities, which are not trusted for being there
    Intermediate,
}

/// The user's certificate store: Windows', or a stand-in for tests. Certificates are named by
/// their DER.
pub trait Store: Send {
    /// Whether this computer has one.
    fn exists(&self) -> bool;
    /// The user's own certificates now.
    fn read(&self) -> Vec<Certificate>;
    /// The intermediate authorities.
    fn intermediates(&self) -> Vec<Vec<u8>>;
    /// Adds these certificates of a PKCS#12 file with their private keys. Of the file's other
    /// keys nothing stays behind.
    fn add_with_keys(&self, file: &[u8], password: &str, chosen: &[Vec<u8>]) -> Result<(), String>;
    /// Adds a certificate. An own one is put together with its private key if that is there.
    fn add(&self, der: &[u8], place: Place) -> Result<(), String>;
    fn rename(&self, der: &[u8], name: &str) -> Result<(), String>;
    /// Deletes one of the user's own certificates. If its key cannot be deleted, both stay.
    fn delete(&self, der: &[u8], with_key: bool) -> Result<(), String>;
}

/// The store of this computer.
pub fn system() -> Box<dyn Store> {
    #[cfg(windows)]
    return Box::new(crate::windows::UserStore);
    #[cfg(not(windows))]
    Box::new(NoStore)
}

#[cfg(not(windows))]
struct NoStore;

#[cfg(not(windows))]
impl Store for NoStore {
    fn exists(&self) -> bool {
        false
    }
    fn read(&self) -> Vec<Certificate> {
        Vec::new()
    }
    fn intermediates(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn add_with_keys(&self, _: &[u8], _: &str, _: &[Vec<u8>]) -> Result<(), String> {
        Err(gone())
    }
    fn add(&self, _: &[u8], _: Place) -> Result<(), String> {
        Err(gone())
    }
    fn rename(&self, _: &[u8], _: &str) -> Result<(), String> {
        Err(gone())
    }
    fn delete(&self, _: &[u8], _: bool) -> Result<(), String> {
        Err(gone())
    }
}

pub(crate) fn gone() -> String {
    tr("This certificate is no longer in Windows.").into()
}

/// Whether the private key may be deleted with the certificate: Windows itself keeps it, and
/// no other certificate needs it.
pub fn key_can_go(all: &[Certificate], certificate: &Certificate) -> bool {
    let Some(key) = &certificate.key else { return false };
    let shared = all.iter().filter(|c| c.der != certificate.der).filter_map(|c| c.key.as_ref()).any(|k| k.container.eq_ignore_ascii_case(&key.container));
    !key.container.is_empty() && IN_FILES.contains(&key.provider.as_str()) && !shared
}

pub fn delete(store: &dyn Store, der: &[u8], with_key: bool) -> Result<(), String> {
    let all = store.read();
    let certificate = all.iter().find(|c| c.der == der).ok_or_else(gone)?;
    if with_key && !key_can_go(&all, certificate) {
        return Err(tr("This private key cannot be deleted here: another certificate uses it, or it is not kept by Windows itself.").into());
    }
    store.delete(der, with_key)
}

/// Whether Windows itself is to decide about it: a root there is trusted by the whole computer.
pub fn is_root(info: &crate::model::CertInfo) -> bool {
    info.is_ca && info.self_signed
}

/// What a file holds, and what of it Windows has already. Changes nothing.
pub fn open_file(store: &dyn Store, trust: &TrustStore, data: &[u8], password: &str) -> Result<OpenedFile, String> {
    let found = store.read();
    let view = view(&found, trust, certinfo::now());
    let with_key: Vec<KeyAlgorithm> = view.certs.iter().filter(|c| c.has_private_key).filter_map(|c| c.info.as_ref().ok()).map(|i| i.key_algorithm.clone()).collect();
    let has_key = |algorithm: &KeyAlgorithm| with_key.iter().any(|k| same_public_key(k, algorithm) == Some(true));
    crate::backend::describe_file(&view, &store.intermediates(), &has_key, trust, data, password)
}

/// Puts the `chosen` certificates of a file into Windows, with their private keys if the file
/// has them. Roots are refused.
pub fn import(store: &dyn Store, data: &[u8], password: &str, chosen: &[Vec<u8>]) -> Result<Imported, String> {
    if chosen.is_empty() {
        return Err(tr("Choose at least one certificate.").into());
    }
    let contents = read_file(data, password)?;
    let (before, intermediates) = (store.read(), store.intermediates());
    let (mut own, mut authorities, mut refused) = (Vec::new(), Vec::new(), Vec::new());

    let identities: Vec<&p12::Identity> = contents.identities.iter().filter(|i| chosen.contains(&i.certificate)).collect();
    let new: Vec<&p12::Identity> = identities.iter().copied().filter(|i| !before.iter().any(|c| c.der == i.certificate && c.key.is_some())).collect();
    if !new.is_empty() {
        // The keys come first: if they fail, nothing has changed.
        store.add_with_keys(data, password, &new.iter().map(|i| i.certificate.clone()).collect::<Vec<_>>())?;
        own.extend(new.iter().map(|i| i.name.clone()));
    }
    for der in chosen.iter().filter(|der| !identities.iter().any(|i| i.certificate == **der)) {
        if !contents.others.contains(der) && !contents.identities.iter().any(|i| i.chain.contains(der)) {
            continue;
        }
        let info = certinfo::parse(der)?;
        let name = p12::display_name(&info);
        let (place, there) = if info.is_ca { (Place::Intermediate, intermediates.contains(der)) } else { (Place::Personal, before.iter().any(|c| c.der == *der)) };
        if is_root(&info) {
            refused.push(tr!("{0} (a root authority)", name));
        } else if !there {
            match store.add(der, place) {
                Ok(()) if place == Place::Intermediate => authorities.push(name),
                Ok(()) => own.push(name),
                Err(error) => refused.push(format!("{name} ({error})")),
            }
        }
    }

    let mut message = Vec::new();
    if !own.is_empty() {
        message.push(tr!("Imported {0}.", own.join(", ")));
    }
    if !authorities.is_empty() {
        message.push(tr!("Added to Windows' intermediate authorities: {0}.", authorities.join(", ")));
    }
    if !refused.is_empty() {
        message.push(tr!("Not imported: {0}", refused.join("; ")));
        if own.is_empty() && authorities.is_empty() {
            return Err(message.concat());
        }
    }
    if message.is_empty() {
        message.push(tr("Nothing imported: Windows has all of it already.").into());
    }
    Ok(Imported { message: message.join(" "), complete: refused.is_empty() })
}

/// The certificates as if they were on a token.
pub fn view(found: &[Certificate], store: &TrustStore, now: i64) -> TokenView {
    let all: Vec<Vec<u8>> = found.iter().map(|c| c.der.clone()).collect();
    let mut certs: Vec<CertEntry> = found.iter().zip(1..).map(|(certificate, uid)| entry(certificate, uid, &all, store, now)).collect();
    newest_first(&mut certs);
    let summary = TokenSummary { label: tr("Certificates in Windows").into(), initialized: true, user_pin_initialized: true, ..Default::default() };
    TokenView { slot_id: SLOT, summary, certs, ..Default::default() }
}

fn entry(certificate: &Certificate, uid: u64, all: &[Vec<u8>], store: &TrustStore, now: i64) -> CertEntry {
    let mut info = certinfo::parse(&certificate.der);
    let chain = trust::build(&certificate.der, all, store, now);
    let (checks, verdict) = match &mut info {
        Ok(info) => {
            if let Some(keeper) = certificate.key.as_ref().map(|k| k.provider.as_str()).filter(|k| !k.is_empty()) {
                info.extra.push((tr("Private key kept by").into(), certinfo::visible(keeper)));
            }
            let mut checks = certinfo::readiness(info, if certificate.key.is_some() { KeyPresence::InWindows } else { KeyPresence::NotInWindows }, now);
            checks.extend(trust::checks(&chain, store));
            let verdict = certinfo::verdict(info, &checks);
            (checks, verdict)
        }
        Err(e) => (vec![Check::new(Level::Fail, tr("Unreadable certificate"), e.clone())], Verdict::NotUsable),
    };
    let missing_issuer = if let ChainEnd::Incomplete(issuer) = &chain.end { Some(issuer.clone()) } else { None };
    let mut links = trust::links(&chain, all, store);
    for source in links.iter_mut().flat_map(|l| &mut l.sources).filter(|s| **s == FoundIn::Token) {
        *source = FoundIn::Personal;
    }
    CertEntry { uid, label: certinfo::visible(&certificate.name), id: Vec::new(), der: certificate.der.clone(), info, checks, verdict, chain: links, missing_issuer, has_private_key: certificate.key.is_some() }
}
