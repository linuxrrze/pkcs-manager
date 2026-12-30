//! The user's own certificates in Windows' certificate store, to look at beside the tokens.
//!
//! They are only shown: their keys belong to Windows or to the program that put them there,
//! and nothing here uses, copies or changes them. Elsewhere there is no such store.

use crate::certinfo::{self, KeyPresence};
use crate::i18n::tr;
use crate::model::{newest_first, CertEntry, Check, FoundIn, Level, TokenSummary, TokenView, Verdict};
use crate::trust::{self, ChainEnd, TrustStore};

/// Stands for the store where a token has the number of its slot.
pub const SLOT: u64 = u64::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub der: Vec<u8>,
    /// The name Windows shows for it, which may be empty.
    pub name: String,
    /// If Windows knows a private key for it: the program that keeps the key.
    pub key: Option<String>,
}

/// Where the certificates come from: Windows, or a stand-in for tests.
pub type Source = Box<dyn Fn() -> Vec<Certificate> + Send>;

/// The certificates Windows has now.
pub fn in_windows() -> Vec<Certificate> {
    #[cfg(windows)]
    return crate::windows::personal();
    #[cfg(not(windows))]
    Vec::new()
}

/// The certificates as if they were on a token that cannot be written to.
pub fn view(found: &[Certificate], store: &TrustStore, now: i64) -> TokenView {
    let all: Vec<Vec<u8>> = found.iter().map(|c| c.der.clone()).collect();
    let mut certs: Vec<CertEntry> = found.iter().zip(1..).map(|(certificate, uid)| entry(certificate, uid, &all, store, now)).collect();
    newest_first(&mut certs);
    let summary = TokenSummary { label: tr("Certificates in Windows").into(), initialized: true, user_pin_initialized: true, ..Default::default() };
    TokenView { slot_id: SLOT, summary, read_only: true, certs, ..Default::default() }
}

fn entry(certificate: &Certificate, uid: u64, all: &[Vec<u8>], store: &TrustStore, now: i64) -> CertEntry {
    let mut info = certinfo::parse(&certificate.der);
    let chain = trust::build(&certificate.der, all, store, now);
    let (checks, verdict) = match &mut info {
        Ok(info) => {
            if let Some(keeper) = certificate.key.as_ref().filter(|k| !k.is_empty()) {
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
