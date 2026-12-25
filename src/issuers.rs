//! Certificates of issuers that were downloaded, kept so that they need not be downloaded
//! again. Whatever is in here is only a hint where a chain leads: every signature is verified
//! again, and none of these certificates is trusted for being here.

use std::path::{Path, PathBuf};

use sha2::Digest;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Certificates larger than this are none.
const MAX_BYTES: u64 = 64 * 1024;

pub fn directory() -> Option<PathBuf> {
    Some(dirs::cache_dir()?.join("pkcs11-manager").join("issuers"))
}

/// The certificates kept that have not expired.
pub fn load(directory: &Path, now: i64) -> Vec<Vec<u8>> {
    let Ok(entries) = std::fs::read_dir(directory) else { return Vec::new() };
    let mut found: Vec<(PathBuf, Vec<u8>)> = entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "cer") && e.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_BYTES))
        .filter_map(|e| Some((e.path(), std::fs::read(e.path()).ok()?)))
        .filter(|(_, der)| X509Certificate::from_der(der).is_ok_and(|(_, c)| c.validity().not_after.timestamp() >= now))
        .collect();
    found.sort();
    found.into_iter().map(|(_, der)| der).collect()
}

/// Keeps certificates. That it fails is no harm: they are downloaded again next time.
pub fn keep(directory: &Path, certificates: &[Vec<u8>]) {
    if certificates.is_empty() || std::fs::create_dir_all(directory).is_err() {
        return;
    }
    for der in certificates {
        let name: String = sha2::Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect();
        let _ = std::fs::write(directory.join(name).with_extension("cer"), der);
    }
}
