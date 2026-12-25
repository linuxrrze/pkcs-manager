//! The authorities of the system and those Mozilla trusts for mail, with a real issuer.

use std::path::Path;

use pkcs11_manager::trust::{self, ChainEnd, TrustStore};
use pkcs11_manager::{backend, certinfo};

const PLACES: [&str; 4] = ["/usr/lib/x86_64-linux-gnu/libnssckbi.so", "/usr/lib/aarch64-linux-gnu/libnssckbi.so", "/usr/lib/x86_64-linux-gnu/nss/libnssckbi.so", "/usr/lib64/libnssckbi.so"];

#[test]
fn mail_authorities_come_from_mozilla() {
    let Some(module) = PLACES.iter().map(Path::new).find(|p| p.is_file()) else {
        eprintln!("skipped: no libnssckbi.so");
        return;
    };
    // Issued by "HARICA Client RSA Root CA 2021", which Ubuntu's ca-certificates leaves out
    let issuer = backend::read_certificates(include_bytes!("data/harica-geant-smime-r1.pem")).unwrap().remove(0);
    let end = |store: &TrustStore| trust::build(&issuer, &[], store, certinfo::now()).end;

    let mozilla = TrustStore::mozilla(module).unwrap();
    assert!(mozilla.len() > 50, "{} authorities", mozilla.len());
    assert_eq!(end(&mozilla), ChainEnd::Trusted);
    // Asked again, as it was let go properly
    assert_eq!(TrustStore::mozilla(module).unwrap().len(), mozilla.len());

    // Only authorities trusted for mail: this one is for web servers.
    let names = mozilla.names();
    assert!(names.iter().any(|n| n == "HARICA Client RSA Root CA 2021"));
    assert!(!names.iter().any(|n| n == "HARICA TLS RSA Root CA 2021"));
    // Mozilla no longer trusts what this one issues.
    assert!(!names.iter().any(|n| n == "GLOBALTRUST 2020"));

    std::env::remove_var("SSL_CERT_FILE");
    let system = TrustStore::system();
    assert!(system.len() >= mozilla.len());
    assert_eq!(end(&system), ChainEnd::Trusted);

    // A list that was named is the only one.
    let file = std::env::temp_dir().join(format!("pkcs11-manager-trust-{}.pem", std::process::id()));
    std::fs::write(&file, include_bytes!("data/harica-geant-smime-r1.pem")).unwrap();
    std::env::set_var("SSL_CERT_FILE", &file);
    let named = TrustStore::system();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(named.len(), 1);
}
