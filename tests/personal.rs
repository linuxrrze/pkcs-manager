//! What is said of certificates in Windows' store and of its list of intermediate authorities.
//! Needs `openssl`; the store itself is read only on Windows.

use std::path::Path;
use std::process::Command;

use pkcs11_manager::backend::read_certificates;
use pkcs11_manager::certinfo;
use pkcs11_manager::model::{Finding, FoundIn, LoginState, Verdict};
use pkcs11_manager::personal::{self, Certificate};
use pkcs11_manager::trust::{self, ChainEnd, TrustStore};

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl runs");
    assert!(output.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn certificates_in_windows() {
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-personal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.ext"), "basicConstraints = critical,CA:TRUE\n").unwrap();
    std::fs::write(dir.join("mail.ext"), "subjectAltName = email:ada@example.org\nextendedKeyUsage = emailProtection\nkeyUsage = digitalSignature,keyEncipherment\n").unwrap();
    openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem", "-days", "900", "-subj", "/CN=Root"]);
    for (name, issuer, extensions) in [("middle", "root", "ca.ext"), ("ada", "middle", "mail.ext"), ("bob", "middle", "mail.ext")] {
        openssl(&dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.csr"), "-subj", &format!("/CN={name}")]);
        openssl(&dir, &["x509", "-req", "-in", &format!("{name}.csr"), "-CA", &format!("{issuer}.pem"), "-CAkey", &format!("{issuer}.key"), "-CAcreateserial", "-days", "800", "-extfile", extensions, "-out", &format!("{name}.pem")]);
    }
    let text = |name: &str| std::fs::read_to_string(dir.join(format!("{name}.pem"))).unwrap();
    let der = |name: &str| read_certificates(text(name).as_bytes()).unwrap().remove(0);
    let now = certinfo::now();
    let (root, middle, ada) = (der("root"), der("middle"), der("ada"));

    // Windows' list completes the chain, but makes nothing trusted.
    let alone = TrustStore::from_pem(&text("root"));
    assert_eq!(trust::build(&ada, &[], &alone, now).end, ChainEnd::Incomplete("middle".into()));
    let mut store = alone.clone();
    store.add_windows([middle.clone(), middle.clone(), root.clone(), ada.clone()], now);
    let chain = trust::build(&ada, &[], &store, now);
    assert_eq!(chain.end, ChainEnd::Trusted);
    let links = trust::links(&chain, &[], &store);
    assert_eq!(links[1].sources, [FoundIn::WindowsIntermediate]);
    assert!(!links[1].trusted() && links[2].trusted());
    assert!(trust::issuer_on_token(&chain, false, &[], &store).iter().any(|c| c.finding == Finding::IssuerCanBeStored), "it can be put on a token");
    let mut untrusted = TrustStore::default();
    untrusted.add_windows([middle.clone(), root], now);
    assert_eq!(trust::build(&ada, &[], &untrusted, now).end, ChainEnd::Incomplete("Root".into()), "a root there is none");
    let mut late = alone;
    late.add_windows([middle.clone()], now + 900 * 86_400);
    assert_eq!(trust::build(&ada, &[], &late, now).end, ChainEnd::Incomplete("middle".into()), "expired ones are left out");

    // The user's own certificates
    let own = |name: &str, key: Option<&str>| Certificate { der: der(name), name: format!("{name}'s"), key: key.map(str::to_string) };
    let found = [own("middle", None), own("bob", None), own("ada", Some("Key Storage Provider"))];
    let view = personal::view(&found, &store, now);
    assert!(view.read_only && view.login == LoginState::Public && view.keys.is_empty() && view.slot_id == personal::SLOT);
    let cert = |name: &str| view.certs.iter().find(|c| c.label == format!("{name}'s")).unwrap();
    assert_eq!((cert("ada").verdict, cert("ada").has_private_key), (Verdict::Ready, true), "{:#?}", cert("ada").checks);
    assert_eq!(cert("ada").chain[1].sources, [FoundIn::Personal, FoundIn::WindowsIntermediate]);
    assert!(cert("ada").info.as_ref().unwrap().extra.iter().any(|(_, value)| value == "Key Storage Provider"));
    assert_eq!((cert("bob").verdict, cert("bob").has_private_key), (Verdict::NotUsable, false));
    assert!(cert("bob").checks.iter().any(|c| c.finding == Finding::NoPrivateKey));
    assert_eq!(cert("middle").verdict, Verdict::Authority);
    assert_eq!(view.certs.last().unwrap().label, "middle's", "authorities come last");
    for check in view.certs.iter().flat_map(|c| &c.checks) {
        assert!(!format!("{} {}", check.title, check.detail).contains("token"), "{check:?}");
    }
    let broken = personal::view(&[Certificate { der: vec![1, 2, 3], name: String::new(), key: None }], &store, now);
    assert_eq!(broken.certs[0].verdict, Verdict::NotUsable);
    std::fs::remove_dir_all(&dir).unwrap();
}
