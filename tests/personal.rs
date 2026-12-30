//! What is said of certificates in Windows' store and of its list of intermediate authorities.
//! Also the rules for changing the store, with a stand-in for it: the real one is only on
//! Windows, where tests in `src/windows.rs` write to it. Needs `openssl`.

mod stand_in;

use std::path::Path;
use std::process::Command;

use pkcs11_manager::backend::read_certificates;
use pkcs11_manager::certinfo;
use pkcs11_manager::model::{FileEntry, FileRole, Finding, FoundIn, LoginState, OpenedFile, Verdict};
use pkcs11_manager::personal::{self, Certificate, Key};
use pkcs11_manager::trust::{self, ChainEnd, TrustStore};
use stand_in::{StandIn, KEEPER};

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
    let own = |name: &str, key: Option<&str>| Certificate { der: der(name), name: format!("{name}'s"), key: key.map(|provider| Key { provider: provider.into(), container: format!("{name}-key") }) };
    let found = [own("middle", None), own("bob", None), own("ada", Some("Key Storage Provider"))];
    let view = personal::view(&found, &store, now);
    assert!(!view.read_only && view.login == LoginState::Public && view.keys.is_empty() && view.slot_id == personal::SLOT);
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

    // Importing a file with a key, its issuer and the root
    std::fs::write(dir.join("chain.pem"), text("middle") + &text("root")).unwrap();
    openssl(&dir, &["pkcs12", "-export", "-inkey", "ada.key", "-in", "ada.pem", "-certfile", "chain.pem", "-name", "Ada", "-passout", "pass:secret", "-out", "ada.p12"]);
    let file = std::fs::read(dir.join("ada.p12")).unwrap();
    let (root, middle, bob) = (der("root"), der("middle"), der("bob"));
    let windows = StandIn::default();
    let entries = |file: &[u8], password: &str| -> Vec<FileEntry> {
        match personal::open_file(&windows, &store, file, password).unwrap() {
            OpenedFile::Contents { entries, .. } => entries,
            OpenedFile::NeedsPassword => Vec::new(),
        }
    };
    assert_eq!(entries(&file, ""), [], "it needs its password");
    let roles: Vec<_> = entries(&file, "secret").iter().map(|e| (e.role, e.on_token)).collect();
    assert_eq!(roles, [(FileRole::WithKey, false), (FileRole::Intermediate, false), (FileRole::Root, false)]);
    assert!(personal::import(&windows, &file, "secret", &[]).is_err());
    assert!(personal::import(&windows, &file, "secret", std::slice::from_ref(&root)).is_err(), "never a root");
    assert!(windows.0.lock().unwrap().own.is_empty() && windows.0.lock().unwrap().intermediates.is_empty());
    let imported = personal::import(&windows, &file, "secret", &[ada.clone(), middle.clone(), root.clone()]).unwrap();
    assert!(!imported.complete && imported.message.contains("Root"), "{}", imported.message);
    assert_eq!(windows.0.lock().unwrap().intermediates, std::slice::from_ref(&middle));
    assert!(entries(&file, "secret").iter().all(|e| e.on_token == (e.role != FileRole::Root)), "what is there is known");
    let again = personal::import(&windows, &file, "secret", &[ada.clone(), middle.clone()]).unwrap();
    assert!(again.complete && again.message.contains("already"), "{}", again.message);
    // One without a key
    assert_eq!(entries(text("bob").as_bytes(), "")[0].role, FileRole::WithoutKey);
    personal::import(&windows, text("bob").as_bytes(), "", std::slice::from_ref(&bob)).unwrap();
    assert_eq!(windows.0.lock().unwrap().own.len(), 2);

    // Deleting: a key goes only if Windows itself keeps it, and for one certificate
    let with = |provider: &str, container: &str, der: &Vec<u8>| Certificate { der: der.clone(), name: String::new(), key: Some(Key { provider: provider.into(), container: container.into() }) };
    let mine = with(KEEPER, "one", &ada);
    assert!(personal::key_can_go(&[mine.clone(), with(KEEPER, "two", &bob)], &mine));
    assert!(!personal::key_can_go(&[mine.clone(), with("Another", "ONE", &bob)], &mine), "shared");
    for other in [with("Microsoft Base Smart Card Crypto Provider", "one", &ada), with("Microsoft Smart Card Key Storage Provider", "one", &ada), with("Vendor", "one", &ada), with(KEEPER, "", &ada)] {
        assert!(!personal::key_can_go(std::slice::from_ref(&other), &other), "{other:?}");
        windows.0.lock().unwrap().own = vec![other];
        assert!(personal::delete(&windows, &ada, true).is_err());
        assert_eq!(windows.0.lock().unwrap().own.len(), 1, "both stay");
    }
    personal::delete(&windows, &ada, false).unwrap();
    assert_eq!(windows.0.lock().unwrap().keys.len(), 1, "the key stays");
    personal::import(&windows, text("ada").as_bytes(), "", std::slice::from_ref(&ada)).unwrap();
    assert!(windows.0.lock().unwrap().own[0].key.is_some(), "and is found again");
    personal::delete(&windows, &ada, true).unwrap();
    assert!(windows.0.lock().unwrap().keys.is_empty());
    assert!(personal::delete(&windows, &ada, false).is_err(), "gone already");
    std::fs::remove_dir_all(&dir).unwrap();
}
