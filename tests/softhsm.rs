//! End-to-end test of the backend against SoftHSM 2, with OpenSSL as the certificate authority
//! and as the judge of what we produce.
//!
//! Needs `openssl` and a SoftHSM module: `HSM_TEST_MODULE=/path/to/libsofthsm2.so`, or SoftHSM
//! installed in a usual place. Without them the test passes without doing anything.

use std::path::{Path, PathBuf};
use std::process::Command;

use hsm_manager::backend::Backend;
use hsm_manager::model::*;

fn module() -> Option<String> {
    if let Ok(path) = std::env::var("HSM_TEST_MODULE") {
        return Some(path);
    }
    ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/usr/lib64/pkcs11/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so"]
        .iter()
        .find(|p| Path::new(p).is_file())
        .map(|p| p.to_string())
}

fn openssl(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl runs");
    assert!(output.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).to_string() + &String::from_utf8_lossy(&output.stderr)
}

/// Signs a request with the test CA, copying the extensions the request asks for.
fn issue(dir: &Path, csr_pem: &str, name: &str, days: &str) -> PathBuf {
    std::fs::write(dir.join(format!("{name}.csr")), csr_pem).unwrap();
    openssl(dir, &["req", "-in", &format!("{name}.csr"), "-verify", "-noout"]);
    openssl(
        dir,
        &["x509", "-req", "-in", &format!("{name}.csr"), "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", days, "-copy_extensions", "copyall", "-out", &format!("{name}.pem")],
    );
    dir.join(format!("{name}.pem"))
}

fn token_slot(backend: &mut Backend, label: &str) -> u64 {
    backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == label)).expect("token is listed").slot_id
}

#[test]
fn full_life_cycle() {
    let Some(module) = module() else {
        eprintln!("skipped: no SoftHSM module found");
        return;
    };
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipped: no openssl");
        return;
    }
    let dir = std::env::temp_dir().join(format!("hsm-manager-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));

    // A test CA
    openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650", "-subj", "/CN=Test Mail CA/O=Example"]);

    let mut backend = Backend::new();
    let info = backend.load_module(&module).unwrap();
    assert!(!info.cryptoki_version.is_empty());

    // Initialise the empty slot
    let slots = backend.slots().unwrap();
    let empty = slots.iter().find(|s| s.token.as_ref().is_some_and(|t| !t.initialized)).expect("SoftHSM offers an uninitialised slot");
    backend.init_token(empty.slot_id, "87654321", "Test Token", "123456").unwrap();
    let slot = token_slot(&mut backend, "Test Token");

    // Locked: nothing private to see, wrong PIN explained
    let view = backend.token_view(slot).unwrap();
    assert_eq!(view.login, LoginState::Public);
    assert!(view.certs.is_empty() && view.keys.is_empty());
    assert!(!view.mechanisms.is_empty());
    assert_eq!(backend.login(slot, "000000", false).unwrap_err(), "The PIN is wrong.");
    backend.login(slot, "123456", false).unwrap();
    assert_eq!(backend.token_view(slot).unwrap().login, LoginState::User);

    // Generate keys
    let rsa_id = backend.generate_key_pair(slot, KeySpec::Rsa(2048), "Ada Lovelace").unwrap();
    let ec_id = backend.generate_key_pair(slot, KeySpec::EcP256, "Ada EC").unwrap();
    let ec384_id = backend.generate_key_pair(slot, KeySpec::EcP384, "Ada EC 384").unwrap();
    assert_eq!((rsa_id.clone(), ec_id.clone(), ec384_id.clone()), (vec![1], vec![2], vec![3]));
    let view = backend.token_view(slot).unwrap();
    assert_eq!(view.keys.len(), 3);
    let rsa = view.keys.iter().find(|k| k.id == rsa_id).unwrap();
    assert_eq!(rsa.kind, "RSA 2048");
    assert!(rsa.private_uid.is_some() && rsa.public_uid.is_some() && rsa.can_sign && rsa.can_decrypt && rsa.local && !rsa.extractable);
    let ec = view.keys.iter().find(|k| k.id == ec_id).unwrap();
    assert_eq!(ec.kind, "EC P-256");
    assert!(ec.private_uid.is_some() && ec.public_uid.is_some());

    // Requests: OpenSSL must accept their signatures and see what we asked for
    let request = CsrRequest {
        common_name: "Ada Lovelace".into(),
        email: "ada@example.org".into(),
        organization: "Example Universität".into(),
        country: "de".into(),
        smime_extensions: true,
        ..Default::default()
    };
    let rsa_csr = backend.create_csr(slot, rsa.private_uid.unwrap(), &request).unwrap();
    let rsa_cert = issue(&dir, &rsa_csr, "rsa", "365");
    let shown = openssl(&dir, &["req", "-in", "rsa.csr", "-noout", "-text"]);
    for expected in ["CN=Ada Lovelace", "email:ada@example.org", "E-mail Protection", "Digital Signature, Non Repudiation, Key Encipherment", "C=DE"] {
        assert!(shown.replace(" = ", "=").contains(expected), "request lacks {expected}:\n{shown}");
    }
    let ec_csr = backend.create_csr(slot, ec.private_uid.unwrap(), &request).unwrap();
    let ec_cert = issue(&dir, &ec_csr, "ec", "20");
    let ec384 = view.keys.iter().find(|k| k.id == ec384_id).unwrap();
    let ec384_csr = backend.create_csr(slot, ec384.private_uid.unwrap(), &request).unwrap();
    issue(&dir, &ec384_csr, "ec384", "365");

    // Import the issued certificates: each finds its key
    let message = backend.import_certificates(slot, &std::fs::read(&rsa_cert).unwrap(), "").unwrap();
    assert!(message.contains("paired with its key"), "{message}");
    backend.import_certificates(slot, &std::fs::read(&ec_cert).unwrap(), "").unwrap();
    assert!(backend.import_certificates(slot, &std::fs::read(&rsa_cert).unwrap(), "").unwrap().starts_with("Nothing imported"));
    let view = backend.token_view(slot).unwrap();
    assert_eq!(view.certs.len(), 2);
    let rsa_entry = view.certs.iter().find(|c| c.id == rsa_id).unwrap();
    let info = rsa_entry.info.as_ref().unwrap();
    assert_eq!(info.common_name, "Ada Lovelace");
    assert_eq!(info.emails, vec!["ada@example.org"]);
    assert!(rsa_entry.has_private_key);
    // Fine for mail; only the issuer is not on the token yet (an information, not a warning)
    assert_eq!(rsa_entry.verdict, Verdict::Ready, "{:#?}", rsa_entry.checks);
    let ec_entry = view.certs.iter().find(|c| c.id == ec_id).unwrap();
    assert_eq!(ec_entry.verdict, Verdict::ReadyWithWarnings);
    assert!(ec_entry.checks.iter().any(|c| c.title == "Expires soon"));
    assert!(ec_entry.checks.iter().any(|c| c.title == "Signing only with MailCraft"));
    assert_eq!(view.keys.iter().find(|k| k.id == rsa_id).unwrap().certificate.as_deref(), Some("Ada Lovelace"));

    // Self-tests use the keys
    let checks = backend.self_test(slot, rsa_entry.uid).unwrap();
    assert_eq!(checks.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), vec!["Test signature verified", "Test decryption worked"]);
    let checks = backend.self_test(slot, ec_entry.uid).unwrap();
    assert_eq!(checks.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), vec!["Test signature verified"]);

    // A CA certificate is told apart, and makes "issuer on the token" true
    backend.import_certificates(slot, &std::fs::read(dir.join("ca.pem")).unwrap(), "").unwrap();
    let view = backend.token_view(slot).unwrap();
    let ca = view.certs.iter().find(|c| c.label == "Test Mail CA").unwrap();
    assert_eq!(ca.verdict, Verdict::Authority);
    assert!(ca.id.is_empty());
    assert!(view.certs.iter().find(|c| c.id == rsa_id).unwrap().checks.iter().any(|c| c.title == "Issuer on the token"));

    // Break the pairing, see it noticed, repair it
    let uid = view.certs.iter().find(|c| c.id == rsa_id).unwrap().uid;
    backend.update_objects(slot, &[uid], Some("Renamed"), Some(&[0x77])).unwrap();
    let view = backend.token_view(slot).unwrap();
    let broken = view.certs.iter().find(|c| c.label == "Renamed").unwrap();
    assert_eq!(broken.verdict, Verdict::NotUsable);
    assert_eq!(broken.checks[0].title, "Private key has a different ID");
    backend.repair_pairing(slot, broken.uid).unwrap();
    let view = backend.token_view(slot).unwrap();
    let repaired = view.certs.iter().find(|c| c.label == "Renamed").unwrap();
    assert_eq!(repaired.id, rsa_id);
    assert_eq!(repaired.verdict, Verdict::Ready);

    // PKCS#12 with an RSA key, its certificate and the CA
    openssl(&dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "bob.key", "-out", "bob.csr", "-subj", "/CN=Bob Example/emailAddress=bob@example.org", "-addext", "subjectAltName=email:bob@example.org", "-addext", "extendedKeyUsage=emailProtection"]);
    openssl(&dir, &["x509", "-req", "-in", "bob.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "365", "-copy_extensions", "copyall", "-out", "bob.pem"]);
    openssl(&dir, &["pkcs12", "-export", "-inkey", "bob.key", "-in", "bob.pem", "-certfile", "ca.pem", "-name", "Bob", "-passout", "pass:secret", "-out", "bob.p12"]);
    let p12 = std::fs::read(dir.join("bob.p12")).unwrap();
    assert!(backend.import_p12(slot, &p12, "wrong", true).unwrap_err().contains("wrong password"));
    let message = backend.import_p12(slot, &p12, "secret", true).unwrap();
    assert!(message.starts_with("Imported Bob until "), "{message}");
    let view = backend.token_view(slot).unwrap();
    let bob = view.certs.iter().find(|c| c.info.as_ref().unwrap().common_name == "Bob Example").unwrap();
    assert_eq!(bob.id, vec![4]);
    assert_eq!(bob.verdict, Verdict::Ready, "{:#?}", bob.checks);
    let bob_key = view.keys.iter().find(|k| k.id == bob.id).unwrap();
    assert!(bob_key.private_uid.is_some() && bob_key.public_uid.is_some() && !bob_key.local && !bob_key.extractable && bob_key.sensitive);
    assert_eq!(view.certs.iter().filter(|c| c.label == "Test Mail CA").count(), 1, "the CA is not imported twice");
    let checks = backend.self_test(slot, bob.uid).unwrap();
    assert!(checks.iter().all(|c| c.level == Level::Ok) && checks.len() == 2, "{checks:#?}");

    // PKCS#12 with an EC key
    openssl(&dir, &["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "eve.key", "-out", "eve.csr", "-subj", "/CN=Eve Example", "-addext", "subjectAltName=email:eve@example.org"]);
    openssl(&dir, &["x509", "-req", "-in", "eve.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "365", "-copy_extensions", "copyall", "-out", "eve.pem"]);
    openssl(&dir, &["pkcs12", "-export", "-inkey", "eve.key", "-in", "eve.pem", "-passout", "pass:", "-out", "eve.p12"]);
    backend.import_p12(slot, &std::fs::read(dir.join("eve.p12")).unwrap(), "", false).unwrap();
    let view = backend.token_view(slot).unwrap();
    let eve = view.certs.iter().find(|c| c.info.as_ref().unwrap().common_name == "Eve Example").unwrap();
    assert_eq!(view.keys.iter().find(|k| k.id == eve.id).unwrap().kind, "EC P-384");
    let checks = backend.self_test(slot, eve.uid).unwrap();
    assert_eq!(checks[0].title, "Test signature verified");

    // Delete a key pair with its certificate
    let ec_key = view.keys.iter().find(|k| k.id == ec_id).unwrap();
    let ec_cert_uid = view.certs.iter().find(|c| c.id == ec_id).unwrap().uid;
    backend.delete_objects(slot, &[ec_key.private_uid.unwrap(), ec_key.public_uid.unwrap(), ec_cert_uid]).unwrap();
    let view = backend.token_view(slot).unwrap();
    assert!(!view.keys.iter().any(|k| k.id == ec_id) && !view.certs.iter().any(|c| c.id == ec_id));

    // Locking hides the private keys; certificates then say so
    backend.logout(slot).unwrap();
    let view = backend.token_view(slot).unwrap();
    assert_eq!(view.login, LoginState::Public);
    assert!(view.keys.iter().all(|k| k.private_uid.is_none()));
    assert_eq!(view.certs.iter().find(|c| c.id == rsa_id).unwrap().verdict, Verdict::Locked);

    // PINs
    backend.change_pin(slot, "123456", "654321", false).unwrap();
    assert!(backend.login(slot, "123456", false).is_err());
    backend.login(slot, "654321", false).unwrap();
    backend.unblock_pin(slot, "87654321", "111111").unwrap();
    assert_eq!(backend.token_view(slot).unwrap().login, LoginState::Public);
    backend.login(slot, "111111", false).unwrap();
    backend.change_pin(slot, "87654321", "12345678", true).unwrap();
    assert!(backend.unblock_pin(slot, "87654321", "222222").is_err());
    backend.unblock_pin(slot, "12345678", "222222").unwrap();
    backend.login(slot, "222222", false).unwrap();
    assert_eq!(backend.token_view(slot).unwrap().certs.len(), 4);

    backend.unload();
    let _ = std::fs::remove_dir_all(&dir);
}
