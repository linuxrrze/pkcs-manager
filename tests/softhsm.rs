//! End-to-end test of the backend against SoftHSM 2, with OpenSSL as the certificate authority
//! and as the judge of what we produce.
//!
//! Needs `openssl` and a SoftHSM module: `HSM_TEST_MODULE=/path/to/libsofthsm2.so`, or SoftHSM
//! installed in a usual place. Without them the test passes without doing anything.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkcs11_manager::backend::Backend;
use pkcs11_manager::model::*;
use pkcs11_manager::pubkey::{self, PublicKeyFormat};
use pkcs11_manager::trust::{self, ChainEnd, TrustStore};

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

fn contents(opened: Result<OpenedFile, String>) -> Vec<FileEntry> {
    match opened.unwrap() {
        OpenedFile::Contents { entries, .. } => entries,
        OpenedFile::NeedsPassword => panic!("a password is needed"),
    }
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
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));

    // A test CA
    openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650", "-subj", "/CN=Test Mail CA/O=Example"]);

    let mut backend = Backend::new();
    // The test CA is what "this computer trusts".
    backend.set_trust_store(TrustStore::from_pem(&std::fs::read_to_string(dir.join("ca.pem")).unwrap()));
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
    let rsa_id = backend.generate_key_pair(slot, KeySpec::Rsa(2048), "Ada Lovelace", false).unwrap();
    let ec_id = backend.generate_key_pair(slot, KeySpec::EcP256, "Ada EC", false).unwrap();
    let ec384_id = backend.generate_key_pair(slot, KeySpec::EcP384, "Ada EC 384", false).unwrap();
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
    let rsa_csr = backend.create_csr(slot, rsa.private_uid.unwrap(), &request, "").unwrap();
    let rsa_cert = issue(&dir, &rsa_csr, "rsa", "365");
    let shown = openssl(&dir, &["req", "-in", "rsa.csr", "-noout", "-text"]);
    for expected in ["CN=Ada Lovelace", "email:ada@example.org", "E-mail Protection", "Digital Signature, Non Repudiation, Key Encipherment", "C=DE"] {
        assert!(shown.replace(" = ", "=").contains(expected), "request lacks {expected}:\n{shown}");
    }
    let ec_csr = backend.create_csr(slot, ec.private_uid.unwrap(), &request, "").unwrap();
    let ec_cert = issue(&dir, &ec_csr, "ec", "20");
    let ec384 = view.keys.iter().find(|k| k.id == ec384_id).unwrap();
    let ec384_csr = backend.create_csr(slot, ec384.private_uid.unwrap(), &request, "").unwrap();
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
    // Fine for mail: the chain ends at the trusted CA, which is only not on the token yet (an
    // information, not a warning)
    assert_eq!(rsa_entry.verdict, Verdict::Ready, "{:#?}", rsa_entry.checks);
    assert!(rsa_entry.checks.iter().any(|c| c.title == "Trusted issuer"), "{:#?}", rsa_entry.checks);
    assert!(rsa_entry.checks.iter().any(|c| c.title == "Issuer not on the token"));
    assert_eq!(info.renewal.common_name, "Ada Lovelace");
    assert_eq!((info.renewal.email.as_str(), info.renewal.organization.as_str(), info.renewal.country.as_str()), ("ada@example.org", "Example Universität", "DE"));
    let ec_entry = view.certs.iter().find(|c| c.id == ec_id).unwrap();
    assert_eq!(ec_entry.verdict, Verdict::ReadyWithWarnings);
    assert!(ec_entry.checks.iter().any(|c| c.title == "Expires soon"));
    assert!(!ec_entry.checks.iter().any(|c| c.title.contains("MailCraft")));
    assert_eq!(view.keys.iter().find(|k| k.id == rsa_id).unwrap().certificate.as_deref(), Some("Ada Lovelace"));

    // Self-tests use the keys
    let checks = backend.self_test(slot, rsa_entry.uid, "").unwrap();
    assert_eq!(checks.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), vec!["Test signature verified", "Test decryption worked"]);
    let checks = backend.self_test(slot, ec_entry.uid, "").unwrap();
    assert_eq!(checks.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), vec!["Test signature verified"]);

    // A CA certificate is told apart, and makes "issuer on the token" true
    backend.import_certificates(slot, &std::fs::read(dir.join("ca.pem")).unwrap(), "").unwrap();
    let view = backend.token_view(slot).unwrap();
    let ca = view.certs.iter().find(|c| c.label == "Test Mail CA").unwrap();
    assert_eq!(ca.verdict, Verdict::Authority);
    assert!(ca.id.is_empty());
    assert!(view.certs.iter().find(|c| c.id == rsa_id).unwrap().checks.iter().any(|c| c.title == "Issuer on the token"));

    // Chains: what the same certificate looks like to computers that trust other authorities
    let now = pkcs11_manager::certinfo::now();
    let rsa_der = view.certs.iter().find(|c| c.id == rsa_id).unwrap().der.clone();
    let ca_der = ca.der.clone();
    let trusted = TrustStore::from_pem(&std::fs::read_to_string(dir.join("ca.pem")).unwrap());
    assert_eq!(trust::build(&rsa_der, &[], &trusted, now).end, ChainEnd::Trusted);
    assert_eq!(trust::build(&rsa_der, &[], &TrustStore::default(), now).end, ChainEnd::Incomplete("Test Mail CA".into()));
    assert_eq!(trust::build(&rsa_der, std::slice::from_ref(&ca_der), &TrustStore::default(), now).end, ChainEnd::UntrustedRoot);
    // An authority of the same name with another key did not sign it
    openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "fake.key", "-out", "fake.pem", "-days", "3650", "-subj", "/CN=Test Mail CA/O=Example"]);
    let fake = TrustStore::from_pem(&std::fs::read_to_string(dir.join("fake.pem")).unwrap());
    assert!(matches!(trust::build(&rsa_der, &[], &fake, now).end, ChainEnd::Broken(_)));
    // ... and an issuer that has expired is a problem even when it is trusted
    let later = now + 4000 * 86_400;
    assert_eq!(trust::build(&rsa_der, &[], &trusted, later).problems.len(), 1);

    // Revocation, with a list the test CA signs
    std::fs::write(dir.join("ca.cnf"), "[ca]\ndefault_ca = this\n[this]\ndatabase = index.txt\ndefault_md = sha256\ndefault_crl_days = 30\n").unwrap();
    std::fs::write(dir.join("index.txt"), "").unwrap();
    openssl(&dir, &["ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-gencrl", "-out", "empty.crl"]);
    openssl(&dir, &["ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-revoke", "ec.pem"]);
    openssl(&dir, &["ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-gencrl", "-out", "revoked.crl"]);
    openssl(&dir, &["crl", "-in", "revoked.crl", "-outform", "DER", "-out", "revoked.der"]);
    // The test certificates name no list, as OpenSSL was not asked to put one in
    let chain = trust::build(&rsa_der, &[], &trusted, now);
    let none = trust::revocation(&chain, now, &|_, _| panic!("nothing to fetch"));
    assert_eq!(none.len(), 1);
    assert!(none[0].title.ends_with("no revocation list"), "{none:#?}");
    // ... so issue two that do: one stays good, one is revoked
    std::fs::write(dir.join("crl.ext"), "crlDistributionPoints = URI:http://crl.test/list.crl\nsubjectAltName = email:ada@example.org\n").unwrap();
    for name in ["good", "bad"] {
        openssl(&dir, &["x509", "-req", "-in", "rsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "365", "-extfile", "crl.ext", "-out", &format!("{name}.pem")]);
    }
    openssl(&dir, &["ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-revoke", "bad.pem"]);
    openssl(&dir, &["ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-gencrl", "-out", "list.crl"]);
    let list_pem = std::fs::read(dir.join("list.crl")).unwrap();
    openssl(&dir, &["crl", "-in", "list.crl", "-outform", "DER", "-out", "list.der"]);
    let list_der = std::fs::read(dir.join("list.der")).unwrap();
    let der_of = |name: &str| pkcs11_manager::backend::read_certificates(&std::fs::read(dir.join(format!("{name}.pem"))).unwrap()).unwrap().remove(0);
    let good = trust::build(&der_of("good"), &[], &trusted, now);
    let bad = trust::build(&der_of("bad"), &[], &trusted, now);
    let serve_der = |url: &str, _: Option<&[u8]>| {
        assert_eq!(url, "http://crl.test/list.crl");
        Ok(list_der.clone())
    };
    let found = trust::revocation(&good, now, &serve_der);
    assert_eq!((found.len(), found[0].level), (1, Level::Ok), "{found:#?}");
    assert!(found[0].title.ends_with("not revoked") && found[0].detail.contains("2 revoked certificates"), "{found:#?}");
    let found = trust::revocation(&bad, now, &serve_der);
    assert_eq!(found[0].level, Level::Fail, "{found:#?}");
    assert!(found[0].title.ends_with("revoked"));
    // PEM lists are read too; a stale list is a warning, a forged or foreign one is not believed
    assert_eq!(trust::revocation(&bad, now, &|_, _| Ok(list_pem.clone()))[0].level, Level::Fail);
    assert_eq!(trust::revocation(&good, now + 60 * 86_400, &serve_der)[0].level, Level::Warn);
    let mut forged = list_der.clone();
    let end = forged.len() - 1;
    forged[end] ^= 1;
    assert_eq!(trust::revocation(&good, now, &|_, _| Ok(forged.clone()))[0].level, Level::Unknown);
    assert_eq!(trust::revocation(&good, now, &|_, _| Err("no network".into()))[0].level, Level::Unknown);
    // Without the issuer's certificate the list can be read but not verified
    let alone = trust::build(&der_of("good"), &[], &TrustStore::default(), now);
    assert_eq!(trust::revocation(&alone, now, &serve_der)[0].level, Level::Info);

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

    // A self-signed certificate: made on the token, accepted by OpenSSL, flagged as what it is
    let grace_id = backend.generate_key_pair(slot, KeySpec::EcP256, "Grace Hopper", false).unwrap();
    let view = backend.token_view(slot).unwrap();
    let grace_key = view.keys.iter().find(|k| k.id == grace_id).unwrap();
    let grace = CsrRequest { common_name: "Grace Hopper".into(), email: "grace@example.org".into(), smime_extensions: true, ..Default::default() };
    assert!(backend.create_self_signed(slot, grace_key.private_uid.unwrap(), &grace, 0, "").is_err());
    let message = backend.create_self_signed(slot, grace_key.private_uid.unwrap(), &grace, 400, "").unwrap();
    assert!(message.starts_with("Self-signed certificate for “Grace Hopper” created"), "{message}");
    let view = backend.token_view(slot).unwrap();
    let own = view.certs.iter().find(|c| c.id == grace_id).expect("the certificate is paired with its key");
    assert_eq!(own.verdict, Verdict::ReadyWithWarnings, "{:#?}", own.checks);
    assert!(own.checks.iter().any(|c| c.title == "Self-signed"));
    assert!(own.has_private_key && own.info.as_ref().unwrap().self_signed && !own.info.as_ref().unwrap().is_ca);
    std::fs::write(dir.join("own.pem"), pkcs11_manager::der::pem("CERTIFICATE", &own.der)).unwrap();
    let shown = openssl(&dir, &["verify", "-CAfile", "own.pem", "-check_ss_sig", "own.pem"]);
    assert!(shown.contains("own.pem: OK"), "{shown}");
    let shown = openssl(&dir, &["x509", "-in", "own.pem", "-noout", "-text"]);
    for expected in ["CA:FALSE", "email:grace@example.org", "E-mail Protection", "Subject Key Identifier", "Version: 3"] {
        assert!(shown.contains(expected), "certificate lacks {expected}:\n{shown}");
    }
    assert_eq!(backend.self_test(slot, own.uid, "").unwrap()[0].title, "Test signature verified");
    let own_uid = own.uid;
    let uids: Vec<u64> = grace_key.private_uid.into_iter().chain(grace_key.public_uid).chain([own_uid]).collect();
    backend.delete_objects(slot, &uids).unwrap();

    // Public keys in the forms other programs take: OpenSSL and ssh-keygen must agree
    let view = backend.token_view(slot).unwrap();
    for (id, file) in [(&rsa_id, "rsa"), (&ec_id, "ec"), (&ec384_id, "ec384")] {
        let key = &view.keys.iter().find(|k| &k.id == id).unwrap().algorithm;
        std::fs::write(dir.join(format!("{file}.pub.pem")), pubkey::export(key, PublicKeyFormat::Pem, "").unwrap()).unwrap();
        std::fs::write(dir.join(format!("{file}.pub.der")), pubkey::export(key, PublicKeyFormat::Der, "").unwrap()).unwrap();
        let from_request = openssl(&dir, &["req", "-in", &format!("{file}.csr"), "-noout", "-pubkey"]);
        assert_eq!(std::fs::read_to_string(dir.join(format!("{file}.pub.pem"))).unwrap().trim(), from_request.trim());
        openssl(&dir, &["pkey", "-pubin", "-inform", "DER", "-in", &format!("{file}.pub.der"), "-noout"]);
        let line = String::from_utf8(pubkey::export(key, PublicKeyFormat::OpenSsh, "ada").unwrap()).unwrap();
        if let Ok(output) = Command::new("ssh-keygen").args(["-i", "-m", "PKCS8", "-f", &format!("{file}.pub.pem")]).current_dir(&dir).output() {
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(line.trim_end(), format!("{} ada", String::from_utf8_lossy(&output.stdout).trim()));
        }
    }

    // An Ed25519 key: named, joined with its public half, exported as OpenSSL and OpenSSH write it
    if !view.key_specs().contains(&KeySpec::Ed25519) {
        eprintln!("Ed25519 not tested: this SoftHSM was built without it");
    } else {
        let ed_id = backend.generate_key_pair(slot, KeySpec::Ed25519, "Ada SSH", false).unwrap();
        let view = backend.token_view(slot).unwrap();
        let found: Vec<&KeyEntry> = view.keys.iter().filter(|k| k.id == ed_id).collect();
        assert_eq!(found.len(), 1, "both halves are one key: {found:#?}");
        let ed = found[0];
        assert_eq!(ed.kind, "Ed25519");
        assert!(ed.private_uid.is_some() && ed.public_uid.is_some() && ed.can_sign && ed.local && !ed.extractable && ed.sensitive);
        std::fs::write(dir.join("ed.pub.pem"), pubkey::export(&ed.algorithm, PublicKeyFormat::Pem, "").unwrap()).unwrap();
        let shown = openssl(&dir, &["pkey", "-pubin", "-in", "ed.pub.pem", "-noout", "-text"]);
        assert!(shown.to_uppercase().contains("ED25519"), "{shown}");
        // What OpenSSH itself reads from the token; before 10.1 it leaves such keys out
        let line = String::from_utf8(pubkey::export(&ed.algorithm, PublicKeyFormat::OpenSsh, "Ada SSH").unwrap()).unwrap();
        assert!(line.starts_with("ssh-ed25519 ") && line.ends_with(" Ada SSH\n"), "{line}");
        std::fs::write(dir.join("ed.pub"), &line).unwrap();
        if let Ok(output) = Command::new("ssh-keygen").args(["-l", "-f", "ed.pub"]).current_dir(&dir).output() {
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        }
        if let Ok(output) = Command::new("ssh-keygen").args(["-D", &module]).output() {
            let listed = String::from_utf8_lossy(&output.stdout).to_string();
            match listed.lines().find(|l| l.starts_with("ssh-ed25519 ")) {
                Some(theirs) => assert_eq!(theirs.split(' ').nth(1), line.split(' ').nth(1)),
                None => eprintln!("not compared: this ssh-keygen shows no Ed25519 key"),
            }
        }
        assert!(backend.create_csr(slot, ed.private_uid.unwrap(), &request, "").unwrap_err().contains("Ed25519"));
        let uids: Vec<u64> = ed.private_uid.into_iter().chain(ed.public_uid).collect();
        backend.delete_objects(slot, &uids).unwrap();
    }

    // A key that asks for the PIN on every use
    match backend.generate_key_pair(slot, KeySpec::Rsa(2048), "Careful", true) {
        Err(error) => eprintln!("PIN on every use not tested: {error}"),
        Ok(careful_id) => {
            let view = backend.token_view(slot).unwrap();
            let careful = view.keys.iter().find(|k| k.id == careful_id).unwrap();
            assert!(careful.always_authenticate);
            let uid = careful.private_uid.unwrap();
            assert_eq!(backend.create_csr(slot, uid, &request, "").unwrap_err(), "This key asks for the PIN before every use. Enter the PIN.");
            assert_eq!(backend.create_csr(slot, uid, &request, "000000").unwrap_err(), "The PIN is wrong.");
            // After a refused use the token is still usable
            let careful_csr = backend.create_csr(slot, uid, &request, "123456").unwrap();
            issue(&dir, &careful_csr, "careful", "365");
            backend.import_certificates(slot, &std::fs::read(dir.join("careful.pem")).unwrap(), "").unwrap();
            let view = backend.token_view(slot).unwrap();
            let cert = view.certs.iter().find(|c| c.id == careful_id).unwrap();
            assert!(backend.self_test(slot, cert.uid, "").is_err());
            assert_eq!(backend.self_test(slot, cert.uid, "000000").unwrap_err(), "The PIN is wrong.");
            let checks = backend.self_test(slot, cert.uid, "123456").unwrap();
            assert_eq!(checks[0].title, "Test signature verified", "{checks:#?}");
            assert!(checks.iter().all(|c| c.level != Level::Fail), "{checks:#?}");
            // Other keys are not disturbed by it
            assert_eq!(backend.self_test(slot, view.certs.iter().find(|c| c.id == rsa_id).unwrap().uid, "").unwrap().len(), 2);
            let key = view.keys.iter().find(|k| k.id == careful_id).unwrap();
            let uids: Vec<u64> = key.private_uid.into_iter().chain(key.public_uid).chain([cert.uid]).collect();
            backend.delete_objects(slot, &uids).unwrap();
        }
    }

    // PKCS#12 with an RSA key, its certificate and the CA
    openssl(&dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "bob.key", "-out", "bob.csr", "-subj", "/CN=Bob Example/emailAddress=bob@example.org", "-addext", "subjectAltName=email:bob@example.org", "-addext", "extendedKeyUsage=emailProtection"]);
    openssl(&dir, &["x509", "-req", "-in", "bob.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "365", "-copy_extensions", "copyall", "-out", "bob.pem"]);
    openssl(&dir, &["pkcs12", "-export", "-inkey", "bob.key", "-in", "bob.pem", "-certfile", "ca.pem", "-name", "Bob", "-passout", "pass:secret", "-out", "bob.p12"]);
    let p12 = std::fs::read(dir.join("bob.p12")).unwrap();
    assert!(backend.open_file(slot, &p12, "wrong").unwrap_err().contains("wrong password"));
    let all: Vec<Vec<u8>> = contents(backend.open_file(slot, &p12, "secret")).into_iter().map(|e| e.der).collect();
    let message = backend.import_file(slot, &p12, "secret", &all, "").unwrap().message;
    assert!(message.starts_with("Imported Bob until "), "{message}");
    let view = backend.token_view(slot).unwrap();
    let bob = view.certs.iter().find(|c| c.info.as_ref().unwrap().common_name == "Bob Example").unwrap();
    assert_eq!(bob.id, vec![4]);
    assert_eq!(bob.verdict, Verdict::Ready, "{:#?}", bob.checks);
    let bob_key = view.keys.iter().find(|k| k.id == bob.id).unwrap();
    assert!(bob_key.private_uid.is_some() && bob_key.public_uid.is_some() && !bob_key.local && !bob_key.extractable && bob_key.sensitive);
    assert_eq!(view.certs.iter().filter(|c| c.label == "Test Mail CA").count(), 1, "the CA is not imported twice");
    let checks = backend.self_test(slot, bob.uid, "").unwrap();
    assert!(checks.iter().all(|c| c.level == Level::Ok) && checks.len() == 2, "{checks:#?}");

    // PKCS#12 with an EC key
    openssl(&dir, &["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "eve.key", "-out", "eve.csr", "-subj", "/CN=Eve Example", "-addext", "subjectAltName=email:eve@example.org"]);
    openssl(&dir, &["x509", "-req", "-in", "eve.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "365", "-copy_extensions", "copyall", "-out", "eve.pem"]);
    openssl(&dir, &["pkcs12", "-export", "-inkey", "eve.key", "-in", "eve.pem", "-passout", "pass:", "-out", "eve.p12"]);
    let p12 = std::fs::read(dir.join("eve.p12")).unwrap();
    let all: Vec<Vec<u8>> = contents(backend.open_file(slot, &p12, "")).into_iter().map(|e| e.der).collect();
    backend.import_file(slot, &p12, "", &all, "").unwrap();
    let view = backend.token_view(slot).unwrap();
    let eve = view.certs.iter().find(|c| c.info.as_ref().unwrap().common_name == "Eve Example").unwrap();
    assert_eq!(view.keys.iter().find(|k| k.id == eve.id).unwrap().kind, "EC P-384");
    let checks = backend.self_test(slot, eve.uid, "").unwrap();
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

    // Several addresses in one request
    let view = backend.token_view(slot).unwrap();
    let rsa = view.keys.iter().find(|k| k.id == rsa_id).unwrap();
    let several = CsrRequest { common_name: "Ada Lovelace".into(), email: "ada@example.org, a.lovelace@example.org".into(), ..Default::default() };
    let several = backend.create_csr(slot, rsa.private_uid.unwrap(), &several, "").unwrap();
    std::fs::write(dir.join("several.csr"), several).unwrap();
    let shown = openssl(&dir, &["req", "-in", "several.csr", "-verify", "-noout", "-text"]);
    assert!(shown.contains("email:ada@example.org, email:a.lovelace@example.org"), "{shown}");

    // A missing issuer is downloaded to the token
    openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other.pem", "-days", "3650", "-subj", "/CN=Other CA"]);
    std::fs::write(dir.join("other.ext"), "authorityInfoAccess = caIssuers;URI:http://other.test/ca.cer\n").unwrap();
    openssl(&dir, &["x509", "-req", "-in", "several.csr", "-CA", "other.pem", "-CAkey", "other.key", "-CAcreateserial", "-days", "365", "-copy_extensions", "copyall", "-extfile", "other.ext", "-out", "other-ada.pem"]);
    backend.import_certificates(slot, &std::fs::read(dir.join("other-ada.pem")).unwrap(), "From elsewhere").unwrap();
    let elsewhere = |backend: &mut Backend| backend.token_view(slot).unwrap().certs.into_iter().find(|c| c.label == "From elsewhere").unwrap();
    let cert = elsewhere(&mut backend);
    assert!(cert.checks.iter().any(|c| c.finding == Finding::IssuerCanBeFetched), "{:#?}", cert.checks);
    assert_eq!(cert.info.as_ref().unwrap().renewal.email, "ada@example.org, a.lovelace@example.org");
    assert!(backend.fetch_issuers_with(slot, cert.uid, &|_, _| Err("no network".into())).unwrap_err().contains("no network"));

    // Remembered, it completes the chain, but is neither trusted nor on the token.
    let cache = dir.join("issuers");
    let other_ca = pkcs11_manager::backend::read_certificates(&std::fs::read(dir.join("other.pem")).unwrap()).unwrap().remove(0);
    backend.keep_issuers_in(Some(cache.clone()));
    assert!(!backend.remember_issuers(vec![cert.der.clone()]), "not an issuer");
    assert!(backend.remember_issuers(vec![other_ca.clone()]) && !backend.remember_issuers(vec![other_ca.clone()]));
    let cert = elsewhere(&mut backend);
    let has = |title: &str| cert.checks.iter().any(|c| c.title == title);
    assert!(has("Issuer not trusted here") && has("Issuer not on the token") && !has("Chain not complete"), "{:#?}", cert.checks);
    assert!(cert.checks.iter().any(|c| c.finding == Finding::IssuerCanBeStored));
    // It is kept for the next start, but not beyond its end; other files do no harm.
    std::fs::write(cache.join("broken.cer"), "nonsense").unwrap();
    assert_eq!(pkcs11_manager::issuers::load(&cache, pkcs11_manager::certinfo::now()), [other_ca]);
    assert!(pkcs11_manager::issuers::load(&cache, pkcs11_manager::certinfo::now() + 4000 * 86400).is_empty());

    let message = backend.fetch_issuers_with(slot, cert.uid, &|_, _| panic!("it was downloaded before")).unwrap();
    assert_eq!(message, "Imported Other CA.");
    let cert = elsewhere(&mut backend);
    assert!(!cert.checks.iter().any(|c| c.finding == Finding::IssuerCanBeFetched));
    assert!(cert.checks.iter().any(|c| c.title == "Issuer not trusted here") && cert.checks.iter().any(|c| c.title == "Issuer on the token"), "{:#?}", cert.checks);
    assert_eq!(backend.fetch_issuers_with(slot, cert.uid, &|_, _| panic!("nothing is missing")).unwrap_err(), "No issuer's certificate is missing.");

    backend.unload();
    let _ = std::fs::remove_dir_all(&dir);
}
