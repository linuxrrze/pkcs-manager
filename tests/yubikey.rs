//! Initialising a YubiKey through Yubico's module, which resets it to factory PINs and cannot
//! set a PIN as other modules do. A stand-in made of SoftHSM behaves the same way. Needs a C
//! compiler and SoftHSM, as in `softhsm.rs`; otherwise it does nothing.
//!
//! Then making keys and importing certificates, against a stand-in with the rules of Yubico's
//! module for that (`data/ykcs11.c`). It needs the `openssl` program too.

use std::path::Path;
use std::process::Command;

use pkcs11_manager::backend::Backend;
use pkcs11_manager::model::*;
use pkcs11_manager::piv::{self, Admin, Content, Target};

/// Initialising keeps the name and leaves the PIN at 123456; C_InitPIN is not supported.
const STAND_IN: &str = r#"
#include <dlfcn.h>
#include <string.h>
typedef unsigned long U;
static void *list[69], *real[69];
static U no_init_pin(U session, char *pin, U length) { return 0x54; }
static U reset(U slot, char *so, U length, char *label) {
    char name[33];
    U session, result;
    memset(name, ' ', 32);
    memcpy(name, "YubiKey PIV", 11);
    if ((result = ((U (*)(U, char *, U, char *))real[10])(slot, so, length, name))) return result;
    if ((result = ((U (*)(U, U, void *, void *, U *))real[13])(slot, 6, 0, 0, &session))) return result;
    if (!(result = ((U (*)(U, U, char *, U))real[19])(session, 0, so, length))) result = ((U (*)(U, char *, U))real[11])(session, "123456", 6);
    ((U (*)(U))real[14])(session);
    return result;
}
U C_GetFunctionList(void ***out) {
    void **functions;
    void *module = dlopen(MODULE, RTLD_NOW);
    if (!module) return 5;
    ((U (*)(void ***))dlsym(module, "C_GetFunctionList"))(&functions);
    memcpy(real, functions, sizeof real);
    memcpy(list, functions, sizeof list);
    list[10] = (void *)reset;
    list[11] = (void *)no_init_pin;
    *out = list;
    return 0;
}
"#;

/// SoftHSM, if it is there and a stand-in can be built from it.
fn module() -> Option<String> {
    let usual = ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/usr/lib64/pkcs11/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so"];
    let Some(module) = std::env::var("HSM_TEST_MODULE").ok().or_else(|| usual.iter().find(|p| Path::new(p).is_file()).map(|p| p.to_string())) else {
        eprintln!("skipped: no SoftHSM module found");
        return None;
    };
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipped: no C compiler");
        return None;
    }
    Some(module)
}

/// The two tests set `SOFTHSM2_CONF`, so one waits for the other.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn a_reset_ends_with_the_chosen_pin() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(module) = module() else { return };
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-yubikey-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));
    let slot_of = |backend: &mut Backend| backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == "YubiKey PIV")).unwrap().slot_id;

    // As it comes to us: in use, with a PIN and a key
    let mut backend = Backend::new();
    backend.load_module(&module).unwrap();
    let empty = backend.slots().unwrap()[0].slot_id;
    backend.init_token(empty, "0102030405", "YubiKey PIV", "111111").unwrap();
    backend.unload();

    std::fs::write(dir.join("standin.c"), STAND_IN).unwrap();
    let built = Command::new("cc").args(["-shared", "-fPIC", "-w", &format!("-DMODULE=\"{module}\""), "-o", "libykcs11.so", "standin.c", "-ldl"]).current_dir(&dir).status().unwrap();
    assert!(built.success());
    let mut backend = Backend::new();
    backend.load_module(dir.join("libykcs11.so").to_str().unwrap()).unwrap();
    let slot = slot_of(&mut backend);
    backend.login(slot, "111111", false).unwrap();
    backend.generate_key_pair(slot, KeySpec::EcP256, "Old", false).unwrap();

    // Nothing is erased for a PIN the YubiKey would not take, or with a wrong management key
    assert!(backend.init_token(slot, "0102030405", "", "12345").unwrap_err().contains("6 to 8"));
    assert!(backend.init_token(slot, "0102030405", "", "123456789").is_err());
    assert!(backend.init_token(slot, "0504030201", "", "222222").is_err());
    backend.login(slot, "111111", false).unwrap();
    assert_eq!(backend.token_view(slot).unwrap().keys.len(), 1);

    backend.init_token(slot, "0102030405", "", "222222").unwrap();
    assert!(backend.login(slot, "123456", false).is_err());
    backend.login(slot, "222222", false).unwrap();
    let view = backend.token_view(slot).unwrap();
    assert_eq!((view.login, view.keys.len()), (LoginState::User, 0));
    backend.unload();
    let _ = std::fs::remove_dir_all(&dir);
}

const KEY: &str = "01020304 05060708 01020304 05060708 01020304 05060708";
const PIN: &str = "111111";

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl runs");
    assert!(output.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

/// The stand-in with an unlocked token, built with `options`.
fn yubikey(module: &str, dir: &Path, options: &[&str]) -> (Backend, u64) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));
    let mut backend = Backend::new();
    backend.load_module(module).unwrap();
    let empty = backend.slots().unwrap()[0].slot_id;
    backend.init_token(empty, "0102030405", "YubiKey PIV", PIN).unwrap();
    backend.unload();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/ykcs11.c");
    let built = Command::new("cc").args(["-shared", "-fPIC", &format!("-DMODULE=\"{module}\"")]).args(options).args(["-o", "libykcs11.so", source.to_str().unwrap(), "-ldl"]).current_dir(dir).status().unwrap();
    assert!(built.success());
    backend.load_module(dir.join("libykcs11.so").to_str().unwrap()).unwrap();
    let slot = backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| t.initialized)).unwrap().slot_id;
    backend.login(slot, PIN, false).unwrap();
    (backend, slot)
}

fn content(view: &TokenView, id: u8) -> Content {
    piv::slots(view).into_iter().find(|s| s.id == id).unwrap().content
}

fn modulus(view: &TokenView, id: u8) -> KeyAlgorithm {
    view.keys.iter().find(|k| k.id == [id]).unwrap().algorithm.clone()
}

fn entries(opened: OpenedFile) -> Vec<FileEntry> {
    match opened {
        OpenedFile::Contents { entries, .. } => entries,
        OpenedFile::NeedsPassword => panic!("needs a password"),
    }
}

#[test]
fn keys_and_certificates_go_into_slots() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(module) = module() else { return };
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-piv-{}", std::process::id()));
    let (mut backend, slot) = yubikey(&module, &dir, &[]);
    let admin = Admin { management_key: KEY, pin: PIN };
    let empty = |id| Target { id, agreed: Content::Empty };
    let view = backend.token_view(slot).unwrap();
    assert_eq!(view.yubikey, Some((5, 71)));
    assert!(piv::slots(&view).iter().all(|s| s.content == Content::Empty));

    // The plain way of other tokens is refused, with a reason
    assert!(backend.generate_key_pair(slot, KeySpec::EcP256, "Plain", false).unwrap_err().contains("management key"));

    // Nothing is made, and the token stays unlocked, with a wrong or missing management key
    let wrong = "ff".repeat(24);
    for (key, reason) in [(wrong.as_str(), "management key is wrong"), ("", "in place of its management key"), ("12345678", "neither the PIN nor the PUK")] {
        let error = backend.generate_on_yubikey(slot, KeySpec::EcP256, &empty(1), false, &Admin { management_key: key, pin: PIN }).unwrap_err();
        assert!(error.contains(reason), "{error}");
        let view = backend.token_view(slot).unwrap();
        assert_eq!((view.login, view.keys.len(), view.certs.len()), (LoginState::User, 0, 0));
    }
    // A wrong PIN is noticed before anything is made
    assert!(backend.generate_on_yubikey(slot, KeySpec::EcP256, &empty(1), false, &Admin { management_key: KEY, pin: "999999" }).unwrap_err().contains("PIN is wrong"));
    backend.login(slot, PIN, false).unwrap();
    assert!(backend.token_view(slot).unwrap().keys.is_empty());
    // Neither the attestation key nor a slot that does not exist
    assert!(backend.generate_on_yubikey(slot, KeySpec::EcP256, &empty(25), false, &admin).is_err());
    assert!(backend.generate_on_yubikey(slot, KeySpec::EcP256, &empty(26), false, &admin).is_err());

    // A new key: its placeholder says so, and what attests the key is not listed
    assert_eq!(backend.generate_on_yubikey(slot, KeySpec::Rsa(2048), &empty(1), false, &admin).unwrap(), [1]);
    let view = backend.token_view(slot).unwrap();
    assert_eq!((view.login, view.keys.len(), view.certs.len()), (LoginState::User, 1, 1));
    assert_eq!(view.certs[0].verdict, Verdict::Placeholder);
    assert_eq!(view.keys[0].certificate, None);
    let entry = backend.slots().unwrap().into_iter().find(|s| s.slot_id == slot).unwrap();
    assert_eq!(backend.count_certificates(&entry), Some(1));
    let made = modulus(&view, 1);

    // It is not overwritten unasked, nor if something else was shown
    for agreed in [Content::Empty, Content::Used("something else".into())] {
        assert!(backend.generate_on_yubikey(slot, KeySpec::EcP256, &Target { id: 1, agreed }, false, &admin).unwrap_err().contains("9a"));
    }
    assert_eq!(modulus(&backend.token_view(slot).unwrap(), 1), made);

    // The request, and the certificate that comes back
    let view = backend.token_view(slot).unwrap();
    let request = CsrRequest { common_name: "Ada Lovelace".into(), email: "ada@example.org".into(), smime_extensions: true, ..Default::default() };
    let csr = backend.create_csr(slot, view.keys[0].private_uid.unwrap(), &request, "").unwrap();
    std::fs::write(dir.join("ada.csr"), csr).unwrap();
    openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "900", "-subj", "/CN=Test CA"]);
    let issue = |csr: &str, out: &str| openssl(&dir, &["x509", "-req", "-in", csr, "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "700", "-copy_extensions", "copyall", "-out", out]);
    issue("ada.csr", "ada.pem");
    issue("ada.csr", "again.pem");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let both = [read("ada.pem"), read("ca.pem")].concat();
    let found = entries(backend.open_file(slot, &both, "").unwrap());
    assert!(found.iter().all(|e| !e.needs_slot && e.replaces.is_none()), "a placeholder is no loss");
    let all: Vec<Vec<u8>> = found.iter().map(|e| e.der.clone()).collect();
    assert!(backend.import_file_to_yubikey(slot, &both, "", &all, None, &Admin { management_key: &wrong, pin: PIN }).unwrap_err().contains("management key is wrong"));
    let imported = backend.import_file_to_yubikey(slot, &both, "", &all, None, &admin).unwrap();
    assert!(imported.complete && imported.message.contains("Ada Lovelace (slot 9a)") && imported.message.contains("Test CA"), "{}", imported.message);
    let view = backend.token_view(slot).unwrap();
    assert_eq!((view.login, view.certs.len()), (LoginState::User, 1), "the issuer stays on the computer");
    assert_eq!((view.certs[0].der.clone(), view.certs[0].has_private_key), (all[0].clone(), true));
    assert!(matches!(content(&view, 1), Content::Used(what) if what.starts_with("Ada Lovelace")));
    assert!(backend.self_test(slot, view.certs[0].uid, "").unwrap().iter().all(|c| c.level != Level::Fail));
    // Another one for the same key takes its place, and that is said before
    assert_eq!(entries(backend.open_file(slot, &read("again.pem"), "").unwrap())[0].replaces.as_deref(), Some("Ada Lovelace"));

    // A certificate whose key is elsewhere gets no slot
    openssl(&dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "bob.key", "-out", "bob.csr", "-subj", "/CN=Bob"]);
    issue("bob.csr", "bob.pem");
    let bob = entries(backend.open_file(slot, &read("bob.pem"), "").unwrap())[0].der.clone();
    assert!(backend.import_file_to_yubikey(slot, &read("bob.pem"), "", std::slice::from_ref(&bob), Some(&empty(2)), &admin).is_err());
    assert_eq!(backend.token_view(slot).unwrap().certs.len(), 1);

    // With its key it does, but not over the one that is there
    openssl(&dir, &["pkcs12", "-export", "-inkey", "bob.key", "-in", "bob.pem", "-passout", "pass:secret", "-out", "bob.p12"]);
    assert!(entries(backend.open_file(slot, &read("bob.p12"), "secret").unwrap())[0].needs_slot);
    let mut import = |target: Option<Target>| backend.import_file_to_yubikey(slot, &read("bob.p12"), "secret", std::slice::from_ref(&bob), target.as_ref(), &admin);
    assert!(import(None).is_err());
    assert!(import(Some(empty(1))).unwrap_err().contains("9a"));
    assert!(import(Some(empty(3))).unwrap().message.contains("Bob (slot 9d)"));
    let view = backend.token_view(slot).unwrap();
    assert_eq!((view.certs.len(), modulus(&view, 1)), (2, made.clone()));
    let stored = view.certs.iter().find(|c| c.der == bob).unwrap();
    assert!(stored.id == [3] && stored.has_private_key);
    assert!(backend.self_test(slot, stored.uid, "").unwrap().iter().all(|c| c.level != Level::Fail));

    // What the user agreed to lose is replaced, and only that
    let agreed = content(&view, 1);
    backend.generate_on_yubikey(slot, KeySpec::EcP256, &Target { id: 1, agreed }, false, &admin).unwrap();
    let view = backend.token_view(slot).unwrap();
    assert!(modulus(&view, 1).is_ec() && view.certs.iter().any(|c| c.der == bob) && view.certs.len() == 2);

    // A key for SSH, whose curve the module knows by another name than SoftHSM
    if view.key_specs().contains(&KeySpec::Ed25519) {
        backend.generate_on_yubikey(slot, KeySpec::Ed25519, &empty(5), false, &admin).unwrap();
        let view = backend.token_view(slot).unwrap();
        assert!(pkcs11_manager::pubkey::openssh(&modulus(&view, 5), "").unwrap().starts_with("ssh-ed25519 "));
        assert_eq!(view.certs.iter().find(|c| c.id == [5]).unwrap().verdict, Verdict::Placeholder);
    } else {
        eprintln!("Ed25519 not tested: this SoftHSM was built without it");
    }
    backend.unload();

    // An older one, whose management key the PIN stands for
    let (mut backend, slot) = yubikey(&module, &dir, &["-DPROTECTED", "-DMINOR=24"]);
    let by_pin = Admin { management_key: "", pin: PIN };
    let view = backend.token_view(slot).unwrap();
    assert_eq!(content(&view, 1), Content::Unsure);
    assert!(backend.generate_on_yubikey(slot, KeySpec::EcP256, &empty(1), false, &by_pin).is_err(), "it may hold a key");
    let unsure = Target { id: 1, agreed: Content::Unsure };
    assert!(backend.generate_on_yubikey(slot, KeySpec::Rsa(3072), &unsure, false, &by_pin).unwrap_err().contains("cannot make this kind"));
    assert!(backend.generate_on_yubikey(slot, KeySpec::Ed25519, &unsure, false, &by_pin).unwrap_err().contains("cannot make this kind"));
    backend.generate_on_yubikey(slot, KeySpec::EcP256, &unsure, false, &by_pin).unwrap();
    assert_eq!(backend.token_view(slot).unwrap().keys.len(), 1);
    backend.unload();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn several_yubikeys_are_kept_apart() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(module) = module() else { return };
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-two-{}", std::process::id()));
    let (mut backend, _) = yubikey(&module, &dir, &[]);
    backend.unload();
    backend.load_module(&module).unwrap();
    let free = backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| !t.initialized)).unwrap().slot_id;
    backend.init_token(free, "0102030405", "YubiKey PIV 2", "222222").unwrap();
    backend.unload();
    backend.load_module(dir.join("libykcs11.so").to_str().unwrap()).unwrap();
    let slots = backend.slots().unwrap();
    let named = |name: &str| slots.iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == name)).unwrap().slot_id;
    let (one, two) = (named("YubiKey PIV"), named("YubiKey PIV 2"));

    // What cannot be the PIN is refused with a reason, before the YubiKey counts it
    for wrong in ["1234", "123456789", KEY] {
        assert!(backend.login(one, wrong, false).unwrap_err().contains("6 to 8"));
        assert!(backend.change_pin(one, wrong, "333333", false).unwrap_err().contains("6 to 8"));
    }
    assert!(backend.change_pin(one, PIN, "1234", false).unwrap_err().contains("6 to 8"));

    // Each has its own PIN, and both stay unlocked
    backend.login(one, PIN, false).unwrap();
    assert!(backend.login(two, PIN, false).unwrap_err().contains("PIN is wrong"));
    backend.login(two, "222222", false).unwrap();
    let state = |backend: &mut Backend, slot| {
        let view = backend.token_view(slot).unwrap();
        (view.login, view.keys.len(), view.certs.len())
    };
    let empty = Target { id: 1, agreed: Content::Empty };
    backend.generate_on_yubikey(two, KeySpec::EcP256, &empty, false, &Admin { management_key: KEY, pin: "222222" }).unwrap();
    assert_eq!(state(&mut backend, one), (LoginState::User, 0, 0));
    assert_eq!(state(&mut backend, two), (LoginState::User, 1, 1));
    // The PIN of the other one does not do
    assert!(backend.generate_on_yubikey(one, KeySpec::EcP256, &empty, false, &Admin { management_key: KEY, pin: "222222" }).is_err());
    assert_eq!(state(&mut backend, two), (LoginState::User, 1, 1));

    // Swapped for another one in the same reader, faster than the program looks: nothing of the
    // old one is kept
    std::env::set_var("YKCS11_SWAPPED", "1");
    let after = backend.slots().unwrap();
    std::env::remove_var("YKCS11_SWAPPED");
    assert!(after.iter().all(|s| s.login == LoginState::Public));
    backend.unload();
    let _ = std::fs::remove_dir_all(&dir);
}
