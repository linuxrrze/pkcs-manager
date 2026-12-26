//! Importing files of every format, with their issuers, also on a token that takes none. Needs
//! `openssl`, a C compiler and SoftHSM, as in `softhsm.rs`; otherwise it does nothing.

use std::path::Path;
use std::process::Command;

use pkcs11_manager::backend::Backend;
use pkcs11_manager::certinfo;
use pkcs11_manager::issuers;
use pkcs11_manager::model::{suggested, FileEntry, FileRole, OldEncryption, OpenedFile};
use pkcs11_manager::trust::TrustStore;

fn module() -> Option<String> {
    let usual = ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/usr/lib64/pkcs11/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so"];
    std::env::var("HSM_TEST_MODULE").ok().or_else(|| usual.iter().find(|p| Path::new(p).is_file()).map(|p| p.to_string()))
}

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl runs");
    assert!(output.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&output.stderr));
}

fn root(dir: &Path, name: &str) {
    openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.pem"), "-days", "3650", "-subj", &format!("/CN={name}")]);
}

fn issue(dir: &Path, name: &str, subject: &str, issuer: &str, extensions: &str) {
    std::fs::write(dir.join("ext"), extensions).unwrap();
    openssl(dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{name}.key"), "-out", "csr", "-subj", &format!("/CN={subject}")]);
    openssl(dir, &["x509", "-req", "-in", "csr", "-CA", &format!("{issuer}.pem"), "-CAkey", &format!("{issuer}.key"), "-CAcreateserial", "-days", "365", "-extfile", "ext", "-out", &format!("{name}.pem")]);
}

/// SoftHSM, except that it takes no certificate without an ID: a token with places for keys and
/// their certificates only.
const PICKY: &str = r#"
#include <dlfcn.h>
#include <string.h>
typedef struct { unsigned long type; void *value; unsigned long length; } Attribute;
typedef unsigned long (*Create)(unsigned long, Attribute *, unsigned long, unsigned long *);
static void *list[69];
static Create create;
static unsigned long picky(unsigned long session, Attribute *a, unsigned long n, unsigned long *object) {
    int certificate = 0, id = 0;
    for (unsigned long i = 0; i < n; i++) {
        if (a[i].type == 0 && *(unsigned long *)a[i].value == 1) certificate = 1;
        if (a[i].type == 0x102) id = 1;
    }
    return certificate && !id ? 0x13 : create(session, a, n, object);
}
unsigned long C_GetFunctionList(void **out) {
    void **real;
    void *module = dlopen(MODULE, RTLD_NOW);
    if (!module) return 5;
    ((unsigned long (*)(void ***))dlsym(module, "C_GetFunctionList"))(&real);
    memcpy(list, real, sizeof list);
    create = (Create)list[21];
    list[21] = (void *)picky;
    *out = list;
    return 0;
}
"#;

fn new_token(backend: &mut Backend, label: &str) -> u64 {
    let empty = backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| !t.initialized)).unwrap().slot_id;
    backend.init_token(empty, "87654321", label, "123456").unwrap();
    let slot = backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == label)).unwrap().slot_id;
    backend.login(slot, "123456", false).unwrap();
    slot
}

fn contents(opened: Result<OpenedFile, String>) -> Vec<FileEntry> {
    match opened.unwrap() {
        OpenedFile::Contents { entries, .. } => entries,
        OpenedFile::NeedsPassword => panic!("a password is needed"),
    }
}

fn chosen(entries: &[FileEntry], names: &[&str]) -> Vec<Vec<u8>> {
    entries.iter().filter(|e| names.contains(&e.info.common_name.as_str())).map(|e| e.der.clone()).collect()
}

#[test]
fn issuers_come_along() {
    let Some(module) = module() else {
        eprintln!("skipped: no SoftHSM module found");
        return;
    };
    if Command::new("openssl").arg("version").output().is_err() || Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipped: no openssl or no C compiler");
        return;
    }
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-p12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));
    let dir = dir.as_path();

    root(dir, "Root");
    root(dir, "Stranger");
    let authority = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n";
    issue(dir, "sub", "Sub", "Root", authority);
    // Another authority with the same name, which signed nothing here
    issue(dir, "namesake", "Sub", "Stranger", authority);
    issue(dir, "ada", "Ada", "sub", "subjectAltName=email:ada@example.org\n");
    let file = |name: &str, others: &[&str]| -> Vec<u8> {
        let bundle: String = others.iter().map(|o| std::fs::read_to_string(dir.join(format!("{o}.pem"))).unwrap()).collect();
        std::fs::write(dir.join("bundle.pem"), bundle).unwrap();
        let mut args = vec!["pkcs12", "-export", "-inkey", "ada.key", "-in", "ada.pem", "-name", "Ada", "-passout", "pass:secret", "-out", name];
        if !others.is_empty() {
            args.extend(["-certfile", "bundle.pem"]);
        }
        openssl(dir, &args);
        std::fs::read(dir.join(name)).unwrap()
    };
    let full = file("full.p12", &["namesake", "Stranger", "sub", "Root"]);
    let bare = file("bare.p12", &[]);
    let trusted = TrustStore::from_pem(&std::fs::read_to_string(dir.join("Root.pem")).unwrap());
    let now = certinfo::now();

    let mut backend = Backend::new();
    backend.set_trust_store(trusted.clone());
    backend.load_module(&module).unwrap();
    let slot = new_token(&mut backend, "Any");

    // The preview says what is there, and changes nothing
    assert_eq!(backend.open_file(slot, &full, "").unwrap(), OpenedFile::NeedsPassword);
    assert!(backend.open_file(slot, &full, "wrong").unwrap_err().contains("wrong password"));
    let entries = contents(backend.open_file(slot, &full, "secret"));
    let seen: Vec<(&str, FileRole, bool, bool)> = entries.iter().zip(suggested(&entries, now)).map(|(e, suggested)| (e.info.common_name.as_str(), e.role, e.trusted, suggested)).collect();
    assert_eq!(seen[..3], [("Ada", FileRole::WithKey, false, true), ("Sub", FileRole::Intermediate, false, true), ("Root", FileRole::Root, true, false)]);
    assert!(seen.len() == 5 && seen[3..].iter().all(|(_, role, trusted, suggested)| (*role, *trusted, *suggested) == (FileRole::Unrelated, false, false)), "{seen:?}");
    assert_eq!(entries[1].info.issuer_common_name, "Root", "not the namesake");
    assert!(entries.iter().all(|e| !e.on_token && e.missing_issuer.is_none()));
    assert_eq!(contents(backend.open_file(slot, &bare, "secret"))[0].missing_issuer.as_deref(), Some("Sub"));
    let view = backend.token_view(slot).unwrap();
    assert!(view.certs.is_empty() && view.keys.is_empty());

    // Only what is chosen is imported, and the message names it
    assert!(backend.import_file(slot, &full, "secret", &[], "").is_err());
    let wanted: Vec<Vec<u8>> = entries.iter().zip(suggested(&entries, now)).filter(|(_, suggested)| *suggested).map(|(e, _)| e.der.clone()).collect();
    let imported = backend.import_file(slot, &full, "secret", &wanted, "").unwrap();
    assert!(imported.complete && imported.message.contains("Ada until") && imported.message.contains(", Sub."), "{imported:?}");
    let view = backend.token_view(slot).unwrap();
    assert_eq!((view.certs.len(), view.certs.iter().filter(|c| c.has_private_key).count()), (2, 1));
    let again = contents(backend.open_file(slot, &full, "secret"));
    assert_eq!(again.iter().map(|e| e.on_token).collect::<Vec<_>>(), [true, true, false, false, false]);
    assert!(!suggested(&again, now).contains(&true));
    assert!(backend.import_file(slot, &full, "secret", &chosen(&again, &["Root"]), "").unwrap().message.contains("Root"));

    // Certificates alone: the format is told from the content
    let slot = new_token(&mut backend, "Files");
    backend.import_file(slot, &full, "secret", &wanted[..1], "").unwrap();
    issue(dir, "bob", "Bob", "sub", "subjectAltName=email:bob@example.org\n");
    openssl(dir, &["x509", "-req", "-in", "csr", "-CA", "sub.pem", "-CAkey", "sub.key", "-CAcreateserial", "-days", "300", "-out", "again.pem"]);
    openssl(dir, &["req", "-new", "-key", "ada.key", "-out", "ada.csr", "-subj", "/CN=Ada"]);
    openssl(dir, &["x509", "-req", "-in", "ada.csr", "-CA", "sub.pem", "-CAkey", "sub.key", "-CAcreateserial", "-days", "700", "-out", "renewed.pem"]);
    openssl(dir, &["x509", "-in", "Root.pem", "-outform", "DER", "-out", "root.der"]);
    openssl(dir, &["crl2pkcs7", "-nocrl", "-certfile", "renewed.pem", "-certfile", "sub.pem", "-certfile", "Root.pem", "-certfile", "bob.pem", "-outform", "DER", "-out", "all.p7b"]);
    openssl(dir, &["pkcs12", "-export", "-nokeys", "-in", "bob.pem", "-passout", "pass:", "-out", "nokey.p12"]);
    let load = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let mut roles = |data: &[u8]| -> Vec<(String, FileRole, bool)> {
        let entries = contents(backend.open_file(slot, data, ""));
        let suggested = suggested(&entries, now);
        entries.into_iter().zip(suggested).map(|(e, suggested)| (e.info.common_name, e.role, suggested)).collect()
    };
    let mut bundle = roles(&load("all.p7b"));
    bundle.sort_by(|a, b| a.0.cmp(&b.0));
    let line = |name: &str, role: FileRole, suggested: bool| (name.to_string(), role, suggested);
    assert_eq!(bundle, [line("Ada", FileRole::KeyOnToken, true), line("Bob", FileRole::WithoutKey, false), line("Root", FileRole::Root, false), line("Sub", FileRole::Intermediate, true)]);
    assert_eq!(roles(&load("root.der")), [line("Root", FileRole::Root, true)], "chosen for that one");
    assert_eq!(roles(&load("nokey.p12")), [line("Bob", FileRole::WithoutKey, true)], "a .p12 file without keys");
    let with_key = [load("bob.key"), load("bob.pem")].concat();
    assert!(matches!(backend.open_file(slot, &with_key, "").unwrap(), OpenedFile::Contents { key_left_out: true, entries, .. } if entries.len() == 1));
    assert!(backend.open_file(slot, &load("ada.csr"), "").unwrap_err().contains("certificate request"));
    assert!(backend.open_file(slot, b"no certificate", "").is_err());
    // An old file goes onto the token like any other, but its encryption is reported
    let old = include_bytes!("data/p12/rc4-40.p12");
    assert_eq!(backend.open_file(slot, old, "").unwrap(), OpenedFile::NeedsPassword);
    let OpenedFile::Contents { entries, encryption, .. } = backend.open_file(slot, old, "Gehäim").unwrap() else { panic!("the password is right") };
    assert_eq!(encryption, OldEncryption::KeyExposed);
    backend.import_file(slot, old, "Gehäim", &[entries[0].der.clone()], "").unwrap();
    assert!(backend.token_view(slot).unwrap().certs.iter().any(|c| c.der == entries[0].der && c.has_private_key));
    let renewed = contents(backend.open_file(slot, &load("renewed.pem"), ""));
    let imported = backend.import_file(slot, &load("renewed.pem"), "", &[renewed[0].der.clone()], "Ada, renewed").unwrap();
    assert!(imported.complete && imported.message.contains("Ada, renewed (paired with its key)"), "{imported:?}");
    let view = backend.token_view(slot).unwrap();
    assert!(view.certs.iter().any(|c| c.label == "Ada, renewed" && c.has_private_key));
    backend.unload();

    // A token that takes no issuers still gets the key, and the issuer is kept here
    std::fs::write(dir.join("picky.c"), PICKY).unwrap();
    assert!(Command::new("cc").args(["-shared", "-fPIC", "-w", &format!("-DMODULE=\"{module}\""), "-o", "picky.so", "picky.c", "-ldl"]).current_dir(dir).status().unwrap().success());
    let mut backend = Backend::new();
    backend.set_trust_store(trusted);
    backend.keep_issuers_in(Some(dir.join("issuers")));
    backend.load_module(dir.join("picky.so").to_str().unwrap()).unwrap();
    let slot = new_token(&mut backend, "Picky");
    let imported = backend.import_file(slot, &full, "secret", &wanted, "").unwrap();
    assert!(!imported.complete && imported.message.starts_with("Imported Ada until") && imported.message.contains("did not take Sub: kept on this computer"), "{imported:?}");
    let view = backend.token_view(slot).unwrap();
    assert_eq!((view.certs.len(), view.keys.len()), (1, 1));
    assert!(view.certs[0].checks.iter().any(|c| c.title == "Trusted issuer"), "{:#?}", view.certs[0].checks);
    assert_eq!(issuers::load(&dir.join("issuers"), now), [wanted[1].clone()]);
    backend.unload();

    let _ = std::fs::remove_dir_all(dir);
}
