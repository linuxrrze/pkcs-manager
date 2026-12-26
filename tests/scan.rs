//! Scanning modules in processes of their own: a well-behaved one, and ones that crash, hang
//! or are not modules at all.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use pkcs11_manager::backend::Backend;
use pkcs11_manager::scan::{probe, Outcome, Scan};

fn program() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_pkcs11-manager"))
}

/// Compiles a "module" whose entry point does `what`.
fn fake(dir: &Path, name: &str, what: &str) -> Option<String> {
    let source = dir.join(format!("{name}.c"));
    let module = dir.join(format!("{name}.so"));
    std::fs::write(&source, format!("#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\nunsigned long C_GetFunctionList(void **list) {{ {what} }}\n")).unwrap();
    let done = Command::new("cc").args(["-shared", "-fPIC", "-w", "-o"]).arg(&module).arg(&source).status().ok()?;
    done.success().then(|| module.to_string_lossy().to_string())
}

#[test]
fn bad_modules_do_no_harm() {
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let never = AtomicBool::new(false);
    let ask = |module: &str| probe(program(), module, Duration::from_secs(2), &never);

    std::fs::write(dir.join("text.so"), "no library").unwrap();
    assert!(matches!(ask(dir.join("text.so").to_str().unwrap()), Outcome::Refused(_)));
    assert!(matches!(ask("/nowhere/module.so"), Outcome::Refused(_)));
    assert_eq!(probe(Path::new("/nowhere/program"), "x.so", Duration::from_secs(2), &never), Outcome::NotAsked);

    let Some(crash) = fake(&dir, "crash", "abort();") else {
        eprintln!("skipped the rest: no C compiler");
        return;
    };
    let quit = fake(&dir, "quit", "printf(\"bye\\n\"); exit(0);").unwrap();
    let refuse = fake(&dir, "refuse", "printf(\"some noise\"); return 5;").unwrap();
    let hang = fake(&dir, "hang", "for (;;) sleep(1);").unwrap();
    assert_eq!(ask(&crash), Outcome::Crashed);
    assert_eq!(ask(&quit), Outcome::Crashed, "ended without a report");
    assert!(matches!(ask(&refuse), Outcome::Refused(_)), "with noise before the report");
    let start = Instant::now();
    assert_eq!(ask(&hang), Outcome::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(4));

    // All of them in one scan, which is then called off
    let (tx, rx) = channel();
    let scan = Scan::start(program(), vec![crash.clone(), quit.clone(), hang.clone()], move |module, outcome| {
        let _ = tx.send((module, outcome));
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), (crash, Outcome::Crashed));
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), (quit, Outcome::Crashed));
    let start = Instant::now();
    scan.stop();
    assert!(start.elapsed() < Duration::from_secs(1), "the hanging module is not waited for");
    assert!(rx.iter().all(|(_, outcome)| outcome == Outcome::NotAsked));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slots_are_reported() {
    let candidates = ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/usr/lib64/pkcs11/libsofthsm2.so"];
    let named = std::env::var("HSM_TEST_MODULE").ok().map(PathBuf::from);
    let Some(module) = named.into_iter().chain(candidates.iter().map(PathBuf::from)).find(|p| p.is_file()) else {
        eprintln!("skipped: no SoftHSM module found");
        return;
    };
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-scan-slots-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));
    let Outcome::Slots(slots) = probe(program(), module.to_str().unwrap(), Duration::from_secs(10), &AtomicBool::new(false)) else { panic!("SoftHSM reports its slots") };
    assert_eq!(slots.len(), 1);
    assert!(slots[0].token.as_ref().is_some_and(|t| !t.initialized));

    // Certificates are counted without a PIN
    let mut backend = Backend::new();
    backend.load_module(module.to_str().unwrap()).unwrap();
    let empty = backend.slots().unwrap()[0].slot_id;
    backend.init_token(empty, "87654321", "Counted", "123456").unwrap();
    let count = |module: &str, patience: u64| match probe(program(), module, Duration::from_secs(patience), &AtomicBool::new(false)) {
        Outcome::Slots(slots) => slots.iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == "Counted")).expect("the token is listed").certificates,
        other => panic!("{other:?}"),
    };
    assert_eq!(count(module.to_str().unwrap(), 10), Some(0));
    let made = Command::new("openssl").args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-subj", "/CN=Someone"]).current_dir(&dir).output();
    if made.is_ok_and(|m| m.status.success()) {
        let slot = backend.slots().unwrap().into_iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == "Counted")).unwrap();
        backend.login(slot.slot_id, "123456", false).unwrap();
        backend.import_certificates(slot.slot_id, &std::fs::read(dir.join("cert.pem")).unwrap(), "").unwrap();
        assert_eq!(count(module.to_str().unwrap(), 10), Some(1));
        assert_eq!(backend.count_certificates(&slot), Some(1));
    }
    backend.unload();

    // A module that hangs only then still has its tokens listed
    let slow = r#"
        static void *list[69];
        void **real;
        void *module = dlopen(MODULE, 2);
        if (!module) return 5;
        ((unsigned long (*)(void ***))dlsym(module, "C_GetFunctionList"))(&real);
        memcpy(list, real, sizeof list);
        list[13] = (void *)pause;
        *(void ***)out = list;
        return 0;"#;
    std::fs::write(dir.join("slow.c"), format!("#include <dlfcn.h>\n#include <string.h>\n#include <unistd.h>\nunsigned long C_GetFunctionList(void *out) {{ {slow} }}\n")).unwrap();
    let built = Command::new("cc").args(["-shared", "-fPIC", "-w", &format!("-DMODULE=\"{}\"", module.display()), "-o", "slow.so", "slow.c", "-ldl"]).current_dir(&dir).status();
    if built.is_ok_and(|b| b.success()) {
        assert_eq!(count(dir.join("slow.so").to_str().unwrap(), 2), None);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
