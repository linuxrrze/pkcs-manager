//! Initialising a YubiKey through Yubico's module, which resets it to factory PINs and cannot
//! set a PIN as other modules do. A stand-in made of SoftHSM behaves the same way. Needs a C
//! compiler and SoftHSM, as in `softhsm.rs`; otherwise it does nothing.

use std::path::Path;
use std::process::Command;

use pkcs11_manager::backend::Backend;
use pkcs11_manager::model::{KeySpec, LoginState};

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

#[test]
fn a_reset_ends_with_the_chosen_pin() {
    let usual = ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/usr/lib64/pkcs11/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so"];
    let Some(module) = std::env::var("HSM_TEST_MODULE").ok().or_else(|| usual.iter().find(|p| Path::new(p).is_file()).map(|p| p.to_string())) else {
        eprintln!("skipped: no SoftHSM module found");
        return;
    };
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipped: no C compiler");
        return;
    }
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
