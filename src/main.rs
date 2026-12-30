//! PKCS#11 Manager: manage certificates and keys on PKCS#11 tokens.

// On Windows: no console window beside the program's own
#![cfg_attr(windows, windows_subsystem = "windows")]

use pkcs11_manager::i18n;

/// A module that crashes takes the program with it. The system must not keep a copy of its
/// memory then: PINs may be in it.
#[cfg(unix)]
fn no_core_dumps() {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: the call only reads the structure it is given.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
}

fn main() {
    #[cfg(unix)]
    no_core_dumps();
    #[cfg(windows)]
    pkcs11_manager::windows::no_crash_reports();
    i18n::init();
    pkcs11_manager::scan::answer_if_asked();
    #[cfg(windows)]
    pkcs11_manager::windows::use_console();
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("pkcs11-manager {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!(
            "{}\n\n{}\n\n{}",
            i18n::tr("Usage: pkcs11-manager [MODULE]"),
            i18n::tr("MODULE is the path of a PKCS#11 module to load at start. Without it, the module named in PKCS11_MANAGER_MODULE is used, or else the one used last time, or at the first start the one for the connected token."),
            i18n::tr("The language follows the system's settings; PKCS11_MANAGER_LANG=en or PKCS11_MANAGER_LANG=de sets it for this program alone.")
        );
        return;
    }
    if let Err(error) = pkcs11_manager::app::run() {
        eprintln!("pkcs11-manager: {error}");
        std::process::exit(1);
    }
}
