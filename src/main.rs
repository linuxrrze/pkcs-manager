//! HSM Manager: manage certificates and keys on PKCS#11 tokens.

use hsm_manager::i18n;

fn main() {
    i18n::init();
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("hsm-manager {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!(
            "{}\n\n{}\n\n{}",
            i18n::tr("Usage: hsm-manager [MODULE]"),
            i18n::tr("MODULE is the path of a PKCS#11 module to load at start. Without it, the module named in HSM_MANAGER_MODULE is used, or else the one used last time, or at the first start the one for the connected token."),
            i18n::tr("The language follows the system's settings; HSM_MANAGER_LANG=en or HSM_MANAGER_LANG=de sets it for this program alone.")
        );
        return;
    }
    if let Err(error) = hsm_manager::app::run() {
        eprintln!("hsm-manager: {error}");
        std::process::exit(1);
    }
}
