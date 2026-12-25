//! HSM Manager: manage certificates and keys on PKCS#11 tokens.

fn main() {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("hsm-manager {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!("Usage: hsm-manager [MODULE]\n\nMODULE is the path of a PKCS#11 module to load at start. Without it, the module\nnamed in HSM_MANAGER_MODULE is used, or else the one used last time.");
        return;
    }
    if let Err(error) = hsm_manager::app::run() {
        eprintln!("hsm-manager: {error}");
        std::process::exit(1);
    }
}
