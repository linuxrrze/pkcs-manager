//! Tokenwart: manage certificates and keys on PKCS#11 tokens.

use tokenwart::i18n;

fn main() {
    i18n::init();
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("tokenwart {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!(
            "{}\n\n{}\n\n{}",
            i18n::tr("Usage: tokenwart [MODULE]"),
            i18n::tr("MODULE is the path of a PKCS#11 module to load at start. Without it, the module named in TOKENWART_MODULE is used, or else the one used last time, or at the first start the one for the connected token."),
            i18n::tr("The language follows the system's settings; TOKENWART_LANG=en or TOKENWART_LANG=de sets it for this program alone.")
        );
        return;
    }
    if let Err(error) = tokenwart::app::run() {
        eprintln!("tokenwart: {error}");
        std::process::exit(1);
    }
}
