//! PKCS#11 Manager: a graphical manager for certificates and keys on PKCS#11 tokens.

#[macro_use]
pub mod i18n;
pub mod issuers;

pub mod app;
pub mod backend;
pub mod certinfo;
pub mod config;
pub mod csr;
pub mod dates;
pub mod der;
pub mod model;
pub mod devices;
pub mod modules;
pub mod scan;
pub mod ocsp;
pub mod p12;
pub mod p12_old;
pub mod personal;
pub mod piv;
pub mod pubkey;
pub mod trust;
#[cfg(windows)]
pub mod windows;

slint::include_modules!();
