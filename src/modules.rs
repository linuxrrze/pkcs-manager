//! Finding the PKCS#11 modules installed on this computer.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// A module file with a name for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownModule {
    pub name: String,
    pub path: String,
}

/// File names of well-known modules and what they are for.
const KNOWN: &[(&str, &str)] = &[
    ("opensc-pkcs11.so", n!("OpenSC (smartcards, Nitrokey, YubiKey PIV)")),
    ("onepin-opensc-pkcs11.so", n!("OpenSC, one PIN")),
    ("libykcs11.so", "YubiKey PIV (YKCS11)"),
    ("libykcs11.so.2", "YubiKey PIV (YKCS11)"),
    ("libsofthsm2.so", n!("SoftHSM 2 (software token)")),
    ("p11-kit-proxy.so", n!("p11-kit proxy (all configured modules)")),
    ("libsc-hsm-pkcs11.so", "SmartCard-HSM / Nitrokey HSM"),
    ("libnethsm_pkcs11.so", "Nitrokey NetHSM"),
    ("libtpm2_pkcs11.so", "TPM 2.0"),
    ("libtpm2_pkcs11.so.1", "TPM 2.0"),
    ("libeToken.so", "SafeNet eToken"),
    ("libeTPkcs11.so", "SafeNet eToken"),
    ("libIDPrimePKCS11.so", "Thales IDPrime"),
    ("libCryptoki2_64.so", "Thales Luna HSM"),
    ("libcs_pkcs11_R3.so", "Utimaco HSM"),
    ("libcknfast.so", "Entrust nShield HSM"),
    ("libbit4xpki.so", "Bit4id"),
    ("libcardos11.so", "Atos CardOS"),
    ("libaetpkss.so", "AET SafeSign"),
    ("libcvP11.so", "cryptovision"),
    ("libkmsp11.so", "Google Cloud KMS"),
    ("libyubihsm_pkcs11.so", "YubiHSM 2"),
    ("yubihsm_pkcs11.so", "YubiHSM 2"),
];

pub(crate) fn library_directories() -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = Vec::new();
    let roots = ["/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64", "/lib", "/opt/homebrew/lib"];
    for root in roots {
        let root = PathBuf::from(root);
        directories.push(root.clone());
        // Multiarch directories such as /usr/lib/x86_64-linux-gnu
        if let Ok(read) = std::fs::read_dir(&root) {
            for entry in read.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with("-linux-gnu") || name.ends_with("-linux-gnueabihf") {
                    directories.push(entry.path());
                }
            }
        }
    }
    let mut all = Vec::new();
    for directory in directories {
        for sub in ["", "pkcs11", "softhsm", "opensc-pkcs11", "p11-kit"] {
            all.push(if sub.is_empty() { directory.clone() } else { directory.join(sub) });
        }
    }
    for extra in ["/usr/lib/pkcs11", "/usr/lib/softhsm", "/opt/nfast/toolkits/pkcs11", "/opt/utimaco/lib", "/usr/safenet/lunaclient/lib", "/opt/nitrokey/lib"] {
        all.push(PathBuf::from(extra));
    }
    all
}

/// Module paths named in p11-kit's configuration (`module: file` lines).
fn p11_kit_modules(directories: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut configs: Vec<PathBuf> = vec!["/usr/share/p11-kit/modules".into(), "/etc/pkcs11/modules".into()];
    if let Some(home) = dirs::home_dir() {
        configs.push(home.join(".config/pkcs11/modules"));
    }
    for config in configs {
        let Ok(read) = std::fs::read_dir(config) else { continue };
        for entry in read.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
            for line in text.lines() {
                let Some(value) = line.trim().strip_prefix("module:") else { continue };
                let value = value.trim();
                let path = Path::new(value);
                if path.is_absolute() {
                    found.push(path.to_path_buf());
                } else {
                    found.extend(directories.iter().map(|d| d.join(value)));
                }
            }
        }
    }
    found
}

/// What a module is for if its file name is well known, else the file name.
pub fn describe(path: &Path) -> String {
    let file = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
    KNOWN.iter().find(|(name, _)| *name == file).map(|(_, what)| crate::i18n::tr(what).to_string()).unwrap_or(file)
}

/// A name short enough to stand beside a token.
pub fn short_name(path: &str) -> String {
    match crate::devices::file_name(path) {
        "libykcs11.so" | "libykcs11.so.2" => "YKCS11".into(),
        _ => describe(Path::new(path)).split(" (").next().unwrap_or_default().to_string(),
    }
}

/// Whether a module is asked for its tokens unless the user decides otherwise. Not so if it
/// only repeats what others show, or needs settings or a network before it is of use.
pub fn on_by_default(path: &str) -> bool {
    !matches!(
        crate::devices::file_name(path),
        "p11-kit-proxy.so"
            | "onepin-opensc-pkcs11.so"
            | "yubihsm_pkcs11.so"
            | "libyubihsm_pkcs11.so"
            | "libnethsm_pkcs11.so"
            | "libtpm2_pkcs11.so"
            | "libtpm2_pkcs11.so.1"
            | "libCryptoki2_64.so"
            | "libcs_pkcs11_R3.so"
            | "libcknfast.so"
            | "libkmsp11.so"
    )
}

/// The modules found on this computer, the ones named in the environment first.
pub fn detect() -> Vec<KnownModule> {
    let directories = library_directories();
    let mut candidates: Vec<PathBuf> = Vec::new();
    for variable in ["PKCS11_MANAGER_MODULE", "MAILCRAFT_PKCS11_MODULE", "PKCS11_MODULE_PATH", "SOFTHSM2_MODULE"] {
        if let Some(value) = std::env::var_os(variable).filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(value));
        }
    }
    for directory in &directories {
        for (name, _) in KNOWN {
            candidates.push(directory.join(name));
        }
    }
    candidates.extend(p11_kit_modules(&directories));

    let mut seen = BTreeSet::new();
    let mut modules = Vec::new();
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        // The trust module only holds the system's CA list: nothing to manage there.
        if candidate.file_name().is_some_and(|f| f.to_string_lossy().starts_with("p11-kit-trust")) {
            continue;
        }
        let real = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if seen.insert(real) {
            modules.push(KnownModule { name: describe(&candidate), path: candidate.to_string_lossy().to_string() });
        }
    }
    modules
}
