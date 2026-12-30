//! Which security devices are plugged in, and which of the installed modules suits them.
//!
//! Only the kernel's list of USB devices is read. No module is loaded to find out what it
//! sees: a module's code runs inside this program.

use std::path::Path;

use crate::i18n::tr;
use crate::model::SlotEntry;
use crate::modules::{known_name, KnownModule};
use crate::scan::Row;
use crate::TokenKind;

/// Where Linux lists the USB devices. On Windows this stands for asking the system; elsewhere
/// it does not exist, and nothing is recognised.
pub const USB_DEVICES: &str = "/sys/bus/usb/devices";

/// The USB interface class of smartcard readers and of tokens that act like one (CCID).
const SMARTCARD_CLASS: &str = "0b";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Device {
    YubiKey,
    YubiHsm,
    Nitrokey,
    EToken,
    /// A smartcard reader, or a token not known by name. Whether a card is in it is not known.
    Reader,
}

impl Device {
    fn from_usb(vendor: &str, product: &str, smartcard: bool) -> Option<Device> {
        match (vendor, product) {
            ("1050", "0030") => Some(Device::YubiHsm),
            // Without the smartcard interface it is a key for FIDO or one-time passwords only.
            _ if !smartcard => None,
            ("1050", _) => Some(Device::YubiKey),
            ("20a0", _) => Some(Device::Nitrokey),
            ("0529", _) => Some(Device::EToken),
            _ => Some(Device::Reader),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Device::YubiKey => "YubiKey",
            Device::YubiHsm => "YubiHSM 2",
            Device::Nitrokey => "Nitrokey",
            Device::EToken => "SafeNet eToken",
            Device::Reader => tr("Smartcard reader"),
        }
    }

    /// The file names of the modules for it, the best first.
    fn modules(self) -> &'static [&'static str] {
        match self {
            Device::YubiKey => &["libykcs11.so", "libykcs11.so.2", "opensc-pkcs11.so"],
            Device::YubiHsm => &["yubihsm_pkcs11.so", "libyubihsm_pkcs11.so"],
            Device::Nitrokey => &["opensc-pkcs11.so", "libsc-hsm-pkcs11.so"],
            Device::EToken => &["libeToken.so", "libeTPkcs11.so", "libIDPrimePKCS11.so", "opensc-pkcs11.so"],
            Device::Reader => &["opensc-pkcs11.so"],
        }
    }

    /// The Debian package with a module for it.
    fn package(self) -> &'static str {
        match self {
            Device::YubiKey => "ykcs11",
            Device::YubiHsm => "yubihsm-pkcs11",
            Device::Nitrokey | Device::EToken | Device::Reader => "opensc-pkcs11",
        }
    }

    /// The program for Windows with a module for it.
    fn windows_program(self) -> &'static str {
        match self {
            Device::YubiKey => "Yubico PIV Tool",
            Device::YubiHsm => "YubiHSM 2 SDK",
            Device::Nitrokey | Device::EToken | Device::Reader => "OpenSC",
        }
    }

    /// Whether its module can be loaded without asking. A reader may hold a card that needs its
    /// vendor's module, and the YubiHSM's module needs settings first.
    fn is_clear(self) -> bool {
        !matches!(self, Device::Reader | Device::YubiHsm)
    }
}

/// The device in the reader of this name.
fn in_reader(reader: &str) -> Device {
    let reader = reader.to_ascii_lowercase();
    if reader.contains("yubikey") {
        Device::YubiKey
    } else if reader.contains("nitrokey") {
        Device::Nitrokey
    } else if reader.contains("etoken") || reader.contains("token jc") {
        Device::EToken
    } else {
        Device::Reader
    }
}

/// What a token looks like in the list. What is not known gets the icon for any token.
pub fn token_kind(module: &str, slot: &SlotEntry) -> TokenKind {
    match &slot.token {
        None => return TokenKind::EmptyReader,
        Some(token) if !token.initialized => return TokenKind::NewToken,
        Some(_) => {}
    }
    match (in_reader(&slot.description), known_name(module)) {
        (Device::YubiKey, _) | (_, "libykcs11.so" | "libykcs11.so.2") => TokenKind::Yubikey,
        (Device::Nitrokey | Device::EToken, _) => TokenKind::UsbToken,
        (_, "libsofthsm2.so") => TokenKind::SoftHsm,
        (_, "yubihsm_pkcs11.so" | "libyubihsm_pkcs11.so" | "libnethsm_pkcs11.so" | "libkmsp11.so" | "libCryptoki2_64.so" | "libcs_pkcs11_R3.so" | "libcknfast.so") => TokenKind::Hsm,
        (_, "opensc-pkcs11.so" | "libsc-hsm-pkcs11.so" | "libIDPrimePKCS11.so") => TokenKind::Smartcard,
        _ => TokenKind::Other,
    }
}

/// How well a module suits the device in the reader of this name; lower is better.
pub fn rank(reader: &str, module: &str) -> usize {
    in_reader(reader).modules().iter().position(|name| *name == known_name(module)).unwrap_or(usize::MAX)
}

/// The places where something is plugged in, whatever it is, to notice a change.
pub fn plugged_in(root: &Path) -> Vec<String> {
    #[cfg(windows)]
    if root == Path::new(USB_DEVICES) {
        let mut ids = crate::windows::usb_devices();
        ids.sort_unstable();
        return ids;
    }
    let mut names: Vec<String> = std::fs::read_dir(root).map(|read| read.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    names.sort_unstable();
    names
}

/// The devices listed under `root`, each kind once.
pub fn connected(root: &Path) -> Vec<Device> {
    #[cfg(windows)]
    if root == Path::new(USB_DEVICES) {
        return from_windows(&crate::windows::usb_devices(), &crate::windows::smartcard_readers());
    }
    let names = plugged_in(root);
    let value = |name: &str, file: &str| std::fs::read_to_string(root.join(name).join(file)).map(|v| v.trim().to_ascii_lowercase()).ok();
    let mut found: Vec<Device> = names
        .iter()
        .filter_map(|name| {
            let (vendor, product) = (value(name, "idVendor")?, value(name, "idProduct")?);
            // The interfaces of device `1-2` are listed beside it, as `1-2:1.0` and so on.
            let smartcard = names
                .iter()
                .filter(|other| other.strip_prefix(name.as_str()).is_some_and(|rest| rest.starts_with(':')))
                .any(|interface| value(interface, "bInterfaceClass").as_deref() == Some(SMARTCARD_CLASS));
            Device::from_usb(&vendor, &product, smartcard)
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// The devices in Windows' lists of USB devices and of smartcard readers, each kind once.
#[cfg(any(windows, test))]
fn from_windows(usb: &[String], readers: &[String]) -> Vec<Device> {
    // USB\VID_1050&PID_0407&MI_02\7&1234, where MI is there for one interface of several
    let numbers = |id: &String| {
        let id = id.to_ascii_lowercase();
        let (vendor, rest) = id.strip_prefix(r"usb\vid_")?.split_once("&pid_")?;
        Some((vendor.to_string(), rest.get(..4)?.to_string()))
    };
    let all = usb.iter().map(|id| (id, false)).chain(readers.iter().map(|id| (id, true)));
    let mut found: Vec<Device> = all.filter_map(|(id, smartcard)| numbers(id).and_then(|(vendor, product)| Device::from_usb(&vendor, &product, smartcard))).collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// The last part of a path.
pub fn file_name(path: &str) -> &str {
    path.rsplit(|c| c == '/' || (cfg!(windows) && c == '\\')).next().unwrap_or(path)
}

/// Whether this is Yubico's module for the certificate part (PIV) of a YubiKey. It has ways of
/// its own: the SO-PIN is the management key, and initialising is a reset to factory PINs.
pub fn is_ykcs11(path: &str) -> bool {
    known_name(path).starts_with("libykcs11")
}

/// Whether two paths lead to the same module, also through links.
pub fn same_module(one: &str, other: &str) -> bool {
    one == other || matches!((std::fs::canonicalize(one), std::fs::canonicalize(other)), (Ok(a), Ok(b)) if a == b)
}

/// A device that is plugged in, with the installed module that suits it best.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub device: Device,
    pub module: Option<KnownModule>,
}

impl Match {
    /// What to say about the device in the window if no module shows it. `reason` is what is
    /// known to be wrong with its module.
    pub fn text(&self, reason: Option<&str>) -> String {
        match &self.module {
            Some(module) => {
                let text = tr!("{device} connected, but its module {module} shows no token.", device = self.device.name(), module = module.name);
                let tip = match self.device {
                    Device::YubiHsm => tr("Check the module's settings file, and whether yubihsm-connector is running."),
                    _ if cfg!(windows) => tr("Check whether the Windows service “Smart Card” is running, or plug it in again."),
                    _ => tr("Check whether the service pcscd is running, or plug it in again."),
                };
                format!("{text} {}", reason.unwrap_or(tip))
            }
            None if cfg!(windows) => tr!("{device} connected, but no module for it was found. {program} has one.", device = self.device.name(), program = self.device.windows_program()),
            None => tr!("{device} connected, but no module for it was found. On Debian and Ubuntu, the package {package} has one.", device = self.device.name(), package = self.device.package()),
        }
    }
}

pub fn matches(devices: &[Device], modules: &[KnownModule]) -> Vec<Match> {
    devices
        .iter()
        .map(|device| Match { device: *device, module: device.modules().iter().find_map(|name| modules.iter().find(|m| known_name(&m.path) == *name)).cloned() })
        .collect()
}

/// The module to load when the user never chose one: only if everything plugged in, other than
/// plain readers, calls for the same one.
pub fn module_for_first_start(matches: &[Match]) -> Option<String> {
    let mut tokens = matches.iter().filter(|m| m.device != Device::Reader);
    let first = tokens.next()?;
    let module = first.module.as_ref().filter(|_| first.device.is_clear())?;
    tokens.all(|m| m.device.is_clear() && m.module.as_ref() == Some(module)).then(|| module.path.clone())
}

/// The device that no module shows, if there is one. The loaded module may be one this program
/// does not know: if it sees a token that is in use, that may be the device, unless it is
/// SoftHSM, which never shows one. `rows` is the list of tokens.
pub fn unseen<'a>(matches: &'a [Match], loaded: &str, slots: &[SlotEntry], rows: &[Row]) -> Option<&'a Match> {
    let sees_token = slots.iter().any(|s| s.token.as_ref().is_some_and(|t| t.initialized));
    if sees_token && known_name(loaded) != "libsofthsm2.so" {
        return None;
    }
    // In doubt it is listed: a token in any module for such a device may be this one.
    let listed = |device: Device| {
        let suits = |module: &String| device.modules().contains(&known_name(module));
        rows.iter().any(|r| r.slot.token.is_some() && (suits(&r.module) || r.also.iter().any(suits)))
    };
    matches.iter().filter(|m| m.device != Device::Reader && !listed(m.device)).find(|m| m.module.is_some() || !m.device.modules().contains(&known_name(loaded)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TokenSummary;

    fn module(file: &str) -> KnownModule {
        KnownModule { name: file.into(), path: format!("/usr/lib/{file}") }
    }

    #[test]
    fn every_token_has_its_icon() {
        let kind = |module: &str, reader: &str| token_kind(&format!("/usr/lib/{module}"), &SlotEntry { description: reader.into(), ..slot(true) });
        assert_eq!(kind("libykcs11.so", "Yubico YubiKey OTP+FIDO+CCID 00 00"), TokenKind::Yubikey);
        assert_eq!(kind("opensc-pkcs11.so", "Yubico YubiKey OTP+FIDO+CCID 00 00"), TokenKind::Yubikey);
        assert_eq!(kind("opensc-pkcs11.so", "Nitrokey Nitrokey HSM 00 00"), TokenKind::UsbToken);
        assert_eq!(kind("opensc-pkcs11.so", "Cherry KC 1000 SC 00 00"), TokenKind::Smartcard);
        assert_eq!(kind("libsofthsm2.so", "SoftHSM slot ID 0x1"), TokenKind::SoftHsm);
        assert_eq!(kind("yubihsm_pkcs11.so", "YubiHSM Connector"), TokenKind::Hsm);
        assert_eq!(kind("something.so", "Slot 1"), TokenKind::Other);
        // What can be done with it matters more than where it is
        assert_eq!(token_kind("/usr/lib/libsofthsm2.so", &slot(false)), TokenKind::NewToken);
        assert_eq!(token_kind("/usr/lib/libykcs11.so", &SlotEntry::default()), TokenKind::EmptyReader);
    }

    fn slot(initialized: bool) -> SlotEntry {
        SlotEntry { token: Some(TokenSummary { initialized, ..Default::default() }), ..Default::default() }
    }

    #[test]
    fn devices_are_recognised_on_windows() {
        let ids = |list: &[&str]| list.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        let hub = r"USB\ROOT_HUB30\4&1";
        assert_eq!(from_windows(&ids(&[hub, r"USB\VID_1050&PID_0402\6&2"]), &[]), [], "a hub and a key for FIDO only");
        let usb = ids(&[hub, r"USB\VID_1050&PID_0407\6&2", r"USB\VID_1050&PID_0407&MI_02\7&3&0002", r"USB\VID_1050&PID_0030\1"]);
        let readers = ids(&[r"USB\VID_1050&PID_0407&MI_02\7&3&0002", r"USB\VID_20A0&PID_4230\5", r"USB\VID_076B&PID_3031\5", r"ROOT\SMARTCARDREADER\0000"]);
        assert_eq!(from_windows(&usb, &readers), [Device::YubiKey, Device::YubiHsm, Device::Nitrokey, Device::Reader]);
    }

    #[test]
    #[cfg_attr(windows, ignore = "the names in /sys contain colons, which Windows does not allow")]
    fn devices_are_recognised() {
        let root = std::env::temp_dir().join(format!("pkcs11-manager-usb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let add = |name: &str, vendor: &str, product: &str, classes: &[&str]| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("idVendor"), format!("{vendor}\n")).unwrap();
            std::fs::write(dir.join("idProduct"), format!("{product}\n")).unwrap();
            for (i, class) in classes.iter().enumerate() {
                let interface = root.join(format!("{name}:1.{i}"));
                std::fs::create_dir_all(&interface).unwrap();
                std::fs::write(interface.join("bInterfaceClass"), format!("{class}\n")).unwrap();
            }
        };
        assert_eq!(connected(&root), [], "no such directory");
        add("usb1", "1d6b", "0002", &["09"]);
        add("1-1", "1050", "0402", &["03"]);
        assert_eq!(connected(&root), [], "a hub and a key for FIDO only");
        // Its interfaces are not those of 1-1
        add("1-1.4", "1050", "0407", &["03", "03", "0b"]);
        assert_eq!(connected(&root), [Device::YubiKey]);
        add("1-2", "1050", "0407", &["03", "03", "0b"]);
        add("1-3", "1050", "0030", &["ff"]);
        add("1-4", "20a0", "4230", &["0b"]);
        add("1-5", "0529", "0620", &["0b"]);
        add("1-6", "076b", "3031", &["0b"]);
        assert_eq!(connected(&root), [Device::YubiKey, Device::YubiHsm, Device::Nitrokey, Device::EToken, Device::Reader]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn best_module_is_found() {
        let found = |device, files: &[&str]| matches(&[device], &files.iter().map(|f| module(f)).collect::<Vec<_>>())[0].module.clone().map(|m| m.name);
        assert_eq!(found(Device::YubiKey, &["libsofthsm2.so", "opensc-pkcs11.so", "libykcs11.so"]).as_deref(), Some("libykcs11.so"));
        assert_eq!(found(Device::YubiKey, &["libsofthsm2.so", "opensc-pkcs11.so"]).as_deref(), Some("opensc-pkcs11.so"));
        assert_eq!(found(Device::YubiKey, &["libsofthsm2.so"]), None);
        assert_eq!(found(Device::Reader, &["libykcs11.so", "opensc-pkcs11.so"]).as_deref(), Some("opensc-pkcs11.so"));
    }

    #[test]
    fn first_start_loads_only_a_clear_match() {
        let start = |devices: &[Device], files: &[&str]| module_for_first_start(&matches(devices, &files.iter().map(|f| module(f)).collect::<Vec<_>>()));
        let all = ["opensc-pkcs11.so", "libykcs11.so", "yubihsm_pkcs11.so"];
        assert_eq!(start(&[Device::YubiKey], &all).as_deref(), Some("/usr/lib/libykcs11.so"));
        assert_eq!(start(&[Device::YubiKey, Device::Reader], &all).as_deref(), Some("/usr/lib/libykcs11.so"));
        assert_eq!(start(&[Device::YubiKey, Device::Nitrokey], &["opensc-pkcs11.so"]).as_deref(), Some("/usr/lib/opensc-pkcs11.so"));
        assert_eq!(start(&[Device::YubiKey, Device::Nitrokey], &all), None, "two modules");
        assert_eq!(start(&[Device::YubiKey, Device::YubiHsm], &all), None);
        assert_eq!(start(&[Device::YubiHsm], &all), None, "needs settings");
        assert_eq!(start(&[Device::Reader], &all), None, "any card may be in it");
        assert_eq!(start(&[Device::YubiKey], &[]), None);
        assert_eq!(start(&[], &all), None);
    }

    #[test]
    fn unseen_devices_are_named() {
        let modules = [module("opensc-pkcs11.so"), module("libykcs11.so")];
        let yubikey = matches(&[Device::YubiKey, Device::Reader], &modules);
        let offered = |loaded: &str, slots: &[SlotEntry]| unseen(&yubikey, &format!("/usr/lib/{loaded}"), slots, &[]).map(|m| m.device);
        assert_eq!(offered("libsofthsm2.so", &[slot(true)]), Some(Device::YubiKey), "SoftHSM never shows it");
        assert_eq!(offered("vendor.so", &[]), Some(Device::YubiKey));
        assert_eq!(offered("vendor.so", &[slot(false)]), Some(Device::YubiKey));
        assert_eq!(offered("vendor.so", &[slot(true)]), None, "a token in use");
        assert_eq!(offered("opensc-pkcs11.so", &[slot(true)]), None);
        assert_eq!(offered("libykcs11.so", &[]), Some(Device::YubiKey), "its own module does not see it");
        let row = |module: &str, also: &[&str], token: bool| Row {
            module: module.into(),
            loaded: false,
            slot: if token { slot(true) } else { SlotEntry::default() },
            also: also.iter().map(|a| a.to_string()).collect(),
            without_certificates: true,
        };
        let listed = |row: Row| unseen(&yubikey, "/usr/lib/libsofthsm2.so", &[], &[row]).is_none();
        assert!(listed(row("/usr/lib/libykcs11.so", &[], true)) && listed(row("/usr/lib/opensc-pkcs11.so", &[], true)), "listed through any module for it");
        assert!(listed(row("/opt/vendor.so", &["/usr/lib/opensc-pkcs11.so"], true)));
        assert!(!listed(row("/usr/lib/libykcs11.so", &[], false)), "an empty reader");
        assert!(!listed(row("/usr/lib/libsofthsm2.so", &[], true)), "another token");
        let text = |reason| yubikey[0].text(reason);
        assert!(text(None).contains(if cfg!(windows) { "Smart Card" } else { "pcscd" }) && text(Some("It crashed.")).ends_with("It crashed."));
        // A reader alone is no reason to switch
        assert_eq!(unseen(&matches(&[Device::Reader], &modules), "/usr/lib/libykcs11.so", &[], &[]), None);
        // Without a module for it there is still something to say
        let missing = matches(&[Device::YubiKey], &[]);
        assert!(unseen(&missing, "/usr/lib/libsofthsm2.so", &[], &[]).unwrap().text(None).contains(if cfg!(windows) { "Yubico PIV Tool" } else { "ykcs11" }));
        assert_eq!(unseen(&missing, "/opt/own/libykcs11.so", &[], &[]), None, "loaded by its path");
    }
}
