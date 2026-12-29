//! What is special about a YubiKey behind Yubico's module (YKCS11): keys live in fixed slots,
//! writing takes the management key, and a new key overwrites what its slot held.
//!
//! The module gives the slots 9a, 9c, 9d, 9e and 82 to 95 the IDs 1 to 24. ID 25 is the key
//! that attests the others: it is never offered here, and neither is 9e, whose key works
//! without a PIN.

use crate::dates::format_date;
use crate::i18n::tr;
use crate::model::{curve_oid, CertInfo, KeyAlgorithm, KeySpec, TokenView, CURVE_P256, CURVE_P384};

/// The firmware as the module reports it: 5.7.1 is (5, 71).
pub type Firmware = (u8, u8);

/// The first firmware that says which slots hold a key.
const TELLS_KEYS: Firmware = (5, 30);
/// The first firmware with RSA 3072 and 4096.
const LONG_RSA: Firmware = (5, 70);
/// Before it, RSA keys made on the YubiKey were weak, and the module refuses to make them.
const SOUND_RSA: Firmware = (4, 35);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Empty,
    /// No certificate, and the firmware does not say whether there is a key.
    Unsure,
    /// What is there, in words.
    Used(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PivSlot {
    /// `CKA_ID` of everything in the slot
    pub id: u8,
    pub content: Content,
}

impl PivSlot {
    /// One line for the list to choose from.
    pub fn describe(&self) -> String {
        let purpose = match self.id {
            1 => tr("general use"),
            2 => tr("signing, asks for the PIN every time"),
            3 => tr("decryption"),
            _ => tr("further and older keys"),
        };
        let content = match &self.content {
            Content::Empty => tr("empty"),
            Content::Unsure => tr("perhaps empty"),
            Content::Used(what) => what,
        };
        format!("{} · {purpose} · {content}", slot_name(self.id))
    }
}

/// Where to write, and what the user agreed to lose there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: u8,
    /// `Empty` if the user agreed to nothing.
    pub agreed: Content,
}

/// What a YubiKey wants before it lets itself be written to. Without a management key the PIN
/// stands for it, which works if the YubiKey keeps its management key protected by the PIN.
pub struct Admin<'a> {
    pub management_key: &'a str,
    pub pin: &'a str,
}

/// The name Yubico gives the slot with this ID.
pub fn slot_name(id: u8) -> String {
    match id {
        1 => "9a".into(),
        2 => "9c".into(),
        3 => "9d".into(),
        4 => "9e".into(),
        5..=24 => format!("{:x}", 0x82 + id - 5),
        _ => "f9".into(),
    }
}

/// The slots for keys of the user's, with what is in them.
pub fn slots(view: &TokenView) -> Vec<PivSlot> {
    let Some(firmware) = view.yubikey else { return Vec::new() };
    [1, 2, 3].into_iter().chain(5..=24).map(|id| PivSlot { id, content: content(view, firmware, id) }).collect()
}

fn content(view: &TokenView, firmware: Firmware, id: u8) -> Content {
    let certificate = view.certs.iter().find(|c| c.id == [id]);
    let has_key = view.keys.iter().any(|k| k.id == [id]);
    match certificate.map(|c| &c.info) {
        Some(Ok(info)) if is_placeholder(info) => Content::Used(tr("a key without a certificate").into()),
        Some(Ok(info)) => {
            let name = [&info.common_name, &info.subject].into_iter().find(|n| !n.is_empty()).cloned().unwrap_or_default();
            Content::Used(tr!("{0} until {1}", name, format_date(info.not_after)))
        }
        Some(Err(_)) => Content::Used(tr("an unreadable certificate").into()),
        None if has_key => Content::Used(tr("a key without a certificate").into()),
        None if firmware < TELLS_KEYS => Content::Unsure,
        None => Content::Empty,
    }
}

/// Which of `slots` to suggest: an empty one if there is any. A key that comes from a file is
/// mostly there to read mail.
pub fn suggested(slots: &[PivSlot], from_file: bool) -> usize {
    let first = |wanted: &dyn Fn(&PivSlot) -> bool| slots.iter().position(wanted);
    let for_file = |s: &PivSlot| s.id == 3 || s.id >= 5;
    first(&|s| s.content == Content::Empty && (!from_file || for_file(s)))
        .or_else(|| first(&|s| s.content == Content::Empty))
        .or_else(|| first(&|s| s.content == Content::Unsure && (!from_file || for_file(s))))
        .unwrap_or(0)
}

/// The kinds of key this YubiKey can make.
pub fn specs(firmware: Firmware) -> Vec<KeySpec> {
    KeySpec::ALL
        .into_iter()
        .filter(|spec| match spec {
            KeySpec::Rsa(2048) => firmware >= SOUND_RSA,
            KeySpec::Rsa(_) => firmware >= LONG_RSA,
            KeySpec::EcP256 | KeySpec::EcP384 => true,
            // Came with the same firmware
            KeySpec::Ed25519 => firmware >= LONG_RSA,
        })
        .collect()
}

/// Whether this YubiKey can hold such a key: known before anything is overwritten.
pub fn check_key(firmware: Firmware, algorithm: &KeyAlgorithm) -> Result<(), String> {
    let fits = match algorithm {
        KeyAlgorithm::Rsa { modulus, exponent } => {
            exponent.as_slice() == [1, 0, 1]
                && match crate::model::bit_length(modulus) {
                    2048 => true,
                    3072 | 4096 if firmware < LONG_RSA => return Err(tr!("This YubiKey cannot hold {0} keys: that takes firmware 5.7 or later.", algorithm.describe())),
                    bits => bits == 3072 || bits == 4096,
                }
        }
        KeyAlgorithm::Ec { params, .. } => matches!(curve_oid(params).as_deref(), Some(CURVE_P256 | CURVE_P384)),
        _ => false,
    };
    if fits {
        Ok(())
    } else {
        Err(tr!("A YubiKey cannot hold this kind of key ({0}).", algorithm.describe()))
    }
}

/// The management key as the module wants it. What cannot be one is refused here: the module
/// would take something short for the PIN, and count it as a wrong one.
pub fn management_key(text: &str) -> Result<zeroize::Zeroizing<String>, String> {
    let key = zeroize::Zeroizing::new(text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect::<String>());
    if matches!(key.len(), 32 | 48 | 64) && key.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(key)
    } else {
        Err(tr("The management key is a hexadecimal number of 48 digits, or of 32 or 64 on some YubiKeys. It is neither the PIN nor the PUK.").into())
    }
}

/// Whether this is what the module puts beside a new key until its certificate comes.
pub fn is_placeholder(info: &CertInfo) -> bool {
    info.common_name.starts_with("YubiKey PIV Slot ") && info.not_after - info.not_before <= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_have_yubicos_names() {
        let names: Vec<String> = (1..=25).map(slot_name).collect();
        assert_eq!(names[..6], ["9a", "9c", "9d", "9e", "82", "83"]);
        assert_eq!(names[23..], ["95", "f9"]);
    }

    #[test]
    fn neither_attestation_nor_the_key_without_pin_is_offered() {
        let view = TokenView { yubikey: Some((5, 71)), ..Default::default() };
        let ids: Vec<u8> = slots(&view).iter().map(|s| s.id).collect();
        assert_eq!(ids.len(), 23);
        assert!(!ids.contains(&4) && !ids.contains(&25));
        assert!(slots(&TokenView::default()).is_empty());
    }

    #[test]
    fn old_firmware_leaves_doubt() {
        let of = |firmware| slots(&TokenView { yubikey: Some(firmware), ..Default::default() })[0].content.clone();
        assert_eq!(of((5, 43)), Content::Empty);
        assert_eq!(of((5, 24)), Content::Unsure);
    }

    #[test]
    fn an_empty_slot_is_suggested() {
        let slot = |id, content| PivSlot { id, content };
        let used = || Content::Used("x".into());
        let some = [slot(1, used()), slot(2, Content::Empty), slot(3, Content::Empty), slot(5, Content::Empty)];
        assert_eq!((suggested(&some, false), suggested(&some, true)), (1, 2));
        let few = [slot(1, Content::Empty), slot(3, used()), slot(5, used())];
        assert_eq!((suggested(&few, false), suggested(&few, true)), (0, 0));
        assert_eq!(suggested(&[slot(1, used()), slot(5, Content::Unsure)], true), 1);
        assert_eq!(suggested(&[slot(1, used())], false), 0);
    }

    #[test]
    fn key_types_follow_the_firmware() {
        assert_eq!(specs((5, 71)), KeySpec::ALL);
        assert_eq!(specs((5, 43)), [KeySpec::Rsa(2048), KeySpec::EcP256, KeySpec::EcP384]);
        assert_eq!(specs((4, 34)), [KeySpec::EcP256, KeySpec::EcP384]);
        let rsa = |bytes: usize| KeyAlgorithm::Rsa { modulus: vec![0xff; bytes], exponent: vec![1, 0, 1] };
        assert!(check_key((5, 43), &rsa(256)).is_ok());
        assert!(check_key((5, 43), &rsa(384)).unwrap_err().contains("5.7"));
        assert!(check_key((5, 71), &rsa(384)).is_ok());
        assert!(check_key((5, 71), &rsa(128)).is_err());
        assert!(check_key((5, 71), &KeyAlgorithm::Unknown).is_err());
    }

    #[test]
    fn a_pin_is_no_management_key() {
        assert!(management_key("123456").is_err());
        assert!(management_key("12345678").is_err());
        assert!(management_key(&"zz".repeat(24)).is_err());
        assert_eq!(management_key(" 0102:0304 05060708 0102030405060708 0102030405060708\n").unwrap().as_str(), "010203040506070801020304050607080102030405060708");
    }
}
