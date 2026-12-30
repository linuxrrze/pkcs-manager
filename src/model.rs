//! Plain data passed from the PKCS#11 backend to the user interface.

use serde::{Deserialize, Serialize};

use crate::i18n::tr;

/// How serious one finding of a check is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Info,
    /// Could not be decided (usually because the token is locked).
    Unknown,
    Warn,
    Fail,
}

/// The results of checks that decide what the program offers or how it sums a certificate up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// The private key is on the token under another ID.
    KeyUnderOtherId,
    NoPrivateKey,
    /// The key with the certificate's ID belongs to another certificate.
    WrongPrivateKey,
    Expired,
    ExpiresSoon,
    /// The chain lacks an issuer whose certificate can be downloaded.
    IssuerCanBeFetched,
    /// This computer has the issuer's certificate, but the token does not.
    IssuerCanBeStored,
    /// Everything else.
    Other,
}

/// One line of the S/MIME readiness check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub level: Level,
    /// What the program itself goes by; the texts are in the user's language.
    pub finding: Finding,
    pub title: String,
    pub detail: String,
}

impl Check {
    pub fn new(level: Level, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Check { level, finding: Finding::Other, title: title.into(), detail: detail.into() }
    }

    pub fn finding(mut self, finding: Finding) -> Self {
        self.finding = finding;
        self
    }
}

/// Where a certificate of a chain was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundIn {
    Token,
    /// Downloaded before and kept.
    Downloaded,
    /// Among the user's own certificates in Windows.
    Personal,
    /// Windows' list of intermediate authorities.
    WindowsIntermediate,
    /// The system's list of authorities.
    System,
    /// Mozilla's list of authorities for mail.
    Mozilla,
    /// The list named in `SSL_CERT_FILE`.
    Named,
}

/// One certificate on the way from a certificate to its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    pub der: Vec<u8>,
    pub info: CertInfo,
    /// Everywhere it was found.
    pub sources: Vec<FoundIn>,
}

impl ChainLink {
    /// Whether it is among the authorities this computer trusts.
    pub fn trusted(&self) -> bool {
        self.sources.iter().any(|s| matches!(s, FoundIn::System | FoundIn::Mozilla | FoundIn::Named))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRole {
    /// Its private key is in the file too.
    WithKey,
    /// Its private key is on the token already.
    KeyOnToken,
    /// Somebody's certificate whose private key is neither in the file nor on the token.
    WithoutKey,
    Intermediate,
    Root,
    /// Not on the way from any of the file's keys to a root.
    Unrelated,
}

/// A certificate in a file, before anything is imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub der: Vec<u8>,
    pub info: CertInfo,
    pub role: FileRole,
    /// It is on the token already, and its key if the file has one.
    pub on_token: bool,
    /// It is among the authorities this computer trusts.
    pub trusted: bool,
    /// For a certificate that is no issuer itself: the issuer that is found nowhere.
    pub missing_issuer: Option<String>,
    /// On a YubiKey: the private key comes with it, and needs a slot to go to.
    pub needs_slot: bool,
    /// On a YubiKey: the certificate this one takes the place of.
    pub replaces: Option<String>,
}

/// How a PKCS#12 file is protected, as far as that is outdated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldEncryption {
    No,
    Outdated,
    /// The private key is protected so weakly that the password is not needed to get at it.
    KeyExposed,
}

/// What a file that is to be imported holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedFile {
    /// Nothing can be said without its password.
    NeedsPassword,
    /// `key_left_out`: there is also a private key in a form that is not imported.
    Contents { entries: Vec<FileEntry>, key_left_out: bool, encryption: OldEncryption },
}

/// Which of a file's certificates to import unless told otherwise. Roots are of no use on a
/// token: who does not trust them already will not do so for finding them there. But a file
/// with a single certificate was chosen for that one.
pub fn suggested(entries: &[FileEntry], now: i64) -> Vec<bool> {
    let own = |e: &FileEntry| matches!(e.role, FileRole::WithKey | FileRole::KeyOnToken);
    let any_own = entries.iter().any(own);
    let wanted = |e: &FileEntry| match e.role {
        FileRole::WithKey | FileRole::KeyOnToken => true,
        FileRole::WithoutKey => !any_own,
        FileRole::Intermediate => now <= e.info.not_after,
        FileRole::Root | FileRole::Unrelated => false,
    };
    entries.iter().map(|e| !e.on_token && (entries.len() == 1 || wanted(e))).collect()
}

/// The summary of all checks of one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Usable for signed and encrypted mail.
    Ready,
    /// Usable, with something to know about.
    ReadyWithWarnings,
    /// Cannot be decided while the token is locked.
    Locked,
    /// Not usable for mail.
    NotUsable,
    /// A certificate authority's certificate: part of a chain, not for mail itself.
    Authority,
    /// What a YubiKey puts beside a new key until its certificate comes.
    Placeholder,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleInfo {
    pub path: String,
    pub description: String,
    pub manufacturer: String,
    pub library_version: String,
    pub cryptoki_version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSummary {
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub initialized: bool,
    pub user_pin_initialized: bool,
    pub login_required: bool,
    pub write_protected: bool,
    pub protected_auth_path: bool,
    pub user_pin_locked: bool,
    pub user_pin_count_low: bool,
    pub user_pin_final_try: bool,
    pub so_pin_locked: bool,
    pub min_pin: usize,
    pub max_pin: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotEntry {
    pub slot_id: u64,
    pub description: String,
    pub removable: bool,
    pub hardware: bool,
    pub token: Option<TokenSummary>,
    pub login: LoginState,
    /// How many certificates the token shows without a PIN, or showed when it was open. None
    /// if they were not counted.
    #[serde(default)]
    pub certificates: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginState {
    #[default]
    Public,
    User,
    SecurityOfficer,
}

/// What is known about one certificate after parsing it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertInfo {
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    pub issuer_common_name: String,
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
    pub emails: Vec<String>,
    pub key_algorithm: KeyAlgorithm,
    pub signature_algorithm: String,
    pub key_usage: Option<Vec<String>>,
    pub extended_key_usage: Option<Vec<String>>,
    pub is_ca: bool,
    pub self_signed: bool,
    pub sha1: String,
    pub sha256: String,
    /// DER of the subject and issuer names and the serial number, as PKCS#11 stores them.
    pub subject_der: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub serial_der: Vec<u8>,
    /// Further rows for the details table (label, value).
    pub extra: Vec<(String, String)>,
    /// The owner's name as the fields of a new request, for renewing.
    pub renewal: CsrRequest,
}

/// A public key's algorithm and material.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
    Ec {
        /// The curve as DER (an OID), as in `CKA_EC_PARAMS`.
        params: Vec<u8>,
        /// The uncompressed point, not wrapped.
        point: Vec<u8>,
    },
    Ed25519 {
        /// The 32 bytes of the public key, not wrapped; empty if the token does not give them.
        public: Vec<u8>,
    },
    #[default]
    Unknown,
    Other(String),
}

impl KeyAlgorithm {
    pub fn describe(&self) -> String {
        match self {
            KeyAlgorithm::Rsa { modulus, .. } => format!("RSA {}", bit_length(modulus)),
            KeyAlgorithm::Ec { params, .. } => format!("EC {}", curve_name(params)),
            KeyAlgorithm::Ed25519 { .. } => "Ed25519".into(),
            KeyAlgorithm::Unknown => tr("Unknown").into(),
            KeyAlgorithm::Other(name) => name.clone(),
        }
    }

    pub fn is_rsa(&self) -> bool {
        matches!(self, KeyAlgorithm::Rsa { .. })
    }

    pub fn is_ec(&self) -> bool {
        matches!(self, KeyAlgorithm::Ec { .. })
    }

    pub fn is_ed25519(&self) -> bool {
        matches!(self, KeyAlgorithm::Ed25519 { .. })
    }
}

/// The number of significant bits in a big-endian number.
pub fn bit_length(magnitude: &[u8]) -> usize {
    let skip = magnitude.iter().take_while(|b| **b == 0).count();
    match magnitude.get(skip) {
        Some(first) => (magnitude.len() - skip) * 8 - first.leading_zeros() as usize,
        None => 0,
    }
}

pub const CURVE_P256: &str = "1.2.840.10045.3.1.7";
pub const CURVE_P384: &str = "1.3.132.0.34";
pub const CURVE_P521: &str = "1.3.132.0.35";
pub const ED25519: &str = "1.3.101.112";
/// What PKCS#11 also allows in `CKA_EC_PARAMS` for Ed25519, as a PrintableString. Yubico's
/// module knows only this.
pub const ED25519_NAME: &str = "edwards25519";

/// The name of the Edwards curve in `CKA_EC_PARAMS`, which gives its OID or its name.
pub fn edwards_name(params: &[u8]) -> Option<&'static str> {
    let (item, _) = crate::der::read(params).ok()?;
    match item.tag {
        crate::der::OID => match crate::der::oid_to_string(item.content).as_str() {
            ED25519 => Some("Ed25519"),
            "1.3.101.113" => Some("Ed448"),
            _ => None,
        },
        crate::der::PRINTABLE_STRING => match item.content {
            name if name == ED25519_NAME.as_bytes() => Some("Ed25519"),
            b"edwards448" => Some("Ed448"),
            _ => None,
        },
        _ => None,
    }
}

/// The dotted OID of the curve in DER-encoded EC parameters, if they name a curve.
pub fn curve_oid(params: &[u8]) -> Option<String> {
    let (item, _) = crate::der::read(params).ok()?;
    (item.tag == crate::der::OID).then(|| crate::der::oid_to_string(item.content))
}

pub fn curve_name(params: &[u8]) -> String {
    match curve_oid(params).as_deref() {
        Some(CURVE_P256) => "P-256".into(),
        Some(CURVE_P384) => "P-384".into(),
        Some(CURVE_P521) => "P-521".into(),
        Some("1.3.132.0.10") => "secp256k1".into(),
        Some("1.3.36.3.3.2.8.1.1.7") => "brainpoolP256r1".into(),
        Some("1.3.36.3.3.2.8.1.1.11") => "brainpoolP384r1".into(),
        Some("1.3.36.3.3.2.8.1.1.13") => "brainpoolP512r1".into(),
        Some(ED25519) => "Ed25519".into(),
        Some("1.3.101.110") => "X25519".into(),
        Some(other) => other.to_string(),
        None => "curve".into(),
    }
}

/// The length in bytes of an uncompressed point on the curve, when the curve is known.
pub fn curve_point_len(params: &[u8]) -> Option<usize> {
    match curve_oid(params).as_deref() {
        Some(CURVE_P256) | Some("1.3.132.0.10") | Some("1.3.36.3.3.2.8.1.1.7") => Some(65),
        Some(CURVE_P384) | Some("1.3.36.3.3.2.8.1.1.11") => Some(97),
        Some("1.3.36.3.3.2.8.1.1.13") => Some(129),
        Some(CURVE_P521) => Some(133),
        _ => None,
    }
}

/// One certificate object on the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertEntry {
    /// The object's handle on the token.
    pub uid: u64,
    pub label: String,
    pub id: Vec<u8>,
    pub der: Vec<u8>,
    /// `Err` holds why the certificate could not be read.
    pub info: Result<CertInfo, String>,
    pub checks: Vec<Check>,
    pub verdict: Verdict,
    /// The certificate itself, then its issuers as far as they were found.
    pub chain: Vec<ChainLink>,
    /// The name of the issuer at which the chain breaks off.
    pub missing_issuer: Option<String>,
    /// Whether a private key with the same ID is visible on the token.
    pub has_private_key: bool,
}

/// End-entity certificates first, soonest expiry last; then the authorities.
pub fn newest_first(certs: &mut [CertEntry]) {
    certs.sort_by_key(|c| {
        let (is_ca, not_after) = c.info.as_ref().map(|i| (i.is_ca, i.not_after)).unwrap_or((false, 0));
        (is_ca, std::cmp::Reverse(not_after))
    });
}

/// A key pair (or one half of it) on the token: the objects of one type that share an ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub label: String,
    pub id: Vec<u8>,
    pub algorithm: KeyAlgorithm,
    /// "RSA 3072", "EC P-256", ...
    pub kind: String,
    pub private_uid: Option<u64>,
    pub public_uid: Option<u64>,
    pub can_sign: bool,
    pub can_decrypt: bool,
    pub can_derive: bool,
    pub sensitive: bool,
    pub extractable: bool,
    /// Generated on the token, rather than imported.
    pub local: bool,
    pub always_authenticate: bool,
    /// The label of the certificate with the same ID, if there is one.
    pub certificate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MechanismEntry {
    pub name: String,
    pub key_sizes: String,
    pub functions: String,
}

/// Everything shown for the selected token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenView {
    pub slot_id: u64,
    pub summary: TokenSummary,
    pub login: LoginState,
    pub read_only: bool,
    pub certs: Vec<CertEntry>,
    pub keys: Vec<KeyEntry>,
    pub mechanisms: Vec<MechanismEntry>,
    pub info: Vec<(String, String)>,
    /// The firmware of a YubiKey behind Yubico's own module.
    pub yubikey: Option<crate::piv::Firmware>,
}

impl TokenView {
    /// The kinds of key pair to offer on this token.
    pub fn key_specs(&self) -> Vec<KeySpec> {
        let mut specs = self.yubikey.map_or(KeySpec::ALL.to_vec(), crate::piv::specs);
        // Many tokens cannot do this one, so it is offered only by those that say they can.
        if !self.mechanisms.iter().any(|m| m.name == "EC_EDWARDS_KEY_PAIR_GEN") {
            specs.retain(|s| *s != KeySpec::Ed25519);
        }
        specs
    }
}

/// The kind of key pair to generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySpec {
    Rsa(u32),
    EcP256,
    EcP384,
    Ed25519,
}

impl KeySpec {
    /// Those that are not for certificates come last: the window relies on it.
    pub const ALL: [KeySpec; 6] = [KeySpec::Rsa(3072), KeySpec::Rsa(4096), KeySpec::Rsa(2048), KeySpec::EcP256, KeySpec::EcP384, KeySpec::Ed25519];

    /// Whether this program can make certificates and requests for such a key.
    pub fn for_certificates(&self) -> bool {
        *self != KeySpec::Ed25519
    }

    pub fn label(&self) -> String {
        match self {
            KeySpec::Rsa(3072) => tr("RSA 3072 (recommended for mail)").into(),
            KeySpec::Rsa(bits) => format!("RSA {bits}"),
            KeySpec::EcP256 => tr("EC P-256 (signing only in many mail programs)").into(),
            KeySpec::EcP384 => tr("EC P-384 (signing only in many mail programs)").into(),
            KeySpec::Ed25519 => tr("Ed25519 (for SSH, not for mail)").into(),
        }
    }
}

/// What goes into a certificate request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CsrRequest {
    pub common_name: String,
    /// One address or several, separated by commas, semicolons or spaces.
    pub email: String,
    pub organization: String,
    pub organizational_unit: String,
    pub locality: String,
    pub state: String,
    pub country: String,
    /// Ask for key usage and extended key usage suited to S/MIME.
    pub smime_extensions: bool,
}

/// The result of using a certificate's key on the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTest {
    pub cert_uid: u64,
    pub checks: Vec<Check>,
}

pub fn hex_id(id: &[u8]) -> String {
    if id.is_empty() {
        "–".into()
    } else {
        hex::encode(id)
    }
}
