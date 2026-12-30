//! Everything that talks PKCS#11: one loaded module, its slots and one session per token.
//!
//! The calls here block (a smartcard can take seconds), so they are made from the worker
//! thread, never from the user interface.

use crate::i18n::tr;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as P11Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, CertificateType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::{Limit, Slot};
use cryptoki::types::AuthPin;

use crate::certinfo::{self, KeyPresence};
use crate::csr::{self, Hash};
use crate::der;
use crate::model::*;
use crate::p12::{self, PrivateKeyMaterial};
use crate::piv;
use crate::issuers;
use crate::trust::{self, TrustStore};

pub type Result<T> = std::result::Result<T, String>;

/// The PIN of a YubiKey after its certificate part was reset
const YUBIKEY_FACTORY_PIN: &str = "123456";

struct TokenSession {
    session: Session,
    /// The serial number and name of the token it was opened for.
    token: (String, String),
    read_only: bool,
    /// The objects of the last listing, by the number the user interface knows them by.
    handles: HashMap<u64, ObjectHandle>,
    /// An operation was started and may not have ended: the session must be replaced before
    /// it is used again.
    dirty: std::cell::Cell<bool>,
}

#[derive(Default)]
pub struct Backend {
    context: Option<Pkcs11>,
    module: ModuleInfo,
    slots: HashMap<u64, Slot>,
    sessions: HashMap<u64, TokenSession>,
    /// The computer's trusted authorities, read when first needed.
    trust: Option<Arc<TrustStore>>,
    /// Where downloaded issuers are kept, if they are.
    issuers: Option<PathBuf>,
}

/// How an import ended that brought at least something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub message: String,
    /// Whether the token took everything.
    pub complete: bool,
}

/// How a private key lets itself be used.
enum KeyAuth {
    /// Unlocking the token is enough.
    Session,
    /// The key wants the PIN again for every use (`CKA_ALWAYS_AUTHENTICATE`). `None` leaves
    /// the entry to the reader's PIN pad.
    EachUse(Option<AuthPin>),
}

/// A PKCS#11 error in words a person can act on.
pub fn explain(error: P11Error) -> String {
    match error {
        P11Error::Pkcs11(rv, function) => {
            let text = match rv {
                RvError::PinIncorrect => tr("The PIN is wrong."),
                RvError::PinLocked => tr("The PIN is blocked after too many wrong attempts. See “Unblock / set user PIN” on the Token tab."),
                RvError::PinInvalid | RvError::PinLenRange => tr("The token does not accept this PIN: it is too short, too long or has characters it does not allow."),
                RvError::PinExpired => tr("The PIN has expired and must be changed first."),
                RvError::UserTypeInvalid => tr("The token lets only its administrator do this (with the SO-PIN; for a YubiKey, the management key)."),
                RvError::UserNotLoggedIn => tr("The token must be unlocked with its PIN for this."),
                RvError::UserPinNotInitialized => tr("The token has no user PIN yet. Set one with the SO-PIN (“Unblock / set user PIN”)."),
                RvError::UserAnotherAlreadyLoggedIn => tr("Another user is logged in on this token. Lock it first."),
                RvError::TokenNotPresent | RvError::DeviceRemoved => tr("The token was removed."),
                RvError::TokenNotRecognized => tr("The token in this slot is not recognised by the module."),
                RvError::TokenWriteProtected | RvError::SessionReadOnly => tr("The token is write-protected."),
                RvError::SessionReadOnlyExists => tr("Another program has the token open, so the security officer cannot log in now."),
                RvError::DeviceMemory => tr("The token is full."),
                RvError::AttributeReadOnly | RvError::ActionProhibited => tr("The token does not allow changing this."),
                RvError::TemplateInconsistent | RvError::AttributeValueInvalid | RvError::TemplateIncomplete | RvError::AttributeTypeInvalid => {
                    tr("The token rejected the object as described (it may not support this kind of key or attribute).")
                }
                RvError::FunctionNotSupported => tr("The module does not support this operation."),
                RvError::MechanismInvalid | RvError::MechanismParamInvalid => tr("The token does not support the algorithm needed for this."),
                RvError::KeyFunctionNotPermitted => tr("The key is not allowed to be used this way."),
                RvError::KeySizeRange => tr("The token does not support this key size."),
                RvError::SessionHandleInvalid | RvError::SessionClosed => tr("The connection to the token was lost. Refresh and unlock it again."),
                _ => return tr!("The token reported an error: {rv} (in {function}).", rv = rv, function = function),
            };
            text.to_string()
        }
        P11Error::LibraryLoading(e) => tr!("The module could not be loaded: {e}", e = e),
        other => tr!("PKCS#11 error: {other}", other = other),
    }
}

fn pin(text: &str) -> AuthPin {
    AuthPin::from(text.to_string())
}

fn attr_bytes(attributes: &[Attribute], kind: AttributeType) -> Vec<u8> {
    for attribute in attributes {
        match (kind, attribute) {
            (AttributeType::Label, Attribute::Label(v))
            | (AttributeType::Id, Attribute::Id(v))
            | (AttributeType::Value, Attribute::Value(v))
            | (AttributeType::Modulus, Attribute::Modulus(v))
            | (AttributeType::PublicExponent, Attribute::PublicExponent(v))
            | (AttributeType::EcParams, Attribute::EcParams(v))
            | (AttributeType::EcPoint, Attribute::EcPoint(v)) => return v.clone(),
            _ => {}
        }
    }
    Vec::new()
}

fn attr_bool(attributes: &[Attribute], kind: AttributeType) -> Option<bool> {
    for attribute in attributes {
        match (kind, attribute) {
            (AttributeType::Sign, Attribute::Sign(v))
            | (AttributeType::Decrypt, Attribute::Decrypt(v))
            | (AttributeType::Derive, Attribute::Derive(v))
            | (AttributeType::Sensitive, Attribute::Sensitive(v))
            | (AttributeType::Extractable, Attribute::Extractable(v))
            | (AttributeType::Local, Attribute::Local(v))
            | (AttributeType::AlwaysAuthenticate, Attribute::AlwaysAuthenticate(v)) => return Some(*v),
            _ => {}
        }
    }
    None
}

/// Overwrites the private numbers in a template.
fn wipe(template: &mut [Attribute]) {
    use zeroize::Zeroize;
    for attribute in template {
        if let Attribute::PrivateExponent(v) | Attribute::Prime1(v) | Attribute::Prime2(v) | Attribute::Exponent1(v) | Attribute::Exponent2(v) | Attribute::Coefficient(v) | Attribute::Value(v) = attribute {
            v.zeroize();
        }
    }
}

fn text(bytes: &[u8]) -> String {
    certinfo::visible(String::from_utf8_lossy(bytes).trim_end_matches(['\0', ' ']))
}

fn strip_zeros(bytes: &[u8]) -> Vec<u8> {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    bytes[skip..].to_vec()
}

/// `CKA_EC_POINT` is a DER OCTET STRING around the point, but some tokens give the bare point.
fn unwrap_ec_point(params: &[u8], point: &[u8]) -> Vec<u8> {
    if curve_point_len(params) == Some(point.len()) {
        return point.to_vec();
    }
    match der::read(point) {
        Ok((item, rest)) if item.tag == der::OCTET_STRING && rest.is_empty() => item.content.to_vec(),
        _ => point.to_vec(),
    }
}

/// The 32 bytes of an Ed25519 key in `CKA_EC_POINT`: bare, or in an OCTET STRING or BIT STRING,
/// depending on the version of PKCS#11 a module follows. Empty if it is none of these.
fn unwrap_ed25519(point: &[u8]) -> Vec<u8> {
    let public = match der::read(point) {
        _ if point.len() == 32 => point,
        Ok((item, [])) if item.tag == der::OCTET_STRING => item.content,
        Ok((item, [])) if item.tag == der::BIT_STRING => item.content.get(1..).unwrap_or_default(),
        _ => &[],
    };
    if public.len() == 32 { public.to_vec() } else { Vec::new() }
}

/// Whether two public keys are the same key; `None` when one side is not fully known.
pub(crate) fn same_public_key(a: &KeyAlgorithm, b: &KeyAlgorithm) -> Option<bool> {
    match (a, b) {
        (KeyAlgorithm::Rsa { modulus: m1, .. }, KeyAlgorithm::Rsa { modulus: m2, .. }) => {
            if m1.is_empty() || m2.is_empty() {
                None
            } else {
                Some(m1 == m2)
            }
        }
        (KeyAlgorithm::Ec { params: c1, point: p1 }, KeyAlgorithm::Ec { params: c2, point: p2 }) => {
            if c1 != c2 {
                Some(false)
            } else if p1.is_empty() || p2.is_empty() {
                None
            } else {
                Some(p1 == p2)
            }
        }
        (KeyAlgorithm::Ed25519 { public: p1 }, KeyAlgorithm::Ed25519 { public: p2 }) => {
            if p1.is_empty() || p2.is_empty() {
                None
            } else {
                Some(p1 == p2)
            }
        }
        (KeyAlgorithm::Unknown, _) | (_, KeyAlgorithm::Unknown) | (KeyAlgorithm::Other(_), _) | (_, KeyAlgorithm::Other(_)) => None,
        _ => Some(false),
    }
}

fn login_state(session: &Session) -> LoginState {
    match session.get_session_info().map(|i| i.session_state()) {
        Ok(SessionState::RoUser) | Ok(SessionState::RwUser) => LoginState::User,
        Ok(SessionState::RwSecurityOfficer) => LoginState::SecurityOfficer,
        _ => LoginState::Public,
    }
}

impl Backend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn module(&self) -> &ModuleInfo {
        &self.module
    }

    pub fn is_loaded(&self) -> bool {
        self.context.is_some()
    }

    /// The authorities certificates are checked against: the computer's own list, unless
    /// another was set.
    pub fn trust_store(&mut self) -> Arc<TrustStore> {
        let issuers = self.issuers.as_deref();
        self.trust
            .get_or_insert_with(|| {
                let mut store = TrustStore::system();
                if let Some(directory) = issuers {
                    store.add_issuers(issuers::load(directory, certinfo::now()));
                }
                Arc::new(store)
            })
            .clone()
    }

    /// Keeps downloaded issuers in `directory`, from where they are read at the first need.
    pub fn keep_issuers_in(&mut self, directory: Option<PathBuf>) {
        self.issuers = directory;
    }

    /// Remembers issuers that were downloaded; returns whether any was new.
    pub fn remember_issuers(&mut self, found: Vec<Vec<u8>>) -> bool {
        let mut store = self.trust_store();
        let new = Arc::make_mut(&mut store).add_issuers(found);
        if new.is_empty() {
            return false;
        }
        self.trust = Some(store);
        if let Some(directory) = &self.issuers {
            issuers::keep(directory, &new);
        }
        true
    }

    /// Has the computer's lists read again at the next need, as one of them changed.
    pub fn forget_trust_store(&mut self) {
        self.trust = None;
    }

    pub fn set_trust_store(&mut self, store: TrustStore) {
        self.trust = Some(Arc::new(store));
    }

    fn context(&self) -> Result<&Pkcs11> {
        self.context.as_ref().ok_or_else(|| tr("No PKCS#11 module is loaded.").to_string())
    }

    /// Lets go of the loaded module, closing every session.
    pub fn unload(&mut self) {
        self.sessions.clear();
        self.slots.clear();
        if let Some(context) = self.context.take() {
            let _ = context.finalize();
        }
        self.module = ModuleInfo::default();
    }

    /// Loads and initialises the module at `path` in place of the current one.
    pub fn load_module(&mut self, path: &str) -> Result<ModuleInfo> {
        let path = path.trim();
        if path.is_empty() {
            return Err(tr("Choose a PKCS#11 module first.").into());
        }
        if !std::path::Path::new(path).is_file() {
            return Err(tr!("There is no file at {path}.", path = path));
        }
        self.unload();
        let context = crate::modules::open(std::path::Path::new(path)).map_err(explain)?;
        match context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(e) => return Err(explain(e)),
        }
        let mut module = ModuleInfo { path: path.to_string(), ..Default::default() };
        if let Ok(info) = context.get_library_info() {
            module.description = info.library_description().trim().to_string();
            module.manufacturer = info.manufacturer_id().trim().to_string();
            module.library_version = info.library_version().to_string();
            module.cryptoki_version = info.cryptoki_version().to_string();
        }
        self.context = Some(context);
        self.module = module.clone();
        Ok(module)
    }

    /// The module's slots, with what is in them.
    pub fn slots(&mut self) -> Result<Vec<SlotEntry>> {
        let context = self.context()?.clone();
        let slots = context.get_all_slots().map_err(explain)?;
        self.slots = slots.iter().map(|s| (s.id(), *s)).collect();
        let mut entries = Vec::new();
        for slot in slots {
            let Ok(info) = context.get_slot_info(slot) else { continue };
            let token = if info.token_present() { context.get_token_info(slot).ok().map(|t| summary(&t)) } else { None };
            // Another token in the same reader: what the old session knows is about the one before.
            if self.sessions.get(&slot.id()).is_some_and(|s| token.as_ref().is_none_or(|t| (&t.serial, &t.label) != (&s.token.0, &s.token.1))) {
                self.sessions.remove(&slot.id());
            }
            let login = self.sessions.get(&slot.id()).map(|s| login_state(&s.session)).unwrap_or_default();
            entries.push(SlotEntry {
                slot_id: slot.id(),
                description: info.slot_description().trim().to_string(),
                removable: info.removable_device(),
                hardware: info.hardware_slot(),
                token,
                login,
                certificates: None,
            });
        }
        let present: Vec<u64> = entries.iter().map(|e| e.slot_id).collect();
        self.sessions.retain(|id, _| present.contains(id));
        Ok(entries)
    }

    /// How many certificates a token shows as it is now; None if it does not say.
    pub fn count_certificates(&self, slot: &SlotEntry) -> Option<usize> {
        if !slot.token.as_ref()?.initialized {
            return None;
        }
        let wanted = certificates_wanted(self.is_yubikey());
        if let Some(open) = self.sessions.get(&slot.slot_id) {
            return open.session.find_objects(&wanted).ok().map(|found| found.len());
        }
        let session = self.context().ok()?.open_ro_session(self.slot(slot.slot_id).ok()?).ok()?;
        session.find_objects(&wanted).ok().map(|found| found.len())
    }

    /// Whether the module is Yubico's, which has rules of its own (see `piv`).
    fn is_yubikey(&self) -> bool {
        crate::devices::is_ykcs11(&self.module.path)
    }

    fn slot(&self, slot_id: u64) -> Result<Slot> {
        self.slots.get(&slot_id).copied().ok_or_else(|| tr("This slot is no longer there. Refresh the list.").to_string())
    }

    fn session(&mut self, slot_id: u64) -> Result<&mut TokenSession> {
        // A session whose token was pulled is of no use: open a new one.
        let stale = self.sessions.get(&slot_id).is_some_and(|s| s.session.get_session_info().is_err());
        if stale {
            self.sessions.remove(&slot_id);
        }
        let dirty = self.sessions.get(&slot_id).is_some_and(|s| s.dirty.get());
        if dirty || !self.sessions.contains_key(&slot_id) {
            let slot = self.slot(slot_id)?;
            let token = self.token_summary(slot_id).map(|t| (t.serial, t.label))?;
            let context = self.context()?;
            let (session, read_only) = match context.open_rw_session(slot) {
                Ok(session) => (session, false),
                Err(_) => (context.open_ro_session(slot).map_err(explain)?, true),
            };
            match self.sessions.get_mut(&slot_id) {
                // The new session is open before the old one closes, so the token stays
                // unlocked, and the objects keep their handles.
                Some(old) => {
                    old.session = session;
                    old.read_only = read_only;
                    old.dirty.set(false);
                }
                None => {
                    self.sessions.insert(slot_id, TokenSession { session, token, read_only, handles: HashMap::new(), dirty: Default::default() });
                }
            }
        }
        Ok(self.sessions.get_mut(&slot_id).expect("session was just inserted"))
    }

    /// Refuses what cannot be the PIN of a YubiKey: its module only says that something is wrong.
    fn check_pin_length(&self, pin: &str) -> Result<()> {
        if self.is_yubikey() && !pin.is_empty() && !(6..=8).contains(&pin.len()) {
            return Err(tr("This cannot be the YubiKey's PIN for certificates (PIV): that one has 6 to 8 characters, and is 123456 if it was never changed. The PINs for FIDO2 (passkeys) and OpenPGP are others. The YubiKey was not asked, so no attempt is lost.").into());
        }
        Ok(())
    }

    /// Unlocks the token with the user PIN, or the SO-PIN when `security_officer` is set. An
    /// empty PIN uses the reader's own PIN pad when the token has one.
    pub fn login(&mut self, slot_id: u64, pin_text: &str, security_officer: bool) -> Result<()> {
        if !security_officer {
            self.check_pin_length(pin_text)?;
        }
        let protected_path = self.token_summary(slot_id).map(|t| t.protected_auth_path).unwrap_or(false);
        let token = self.session(slot_id)?;
        let user = if security_officer { UserType::So } else { UserType::User };
        let secret = pin(pin_text);
        let argument = if pin_text.is_empty() && protected_path { None } else { Some(&secret) };
        if pin_text.is_empty() && !protected_path {
            return Err(tr("Enter the PIN.").into());
        }
        match token.session.login(user, argument) {
            Ok(()) | Err(P11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(()),
            Err(e) => Err(explain(e)),
        }
    }

    pub fn logout(&mut self, slot_id: u64) -> Result<()> {
        if let Some(token) = self.sessions.get(&slot_id) {
            match token.session.logout() {
                Ok(()) | Err(P11Error::Pkcs11(RvError::UserNotLoggedIn, _)) => {}
                Err(e) => return Err(explain(e)),
            }
        }
        Ok(())
    }

    fn token_summary(&self, slot_id: u64) -> Result<TokenSummary> {
        let info = self.context()?.get_token_info(self.slot(slot_id)?).map_err(explain)?;
        Ok(summary(&info))
    }

    /// Everything about the token in a slot: its facts, certificates, keys and mechanisms.
    pub fn token_view(&mut self, slot_id: u64) -> Result<TokenView> {
        let slot = self.slot(slot_id)?;
        let context = self.context()?.clone();
        let token_info = context.get_token_info(slot).map_err(explain)?;
        let token_summary = summary(&token_info);
        let mut view = TokenView { slot_id, summary: token_summary.clone(), info: info_rows(&token_info), ..Default::default() };
        view.mechanisms = mechanisms(&context, slot);
        if !token_summary.initialized {
            return Ok(view);
        }

        let yubikey = self.is_yubikey();
        view.yubikey = yubikey.then(|| (token_info.firmware_version().major(), token_info.firmware_version().minor()));
        let store = self.trust_store();
        let token = self.session(slot_id)?;
        view.login = login_state(&token.session);
        view.read_only = token.read_only;
        let (certs, keys) = list_objects(token, view.login, token_summary.login_required, &store, yubikey)?;
        view.certs = certs;
        view.keys = keys;
        Ok(view)
    }

    fn handle(&self, slot_id: u64, uid: u64) -> Result<ObjectHandle> {
        self.sessions
            .get(&slot_id)
            .and_then(|s| s.handles.get(&uid))
            .copied()
            .ok_or_else(|| tr("This object is no longer on the token. Refresh the list.").to_string())
    }

    /// The smallest ID that no certificate or key on the token uses yet.
    fn free_id(view: &TokenView) -> Vec<u8> {
        let used: Vec<&[u8]> = view.certs.iter().map(|c| c.id.as_slice()).chain(view.keys.iter().map(|k| k.id.as_slice())).collect();
        (1u32..)
            .map(|n| if n < 256 { vec![n as u8] } else { n.to_be_bytes()[2..].to_vec() })
            .find(|candidate| !used.contains(&candidate.as_slice()))
            .expect("there is always a free ID")
    }

    /// Generates a key pair on the token and returns its ID. With `pin_each_use` the private
    /// key asks for the PIN before every single use.
    pub fn generate_key_pair(&mut self, slot_id: u64, spec: KeySpec, label: &str, pin_each_use: bool) -> Result<Vec<u8>> {
        let label = label.trim();
        if label.is_empty() {
            return Err(tr("Give the key a name.").into());
        }
        let view = self.token_view(slot_id)?;
        let id = Self::free_id(&view);
        self.make_key_pair(slot_id, spec, label, &id, pin_each_use)?;
        Ok(id)
    }

    fn make_key_pair(&mut self, slot_id: u64, spec: KeySpec, label: &str, id: &[u8], pin_each_use: bool) -> Result<()> {
        let id = id.to_vec();
        let token = self.session(slot_id)?;
        let common_public = vec![Attribute::Token(true), Attribute::Private(false), Attribute::Label(label.into()), Attribute::Id(id.clone()), Attribute::Verify(true)];
        let mut common_private = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Label(label.into()),
            Attribute::Id(id.clone()),
            Attribute::Sign(true),
        ];
        if pin_each_use {
            common_private.push(Attribute::AlwaysAuthenticate(true));
        }
        let explain = |error: P11Error| match (&error, pin_each_use) {
            (P11Error::Pkcs11(RvError::TemplateInconsistent | RvError::AttributeValueInvalid | RvError::AttributeTypeInvalid | RvError::AttributeReadOnly, _), true) => {
                tr("The token cannot make keys that ask for the PIN on every use. Generate the key without that option.").to_string()
            }
            _ => explain(error),
        };
        match spec {
            KeySpec::Rsa(bits) => {
                let mut public = common_public;
                public.extend([Attribute::Encrypt(true), Attribute::ModulusBits(std::ffi::c_ulong::from(bits).into()), Attribute::PublicExponent(vec![0x01, 0x00, 0x01])]);
                let mut private = common_private;
                private.push(Attribute::Decrypt(true));
                token.session.generate_key_pair(&Mechanism::RsaPkcsKeyPairGen, &public, &private).map_err(explain)?;
            }
            KeySpec::EcP256 | KeySpec::EcP384 => {
                let curve = der::oid(if spec == KeySpec::EcP256 { CURVE_P256 } else { CURVE_P384 });
                let mut public = common_public;
                public.push(Attribute::EcParams(curve));
                let mut with_derive = common_private.clone();
                with_derive.push(Attribute::Derive(true));
                // Not every token lets a signing key also derive: try without if it objects.
                if token.session.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &with_derive).is_err() {
                    token.session.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &common_private).map_err(explain)?;
                }
            }
            KeySpec::Ed25519 => {
                let generate = |params: Vec<u8>| {
                    let mut public = common_public.clone();
                    public.push(Attribute::EcParams(params));
                    token.session.generate_key_pair(&Mechanism::EccEdwardsKeyPairGen, &public, &common_private)
                };
                // Some modules know the curve by its OID, others by its name.
                let made = match generate(der::oid(ED25519)) {
                    Err(P11Error::Pkcs11(RvError::AttributeValueInvalid | RvError::TemplateInconsistent | RvError::DomainParamsInvalid | RvError::CurveNotSupported, _)) => {
                        generate(der::printable(ED25519_NAME))
                    }
                    made => made,
                };
                made.map_err(explain)?;
            }
        }
        Ok(())
    }

    /// Opens a YubiKey anew and unlocks it, so that what it says of its slots is what is in them
    /// now: the module reads that only once, and another program may have written since. A wrong
    /// PIN shows here, before anything is changed.
    fn unlock_anew(&mut self, slot_id: u64, pin: &str) -> Result<TokenView> {
        if self.sessions.get(&slot_id).is_some_and(|s| login_state(&s.session) != LoginState::Public) {
            self.logout(slot_id)?;
        }
        self.sessions.remove(&slot_id);
        self.login(slot_id, pin, false)?;
        self.token_view(slot_id)
    }

    /// Does `work` on a YubiKey with its management key, then unlocks it with the PIN again.
    fn as_administrator<T>(&mut self, slot_id: u64, admin: &piv::Admin, work: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let given = admin.management_key.trim();
        let key = if given.is_empty() { None } else { Some(piv::management_key(given)?) };
        self.logout(slot_id)?;
        let secret = pin(key.as_ref().map_or(admin.pin, |k| k.as_str()));
        let unlocked = self.session(slot_id).and_then(|token| {
            if token.read_only {
                return Err(tr("The token is write-protected.").into());
            }
            // No PIN: it is entered on the device, as `login` does it.
            let argument = if key.is_none() && admin.pin.is_empty() { None } else { Some(&secret) };
            token.session.login(UserType::So, argument).map_err(|e| match e {
                P11Error::Pkcs11(RvError::PinIncorrect, _) if key.is_some() => tr("The management key is wrong. Nothing was changed.").to_string(),
                P11Error::Pkcs11(rv, _) if key.is_none() && !matches!(rv, RvError::DeviceRemoved | RvError::TokenNotPresent | RvError::SessionReadOnlyExists) => tr("This YubiKey does not accept the PIN in place of its management key. Enter the management key.").to_string(),
                other => explain(other),
            })
        });
        let result = unlocked.and_then(|()| work(self));
        let _ = self.logout(slot_id);
        let _ = self.login(slot_id, admin.pin, false);
        result
    }

    /// Whether the user agreed to lose what is in the slot now.
    fn check_target(view: &TokenView, target: &piv::Target) -> Result<()> {
        let slot = piv::slots(view).into_iter().find(|s| s.id == target.id).ok_or(tr("There is no such slot."))?;
        if slot.content == piv::Content::Empty || slot.content == target.agreed {
            Ok(())
        } else {
            Err(tr!("Slot {0} holds something else than shown, or its replacement was not confirmed. Nothing was changed: look at the slots again.", piv::slot_name(target.id)))
        }
    }

    /// Generates a key pair in a slot of a YubiKey and returns its ID. What was in the slot is
    /// gone afterwards.
    pub fn generate_on_yubikey(&mut self, slot_id: u64, spec: KeySpec, target: &piv::Target, pin_each_use: bool, admin: &piv::Admin) -> Result<Vec<u8>> {
        if !admin.management_key.trim().is_empty() {
            piv::management_key(admin.management_key)?;
        }
        let view = self.unlock_anew(slot_id, admin.pin)?;
        if !(view.yubikey.is_some() && view.key_specs().contains(&spec)) {
            return Err(tr("This YubiKey cannot make this kind of key.").into());
        }
        Self::check_target(&view, target)?;
        let id = vec![target.id];
        self.as_administrator(slot_id, admin, |b| b.make_key_pair(slot_id, spec, "", &id, pin_each_use))?;
        Ok(id)
    }

    /// How the key `key` must be authorised, with the PIN the user gave for it.
    fn key_auth(key: &KeyEntry, pin_text: &str, pin_pad: bool) -> Result<KeyAuth> {
        if !key.always_authenticate {
            Ok(KeyAuth::Session)
        } else if !pin_text.is_empty() {
            Ok(KeyAuth::EachUse(Some(pin(pin_text))))
        } else if pin_pad {
            Ok(KeyAuth::EachUse(None))
        } else {
            Err(tr("This key asks for the PIN before every use. Enter the PIN.").into())
        }
    }

    /// Signs `data` with a private key: PKCS#1 v1.5 for RSA, raw `r || s` for EC.
    fn sign(token: &TokenSession, key: ObjectHandle, algorithm: &KeyAlgorithm, data: &[u8], auth: &KeyAuth) -> Result<(Hash, Vec<u8>)> {
        let hash = Hash::for_key(algorithm);
        let digest = hash.digest(data);
        let (raw, prehashed, hashing) = match algorithm {
            KeyAlgorithm::Rsa { .. } => (Mechanism::RsaPkcs, hash.digest_info(&digest), Mechanism::Sha256RsaPkcs),
            KeyAlgorithm::Ec { .. } => (
                Mechanism::Ecdsa,
                digest,
                match hash {
                    Hash::Sha256 => Mechanism::EcdsaSha256,
                    Hash::Sha384 => Mechanism::EcdsaSha384,
                    Hash::Sha512 => Mechanism::EcdsaSha512,
                },
            ),
            other => return Err(tr!("Signing with {0} keys is not supported.", other.describe())),
        };
        let session = &token.session;
        let pin = match auth {
            KeyAuth::Session => {
                let signature = session.sign(&raw, key, &prehashed).map_err(|e| match e {
                    P11Error::Pkcs11(RvError::UserNotLoggedIn, _) => tr("The key asks for the PIN before each use, but does not say so. It cannot be used here.").to_string(),
                    other => explain(other),
                })?;
                return Ok((hash, signature));
            }
            KeyAuth::EachUse(pin) => pin.as_ref(),
        };
        // The PIN goes in between starting the signature and making it, which the one-call
        // form cannot do. Signing in parts is offered for the mechanisms that hash themselves;
        // some tokens take the plain ones in parts too.
        let unsupported = |error: &P11Error| {
            matches!(error, P11Error::Pkcs11(RvError::MechanismInvalid | RvError::MechanismParamInvalid | RvError::FunctionNotSupported | RvError::KeyTypeInconsistent | RvError::OperationNotInitialized, _))
        };
        let mut last = tr("The token cannot sign with a key that asks for the PIN on every use.").to_string();
        for (mechanism, input) in [(hashing, data), (raw, prehashed.as_slice())] {
            match session.sign_init(&mechanism, key) {
                Ok(()) => {}
                Err(e) if unsupported(&e) => {
                    last = explain(e);
                    continue;
                }
                Err(e) => return Err(explain(e)),
            }
            let made = session.login(UserType::ContextSpecific, pin).and_then(|()| session.sign_update(input)).and_then(|()| session.sign_final());
            match made {
                Ok(signature) => return Ok((hash, signature)),
                Err(e) => {
                    // Whatever went wrong, the started signature must not stay open.
                    let _ = session.sign_final();
                    token.dirty.set(true);
                    if !unsupported(&e) {
                        return Err(explain(e));
                    }
                    last = explain(e);
                }
            }
        }
        Err(tr!("This key asks for the PIN on every use, and the token does not offer a way to sign with it that fits ({last})", last = last))
    }

    /// Decrypts with an RSA private key (PKCS#1 v1.5).
    fn decrypt(token: &TokenSession, key: ObjectHandle, encrypted: &[u8], auth: &KeyAuth) -> std::result::Result<Vec<u8>, P11Error> {
        let session = &token.session;
        match auth {
            KeyAuth::Session => session.decrypt(&Mechanism::RsaPkcs, key, encrypted),
            KeyAuth::EachUse(pin) => {
                session.decrypt_init(&Mechanism::RsaPkcs, key)?;
                let plain = session.login(UserType::ContextSpecific, pin.as_ref()).and_then(|()| session.decrypt_update(encrypted)).and_then(|mut plain| {
                    plain.extend(session.decrypt_final()?);
                    Ok(plain)
                });
                if plain.is_err() {
                    let _ = session.decrypt_final();
                    token.dirty.set(true);
                }
                plain
            }
        }
    }

    /// The key pair whose private key is `private_uid`, if a request or certificate can be
    /// made for it.
    fn signing_key(view: &TokenView, private_uid: u64) -> Result<&KeyEntry> {
        let key = view.keys.iter().find(|k| k.private_uid == Some(private_uid)).ok_or(tr("This key is no longer on the token."))?;
        if let KeyAlgorithm::Ec { point, .. } = &key.algorithm {
            if point.is_empty() {
                return Err(tr("The public half of this key is not on the token, so nothing can be built for it.").into());
            }
        }
        if key.algorithm.is_ed25519() {
            return Err(tr("This program makes no certificates or requests for Ed25519 keys. They are for SSH.").into());
        }
        Ok(key)
    }

    /// Creates a certificate request for the key pair whose private key is `private_uid`,
    /// signed on the token. Returns it as PEM. `pin` is for keys that ask for it on every use.
    pub fn create_csr(&mut self, slot_id: u64, private_uid: u64, request: &CsrRequest, pin: &str) -> Result<String> {
        let view = self.token_view(slot_id)?;
        let key = Self::signing_key(&view, private_uid)?;
        let auth = Self::key_auth(key, pin, view.summary.protected_auth_path)?;
        let info = csr::request_info(request, &key.algorithm)?;
        let handle = self.handle(slot_id, private_uid)?;
        let token = self.session(slot_id)?;
        let (hash, signature) = Self::sign(token, handle, &key.algorithm, &info, &auth)?;
        let request = csr::assemble(&info, &key.algorithm, hash, &signature)?;
        Ok(csr::to_pem(&request))
    }

    /// Makes a certificate for the key pair whose private key is `private_uid`, signed by that
    /// same key, and stores it on the token next to the key.
    pub fn create_self_signed(&mut self, slot_id: u64, private_uid: u64, request: &CsrRequest, days: u32, pin: &str) -> Result<String> {
        use rand::RngCore;
        if days == 0 || days > 36_500 {
            return Err(tr("Give the validity in days, between 1 and 36500.").into());
        }
        let view = self.token_view(slot_id)?;
        let key = Self::signing_key(&view, private_uid)?;
        let auth = Self::key_auth(key, pin, view.summary.protected_auth_path)?;
        let mut serial = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut serial);
        serial[0] = (serial[0] & 0x7f) | 0x40;
        // A few minutes back, for computers whose clock is behind.
        let not_before = certinfo::now() - 300;
        let not_after = not_before + 300 + i64::from(days) * 86_400;
        let info = csr::self_signed_info(request, &key.algorithm, &serial, not_before, not_after)?;
        let handle = self.handle(slot_id, private_uid)?;
        let token = self.session(slot_id)?;
        let (hash, signature) = Self::sign(token, handle, &key.algorithm, &info, &auth)?;
        let certificate = csr::assemble(&info, &key.algorithm, hash, &signature)?;
        let name = if key.label.is_empty() { request.common_name.trim().to_string() } else { key.label.clone() };
        self.import_certificates(slot_id, &certificate, "")?;
        Ok(tr!("Self-signed certificate for “{name}” created, valid until {date}.", date = crate::dates::format_date(not_after), name = name))
    }

    /// Puts the certificates in `data` (PEM or DER) on the token, each paired with its private
    /// key if that is there. Returns a sentence on what was done.
    pub fn import_certificates(&mut self, slot_id: u64, data: &[u8], label: &str) -> Result<String> {
        let certificates = read_certificates(data)?;
        let label = if certificates.len() == 1 { label } else { "" };
        let mut imported = Vec::new();
        let mut skipped = 0;
        for certificate in certificates {
            match self.import_certificate(slot_id, &certificate, label)? {
                Some(name) => imported.push(name),
                None => skipped += 1,
            }
        }
        Ok(match (imported.len(), skipped) {
            (0, _) => tr("Nothing imported: the token already has this certificate.").to_string(),
            (_, 0) => tr!("Imported {0}.", imported.join(", ")),
            (_, n) => tr!("Imported {names}; {n} already on the token.", names = imported.join(", "), n = n),
        })
    }

    /// Puts one certificate on the token, paired with its private key if that is there, and
    /// returns what to call it; None if the token has it already.
    fn import_certificate(&mut self, slot_id: u64, certificate: &[u8], label: &str) -> Result<Option<String>> {
        let info = certinfo::parse(certificate)?;
        let view = self.token_view(slot_id)?;
        if view.certs.iter().any(|c| c.der == certificate) {
            return Ok(None);
        }
        let key = view.keys.iter().find(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, &info.key_algorithm) == Some(true));
        let id = match key {
            Some(key) if !key.id.is_empty() => key.id.clone(),
            Some(key) => {
                // A key without an ID: give the pair a new one.
                let id = Self::free_id(&view);
                let uids: Vec<u64> = key.private_uid.into_iter().chain(key.public_uid).collect();
                self.update_objects(slot_id, &uids, None, Some(&id))?;
                id
            }
            None if info.is_ca => Vec::new(),
            None => Self::free_id(&view),
        };
        let name = match key {
            _ if !label.trim().is_empty() => label.trim().to_string(),
            Some(key) if !key.label.is_empty() => key.label.clone(),
            _ => p12::display_name(&info),
        };
        self.store_certificate(slot_id, certificate, &info, &name, &id)?;
        Ok(Some(if key.is_some() { tr!("{name} (paired with its key)", name = name) } else { name }))
    }

    fn store_certificate(&mut self, slot_id: u64, certificate: &[u8], info: &CertInfo, label: &str, id: &[u8]) -> Result<()> {
        let token = self.session(slot_id)?;
        let mut template = vec![
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Label(label.into()),
            Attribute::Subject(info.subject_der.clone()),
            Attribute::Value(certificate.to_vec()),
        ];
        if !id.is_empty() {
            template.push(Attribute::Id(id.to_vec()));
        }
        let full: Vec<Attribute> =
            template.iter().cloned().chain([Attribute::Issuer(info.issuer_der.clone()), Attribute::SerialNumber(info.serial_der.clone())]).collect();
        // Some tokens refuse the optional issuer and serial attributes: try without.
        if token.session.create_object(&full).is_err() {
            token.session.create_object(&template).map_err(explain)?;
        }
        Ok(())
    }

    /// What a file holds, whatever its format, and what of it is on the token already. Changes
    /// nothing.
    pub fn open_file(&mut self, slot_id: u64, data: &[u8], password: &str) -> Result<OpenedFile> {
        let view = self.token_view(slot_id)?;
        let store = self.trust_store();
        let has_key = |algorithm: &KeyAlgorithm| view.keys.iter().any(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, algorithm) == Some(true));
        describe_file(&view, &[], &has_key, &store, data, password)
    }

    /// Puts the `chosen` certificates of a file on the token, with their private keys if the
    /// file has them. What the token refuses does not keep it from taking the rest. `label` is
    /// for a single certificate; empty, the program finds a name.
    pub fn import_file(&mut self, slot_id: u64, data: &[u8], password: &str, chosen: &[Vec<u8>], label: &str) -> Result<Imported> {
        if chosen.is_empty() {
            return Err(tr("Choose at least one certificate.").into());
        }
        let contents = read_file(data, password)?;
        let label = if chosen.len() == 1 { label } else { "" };
        let mut done: Vec<String> = Vec::new();
        let mut refused: Vec<String> = Vec::new();
        let mut kept: Vec<String> = Vec::new();
        let mut first_error = None;
        for identity in contents.identities.iter().filter(|i| chosen.contains(&i.certificate)) {
            match self.import_identity(slot_id, identity) {
                Ok(name) => done.push(name),
                Err(error) => {
                    // A token that is gone or locked refuses nothing in particular.
                    self.token_summary(slot_id)?;
                    refused.push(format!("{} ({error})", identity.name));
                    first_error.get_or_insert(error);
                }
            }
        }
        // An issuer several keys share comes once.
        let mut others: Vec<&Vec<u8>> = Vec::new();
        for der in contents.identities.iter().flat_map(|i| i.chain.iter()).chain(&contents.others) {
            if chosen.contains(der) && !others.contains(&der) {
                others.push(der);
            }
        }
        for der in others {
            let info = certinfo::parse(der)?;
            let name = p12::display_name(&info);
            match self.import_certificate(slot_id, der, label) {
                Ok(Some(name)) => done.push(name),
                Ok(None) => {}
                Err(error) => {
                    self.token_summary(slot_id)?;
                    if info.is_ca {
                        self.remember_issuers(vec![der.clone()]);
                        kept.push(name);
                    } else {
                        refused.push(format!("{name} ({error})"));
                    }
                    first_error.get_or_insert(error);
                }
            }
        }
        Self::import_report(done, kept, refused, first_error)
    }

    fn import_report(done: Vec<String>, kept: Vec<String>, refused: Vec<String>, first_error: Option<String>) -> Result<Imported> {
        if done.is_empty() && kept.is_empty() {
            return match first_error {
                Some(error) => Err(error),
                None => Ok(Imported { message: tr("Nothing imported: all of it is on the token already.").into(), complete: true }),
            };
        }
        let mut message = Vec::new();
        if !done.is_empty() {
            message.push(tr!("Imported {0}.", done.join(", ")));
        }
        if !kept.is_empty() {
            message.push(tr!("The token did not take {0}: kept on this computer instead.", kept.join(", ")));
        }
        if !refused.is_empty() {
            message.push(tr!("Not imported: {0}", refused.join("; ")));
        }
        Ok(Imported { message: message.join(" "), complete: first_error.is_none() })
    }

    /// As `import_file`, for a YubiKey: a certificate goes into the slot of its key, a private
    /// key that comes along into the slot `target`. Everything is checked before the first
    /// write.
    pub fn import_file_to_yubikey(&mut self, slot_id: u64, data: &[u8], password: &str, chosen: &[Vec<u8>], target: Option<&piv::Target>, admin: &piv::Admin) -> Result<Imported> {
        if chosen.is_empty() {
            return Err(tr("Choose at least one certificate.").into());
        }
        let contents = read_file(data, password)?;
        let mut view = self.token_view(slot_id)?;
        let key_on = |view: &TokenView, algorithm: &KeyAlgorithm| view.keys.iter().find(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, algorithm) == Some(true)).map(|k| k.id.clone());
        let identity_of = |der: &Vec<u8>| contents.identities.iter().find(|i| i.certificate == *der);
        let mut infos = Vec::new();
        for der in chosen {
            infos.push((der, certinfo::parse(der)?));
        }
        // An issuer without a key here needs neither PIN nor management key: it stays on this computer.
        if infos.iter().any(|(der, info)| identity_of(der).is_some() || key_on(&view, &info.key_algorithm).is_some()) {
            if !admin.management_key.trim().is_empty() {
                piv::management_key(admin.management_key)?;
            }
            view = self.unlock_anew(slot_id, admin.pin)?;
        }
        let firmware = view.yubikey.ok_or(tr("This token is no YubiKey."))?;

        struct Write<'a> {
            id: Vec<u8>,
            key: Option<&'a PrivateKeyMaterial>,
            der: &'a Vec<u8>,
            info: &'a CertInfo,
            name: String,
        }
        let mut writes: Vec<Write> = Vec::new();
        let (mut done, mut kept, mut refused, mut first_error) = (Vec::new(), Vec::new(), Vec::new(), None);
        for (der, info) in &infos {
            let name = p12::display_name(info);
            let (id, key) = match (key_on(&view, &info.key_algorithm), identity_of(der)) {
                (Some(_), _) if view.certs.iter().any(|c| c.der == **der) => continue,
                (Some(id), _) => (id, None),
                (None, Some(identity)) => {
                    piv::check_key(firmware, &info.key_algorithm)?;
                    let target = target.ok_or(tr("Choose a slot for the private key."))?;
                    Self::check_target(&view, target)?;
                    (vec![target.id], Some(&identity.key))
                }
                (None, None) if info.is_ca => {
                    kept.push(name);
                    continue;
                }
                (None, None) => {
                    let error = tr("a YubiKey takes a certificate only for a key that is on it").to_string();
                    refused.push(format!("{name} ({error})"));
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            if writes.iter().any(|w| w.id == id) {
                return Err(tr("A slot holds one key and one certificate. Choose one certificate with its key at a time.").into());
            }
            writes.push(Write { id, key, der, info, name });
        }
        if !writes.is_empty() {
            self.as_administrator(slot_id, admin, |b| {
                for write in &writes {
                    let slot = piv::slot_name(write.id[0]);
                    let mut stored = Ok(());
                    if let Some(key) = write.key {
                        stored = b.store_private_key(slot_id, key, &write.info.key_algorithm, "", &write.id);
                    }
                    let with_key = write.key.is_some() && stored.is_ok();
                    match stored.and_then(|()| b.store_certificate(slot_id, write.der, write.info, "", &write.id)) {
                        Ok(()) => done.push(tr!("{name} (slot {slot})", name = write.name, slot = slot)),
                        Err(error) => {
                            refused.push(if with_key { tr!("{name} (its key is in slot {slot} now, but not the certificate: {error})", name = write.name, slot = slot, error = error) } else { format!("{} ({error})", write.name) });
                            first_error.get_or_insert(if with_key { tr!("The key is in slot {0} now, but not its certificate: {1}", slot, error) } else { error });
                        }
                    }
                }
                Ok(())
            })?;
        }
        if !kept.is_empty() {
            self.remember_issuers(infos.iter().filter(|(der, info)| info.is_ca && !writes.iter().any(|w| w.der == *der)).map(|(der, _)| (*der).clone()).collect());
        }
        Self::import_report(done, kept, refused, first_error)
    }

    /// Stores one private key with its certificate; returns the name it got.
    fn import_identity(&mut self, slot_id: u64, identity: &p12::Identity) -> Result<String> {
        let view = self.token_view(slot_id)?;
        if view.login != LoginState::User && view.summary.login_required {
            return Err(tr("Unlock the token with its PIN before importing a private key.").into());
        }
        if view.keys.iter().any(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, &identity.info.key_algorithm) == Some(true)) {
            // The key is there already: only the certificate may be missing.
            self.import_certificates(slot_id, &identity.certificate, "")?;
            return Ok(tr!("{0} (key was already on the token)", identity.name));
        }
        let id = Self::free_id(&view);
        let label = tr!("{0} until {1}", identity.name, crate::dates::format_date(identity.info.not_after));
        self.store_private_key(slot_id, &identity.key, &identity.info.key_algorithm, &label, &id)?;
        match view.certs.iter().find(|c| c.der == identity.certificate) {
            Some(existing) => self.update_objects(slot_id, &[existing.uid], None, Some(&id))?,
            None => self.store_certificate(slot_id, &identity.certificate, &identity.info, &label, &id)?,
        }
        Ok(label)
    }

    fn store_private_key(&mut self, slot_id: u64, key: &PrivateKeyMaterial, public: &KeyAlgorithm, label: &str, id: &[u8]) -> Result<()> {
        let yubikey = self.is_yubikey();
        let token = self.session(slot_id)?;
        let mut private = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Label(label.into()),
            Attribute::Id(id.to_vec()),
            Attribute::Sign(true),
        ];
        let mut public_object = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Label(label.into()),
            Attribute::Id(id.to_vec()),
            Attribute::Verify(true),
        ];
        match key {
            PrivateKeyMaterial::Rsa { modulus, public_exponent, private_exponent, prime1, prime2, exponent1, exponent2, coefficient } => {
                private.extend([
                    Attribute::KeyType(KeyType::RSA),
                    Attribute::Decrypt(true),
                    Attribute::Modulus(modulus.clone()),
                    Attribute::PublicExponent(public_exponent.clone()),
                    Attribute::PrivateExponent(private_exponent.clone()),
                    Attribute::Prime1(prime1.clone()),
                    Attribute::Prime2(prime2.clone()),
                    Attribute::Exponent1(exponent1.clone()),
                    Attribute::Exponent2(exponent2.clone()),
                    Attribute::Coefficient(coefficient.clone()),
                ]);
                public_object.extend([
                    Attribute::KeyType(KeyType::RSA),
                    Attribute::Encrypt(true),
                    Attribute::Modulus(modulus.clone()),
                    Attribute::PublicExponent(public_exponent.clone()),
                ]);
                if yubikey {
                    // It works the key out from its primes, and refuses to be told the rest.
                    private.iter_mut().filter(|a| matches!(a, Attribute::PrivateExponent(_))).for_each(|a| wipe(std::slice::from_mut(a)));
                    private.retain(|a| !matches!(a, Attribute::Modulus(_) | Attribute::PrivateExponent(_)));
                }
                let stored = token.session.create_object(&private).map_err(explain);
                wipe(&mut private);
                stored?;
            }
            PrivateKeyMaterial::Ec { params, scalar, .. } => {
                private.extend([Attribute::KeyType(KeyType::EC), Attribute::EcParams(params.clone()), Attribute::Value(scalar.clone())]);
                let mut with_derive = private.clone();
                with_derive.push(Attribute::Derive(true));
                let stored = token.session.create_object(&with_derive).or_else(|_| token.session.create_object(&private)).map_err(explain);
                wipe(&mut with_derive);
                wipe(&mut private);
                stored?;
                let KeyAlgorithm::Ec { point, .. } = public else {
                    return Ok(());
                };
                public_object.extend([Attribute::KeyType(KeyType::EC), Attribute::EcParams(params.clone()), Attribute::EcPoint(der::octet_string(point))]);
            }
        }
        // The public key object is a convenience for other programs; the certificate has the
        // same key, so a token that refuses it loses nothing.
        if !yubikey {
            let _ = token.session.create_object(&public_object);
        }
        Ok(())
    }

    /// Deletes objects from the token.
    pub fn delete_objects(&mut self, slot_id: u64, uids: &[u64]) -> Result<()> {
        for uid in uids {
            let handle = self.handle(slot_id, *uid)?;
            let token = self.session(slot_id)?;
            token.session.destroy_object(handle).map_err(explain)?;
        }
        Ok(())
    }

    /// Changes the label and/or the ID of objects.
    pub fn update_objects(&mut self, slot_id: u64, uids: &[u64], label: Option<&str>, id: Option<&[u8]>) -> Result<()> {
        let mut template = Vec::new();
        if let Some(label) = label {
            template.push(Attribute::Label(label.trim().into()));
        }
        if let Some(id) = id {
            template.push(Attribute::Id(id.to_vec()));
        }
        if template.is_empty() {
            return Ok(());
        }
        for uid in uids {
            let handle = self.handle(slot_id, *uid)?;
            let token = self.session(slot_id)?;
            token.session.update_attributes(handle, &template).map_err(explain)?;
        }
        Ok(())
    }

    /// Gives a certificate the ID of the private key that belongs to it, so that programs pair
    /// the two.
    pub fn repair_pairing(&mut self, slot_id: u64, cert_uid: u64) -> Result<String> {
        let view = self.token_view(slot_id)?;
        let cert = view.certs.iter().find(|c| c.uid == cert_uid).ok_or(tr("This certificate is no longer on the token."))?;
        let info = cert.info.as_ref().map_err(Clone::clone)?;
        let key = view
            .keys
            .iter()
            .find(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, &info.key_algorithm) == Some(true))
            .ok_or(tr("No private key on the token belongs to this certificate."))?;
        if key.id.is_empty() {
            let id = Self::free_id(&view);
            let mut uids: Vec<u64> = key.private_uid.into_iter().chain(key.public_uid).collect();
            uids.push(cert_uid);
            self.update_objects(slot_id, &uids, None, Some(&id))?;
        } else {
            self.update_objects(slot_id, &[cert_uid], None, Some(&key.id))?;
        }
        Ok(tr!("{0} is now paired with its private key.", cert.label))
    }

    /// Changes the user PIN, or the SO-PIN when `security_officer` is set.
    pub fn change_pin(&mut self, slot_id: u64, old: &str, new: &str, security_officer: bool) -> Result<()> {
        if new.is_empty() {
            return Err(tr("Enter the new PIN.").into());
        }
        if !security_officer {
            self.check_pin_length(old)?;
            if self.is_yubikey() && !(6..=8).contains(&new.len()) {
                return Err(tr("A YubiKey's PIN has 6 to 8 characters.").into());
            }
        }
        let token = self.session(slot_id)?;
        if token.read_only {
            return Err(tr("The token is write-protected.").into());
        }
        let state = login_state(&token.session);
        if security_officer {
            if state == LoginState::User {
                token.session.logout().map_err(explain)?;
            }
            if state != LoginState::SecurityOfficer {
                token.session.login(UserType::So, Some(&pin(old))).map_err(explain)?;
            }
            let result = token.session.set_pin(&pin(old), &pin(new)).map_err(explain);
            let _ = token.session.logout();
            result
        } else {
            if state == LoginState::SecurityOfficer {
                token.session.logout().map_err(explain)?;
            }
            token.session.set_pin(&pin(old), &pin(new)).map_err(explain)
        }
    }

    /// Sets a new user PIN with the SO-PIN: this is how a blocked PIN is unblocked.
    pub fn unblock_pin(&mut self, slot_id: u64, so_pin: &str, new_pin: &str) -> Result<()> {
        if new_pin.is_empty() {
            return Err(tr("Enter the new PIN.").into());
        }
        let token = self.session(slot_id)?;
        if token.read_only {
            return Err(tr("The token is write-protected.").into());
        }
        if login_state(&token.session) != LoginState::Public {
            let _ = token.session.logout();
        }
        token.session.login(UserType::So, Some(&pin(so_pin))).map_err(explain)?;
        let result = token.session.init_pin(&pin(new_pin)).map_err(explain);
        let _ = token.session.logout();
        result
    }

    /// Initialises the token: everything on it is erased. Sets the user PIN too if one is given.
    /// A YubiKey needs one, and has no name to give.
    pub fn init_token(&mut self, slot_id: u64, so_pin: &str, label: &str, user_pin: &str) -> Result<()> {
        let label = label.trim();
        let yubikey = self.is_yubikey();
        // What the YubiKey would refuse once everything is erased is refused here.
        if yubikey && !(6..=8).contains(&user_pin.len()) {
            return Err(tr("A YubiKey's PIN has 6 to 8 characters.").into());
        }
        if label.is_empty() && !yubikey {
            return Err(tr("Give the token a name.").into());
        }
        if label.len() > 32 {
            return Err(tr("The token name can be at most 32 characters long.").into());
        }
        if so_pin.is_empty() {
            return Err(tr("Enter the SO-PIN.").into());
        }
        // The token must have no session open while it is initialised.
        self.sessions.remove(&slot_id);
        let slot = self.slot(slot_id)?;
        self.context()?.init_token(slot, &pin(so_pin), label).map_err(explain)?;
        if yubikey {
            // Its PIN is the one it left the factory with, and only that can change it.
            return self.change_pin(slot_id, YUBIKEY_FACTORY_PIN, user_pin, false).map_err(|e| tr!("The YubiKey was reset and everything on it erased, but the new PIN could not be set: it is 123456 now. {0}", e));
        }
        // Some modules (SoftHSM) move an initialised token to another slot.
        let slots = self.slots()?;
        let new_slot = slots
            .iter()
            .find(|s| s.slot_id == slot_id && s.token.as_ref().is_some_and(|t| t.label == label))
            .or_else(|| slots.iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == label)))
            .map(|s| s.slot_id)
            .unwrap_or(slot_id);
        if !user_pin.is_empty() {
            self.unblock_pin(new_slot, so_pin, user_pin).map_err(|e| tr!("The token was erased and initialised, but its user PIN could not be set. {0}", e))?;
        }
        Ok(())
    }

    /// Uses a certificate's private key on the token to prove that the two work together.
    /// `pin` is for keys that ask for it on every use.
    pub fn self_test(&mut self, slot_id: u64, cert_uid: u64, pin: &str) -> Result<Vec<Check>> {
        use rand::RngCore;
        let view = self.token_view(slot_id)?;
        let cert = view.certs.iter().find(|c| c.uid == cert_uid).ok_or(tr("This certificate is no longer on the token."))?;
        let info = cert.info.as_ref().map_err(Clone::clone)?;
        if view.login != LoginState::User && view.summary.login_required {
            return Err(tr("Unlock the token with its PIN to test the key.").into());
        }
        let key = view
            .keys
            .iter()
            .find(|k| k.private_uid.is_some() && !k.id.is_empty() && k.id == cert.id)
            .ok_or(tr("No private key on the token has this certificate's ID."))?;
        let auth = Self::key_auth(key, pin, view.summary.protected_auth_path)?;
        let handle = self.handle(slot_id, key.private_uid.unwrap_or_default())?;
        let token = self.session(slot_id)?;
        let mut checks = Vec::new();

        let mut message = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut message);
        match Self::sign(token, handle, &info.key_algorithm, &message, &auth) {
            // With a PIN given for this one use, the likely cause is the PIN: say so where it
            // was typed instead of calling the key broken.
            Err(e) if matches!(auth, KeyAuth::EachUse(_)) => return Err(e),
            Err(e) => checks.push(Check::new(Level::Fail, tr("Test signature failed"), e)),
            Ok((hash, signature)) => match verify(&info.key_algorithm, hash, &message, &signature) {
                Some(true) => checks.push(Check::new(Level::Ok, tr("Test signature verified"), tr("The token signed a test message and the signature verifies against the certificate."))),
                Some(false) => checks.push(Check::new(
                    Level::Fail,
                    tr("Test signature does not verify"),
                    tr("The token signed, but the signature does not match the certificate: key and certificate do not belong together."),
                )),
                None => checks.push(Check::new(Level::Info, tr("Test signature made"), tr("The token signed a test message. Signatures on this curve cannot be verified here."))),
            },
        }

        if let KeyAlgorithm::Rsa { modulus, exponent } = &info.key_algorithm {
            if key.can_decrypt {
                let mut secret = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut secret);
                let public = rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(modulus), rsa::BigUint::from_bytes_be(exponent)).map_err(|e| e.to_string())?;
                let encrypted = public.encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, &secret).map_err(|e| e.to_string())?;
                let each_use = matches!(auth, KeyAuth::EachUse(_));
                match Self::decrypt(token, handle, &encrypted, &auth) {
                    Ok(plain) if plain == secret => {
                        checks.push(Check::new(Level::Ok, tr("Test decryption worked"), tr("A test secret encrypted to the certificate was decrypted by the token.")))
                    }
                    Ok(_) => checks.push(Check::new(Level::Fail, tr("Test decryption wrong"), tr("The token decrypted a test secret to something else: key and certificate do not belong together."))),
                    Err(P11Error::Pkcs11(RvError::FunctionNotSupported | RvError::MechanismInvalid | RvError::OperationNotInitialized, _)) if each_use => checks.push(Check::new(
                        Level::Info,
                        tr("Decryption not tested"),
                        tr("The token cannot decrypt in the way a key that asks for the PIN on every use needs, so only signing was tested."),
                    )),
                    Err(e) => checks.push(Check::new(Level::Fail, tr("Test decryption failed"), explain(e))),
                }
            }
        }
        Ok(checks)
    }

    /// Asks the issuers over the network whether a certificate (or one above it) was revoked.
    pub fn check_revocation(&mut self, slot_id: u64, cert_uid: u64) -> Result<Vec<Check>> {
        let view = self.token_view(slot_id)?;
        let cert = view.certs.iter().find(|c| c.uid == cert_uid).ok_or(tr("This certificate is no longer on the token."))?;
        cert.info.as_ref().map_err(Clone::clone)?;
        let others: Vec<Vec<u8>> = view.certs.iter().map(|c| c.der.clone()).collect();
        Ok(self.revocation_of(&cert.der, &others))
    }

    /// The same for a certificate from anywhere, with `others` to look for issuers in.
    pub fn revocation_of(&mut self, der: &[u8], others: &[Vec<u8>]) -> Vec<Check> {
        let now = certinfo::now();
        // Without the issuer's certificate its answers could not be verified.
        let completed = trust::complete(der, others, &self.trust_store(), now, &trust::send);
        self.remember_issuers(completed.fetched);
        trust::revocation(&completed.chain, now, &trust::send)
    }

    /// Downloads the issuers' certificates that are missing from a certificate's chain and puts
    /// them on the token.
    pub fn fetch_issuers(&mut self, slot_id: u64, cert_uid: u64) -> Result<String> {
        self.fetch_issuers_with(slot_id, cert_uid, &trust::send)
    }

    pub fn fetch_issuers_with(&mut self, slot_id: u64, cert_uid: u64, send: trust::Transport<'_>) -> Result<String> {
        let view = self.token_view(slot_id)?;
        let cert = view.certs.iter().find(|c| c.uid == cert_uid).ok_or(tr("This certificate is no longer on the token."))?;
        let others: Vec<Vec<u8>> = view.certs.iter().map(|c| c.der.clone()).collect();
        let store = self.trust_store();
        let completed = trust::complete(&cert.der, &others, &store, certinfo::now(), send);
        // Those just downloaded, and those that were before
        let missing: Vec<&Vec<u8>> = completed.chain.certificates.iter().skip(1).filter(|c| !others.contains(c) && !store.contains(c)).collect();
        if missing.is_empty() {
            return Err(completed.error.unwrap_or_else(|| tr("No issuer's certificate is missing.").into()));
        }
        let bundle: String = missing.iter().map(|c| der::pem("CERTIFICATE", c)).collect();
        self.import_certificates(slot_id, bundle.as_bytes(), "")
    }
}

/// Checks a signature made by [`Backend::sign`] against a public key; `None` when this key type
/// cannot be verified here.
fn verify(key: &KeyAlgorithm, hash: Hash, message: &[u8], signature: &[u8]) -> Option<bool> {
    let digest = hash.digest(message);
    match key {
        KeyAlgorithm::Rsa { modulus, exponent } => {
            let public = rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(modulus), rsa::BigUint::from_bytes_be(exponent)).ok()?;
            Some(public.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &hash.digest_info(&digest), signature).is_ok())
        }
        KeyAlgorithm::Ec { params, point } => match curve_oid(params).as_deref() {
            Some(CURVE_P256) => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
                let signature = p256::ecdsa::Signature::from_slice(signature).ok()?;
                Some(key.verify_prehash(&digest, &signature).is_ok())
            }
            Some(CURVE_P384) => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
                let signature = p384::ecdsa::Signature::from_slice(signature).ok()?;
                Some(key.verify_prehash(&digest, &signature).is_ok())
            }
            _ => None,
        },
        _ => None,
    }
}

/// What a file holds, and what of it is among the certificates of `view` or `also_there`.
/// `has_key` tells whether the private key of a public key is there.
pub(crate) fn describe_file(view: &TokenView, also_there: &[Vec<u8>], has_key: &dyn Fn(&KeyAlgorithm) -> bool, store: &TrustStore, data: &[u8], password: &str) -> Result<OpenedFile> {
    let contents = match read_file(data, password) {
        Err(_) if password.is_empty() && p12::is_pkcs12(data) => return Ok(OpenedFile::NeedsPassword),
        contents => contents?,
    };
    let key_left_out = !p12::is_pkcs12(data) && std::str::from_utf8(data).is_ok_and(|text| text.contains("PRIVATE KEY-----"));
    let mut at_hand: Vec<Vec<u8>> = view.certs.iter().map(|c| c.der.clone()).collect();
    at_hand.extend(contents.identities.iter().flat_map(|i| i.chain.iter().cloned()));
    at_hand.extend(contents.others.iter().cloned());

    let mut entries: Vec<FileEntry> = Vec::new();
    let mut add = |der: &Vec<u8>, role: Option<FileRole>| -> Result<()> {
        if entries.iter().any(|e| e.der == *der) {
            return Ok(());
        }
        let info = certinfo::parse(der)?;
        let role = match role {
            Some(role) => role,
            None if has_key(&info.key_algorithm) => FileRole::KeyOnToken,
            None if !info.is_ca => FileRole::WithoutKey,
            None if info.self_signed => FileRole::Root,
            None => FileRole::Intermediate,
        };
        let with_key = role == FileRole::WithKey;
        let key_here = view.keys.iter().find(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, &info.key_algorithm) == Some(true));
        let replaces = key_here.filter(|_| view.yubikey.is_some()).and_then(|key| {
            let there = view.certs.iter().find(|c| c.id == key.id && c.der != *der && c.verdict != Verdict::Placeholder)?;
            Some(there.info.as_ref().map(|i| i.common_name.clone()).ok().filter(|n| !n.is_empty()).unwrap_or_else(|| there.label.clone()))
        });
        let needs_slot = view.yubikey.is_some() && with_key && key_here.is_none();
        let is_issuer = matches!(role, FileRole::Intermediate | FileRole::Root | FileRole::Unrelated);
        let missing_issuer = match trust::build(der, &at_hand, store, certinfo::now()).end {
            trust::ChainEnd::Incomplete(issuer) if !is_issuer => Some(issuer),
            _ => None,
        };
        entries.push(FileEntry {
            on_token: (view.certs.iter().any(|c| c.der == *der) || also_there.contains(der)) && (!with_key || has_key(&info.key_algorithm)),
            trusted: store.contains(der),
            der: der.clone(),
            info,
            role,
            missing_issuer,
            needs_slot,
            replaces,
        });
        Ok(())
    };
    for identity in &contents.identities {
        add(&identity.certificate, Some(FileRole::WithKey))?;
        for issuer in &identity.chain {
            let root = certinfo::parse(issuer)?.self_signed;
            add(issuer, Some(if root { FileRole::Root } else { FileRole::Intermediate }))?;
        }
    }
    for other in &contents.others {
        // Without keys in the file, each certificate stands for itself.
        add(other, if contents.identities.is_empty() { None } else { Some(FileRole::Unrelated) })?;
    }
    Ok(OpenedFile::Contents { entries, key_left_out, encryption: contents.encryption })
}

/// Reads a file of any format that can be imported; its content tells which it is.
pub(crate) fn read_file(data: &[u8], password: &str) -> Result<p12::Contents> {
    if p12::is_pkcs12(data) {
        return p12::read(data, password);
    }
    Ok(p12::Contents { identities: Vec::new(), others: read_certificates(data)?, encryption: OldEncryption::No })
}

/// The certificates in a file: every `CERTIFICATE` block of a PEM file, a PKCS#7 bundle, or one
/// DER certificate.
pub fn read_certificates(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    if let Ok(text) = std::str::from_utf8(data) {
        if text.contains("-----BEGIN") {
            let mut blocks = der::pem_blocks(text, "CERTIFICATE");
            for bundle in der::pem_blocks(text, "PKCS7") {
                blocks.extend(der::pkcs7_certificates(&bundle).unwrap_or_default());
            }
            if blocks.is_empty() {
                return Err(if text.contains("PRIVATE KEY") {
                    tr("This file holds a private key, not a certificate. Private keys are imported from PKCS#12 (.p12) files.").to_string()
                } else if text.contains("CERTIFICATE REQUEST") {
                    tr("This file is a certificate request, not the certificate issued for it.").to_string()
                } else {
                    tr("The file holds no certificate.").to_string()
                });
            }
            return Ok(blocks);
        }
    }
    if let Some(certificates) = der::pkcs7_certificates(data) {
        return if certificates.is_empty() { Err(tr("The file holds no certificate.").into()) } else { Ok(certificates) };
    }
    match der::read(data) {
        Ok((item, _)) if item.tag == der::SEQUENCE => Ok(vec![item.raw.to_vec()]),
        _ => Err(tr("The file is neither a PEM nor a DER certificate.").into()),
    }
}

fn summary(info: &cryptoki::slot::TokenInfo) -> TokenSummary {
    TokenSummary {
        label: certinfo::visible(info.label().trim()),
        manufacturer: info.manufacturer_id().trim().to_string(),
        model: info.model().trim().to_string(),
        serial: info.serial_number().trim().to_string(),
        initialized: info.token_initialized(),
        user_pin_initialized: info.user_pin_initialized(),
        login_required: info.login_required(),
        write_protected: info.write_protected(),
        protected_auth_path: info.protected_authentication_path(),
        user_pin_locked: info.user_pin_locked(),
        user_pin_count_low: info.user_pin_count_low(),
        user_pin_final_try: info.user_pin_final_try(),
        so_pin_locked: info.so_pin_locked(),
        min_pin: info.min_pin_length(),
        max_pin: info.max_pin_length(),
    }
}

fn info_rows(info: &cryptoki::slot::TokenInfo) -> Vec<(String, String)> {
    let yes_no = |b: bool| if b { tr("Yes") } else { tr("No") }.to_string();
    let memory = |free: Option<usize>, total: Option<usize>| match (free, total) {
        (Some(free), Some(total)) if total > 0 => tr!("{0} of {1} free", bytes(free), bytes(total)),
        _ => tr("Not reported").into(),
    };
    let limit = |l: Limit| match l {
        Limit::Max(n) => n.to_string(),
        Limit::Infinite => tr("Unlimited").into(),
        Limit::Unavailable => tr("Not reported").into(),
    };
    let pin_state = if info.user_pin_locked() {
        tr("Blocked")
    } else if info.user_pin_final_try() {
        tr("One attempt left")
    } else if info.user_pin_count_low() {
        tr("A wrong PIN was entered")
    } else if !info.user_pin_initialized() {
        tr("Not set")
    } else {
        tr("OK")
    };
    let so_state = if info.so_pin_locked() {
        tr("Blocked")
    } else if info.so_pin_final_try() {
        tr("One attempt left")
    } else if info.so_pin_count_low() {
        tr("A wrong SO-PIN was entered")
    } else {
        tr("OK")
    };
    vec![
        (tr("Name").into(), info.label().trim().to_string()),
        (tr("Manufacturer").into(), info.manufacturer_id().trim().to_string()),
        (tr("Model").into(), info.model().trim().to_string()),
        (tr("Serial number").into(), info.serial_number().trim().to_string()),
        (tr("Hardware version").into(), info.hardware_version().to_string()),
        (tr("Firmware version").into(), info.firmware_version().to_string()),
        (tr("Initialised").into(), yes_no(info.token_initialized())),
        (tr("User PIN").into(), pin_state.into()),
        (tr("SO-PIN").into(), so_state.into()),
        (tr("PIN length").into(), tr!("{0} to {1} characters", info.min_pin_length(), info.max_pin_length())),
        (tr("PIN entry on the reader").into(), yes_no(info.protected_authentication_path())),
        (tr("Write-protected").into(), yes_no(info.write_protected())),
        (tr("Random number generator").into(), yes_no(info.rng())),
        (tr("Public memory").into(), memory(info.free_public_memory(), info.total_public_memory())),
        (tr("Private memory").into(), memory(info.free_private_memory(), info.total_private_memory())),
        (tr("Sessions allowed").into(), limit(info.max_session_count())),
    ]
}

fn bytes(count: usize) -> String {
    if count >= 1024 * 1024 {
        format!("{:.1} MB", count as f64 / 1_048_576.0)
    } else if count >= 1024 {
        format!("{:.1} kB", count as f64 / 1024.0)
    } else {
        tr!("{count} bytes", count = count)
    }
}

fn mechanisms(context: &Pkcs11, slot: Slot) -> Vec<MechanismEntry> {
    let Ok(list) = context.get_mechanism_list(slot) else { return Vec::new() };
    let mut entries: Vec<MechanismEntry> = list
        .into_iter()
        .map(|mechanism| {
            let name = mechanism.to_string();
            let name = name.strip_prefix("CKM_").unwrap_or(&name).to_string();
            match context.get_mechanism_info(slot, mechanism) {
                Ok(info) => {
                    let functions: Vec<&str> = [
                        (info.generate_key_pair() || info.generate(), tr("generate")),
                        (info.sign(), tr("sign")),
                        (info.verify(), tr("verify")),
                        (info.encrypt(), tr("encrypt")),
                        (info.decrypt(), tr("decrypt")),
                        (info.wrap(), tr("wrap")),
                        (info.unwrap(), tr("unwrap")),
                        (info.derive(), tr("derive")),
                        (info.digest(), tr("digest")),
                    ]
                    .iter()
                    .filter(|(set, _)| *set)
                    .map(|(_, n)| *n)
                    .collect();
                    let key_sizes = match (info.min_key_size(), info.max_key_size()) {
                        (0, 0) => String::new(),
                        (min, max) if min == max => min.to_string(),
                        (min, max) => format!("{min} – {max}"),
                    };
                    MechanismEntry { name, key_sizes, functions: functions.join(", ") }
                }
                Err(_) => MechanismEntry { name, key_sizes: String::new(), functions: String::new() },
            }
        })
        .collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    entries
}

/// A certificate object as read: number, label, ID, DER and what parsing it gave.
type RawCertificate = (u64, String, Vec<u8>, Vec<u8>, std::result::Result<CertInfo, String>);

/// Lists the certificates and keys a session can see, and judges each certificate.
/// What to search for to find the certificates. Yubico's module adds one for every key it made,
/// to prove where the key comes from: those are not on the token, and it says so.
fn certificates_wanted(yubikey: bool) -> Vec<Attribute> {
    let mut wanted = vec![Attribute::Class(ObjectClass::CERTIFICATE)];
    if yubikey {
        wanted.push(Attribute::Token(true));
    }
    wanted
}

fn list_objects(token: &mut TokenSession, login: LoginState, login_required: bool, store: &TrustStore, yubikey: bool) -> Result<(Vec<CertEntry>, Vec<KeyEntry>)> {
    token.handles.clear();
    let session = &token.session;
    let mut uid = 0u64;
    let mut next_uid = |handles: &mut HashMap<u64, ObjectHandle>, handle: ObjectHandle| {
        uid += 1;
        handles.insert(uid, handle);
        uid
    };

    // Keys: private first, then the public halves joined to them.
    let key_attributes = [
        AttributeType::Label,
        AttributeType::Id,
        AttributeType::KeyType,
        AttributeType::Modulus,
        AttributeType::PublicExponent,
        AttributeType::EcParams,
        AttributeType::Sign,
        AttributeType::Decrypt,
        AttributeType::Derive,
        AttributeType::Sensitive,
        AttributeType::Extractable,
        AttributeType::Local,
        AttributeType::AlwaysAuthenticate,
    ];
    let key_type = |attributes: &[Attribute]| attributes.iter().find_map(|a| if let Attribute::KeyType(t) = a { Some(*t) } else { None });
    let algorithm_of = |attributes: &[Attribute]| -> KeyAlgorithm {
        match key_type(attributes) {
            Some(KeyType::RSA) => {
                KeyAlgorithm::Rsa { modulus: strip_zeros(&attr_bytes(attributes, AttributeType::Modulus)), exponent: strip_zeros(&attr_bytes(attributes, AttributeType::PublicExponent)) }
            }
            Some(kind @ (KeyType::EC | KeyType::EC_EDWARDS)) => {
                let params = attr_bytes(attributes, AttributeType::EcParams);
                let point = attr_bytes(attributes, AttributeType::EcPoint);
                match edwards_name(&params) {
                    Some("Ed25519") => KeyAlgorithm::Ed25519 { public: unwrap_ed25519(&point) },
                    Some(name) => KeyAlgorithm::Other(name.into()),
                    None if kind == KeyType::EC => KeyAlgorithm::Ec { point: unwrap_ec_point(&params, &point), params },
                    None => KeyAlgorithm::Other("EC_EDWARDS".into()),
                }
            }
            Some(other) => KeyAlgorithm::Other(other.to_string().trim_start_matches("CKK_").to_string()),
            None => KeyAlgorithm::Unknown,
        }
    };

    let mut keys: Vec<KeyEntry> = Vec::new();
    for handle in session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)]).map_err(explain)? {
        let Ok(attributes) = session.get_attributes(handle, &key_attributes) else { continue };
        let algorithm = algorithm_of(&attributes);
        keys.push(KeyEntry {
            label: text(&attr_bytes(&attributes, AttributeType::Label)),
            id: attr_bytes(&attributes, AttributeType::Id),
            kind: algorithm.describe(),
            algorithm,
            private_uid: Some(next_uid(&mut token.handles, handle)),
            public_uid: None,
            can_sign: attr_bool(&attributes, AttributeType::Sign).unwrap_or(false),
            can_decrypt: attr_bool(&attributes, AttributeType::Decrypt).unwrap_or(false),
            can_derive: attr_bool(&attributes, AttributeType::Derive).unwrap_or(false),
            sensitive: attr_bool(&attributes, AttributeType::Sensitive).unwrap_or(true),
            extractable: attr_bool(&attributes, AttributeType::Extractable).unwrap_or(false),
            local: attr_bool(&attributes, AttributeType::Local).unwrap_or(false),
            always_authenticate: attr_bool(&attributes, AttributeType::AlwaysAuthenticate).unwrap_or(false),
            certificate: None,
        });
    }
    let public_attributes = [AttributeType::Label, AttributeType::Id, AttributeType::KeyType, AttributeType::Modulus, AttributeType::PublicExponent, AttributeType::EcParams, AttributeType::EcPoint];
    for handle in session.find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY)]).map_err(explain)? {
        let Ok(attributes) = session.get_attributes(handle, &public_attributes) else { continue };
        let algorithm = algorithm_of(&attributes);
        let id = attr_bytes(&attributes, AttributeType::Id);
        let uid = next_uid(&mut token.handles, handle);
        let partner = keys.iter_mut().find(|k| {
            k.public_uid.is_none()
                && k.private_uid.is_some()
                && match same_public_key(&k.algorithm, &algorithm) {
                    Some(same) => same,
                    None => !id.is_empty() && k.id == id && std::mem::discriminant(&k.algorithm) == std::mem::discriminant(&algorithm),
                }
        });
        match partner {
            Some(key) => {
                key.public_uid = Some(uid);
                if key.algorithm.is_ec() || key.algorithm.is_ed25519() || key.algorithm == KeyAlgorithm::Unknown {
                    key.algorithm = algorithm;
                    key.kind = key.algorithm.describe();
                }
            }
            None => keys.push(KeyEntry {
                label: text(&attr_bytes(&attributes, AttributeType::Label)),
                id,
                kind: algorithm.describe(),
                algorithm,
                private_uid: None,
                public_uid: Some(uid),
                can_sign: false,
                can_decrypt: false,
                can_derive: false,
                sensitive: false,
                extractable: true,
                local: false,
                always_authenticate: false,
                certificate: None,
            }),
        }
    }

    // Certificates
    let private_visible = login == LoginState::User || !login_required;
    let now = certinfo::now();
    let mut raw: Vec<RawCertificate> = Vec::new();
    for handle in session.find_objects(&certificates_wanted(yubikey)).map_err(explain)? {
        let Ok(attributes) = session.get_attributes(handle, &[AttributeType::Label, AttributeType::Id, AttributeType::Value]) else { continue };
        let der = attr_bytes(&attributes, AttributeType::Value);
        if der.is_empty() {
            continue;
        }
        let info = certinfo::parse(&der);
        raw.push((next_uid(&mut token.handles, handle), text(&attr_bytes(&attributes, AttributeType::Label)), attr_bytes(&attributes, AttributeType::Id), der, info));
    }
    let all: Vec<Vec<u8>> = raw.iter().map(|(_, _, _, der, _)| der.clone()).collect();

    let mut certs = Vec::new();
    for (uid, label, id, der, info) in raw {
        let key = keys.iter().find(|k| k.private_uid.is_some() && !id.is_empty() && k.id == id);
        let chain = trust::build(&der, &all, store, now);
        let (checks, verdict) = match &info {
            Ok(info) if yubikey && piv::is_placeholder(info) => {
                let text = tr("The YubiKey put this beside the new key, to be able to show it. Request a certificate for the key and import it: it takes the place of this one.");
                (vec![Check::new(Level::Info, tr("Waiting for its certificate"), text)], Verdict::Placeholder)
            }
            Ok(info) => {
                let presence = match key {
                    Some(key) => KeyPresence::Present {
                        matches: same_public_key(&key.algorithm, &info.key_algorithm),
                        can_sign: key.can_sign,
                        can_decrypt: key.can_decrypt,
                        can_derive: key.can_derive,
                    },
                    None if private_visible => KeyPresence::Missing,
                    None => KeyPresence::Locked,
                };
                let mut checks = certinfo::readiness(info, presence, now);
                checks.extend(trust::checks(&chain, store));
                checks.extend(trust::issuer_on_token(&chain, info.is_ca, &all, store));
                // A key that belongs to the certificate but sits under another ID is the most
                // common reason for "no private key": say so, it can be repaired.
                let mispaired = !matches!(presence, KeyPresence::Present { matches: Some(true) | None, .. })
                    && keys.iter().any(|k| k.private_uid.is_some() && same_public_key(&k.algorithm, &info.key_algorithm) == Some(true));
                if mispaired {
                    checks.retain(|c| !matches!(c.finding, Finding::NoPrivateKey | Finding::WrongPrivateKey));
                    checks.insert(
                        0,
                        Check::new(
                            Level::Fail,
                            tr("Private key has a different ID"),
                            tr("The private key of this certificate is on the token, but under another ID, so programs do not pair the two. “Repair pairing” gives the certificate the key's ID."),
                        )
                        .finding(Finding::KeyUnderOtherId),
                    );
                }
                let verdict = certinfo::verdict(info, &checks);
                (checks, verdict)
            }
            Err(e) => (vec![Check::new(Level::Fail, tr("Unreadable certificate"), e.clone())], Verdict::NotUsable),
        };
        let missing_issuer = match &chain.end {
            trust::ChainEnd::Incomplete(issuer) => Some(issuer.clone()),
            _ => None,
        };
        certs.push(CertEntry { uid, label, id, der, info, checks, verdict, chain: trust::links(&chain, &all, store), missing_issuer, has_private_key: key.is_some() });
    }

    for key in &mut keys {
        key.certificate = certs.iter().find(|c| !key.id.is_empty() && c.id == key.id && c.verdict != Verdict::Placeholder).map(|c| c.label.clone());
    }

    newest_first(&mut certs);
    keys.sort_by(|a, b| a.id.cmp(&b.id).then(a.label.cmp(&b.label)));
    Ok((certs, keys))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_in_every_wrapping() {
        let key = [4u8; 32];
        for point in [key.to_vec(), der::octet_string(&key), der::bit_string(&key)] {
            assert_eq!(unwrap_ed25519(&point), key);
        }
        assert!(unwrap_ed25519(&[]).is_empty() && unwrap_ed25519(&[4; 31]).is_empty());
        assert_eq!(edwards_name(&der::oid(ED25519)), Some("Ed25519"));
        assert_eq!(edwards_name(&der::printable(ED25519_NAME)), Some("Ed25519"));
        assert_eq!(edwards_name(&der::oid(CURVE_P256)), None);
    }
}
