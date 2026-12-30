//! The glue between the window and the backend.
//!
//! The window lives on the main thread. Everything that touches the token runs on one worker
//! thread, which takes [`Command`]s in order and posts what it found back to the window.

use crate::i18n::{self, tr, translated_list};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};

use crate::backend::Backend;
use crate::certinfo;
use crate::dates::{format_date, format_date_time};
use crate::config::{Broken, Config};
use crate::devices::{self, Device, Match};
use crate::model::*;
use crate::personal;
use crate::piv;
use crate::pubkey::{self, PublicKeyFormat};
use crate::issuers;
use crate::modules::{self, KnownModule};
use crate::scan::{self, Outcome, Row, Scan, Source};
use crate::trust;
use crate::{App, AppWindow, CertItem, ChainItem, CheckItem, DetailRow, FileItem, KeyItem, MechItem, ModuleItem, OtherModule, PivSlotItem, PivWrite, RequestFields, SlotItem, TokenKind};

/// The name of `assets/pkcs11-manager.desktop`, as installed.
const APP_ID: &str = "pkcs11-manager";

/// A PIN or password, wiped when dropped.
type Secret = zeroize::Zeroizing<String>;

enum Command {
    /// A command for the token the window showed under this number, with its objects in the
    /// places they had then.
    ForToken(i32, Box<Command>),
    /// `chosen` in the window, rather than named when the program was started.
    LoadModule { path: String, chosen: bool },
    /// Show the current token through another module.
    SwitchThrough(String),
    SwitchModule { path: String, on: bool },
    RetryModule(String),
    AutoIssuers(bool),
    /// Issuers downloaded unasked.
    IssuersFound(Vec<Vec<u8>>),
    HideEmpty(bool),
    /// What a module said in the scan of that number.
    Scanned { scan: u64, module: String, outcome: Outcome },
    Quit,
    /// Say no more about the device named in the window until it is plugged in again.
    DismissNotice,
    Refresh,
    Poll,
    SelectSlot(usize),
    /// The user agrees to lock the unlocked tokens for what they were asked about.
    LockTokens,
    Login(Secret),
    Logout,
    GenerateKey { spec: usize, label: String, then_request: bool, pin_each_use: bool },
    /// Generate a key pair in a slot of a YubiKey.
    GenerateOnYubikey { spec: usize, write: YubikeyWrite, then_request: bool, pin_each_use: bool },
    CreateCsr { key: usize, request: CsrRequest, pin: Secret },
    CreateSelfSigned { key: usize, request: CsrRequest, days: u32, pin: Secret },
    ExportPublicKey { key: usize, path: String, format: usize },
    CheckRevocation(u64),
    FetchIssuers(u64),
    SaveText { path: String, text: String },
    /// Show what is in a file with certificates.
    OpenFile { path: String, password: Secret },
    /// Import what is chosen of the file shown.
    ImportFile { password: Secret, chosen: Vec<bool>, label: String },
    ImportToYubikey { password: Secret, chosen: Vec<bool>, write: YubikeyWrite },
    ExportCertificate { uid: u64, path: String, format: CertificateFormat },
    DeleteCertificate { uid: u64, with_key: bool },
    DeleteKey(usize),
    Edit { kind: String, target: usize, label: String, id: String },
    Repair(u64),
    SelfTest { uid: u64, pin: Secret },
    ChangePin { old: Secret, new: Secret, security_officer: bool },
    UnblockPin { so_pin: Secret, new: Secret },
    InitToken { so_pin: Secret, label: String, user_pin: Secret },
}

/// What the dialogs ask for before a YubiKey is written to.
struct YubikeyWrite {
    /// The place in the list of slots
    slot: usize,
    /// What is in the slot may be lost.
    replace: bool,
    management_key: Secret,
    pin: Secret,
}

impl YubikeyWrite {
    fn new(write: PivWrite) -> Self {
        YubikeyWrite {
            slot: write.slot.max(0) as usize,
            replace: write.replace,
            management_key: Secret::new(write.management_key.to_string()),
            pin: Secret::new(write.pin.to_string()),
        }
    }

    fn admin(&self) -> piv::Admin<'_> {
        piv::Admin { management_key: &self.management_key, pin: &self.pin }
    }

    /// The slot, with what the user saw in it and agreed to lose.
    fn target(&self, view: &TokenView) -> Option<piv::Target> {
        let slot = piv::slots(view).into_iter().nth(self.slot)?;
        Some(piv::Target { id: slot.id, agreed: if self.replace { slot.content } else { piv::Content::Empty } })
    }
}

/// In the order of the export dialog
enum CertificateFormat {
    Pem,
    Der,
    /// PEM with the issuers that were found.
    Chain,
}

/// What the window should show selected after a change.
enum Focus {
    Keep,
    /// The key pair with this ID.
    Key(Vec<u8>),
    /// The certificate that was not there before.
    NewCertificate(Vec<Vec<u8>>),
}

/// How a command that worked ends.
struct Done {
    message: String,
    level: Level,
    focus: Focus,
    /// Leave the dialog open (the command opens the next one itself).
    keep_dialog: bool,
}

impl Done {
    fn new(message: impl Into<String>) -> Self {
        Done { message: message.into(), level: Level::Ok, focus: Focus::Keep, keep_dialog: false }
    }
}

struct Worker {
    backend: Backend,
    ui: Weak<AppWindow>,
    config: Config,
    slots: Vec<SlotEntry>,
    current: Option<u64>,
    view: Option<TokenView>,
    /// The user's certificates in Windows.
    windows: Box<dyn personal::Store>,
    /// Those that were there last.
    personal: Vec<personal::Certificate>,
    /// The window shows those instead of the current token, which stays as it is.
    personal_shown: bool,
    busy: Arc<AtomicBool>,
    /// Where the system lists its USB devices.
    usb: PathBuf,
    modules: Vec<KnownModule>,
    devices: Vec<Match>,
    /// A device the loaded module does not show, and whether the window says so already.
    unseen: Option<(Notice, bool)>,
    dismissed: Vec<Device>,
    /// The file shown for import, as it was read then, and its certificates in the order shown.
    file: Option<(Vec<u8>, Vec<Vec<u8>>)>,
    /// To send itself what a scan finds.
    commands: Sender<Command>,
    scan: Option<Scan>,
    scan_number: u64,
    /// The modules of the scan under way that have not answered yet.
    awaited: Vec<String>,
    /// Something changed since the last scan.
    scan_wanted: bool,
    /// What the modules other than the loaded one said last.
    scanned: HashMap<String, Outcome>,
    /// Serial numbers of tokens that were deleted by another program: the loaded module may
    /// not have noticed.
    gone: Vec<String>,
    /// Tokens another program created, which the loaded module does not know yet.
    created: Vec<SlotEntry>,
    /// What is done if the user agrees to lock the unlocked tokens.
    pending: Option<Pending>,
    /// The list of tokens in the window.
    rows: Vec<Row>,
    /// Those of `rows` that are shown.
    listed: Vec<usize>,
    /// The issuers (by name) that were looked for unasked, successfully or not.
    looked_for: HashSet<Vec<u8>>,
    shown_modules: Vec<ModuleItem>,
    plugged_in: Vec<String>,
    /// Counts up whenever another token is shown, or other objects on it.
    token_number: i32,
    /// What `token_number` stands for.
    shown: Shown,
    /// Something was plugged in or out just now: give it time to be ready.
    settling: bool,
}

/// What locks the unlocked tokens, as it lets go of the loaded module.
enum Pending {
    Open(Box<Row>),
    Load(String),
    SwitchOff(String),
}

/// That a device is plugged in which no module shows.
#[derive(PartialEq)]
struct Notice {
    device: Device,
    text: String,
    has_module: bool,
}

/// What tells a token from another one: slot, name, serial number, model, initialised.
type Identity = Option<(u64, String, String, String, bool)>;

/// A key pair: the numbers of its halves, its ID and name.
type ShownKey = (Option<u64>, Option<u64>, Vec<u8>, String);

/// The token in the window and the objects on it, in their order.
#[derive(Default, PartialEq)]
struct Shown {
    token: Identity,
    certs: Vec<(u64, Vec<u8>, Vec<u8>)>,
    keys: Vec<ShownKey>,
}

/// Ends the worker when the window that holds it goes.
struct Quit(Sender<Command>);

impl Drop for Quit {
    fn drop(&mut self) {
        let _ = self.0.send(Command::Quit);
    }
}

fn token_count(tokens: usize) -> String {
    match tokens {
        0 => tr("No token").to_string(),
        1 => tr("1 token").to_string(),
        n => tr!("{0} tokens", n),
    }
}

/// The modules to offer: those found, then those chosen by hand before.
fn known_modules(config: &Config) -> Vec<KnownModule> {
    let mut known = modules::detect();
    for recent in &config.recent_modules {
        if Path::new(recent).is_file() && !known.iter().any(|m| devices::same_module(&m.path, recent)) {
            known.push(KnownModule { name: modules::describe(Path::new(recent)), path: recent.clone() });
        }
    }
    known
}

fn level_number(level: Level) -> i32 {
    match level {
        Level::Ok => 0,
        Level::Info => 1,
        Level::Unknown => 2,
        Level::Warn => 3,
        Level::Fail => 4,
    }
}

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(items)))
}

fn check_items(checks: &[Check]) -> ModelRc<CheckItem> {
    model(checks.iter().map(|c| CheckItem { level: level_number(c.level), title: c.title.as_str().into(), detail: c.detail.as_str().into() }).collect())
}

fn rows(rows: Vec<(&str, String)>) -> ModelRc<DetailRow> {
    model(rows.into_iter().filter(|(_, value)| !value.is_empty()).map(|(label, value)| DetailRow { label: label.into(), value: value.into() }).collect())
}

fn file_name(text: &str) -> String {
    let cleaned: String = text.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '.' || c == '@' { c } else { '_' }).collect();
    let cleaned = cleaned.trim_matches('_').to_string();
    if cleaned.is_empty() {
        "certificate".into()
    } else {
        cleaned
    }
}

fn fingerprint(cert: &CertEntry) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(&cert.der))
}

fn request_fields(request: &CsrRequest) -> RequestFields {
    RequestFields {
        name: request.common_name.as_str().into(),
        email: request.email.as_str().into(),
        organization: request.organization.as_str().into(),
        unit: request.organizational_unit.as_str().into(),
        city: request.locality.as_str().into(),
        state: request.state.as_str().into(),
        country: request.country.as_str().into(),
    }
}

fn csr_request(fields: RequestFields, smime: bool) -> CsrRequest {
    CsrRequest {
        common_name: fields.name.to_string(),
        email: fields.email.to_string(),
        organization: fields.organization.to_string(),
        organizational_unit: fields.unit.to_string(),
        locality: fields.city.to_string(),
        state: fields.state.to_string(),
        country: fields.country.to_string(),
        smime_extensions: smime,
    }
}

/// Whether every word of the search is in `words`, or is a longer part of a number (a serial
/// number or fingerprint, with or without colons). Short hexadecimal words such as "ada" are
/// not looked for in the numbers: they would be in most of them.
fn matches(search: &str, words: &str, numbers: &str) -> bool {
    search.to_lowercase().split_whitespace().all(|word| {
        let digits = word.replace(':', "");
        words.contains(word) || (digits.len() >= 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()) && numbers.contains(&digits))
    })
}

/// Shows the rows that match the search, and selects one of them.
fn apply_search(app: &App<'_>) {
    let search = app.get_search();
    let certs: Vec<i32> = app.get_certs().iter().enumerate().filter(|(_, c)| matches(&search, &c.search_words, &c.search_numbers)).map(|(i, _)| i as i32).collect();
    let keys: Vec<i32> = app.get_keys().iter().enumerate().filter(|(_, k)| matches(&search, &k.search_words, "")).map(|(i, _)| i as i32).collect();
    if let Some(first) = certs.first().filter(|_| !certs.contains(&app.get_selected_cert())) {
        app.set_selected_cert(*first);
    }
    if let Some(first) = keys.first().filter(|_| !keys.contains(&app.get_selected_key())) {
        app.set_selected_key(*first);
    }
    app.set_cert_rows(model(certs));
    app.set_key_rows(model(keys));
}

fn source_text(source: &FoundIn) -> &'static str {
    match source {
        FoundIn::Token => tr("On the token"),
        FoundIn::Downloaded => tr("Downloaded"),
        FoundIn::Personal => tr("Your certificates in Windows"),
        FoundIn::WindowsIntermediate => tr("Windows' list of intermediate authorities"),
        FoundIn::System => tr("System's list"),
        FoundIn::Mozilla => tr("Mozilla's list for mail"),
        FoundIn::Named => tr("List in SSL_CERT_FILE"),
    }
}

/// The lines of the certificate chain: the certificate, its issuers, and the one missing.
fn chain_items(cert: &CertEntry) -> ModelRc<ChainItem> {
    let now = certinfo::now();
    let mut items: Vec<ChainItem> = Vec::new();
    for (index, link) in cert.chain.iter().enumerate() {
        let info = &link.info;
        let role = match (index, info.self_signed) {
            (0, _) => tr("This certificate"),
            (_, true) => tr("Root authority"),
            _ => tr("Intermediate authority"),
        };
        let until = if now > info.not_after { tr!("expired {date}", date = format_date(info.not_after)) } else { tr!("until {date}", date = format_date(info.not_after)) };
        let (state, level) = if now > info.not_after {
            (tr("Expired"), 4)
        } else if link.trusted() {
            (tr("Trusted"), 0)
        } else if info.self_signed {
            (tr("Not trusted"), 3)
        } else {
            ("", 0)
        };
        items.push(ChainItem {
            title: [&info.common_name, &info.subject].into_iter().find(|n| !n.is_empty()).map(|n| n.as_str().into()).unwrap_or_default(),
            subtitle: format!("{role} · {until}").into(),
            source: link.sources.iter().map(source_text).collect::<Vec<_>>().join(", ").into(),
            state: state.into(),
            level,
            missing: false,
            details: certificate_rows(info),
        });
    }
    if let Some(issuer) = &cert.missing_issuer {
        items.push(ChainItem { title: issuer.as_str().into(), subtitle: tr("Its certificate was not found, so the chain ends here.").into(), state: tr("Missing").into(), level: 3, missing: true, ..Default::default() });
    }
    model(items)
}

/// A line of the list of what a file holds.
fn file_item(entry: &FileEntry, chosen: bool, in_windows: bool) -> FileItem {
    let (info, now) = (&entry.info, certinfo::now());
    let role = match entry.role {
        FileRole::WithKey => tr("Certificate with private key"),
        FileRole::KeyOnToken if in_windows => tr("Certificate for a key in Windows"),
        FileRole::KeyOnToken => tr("Certificate for a key on this token"),
        FileRole::WithoutKey => tr("Certificate without its private key"),
        FileRole::Intermediate => tr("Intermediate authority"),
        FileRole::Root => tr("Root authority"),
        FileRole::Unrelated => tr("Not part of the chain"),
    };
    let expired = now > info.not_after;
    let until = if expired { tr!("expired {date}", date = format_date(info.not_after)) } else { tr!("until {date}", date = format_date(info.not_after)) };
    // It would be trusted by every program from then on.
    let root_for_windows = in_windows && entry.role != FileRole::WithKey && personal::is_root(info);
    let mut notes = Vec::new();
    if entry.on_token {
        notes.push(if in_windows { tr("Already in Windows") } else { tr("Already on the token") }.to_string());
    }
    if root_for_windows && !entry.trusted {
        notes.push(tr("Not imported here: whom the computer trusts is decided in Windows").to_string());
    }
    if in_windows && entry.role == FileRole::WithoutKey && !entry.on_token {
        notes.push(tr("If Windows has its private key, the two are put together").to_string());
    }
    if entry.trusted {
        notes.push(tr("Already trusted by this computer").to_string());
    }
    if let Some(issuer) = &entry.missing_issuer {
        notes.push(tr!("The certificate of its issuer {issuer} is not in the file", issuer = issuer));
    }
    if let Some(replaced) = &entry.replaces {
        notes.push(tr!("Takes the place of “{0}”, which has the same key", replaced));
    }
    FileItem {
        title: [&info.common_name, &info.subject].into_iter().find(|n| !n.is_empty()).map(|n| n.as_str().into()).unwrap_or_default(),
        subtitle: format!("{role} · {until}").into(),
        note: notes.join(" · ").into(),
        warn: expired || entry.missing_issuer.is_some() || entry.replaces.is_some(),
        chosen: chosen && !root_for_windows,
        can_choose: !entry.on_token && !root_for_windows,
        details: certificate_rows(info),
    }
}

fn certificate_rows(info: &CertInfo) -> ModelRc<DetailRow> {
    rows(vec![
        (tr("Owner"), info.subject.clone()),
        (tr("E-mail addresses"), info.emails.join(", ")),
        (tr("Issuer"), info.issuer.clone()),
        (tr("Valid from"), format_date_time(info.not_before)),
        (tr("Valid until"), format_date_time(info.not_after)),
        (tr("Key"), info.key_algorithm.describe()),
        (tr("Signed with"), info.signature_algorithm.clone()),
        (tr("Serial number"), info.serial.clone()),
        (tr("SHA-256 fingerprint"), info.sha256.clone()),
    ])
}

/// `in_windows`: it is not on a token.
fn cert_item(cert: &CertEntry, unlocked: bool, keys: &[KeyEntry], in_windows: bool) -> CertItem {
    let (level, mut verdict) = match cert.verdict {
        Verdict::Ready => (0, tr("Ready")),
        Verdict::ReadyWithWarnings => (3, tr("Look here")),
        Verdict::Locked => (2, tr("Locked")),
        Verdict::NotUsable => (4, tr("Not usable")),
        Verdict::Authority => (1, tr("Issuer")),
        Verdict::Placeholder => (1, tr("Placeholder")),
    };
    let found = |finding: Finding| cert.checks.iter().any(|c| c.finding == finding);
    for (finding, word) in [
        (Finding::KeyUnderOtherId, tr("Not paired")),
        (Finding::NoPrivateKey, tr("No key")),
        (Finding::WrongPrivateKey, tr("Wrong key")),
        (Finding::Expired, tr("Expired")),
        (Finding::ExpiresSoon, tr("Expires soon")),
    ] {
        if cert.verdict != Verdict::Authority && found(finding) {
            verdict = word;
            break;
        }
    }
    let can_repair = found(Finding::KeyUnderOtherId);
    let key = keys.iter().enumerate().find(|(_, k)| k.private_uid.is_some() && !cert.id.is_empty() && k.id == cert.id);
    let mut item = CertItem {
        key_index: key.map(|(index, _)| index as i32).unwrap_or(-1),
        key_pin: key.is_some_and(|(_, k)| k.always_authenticate),
        uid: cert.uid as i32,
        fingerprint: fingerprint(cert).into(),
        label: cert.label.as_str().into(),
        id: hex_id(&cert.id).into(),
        verdict_level: level,
        verdict_text: verdict.into(),
        has_key: cert.has_private_key,
        can_repair,
        can_fetch_issuer: found(Finding::IssuerCanBeFetched),
        can_store_issuer: found(Finding::IssuerCanBeStored),
        pem: crate::der::pem("CERTIFICATE", &cert.der).into(),
        can_test: cert.has_private_key && unlocked,
        can_delete_key: cert.has_private_key,
        checks: check_items(&cert.checks),
        chain: chain_items(cert),
        ..Default::default()
    };
    match &cert.info {
        Ok(info) => {
            let title = if !info.common_name.is_empty() {
                info.common_name.clone()
            } else if let Some(email) = info.emails.first() {
                email.clone()
            } else {
                cert.label.clone()
            };
            let issued_by = if info.self_signed { tr("self-signed").to_string() } else { tr!("issued by {0}", info.issuer_common_name) };
            item.subtitle = if info.is_ca {
                tr!("Certificate authority · {issued_by}", issued_by = issued_by)
            } else if info.emails.is_empty() {
                issued_by
            } else {
                format!("{} · {issued_by}", info.emails.join(", "))
            }
            .into();
            item.issuer = info.issuer_common_name.as_str().into();
            let kind = info.key_algorithm.describe();
            item.expires = if crate::certinfo::now() > info.not_after { tr!("{kind} · expired {date}", date = format_date(info.not_after), kind = kind) } else { tr!("{kind} · until {date}", date = format_date(info.not_after), kind = kind) }.into();
            item.is_ca = info.is_ca;
            item.can_check_online = !info.self_signed;
            if cert.verdict == Verdict::Placeholder {
                // Its dates mean nothing.
                item.expires = kind.into();
                item.can_check_online = false;
                item.can_test = false;
            }
            item.can_renew = !info.is_ca && cert.verdict != Verdict::Placeholder;
            item.expiring = !info.is_ca && (found(Finding::Expired) || found(Finding::ExpiresSoon));
            item.renew = request_fields(&info.renewal);
            // The successor's key is named after its owner and the year it is made in.
            let year = time::OffsetDateTime::now_utc().year();
            item.renew_key_name = format!("{title} {year}").into();
            item.file_name = file_name(&title).into();
            item.title = title.into();
            let mut details = vec![
                (if in_windows { tr("Name in Windows") } else { tr("Name on the token") }, cert.label.clone()),
                (tr("ID"), if in_windows { String::new() } else { hex_id(&cert.id) }),
                (tr("Owner"), info.subject.clone()),
                (tr("E-mail addresses"), info.emails.join(", ")),
                (tr("Issuer"), info.issuer.clone()),
                (tr("Valid from"), format_date_time(info.not_before)),
                (tr("Valid until"), format_date_time(info.not_after)),
                (tr("Key"), info.key_algorithm.describe()),
                (tr("Key usage"), info.key_usage.as_deref().map(translated_list).unwrap_or_default()),
                (tr("Purposes"), info.extended_key_usage.as_deref().map(translated_list).unwrap_or_default()),
                (tr("Signed with"), info.signature_algorithm.clone()),
                (tr("Serial number"), info.serial.clone()),
                (tr("SHA-256 fingerprint"), info.sha256.clone()),
                (tr("SHA-1 fingerprint"), info.sha1.clone()),
            ];
            details.extend(info.extra.iter().map(|(label, value)| (label.as_str(), value.clone())));
            item.details = rows(details);
        }
        Err(error) => {
            item.title = if cert.label.is_empty() { tr("Unreadable certificate").into() } else { cert.label.as_str().into() };
            item.subtitle = error.as_str().into();
            item.file_name = "certificate".into();
            item.details = rows(if in_windows { vec![(tr("Name in Windows"), cert.label.clone())] } else { vec![(tr("Name on the token"), cert.label.clone()), (tr("ID"), hex_id(&cert.id))] });
        }
    }
    let (subject, issuer, numbers) = match &cert.info {
        Ok(info) => (info.subject.as_str(), info.issuer.as_str(), format!("{} {} {}", info.serial, info.sha256, info.sha1).replace(':', "").to_lowercase()),
        Err(_) => ("", "", String::new()),
    };
    item.search_words = [item.title.as_str(), item.subtitle.as_str(), item.label.as_str(), item.verdict_text.as_str(), item.expires.as_str(), subject, issuer].join("\n").to_lowercase().into();
    item.search_numbers = numbers.into();
    if in_windows {
        (item.can_test, item.can_renew, item.can_repair, item.can_fetch_issuer, item.can_store_issuer) = (false, false, false, false, false);
    }
    item
}

fn key_item(key: &KeyEntry) -> KeyItem {
    let parts = match (key.private_uid.is_some(), key.public_uid.is_some()) {
        (true, true) => tr("private and public key"),
        (true, false) => tr("private key"),
        _ => tr("public key only"),
    };
    let mut uses: Vec<&str> = Vec::new();
    if key.can_sign {
        uses.push(tr("signing"));
    }
    // Tokens often mark EC keys for decryption too, which means nothing for them.
    if key.can_decrypt && key.algorithm.is_rsa() {
        uses.push(tr("decryption"));
    }
    if key.can_derive {
        uses.push(tr("key agreement"));
    }
    let private = key.private_uid.is_some();
    let title = if key.label.is_empty() { tr("(no name)").to_string() } else { key.label.clone() };
    KeyItem {
        title: title.as_str().into(),
        label: key.label.as_str().into(),
        id: hex_id(&key.id).into(),
        kind: key.kind.as_str().into(),
        summary: format!("{} · {parts}", key.kind).into(),
        has_private: private,
        for_certificates: !key.algorithm.is_ed25519(),
        pin_each_use: key.always_authenticate,
        certificate: key.certificate.clone().unwrap_or_default().into(),
        file_name: format!("{}-public", file_name(&key.label)).replace("certificate-public", "public-key").into(),
        public_pem: pubkey::export(&key.algorithm, PublicKeyFormat::Pem, "").ok().and_then(|pem| String::from_utf8(pem).ok()).unwrap_or_default().into(),
        search_words: [title.as_str(), key.kind.as_str(), &hex_id(&key.id), key.certificate.as_deref().unwrap_or_default()].join("\n").to_lowercase().into(),
        public_ssh: pubkey::openssh(&key.algorithm, &key.label).unwrap_or_default().into(),
        rows: rows(vec![
            (tr("Name"), title),
            (tr("ID"), hex_id(&key.id)),
            (tr("Type"), key.kind.clone()),
            (tr("On the token"), parts.to_string()),
            (tr("May be used for"), if private { uses.join(", ") } else { String::new() }),
            (
                tr("Origin"),
                if !private {
                    String::new()
                } else if key.local {
                    tr("Generated on the token").into()
                } else {
                    tr("Imported (a copy may exist elsewhere)").into()
                },
            ),
            (
                tr("Protection"),
                if !private {
                    String::new()
                } else if key.sensitive && !key.extractable {
                    tr("Cannot be read out of the token").into()
                } else if key.extractable {
                    tr("Extractable: the token would hand the key out, wrapped").into()
                } else {
                    tr("Not marked sensitive: the token may show the key").into()
                },
            ),
            (tr("PIN for each use"), if key.always_authenticate { tr("Yes: the key asks for the PIN again whenever it is used").into() } else { String::new() }),
            (tr("Certificate"), key.certificate.clone().unwrap_or_else(|| tr("None with this ID").into())),
        ]),
    }
}

/// Offers these kinds of key pair; those for certificates are the first ones.
fn show_key_specs(app: &App<'_>, specs: &[KeySpec]) {
    app.set_key_specs(model(specs.iter().map(|s| SharedString::from(s.label())).collect()));
    app.set_certificate_specs(model(specs.iter().filter(|s| s.for_certificates()).map(|s| SharedString::from(s.label())).collect()));
}

/// Whether a slot still holds the token it held before.
fn same_token(before: &SlotEntry, now: &SlotEntry) -> bool {
    let token = |slot: &SlotEntry| slot.token.as_ref().map(|t| (t.label.clone(), t.serial.clone(), t.model.clone(), t.initialized));
    before.slot_id == now.slot_id && token(before) == token(now)
}

/// The line for the user's certificates in Windows.
fn personal_item(certificates: usize) -> SlotItem {
    let count = if certificates == 1 { tr("1 certificate").to_string() } else { tr!("{0} certificates", certificates) };
    SlotItem { kind: TokenKind::Personal, title: tr("Certificates in Windows").into(), subtitle: count.into(), present: true, initialized: true, login: 0, needs_pin: false, source: tr("Your Windows account").into() }
}

fn slot_item(row: &Row) -> SlotItem {
    let slot = &row.slot;
    let source: SharedString = tr!("via {module}", module = modules::short_name(&row.module)).into();
    let kind = devices::token_kind(&row.module, slot);
    match &slot.token {
        Some(token) if token.initialized => SlotItem {
            kind,
            title: if token.label.is_empty() { tr("Token without a name").into() } else { token.label.as_str().into() },
            subtitle: [token.model.as_str(), token.serial.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ").into(),
            present: true,
            initialized: true,
            login: match slot.login {
                LoginState::Public => 0,
                LoginState::User => 1,
                LoginState::SecurityOfficer => 2,
            },
            needs_pin: token.login_required,
            source,
        },
        Some(token) => SlotItem { kind, title: tr("New token").into(), subtitle: tr!("Not initialised · {0}", token.model).into(), present: true, initialized: false, login: 0, needs_pin: false, source },
        None => SlotItem { kind, title: tr("Empty reader").into(), subtitle: slot.description.as_str().into(), present: false, initialized: false, login: 0, needs_pin: false, source },
    }
}

impl Worker {
    fn post(&self, update: impl FnOnce(App<'_>) + Send + 'static) {
        let _ = self.ui.upgrade_in_event_loop(move |window| update(window.global::<App>()));
    }

    fn status(&self, level: Level, message: impl Into<String>) {
        let message: String = message.into();
        self.post(move |app| {
            app.set_status(message.into());
            app.set_status_level(level_number(level));
        });
    }

    fn set_busy(&self, text: Option<&str>) {
        self.busy.store(text.is_some(), Ordering::SeqCst);
        let text = text.map(str::to_string);
        self.post(move |app| {
            app.set_busy(text.is_some());
            app.set_busy_text(text.unwrap_or_default().into());
        });
    }

    /// The slot of the token shown: whatever writes to a token asks for it.
    fn slot(&self) -> Result<u64, String> {
        if self.personal_shown {
            return Err(tr("This works only with a token.").into());
        }
        self.current.ok_or_else(|| tr("Choose a token first.").to_string())
    }

    /// One of the certificates shown from Windows.
    fn windows_certificate(&self, uid: u64) -> Result<&CertEntry, String> {
        self.view()?.certs.iter().find(|c| c.uid == uid).ok_or_else(personal::gone)
    }

    fn view(&self) -> Result<&TokenView, String> {
        self.view.as_ref().ok_or_else(|| tr("Choose a token first.").to_string())
    }

    /// Looks for devices that came or went, and for a module installed for one meanwhile.
    fn watch_devices(&mut self) {
        let connected = devices::connected(&self.usb);
        self.dismissed.retain(|d| connected.contains(d));
        let missing = self.devices.iter().any(|d| d.module.is_none());
        if missing {
            self.find_modules();
        }
        self.match_devices(&connected);

        let plugged_in = devices::plugged_in(&self.usb);
        if plugged_in != self.plugged_in {
            self.plugged_in = plugged_in;
            self.settling = true;
        } else if std::mem::take(&mut self.settling) {
            self.scan_wanted = true;
        }
        self.scan_if_wanted();
        self.show_modules();

        let unseen = if self.backend.is_loaded() { devices::unseen(&self.devices, &self.backend.module().path, &self.slots, &self.rows) } else { None };
        let now = unseen.filter(|m| !self.dismissed.contains(&m.device)).map(|m| Notice {
            device: m.device,
            text: m.text(m.module.as_ref().and_then(|m| self.trouble(&m.path)).as_deref()),
            has_module: m.module.is_some(),
        });
        // While the scan has not answered, the token may yet turn up in the list.
        if now.is_some() && (self.scan.is_some() || self.scan_wanted || self.settling) {
            return;
        }
        match (now, &mut self.unseen) {
            // Still so the second time: the module had time to notice a token just plugged in.
            (Some(now), Some((before, shown))) if now == *before => {
                if !std::mem::replace(shown, true) {
                    self.post(move |app| {
                        app.set_notice(now.text.into());
                        app.set_notice_settings(now.has_module);
                    });
                }
            }
            (now, _) => {
                self.withdraw_notice();
                self.unseen = now.map(|n| (n, false));
            }
        }
    }

    /// What is known to be wrong with a module, in words.
    fn trouble(&self, module: &str) -> Option<String> {
        if let Some(broken) = self.config.broken(module) {
            return Some(if broken.hung { tr("Did not answer in time. Left alone until its file changes.") } else { tr("Crashed when asked for its tokens. Left alone until its file changes.") }.to_string());
        }
        match self.scanned.get(module) {
            Some(Outcome::Refused(error)) => Some(error.clone()),
            _ => None,
        }
    }

    /// Looks for installed modules again; new ones are to be scanned.
    fn find_modules(&mut self) {
        let known = known_modules(&self.config);
        if known.iter().any(|m| !self.modules.contains(m)) {
            self.scan_wanted = true;
        }
        self.scanned.retain(|path, _| known.iter().any(|m| m.path == *path));
        self.modules = known;
    }

    /// Finds the module for each connected device among those switched on.
    fn match_devices(&mut self, connected: &[Device]) {
        let on: Vec<KnownModule> = self.modules.iter().filter(|m| self.config.is_on(&m.path)).cloned().collect();
        let all = devices::matches(connected, &self.modules);
        // One whose modules are all switched off is not to be mentioned.
        self.devices = devices::matches(connected, &on).into_iter().zip(all).filter(|(on, all)| on.module.is_some() || all.module.is_none()).map(|(on, _)| on).collect();
    }

    fn loaded(&self) -> Option<&str> {
        self.backend.is_loaded().then(|| self.backend.module().path.as_str())
    }

    /// Whether a scan could disturb what the user is doing: another module may reset the card
    /// or turn to another of its applications, and the card forgets that the PIN was given.
    fn must_not_disturb(&self) -> bool {
        self.loaded().is_some_and(scan::uses_cards) && self.slots.iter().any(|s| s.login != LoginState::Public)
    }

    fn scan_if_wanted(&mut self) {
        if !self.scan_wanted || self.scan.is_some() || self.must_not_disturb() {
            return;
        }
        self.scan_wanted = false;
        let loaded = self.loaded().map(str::to_string);
        let ask: Vec<String> = self
            .modules
            .iter()
            .map(|m| m.path.clone())
            .filter(|m| self.config.is_on(m) && self.config.broken(m).is_none() && !loaded.as_ref().is_some_and(|l| devices::same_module(l, m)))
            .collect();
        if ask.is_empty() {
            return;
        }
        self.scan_number += 1;
        let (number, commands) = (self.scan_number, self.commands.clone());
        self.awaited = ask.clone();
        self.scan = Some(Scan::start(&scan::this_program(), ask, move |module, outcome| {
            let _ = commands.send(Command::Scanned { scan: number, module, outcome });
        }));
        self.post(|app| app.set_scanning(true));
    }

    /// Calls off the scan under way, to be repeated later: nothing else may be at the card now.
    fn interrupt_scan(&mut self) {
        if let Some(scan) = self.scan.take() {
            scan.stop();
            self.awaited.clear();
            self.scan_wanted = true;
            self.post(|app| app.set_scanning(false));
        }
    }

    fn note(&mut self, module: &str, outcome: Outcome) {
        let broken = matches!(outcome, Outcome::Crashed | Outcome::TimedOut);
        if broken {
            self.config.broken.insert(module.to_string(), Broken::now(module, outcome == Outcome::TimedOut));
            self.config.save();
        } else if outcome != Outcome::NotAsked && self.config.broken.remove(module).is_some() {
            self.config.save();
        }
        self.scanned.insert(module.to_string(), outcome);
    }

    /// Puts together the list of tokens from what the loaded module and the others show.
    fn gather_rows(&mut self) {
        let loaded = self.loaded().map(str::to_string);
        let mut sources: Vec<Source> = Vec::new();
        let mut loaded_is_known = false;
        for known in &self.modules {
            if loaded.as_ref().is_some_and(|l| devices::same_module(l, &known.path)) {
                loaded_is_known = true;
                sources.push(Source { module: loaded.as_deref().unwrap_or_default(), slots: &self.slots, loaded: true });
            } else if let (true, Some(Outcome::Slots(slots))) = (self.config.is_on(&known.path), self.scanned.get(&known.path)) {
                sources.push(Source { module: &known.path, slots, loaded: false });
            }
        }
        if let (Some(module), false) = (&loaded, loaded_is_known) {
            sources.push(Source { module, slots: &self.slots, loaded: true });
        }
        if let Some(module) = &loaded {
            sources.push(Source { module, slots: &self.created, loaded: false });
        }
        self.rows = scan::merge(&sources);
    }

    /// What the page of modules says about each.
    fn module_items(&self) -> Vec<ModuleItem> {
        self.modules
            .iter()
            .map(|m| {
                let suits: Vec<&str> = self.devices.iter().filter(|d| d.module.as_ref() == Some(m)).map(|d| d.device.name()).collect();
                let on = self.config.is_on(&m.path);
                let loaded = self.loaded().filter(|l| devices::same_module(l, &m.path));
                let broken = self.config.broken(&m.path);
                let slots = match (loaded, self.scanned.get(&m.path)) {
                    (Some(_), _) => Some([self.slots.as_slice(), &self.created].concat()),
                    (None, Some(Outcome::Slots(slots))) => Some(slots.clone()),
                    _ => None,
                };
                let result = if !on && loaded.is_none() {
                    tr("Switched off").to_string()
                } else if self.awaited.contains(&m.path) {
                    tr("Looking for tokens…").to_string()
                } else if let Some(slots) = &slots {
                    match scan::tally(&self.rows, loaded.unwrap_or(&m.path), slots) {
                        (tokens, through) if through.is_empty() => token_count(tokens),
                        (tokens, through) => tr!("{tokens}, listed via {module}", tokens = token_count(tokens), module = through.iter().map(|p| modules::short_name(p)).collect::<Vec<_>>().join(", ")),
                    }
                } else {
                    self.trouble(&m.path).unwrap_or_default()
                };
                ModuleItem {
                    name: m.name.as_str().into(),
                    path: m.path.as_str().into(),
                    suits: suits.join(", ").into(),
                    on,
                    loaded: loaded.is_some(),
                    broken: on && slots.is_none() && broken.is_some(),
                    result: result.into(),
                }
            })
            .collect()
    }

    fn missing_modules(&self) -> String {
        self.devices.iter().filter(|d| d.module.is_none()).map(|d| d.text(None)).collect::<Vec<_>>().join("\n")
    }

    /// Brings the page of modules up to date, if anything changed: new lines lose the keyboard.
    fn show_modules(&mut self) {
        let items = self.module_items();
        let missing = self.missing_modules();
        if items != self.shown_modules {
            self.shown_modules = items.clone();
            self.post(move |app| app.set_modules(model(items)));
        }
        self.post(move |app| app.set_missing_modules(missing.into()));
    }

    /// Lets go of the loaded module. What it showed stays in the list as last seen.
    fn unload(&mut self) {
        if let Some(path) = self.loaded().map(str::to_string) {
            let known = self.modules.iter().find(|m| devices::same_module(&m.path, &path)).map(|m| m.path.clone());
            let mut slots = std::mem::take(&mut self.slots);
            slots.append(&mut self.created);
            for slot in &mut slots {
                slot.login = LoginState::Public;
            }
            self.scanned.insert(known.unwrap_or(path), Outcome::Slots(slots));
        }
        self.backend.unload();
        self.slots.clear();
        self.gone.clear();
        self.created.clear();
        self.current = None;
        self.view = None;
    }

    /// Whether a token is unlocked. Letting go of the loaded module locks it.
    fn any_unlocked(&self) -> bool {
        self.slots.iter().any(|s| s.login != LoginState::Public)
    }

    /// Asks whether to do what locks the unlocked tokens.
    fn ask(&mut self, what: Pending) {
        let name = |path: &str| modules::short_name(path).to_string();
        let (kind, module, token) = match &what {
            Pending::Open(row) if self.loaded() == Some(row.module.as_str()) => (0, String::new(), slot_item(row).title),
            Pending::Open(row) => (0, name(&row.module), slot_item(row).title),
            Pending::Load(path) => (1, name(path), SharedString::new()),
            Pending::SwitchOff(path) => (2, name(path), SharedString::new()),
        };
        self.pending = Some(what);
        self.post(move |app| {
            app.set_pending_kind(kind);
            app.set_pending_token(token);
            app.set_pending_module(module.into());
            app.set_dialog_error("".into());
            app.set_dialog("lock-tokens".into());
        });
    }

    /// Opens a token for which a module must be loaded.
    fn open_row(&mut self, row: Row) {
        if self.any_unlocked() {
            self.ask(Pending::Open(Box::new(row)));
        } else {
            self.load(&row.module, Some(row.slot));
        }
    }

    fn load_module(&mut self, path: &str, chosen: bool) {
        if chosen && !self.config.is_on(path) {
            self.config.switched.insert(path.to_string(), true);
        }
        self.load(path, None);
    }

    fn switch_module(&mut self, path: String, on: bool) {
        self.interrupt_scan();
        if on == modules::on_by_default(&path) {
            self.config.switched.remove(&path);
        } else {
            self.config.switched.insert(path.clone(), on);
        }
        if on {
            self.scan_wanted = true;
        } else {
            if devices::same_module(&self.config.last_module, &path) {
                self.config.last_module.clear();
            }
            if self.loaded().is_some_and(|l| devices::same_module(l, &path)) {
                self.withdraw_notice();
                self.unload();
                self.show_nothing_loaded();
                self.status(Level::Ok, tr("Module switched off."));
            }
            self.scanned.remove(&path);
        }
        self.config.save();
        self.match_devices(&devices::connected(&self.usb));
        self.scan_if_wanted();
        self.push_slots();
    }

    fn load(&mut self, path: &str, wanted: Option<SlotEntry>) {
        self.personal_shown = false;
        self.withdraw_notice();
        self.interrupt_scan();
        self.set_busy(Some(tr("Loading the module…")));
        self.unload();
        // Try it in a process of its own first, unless it did well there before.
        let tried = matches!(self.scanned.get(path), Some(Outcome::Slots(_)));
        let mut trial = Ok(());
        if !tried && Path::new(path).is_file() {
            let outcome = scan::probe(&scan::this_program(), path, scan::PATIENCE, &AtomicBool::new(false));
            trial = match &outcome {
                Outcome::Crashed => Err(tr("The module crashed when it was tried out, so it was not loaded.").to_string()),
                Outcome::TimedOut => Err(tr("The module did not answer in time when it was tried out, so it was not loaded.").to_string()),
                _ => Ok(()),
            };
            self.note(path, outcome);
        }
        match trial.and_then(|()| self.backend.load_module(path)) {
            Ok(info) => {
                self.scanned.remove(path);
                self.config.remember_module(&info.path);
                self.find_modules();
                self.post(move |app| {
                    app.set_module_loaded(true);
                    app.set_yubikey_module(devices::is_ykcs11(&info.path));
                    app.set_module_path(info.path.as_str().into());
                    let name = if info.description.is_empty() { devices::file_name(&info.path).to_string() } else { info.description.clone() };
                    app.set_module_name(name.into());
                    app.set_module_version(format!("{} {} · PKCS#11 {}", info.manufacturer, info.library_version, info.cryptoki_version).trim().into());
                    app.set_choosing_module(false);
                    app.set_self_test_for("".into());
                    app.set_online_for("".into());
                    app.set_search("".into());
                });
                self.read_slots();
                if let Some(slot) = wanted.and_then(|w| scan::find_again(&self.slots, &w).map(|s| s.slot_id)) {
                    self.current = Some(slot);
                }
                self.push_slots();
                self.push_view(Focus::Keep);
                let tokens = self.slots.iter().filter(|s| s.token.is_some()).count();
                self.status(Level::Ok, match tokens {
                    0 => tr("Module loaded. No token is connected.").to_string(),
                    1 => tr("Module loaded. One token found.").to_string(),
                    n => tr!("Module loaded. {n} tokens found.", n = n),
                });
            }
            Err(error) => {
                self.show_nothing_loaded();
                self.status(Level::Fail, error);
            }
        }
        self.set_busy(None);
        self.scan_if_wanted();
        self.show_modules();
    }

    fn show_nothing_loaded(&mut self) {
        self.post(|app| {
            app.set_module_loaded(false);
            app.set_choosing_module(true);
        });
        self.push_slots();
        self.push_view(Focus::Keep);
    }

    fn withdraw_notice(&mut self) {
        if self.unseen.take().is_some_and(|(_, shown)| shown) {
            self.post(|app| app.set_notice("".into()));
        }
    }

    /// The token to open unasked: the first with certificates, else the first initialised one.
    fn first_ready(&self) -> Option<u64> {
        let ready = || self.slots.iter().filter(|s| s.token.as_ref().is_some_and(|t| t.initialized));
        ready().find(|s| s.certificates != Some(0)).or_else(|| ready().next()).map(|s| s.slot_id)
    }

    /// Reads the slots again; returns whether anything changed.
    /// Finds out which tokens other programs created or deleted, if the loaded module does not
    /// notice by itself. A process of its own does the looking: loading the module again here
    /// would lock all tokens.
    fn look_afresh(&mut self) {
        let Some(module) = self.loaded().filter(|m| scan::reads_tokens_once(m)).map(str::to_string) else { return };
        let Outcome::Slots(fresh) = scan::probe(&scan::this_program(), &module, scan::PATIENCE, &AtomicBool::new(false)) else { return };
        let here = self.backend.slots().unwrap_or_default();
        self.gone = scan::only_in(&here, &fresh).iter().filter_map(scan::serial).map(str::to_string).collect();
        self.created = scan::only_in(&fresh, &here);
    }

    fn read_slots(&mut self) -> bool {
        let mut slots = self.backend.slots().unwrap_or_default();
        if self.loaded().is_some_and(scan::reads_tokens_once) {
            // Such a module has no readers: a slot without a token is what a deleted one leaves.
            slots.retain(|s| s.token.is_some() && !scan::serial(s).is_some_and(|n| self.gone.iter().any(|g| g == n)));
        }
        // Certificates are counted when a token turns up; those of the open one come with its view.
        for slot in &mut slots {
            slot.certificates = match self.slots.iter().find(|s| same_token(s, slot)) {
                Some(known) => known.certificates,
                None => self.backend.count_certificates(slot),
            };
        }
        let changed = slots != self.slots;
        self.slots = slots;
        // Keep the current token while it is there; else take the first one that is.
        let still_there = self.current.is_some_and(|id| self.slots.iter().any(|s| s.slot_id == id && s.token.is_some()));
        if !still_there {
            let first = self.first_ready().or_else(|| self.slots.iter().find(|s| s.token.is_some()).map(|s| s.slot_id));
            if first != self.current {
                self.current = first;
                return true;
            }
        }
        changed
    }

    fn push_slots(&mut self) {
        self.gather_rows();
        let row = self.current_row();
        // The token that is open stays in the list whatever it is.
        let can_hide = |i: usize| Some(i) != row && self.rows[i].without_certificates;
        let empty = (0..self.rows.len()).filter(|i| can_hide(*i)).count() as i32;
        self.listed = (0..self.rows.len()).filter(|i| self.config.show_without_certificates || !can_hide(*i)).collect();
        let items: Vec<SlotItem> = self.listed.iter().map(|i| slot_item(&self.rows[*i])).collect();
        let mut items = items;
        let mut current = row.and_then(|row| self.listed.iter().position(|i| *i == row)).map(|i| i as i32).unwrap_or(-1);
        let tokens = items.len() as i32;
        // After the tokens
        if self.lists_personal() {
            items.push(personal_item(self.personal.len()));
        }
        if self.personal_shown {
            current = tokens;
        }
        let also = row.map(|i| self.rows[i].also.clone()).unwrap_or_default();
        self.post(move |app| {
            app.set_slots(model(items));
            app.set_tokens_listed(tokens);
            app.set_current_slot(current);
            app.set_empty_slots(empty);
            app.set_also_through(model(also.iter().map(|path| OtherModule { name: modules::short_name(path).into(), path: path.as_str().into() }).collect()));
        });
        self.show_modules();
    }

    fn lists_personal(&self) -> bool {
        self.personal_shown || self.windows.exists()
    }

    /// Asks Windows for the user's certificates again; returns whether they changed.
    fn read_personal(&mut self) -> bool {
        let now = self.windows.read();
        let changed = now != self.personal;
        self.personal = now;
        changed
    }

    fn current_row(&self) -> Option<usize> {
        let (slot, loaded) = (self.current?, self.loaded()?);
        self.rows.iter().position(|r| r.loaded && r.module == loaded && r.slot.slot_id == slot)
    }

    /// Downloads the issuers the token's certificates lack, if the user wants that done
    /// unasked. It happens beside everything else; each issuer is looked for once.
    fn look_for_issuers(&mut self) {
        if !self.config.fetch_issuers {
            return;
        }
        let Some(view) = &self.view else { return };
        let mut wanted = Vec::new();
        for cert in &view.certs {
            let Ok(info) = &cert.info else { continue };
            if cert.checks.iter().any(|c| c.finding == Finding::IssuerCanBeFetched) && self.looked_for.insert(info.issuer_der.clone()) {
                wanted.push(cert.der.clone());
            }
        }
        if wanted.is_empty() {
            return;
        }
        let mut known: Vec<Vec<u8>> = view.certs.iter().map(|c| c.der.clone()).collect();
        let (store, commands) = (self.backend.trust_store(), self.commands.clone());
        let look = move || {
            let mut found = Vec::new();
            for leaf in wanted {
                let completed = trust::complete(&leaf, &known, &store, certinfo::now(), &trust::send);
                known.extend(completed.fetched.iter().cloned());
                found.extend(completed.fetched);
            }
            if !found.is_empty() {
                let _ = commands.send(Command::IssuersFound(found));
            }
        };
        let _ = std::thread::Builder::new().name("issuers".into()).spawn(look);
    }

    fn identity(&self) -> Identity {
        if self.personal_shown {
            return Some((personal::SLOT, String::new(), String::new(), String::new(), true));
        }
        let slot = self.slots.iter().find(|s| Some(s.slot_id) == self.current)?;
        let token = slot.token.as_ref()?;
        Some((slot.slot_id, token.label.clone(), token.serial.clone(), token.model.clone(), token.initialized))
    }

    /// Whether the token is still the one the window showed as `number`. If not, a dialog that
    /// was open then speaks of something else: what it asks for must not be done.
    fn still_shown(&mut self, number: i32) -> bool {
        self.interrupt_scan();
        if number == self.token_number {
            let changed = self.read_slots();
            if self.identity() == self.shown.token {
                return true;
            }
            if changed {
                self.push_slots();
            }
            self.push_view(Focus::Keep);
        }
        self.post(|app| {
            app.set_dialog_error("".into());
            app.set_dialog("".into());
        });
        self.status(Level::Fail, tr("The token or what is on it changed in the meantime, so nothing was done. Please try again."));
        self.scan_if_wanted();
        false
    }

    /// Reads the current token again and shows it.
    fn push_view(&mut self, focus: Focus) {
        let in_windows = self.personal_shown;
        self.view = match self.current {
            _ if in_windows => Some(personal::view(&self.personal, &self.backend.trust_store(), certinfo::now())),
            Some(slot) => match self.backend.token_view(slot) {
                Ok(view) => Some(view),
                Err(error) => {
                    self.status(Level::Fail, error);
                    None
                }
            },
            None => None,
        };
        if let (false, Some(view), Some(slot)) = (in_windows, &self.view, self.slots.iter_mut().find(|s| Some(s.slot_id) == self.current)) {
            slot.certificates = view.summary.initialized.then_some(view.certs.len());
        }
        self.look_for_issuers();
        let mut shown = Shown { token: self.identity(), ..Default::default() };
        if let Some(view) = &self.view {
            shown.certs = view.certs.iter().map(|c| (c.uid, c.id.clone(), c.der.clone())).collect();
            shown.keys = view.keys.iter().map(|k| (k.private_uid, k.public_uid, k.id.clone(), k.label.clone())).collect();
        }
        if shown != self.shown {
            self.shown = shown;
            self.token_number = self.token_number.wrapping_add(1);
        }
        let number = self.token_number;
        let view = self.view.clone();
        let slot = self.current.filter(|_| !in_windows).and_then(|id| self.slots.iter().find(|s| s.slot_id == id));
        let description = if in_windows { tr("The personal certificates of your Windows account").to_string() } else { slot.map(|s| s.description.clone()).unwrap_or_default() };
        let in_device = slot.is_some_and(|s| s.removable);
        let keys_that_stay: Vec<u64> = match &view {
            Some(view) if in_windows => view.certs.iter().filter(|c| !self.personal.iter().any(|p| p.der == c.der && personal::key_can_go(&self.personal, p))).map(|c| c.uid).collect(),
            _ => Vec::new(),
        };
        self.post(move |app| {
            // An open dialog is about what was there before. A finished request is not.
            if app.get_token_number() != number && app.get_dialog() != "csr-result" {
                app.set_dialog_error("".into());
                app.set_dialog("".into());
            }
            app.set_token_number(number);
            app.set_personal_shown(in_windows);
            let Some(view) = view else {
                app.set_token_present(false);
                app.set_certs(model(Vec::new()));
                app.set_keys(model(Vec::new()));
                apply_search(&app);
                return;
            };
            let summary = &view.summary;
            let unlocked = view.login == LoginState::User || !summary.login_required;

            // Remember what was selected, by what it is rather than where it stood.
            let old_cert = app.get_certs().row_data(app.get_selected_cert().max(0) as usize).map(|c| c.fingerprint.to_string());
            let old_key = app.get_keys().row_data(app.get_selected_key().max(0) as usize).map(|k| (k.id.to_string(), k.kind.to_string()));

            let mut certs: Vec<CertItem> = view.certs.iter().map(|c| cert_item(c, unlocked, &view.keys, in_windows)).collect();
            for (item, _) in certs.iter_mut().zip(&view.certs).filter(|(_, c)| keys_that_stay.contains(&c.uid)) {
                item.can_delete_key = false;
            }
            let keys: Vec<KeyItem> = view.keys.iter().map(key_item).collect();
            let mut selected_cert = old_cert.and_then(|f| certs.iter().position(|c| c.fingerprint == f.as_str())).unwrap_or(0);
            let mut selected_key = old_key.and_then(|(id, kind)| keys.iter().position(|k| k.id == id.as_str() && k.kind == kind.as_str())).unwrap_or(0);
            // What was just made must not be hidden by an old search.
            if !matches!(focus, Focus::Keep) {
                app.set_search("".into());
            }
            match &focus {
                Focus::Keep => {}
                Focus::Key(id) => {
                    if let Some(index) = view.keys.iter().position(|k| &k.id == id) {
                        selected_key = index;
                        app.set_tab(1);
                    }
                }
                Focus::NewCertificate(before) => {
                    let new = view.certs.iter().position(|c| !before.contains(&c.der) && c.info.as_ref().is_ok_and(|i| !i.is_ca));
                    if let Some(index) = new.or_else(|| view.certs.iter().position(|c| !before.contains(&c.der))) {
                        selected_cert = index;
                        app.set_tab(0);
                    }
                }
            }

            app.set_token_present(true);
            app.set_token_initialized(summary.initialized);
            app.set_token_title(if !summary.initialized { tr("New token").into() } else if summary.label.is_empty() { tr("Token without a name").into() } else { summary.label.as_str().into() });
            let facts: Vec<&str> = [summary.manufacturer.as_str(), summary.model.as_str(), summary.serial.as_str(), description.as_str()].into_iter().filter(|s| !s.is_empty()).collect();
            app.set_token_subtitle(facts.join(" · ").into());
            app.set_token_login(match view.login {
                LoginState::Public => 0,
                LoginState::User => 1,
                LoginState::SecurityOfficer => 2,
            });
            app.set_token_read_only(view.read_only || summary.write_protected);
            app.set_token_pin_pad(summary.protected_auth_path);
            show_key_specs(&app, &view.key_specs());
            let slots = piv::slots(&view);
            app.set_piv_for_new(piv::suggested(&slots, false) as i32);
            app.set_piv_for_file(piv::suggested(&slots, true) as i32);
            app.set_piv_names(model(slots.iter().map(|s| SharedString::from(s.describe())).collect()));
            app.set_piv_slots(model(
                slots
                    .iter()
                    .map(|s| PivSlotItem {
                        name: piv::slot_name(s.id).into(),
                        state: match s.content {
                            piv::Content::Empty => 0,
                            piv::Content::Unsure => 1,
                            piv::Content::Used(_) => 2,
                        },
                        holds: if let piv::Content::Used(what) = &s.content { what.into() } else { "".into() },
                        always_pin: s.id == 2,
                    })
                    .collect(),
            ));
            let (note, level) = if !summary.initialized {
                ("", 0)
            } else if summary.user_pin_locked {
                (tr("PIN blocked"), 4)
            } else if summary.user_pin_final_try {
                (tr("One PIN attempt left"), 4)
            } else if summary.user_pin_count_low {
                (tr("A wrong PIN was entered"), 3)
            } else if !summary.user_pin_initialized {
                (tr("No user PIN set"), 3)
            } else if view.read_only || summary.write_protected {
                (tr("Read-only"), 1)
            } else {
                ("", 0)
            };
            app.set_token_pin_note(note.into());
            app.set_token_pin_note_level(level);
            app.set_certs(model(certs));
            app.set_keys(model(keys));
            app.set_selected_cert(selected_cert as i32);
            app.set_selected_key(selected_key as i32);
            apply_search(&app);
            app.set_mechanisms(model(
                view.mechanisms.iter().map(|m| MechItem { name: m.name.as_str().into(), sizes: m.key_sizes.as_str().into(), functions: m.functions.as_str().into() }).collect(),
            ));
            let (hint, command) = removal_hint(&view, in_device);
            app.set_removal_hint(hint.into());
            app.set_removal_command(command.into());
            app.set_token_info(model(view.info.iter().map(|(label, value)| DetailRow { label: label.as_str().into(), value: value.as_str().into() }).collect()));
        });
    }

    fn refresh(&mut self, focus: Focus) {
        self.read_slots();
        if self.personal_shown {
            self.read_personal();
        }
        self.push_slots();
        self.push_view(focus);
    }

    /// Runs one command with the busy sign up, and tells the window how it went.
    fn run(&mut self, busy: &str, in_dialog: bool, action: impl FnOnce(&mut Self) -> Result<Done, String>) {
        self.interrupt_scan();
        self.set_busy(Some(busy));
        // What an earlier key test found says nothing about the token after this.
        self.post(|app| app.set_self_test_for("".into()));
        let number = self.token_number;
        match action(self) {
            Ok(done) => {
                self.refresh(done.focus);
                if in_dialog && !done.keep_dialog {
                    self.post(|app| {
                        app.set_dialog_error("".into());
                        app.set_dialog("".into());
                    });
                }
                if !done.message.is_empty() {
                    self.status(done.level, done.message);
                }
            }
            Err(error) => {
                // The token's state may have changed all the same (a wrong PIN counts).
                self.refresh(Focus::Keep);
                // Its dialog is closed if something was changed before the error.
                if in_dialog && number == self.token_number {
                    self.post(move |app| app.set_dialog_error(error.into()));
                } else {
                    self.status(Level::Fail, error);
                }
            }
        }
        self.set_busy(None);
    }

    /// Goes on from a new key to the request for its certificate.
    fn request_for(&self, id: &[u8]) {
        let index = self.view.as_ref().and_then(|v| v.keys.iter().position(|k| k.id == id)).unwrap_or(0) as i32;
        self.post(move |app| {
            app.set_target(index);
            app.set_csr_mode("request".into());
            app.set_dialog_error("".into());
            app.set_dialog("csr".into());
        });
    }

    fn handle(&mut self, command: Command) {
        match command {
            Command::ForToken(number, command) => {
                if self.still_shown(number) {
                    self.handle(*command);
                }
            }
            Command::Poll => {
                if self.backend.is_loaded() && self.read_slots() {
                    self.push_slots();
                    self.push_view(Focus::Keep);
                }
                if self.read_personal() {
                    self.push_slots();
                    if self.personal_shown {
                        self.push_view(Focus::Keep);
                    }
                }
                self.watch_devices();
            }
            // The loop that calls this has ended by then.
            Command::Quit => {}
            Command::DismissNotice => {
                if let Some((unseen, _)) = &self.unseen {
                    self.dismissed.push(unseen.device);
                }
                self.withdraw_notice();
            }
            Command::LoadModule { path, chosen } => {
                let path = path.trim().to_string();
                if chosen && self.any_unlocked() {
                    self.ask(Pending::Load(path));
                    return;
                }
                self.load_module(&path, chosen);
            }
            Command::SwitchThrough(path) => {
                let Some(row) = self.current_row().map(|i| self.rows[i].clone()) else { return };
                self.open_row(Row { module: path, loaded: false, ..row });
            }
            Command::SwitchModule { path, on } => {
                if !on && self.loaded().is_some_and(|l| devices::same_module(l, &path)) && self.any_unlocked() {
                    self.ask(Pending::SwitchOff(path));
                    // The switch goes back to where it was until the answer is there.
                    let items = self.shown_modules.clone();
                    self.post(move |app| app.set_modules(model(items)));
                    return;
                }
                self.switch_module(path, on);
            }
            Command::RetryModule(path) => {
                self.config.broken.remove(&path);
                self.config.save();
                self.interrupt_scan();
                self.scan_wanted = true;
                self.scan_if_wanted();
                self.show_modules();
            }
            Command::AutoIssuers(on) => {
                self.config.fetch_issuers = on;
                self.post(move |app| app.set_auto_issuers(on));
                self.config.save();
                self.looked_for.clear();
                self.look_for_issuers();
            }
            Command::IssuersFound(found) => {
                if self.backend.remember_issuers(found) && self.view.is_some() {
                    self.push_view(Focus::Keep);
                    self.status(Level::Ok, tr("Missing issuers were downloaded."));
                }
            }
            Command::HideEmpty(hide) => {
                self.config.show_without_certificates = !hide;
                self.post(move |app| app.set_hide_empty(hide));
                self.config.save();
                // Turn from a token that is not initialised to one that is, if the module has one.
                let on_empty = !self.slots.iter().any(|s| Some(s.slot_id) == self.current && s.token.as_ref().is_some_and(|t| t.initialized));
                if let (true, true, Some(ready)) = (hide, on_empty, self.first_ready()) {
                    self.current = Some(ready);
                    self.push_view(Focus::Keep);
                }
                self.push_slots();
            }
            Command::Scanned { scan, module, outcome } => {
                if scan != self.scan_number || self.scan.is_none() {
                    return;
                }
                self.awaited.retain(|m| *m != module);
                self.note(&module, outcome);
                if self.awaited.is_empty() {
                    self.scan = None;
                    self.post(|app| app.set_scanning(false));
                }
                self.push_slots();
            }
            Command::Refresh => {
                self.looked_for.clear();
                self.find_modules();
                self.run(tr("Looking for tokens…"), false, |w| {
                    // Count the certificates of all tokens again.
                    w.slots.clear();
                    w.look_afresh();
                    w.read_personal();
                    Ok(Done::new(tr("Token list refreshed.")))
                });
                self.scan_wanted = true;
                if self.must_not_disturb() {
                    self.status(Level::Info, tr("Token list refreshed. The other modules are asked once this token is locked."));
                }
                self.scan_if_wanted();
                self.show_modules();
            }
            Command::SelectSlot(index) => {
                if index == self.listed.len() && self.lists_personal() {
                    self.personal_shown = true;
                    self.post(|app| {
                        app.set_choosing_module(false);
                        app.set_self_test_for("".into());
                        app.set_search("".into());
                    });
                    self.push_slots();
                    self.push_view(Focus::Keep);
                    return;
                }
                let Some(row) = self.listed.get(index).map(|i| self.rows[*i].clone()) else { return };
                if !row.loaded {
                    self.open_row(row);
                    return;
                }
                self.current = Some(row.slot.slot_id);
                self.personal_shown = false;
                self.post(|app| {
                    app.set_self_test_for("".into());
                    app.set_search("".into());
                });
                self.run(tr("Reading the token…"), false, |_| Ok(Done::new("")));
            }
            Command::LockTokens => {
                self.post(|app| app.set_dialog("".into()));
                match self.pending.take() {
                    Some(Pending::Open(row)) => self.load(&row.module, Some(row.slot)),
                    Some(Pending::Load(path)) => self.load_module(&path, true),
                    Some(Pending::SwitchOff(path)) => self.switch_module(path, false),
                    None => {}
                }
            }
            Command::Login(pin) => self.run(tr("Unlocking…"), false, |w| {
                let slot = w.slot()?;
                w.backend.login(slot, &pin, false)?;
                Ok(Done::new(tr("Token unlocked.")))
            }),
            Command::Logout => self.run(tr("Locking…"), false, |w| {
                let slot = w.slot()?;
                w.backend.logout(slot)?;
                Ok(Done::new(tr("Token locked.")))
            }),
            Command::GenerateKey { spec, label, then_request, pin_each_use } => {
                let mut made: Option<Vec<u8>> = None;
                self.run(tr("Generating the key pair on the token. This can take a while…"), true, |w| {
                    let slot = w.slot()?;
                    let spec = *w.view()?.key_specs().get(spec).ok_or(tr("Unknown key type."))?;
                    let id = w.backend.generate_key_pair(slot, spec, &label, pin_each_use)?;
                    made = Some(id.clone());
                    Ok(Done { message: tr!("Key pair “{0}” generated.", label.trim()), level: Level::Ok, focus: Focus::Key(id), keep_dialog: then_request })
                });
                if let (Some(id), true) = (made, then_request) {
                    self.request_for(&id);
                }
            }
            Command::GenerateOnYubikey { spec, write, then_request, pin_each_use } => {
                let mut made: Option<Vec<u8>> = None;
                self.run(tr("Generating the key pair on the token. This can take a while…"), true, |w| {
                    let slot = w.slot()?;
                    let view = w.view()?;
                    let spec = *view.key_specs().get(spec).ok_or(tr("Unknown key type."))?;
                    let target = write.target(view).ok_or(tr("There is no such slot."))?;
                    let id = w.backend.generate_on_yubikey(slot, spec, &target, pin_each_use, &write.admin())?;
                    made = Some(id.clone());
                    Ok(Done { message: tr!("Key pair generated in slot {0}.", piv::slot_name(target.id)), level: Level::Ok, focus: Focus::Key(id), keep_dialog: then_request })
                });
                if let (Some(id), true) = (made, then_request) {
                    self.request_for(&id);
                }
            }
            Command::CreateCsr { key, request, pin } => {
                let mut result: Option<(String, String)> = None;
                self.run(tr("Signing the request on the token…"), true, |w| {
                    let slot = w.slot()?;
                    let entry = w.view()?.keys.get(key).ok_or(tr("This key is no longer on the token."))?;
                    let uid = entry.private_uid.ok_or(tr("The private key is not visible. Unlock the token."))?;
                    let pem = w.backend.create_csr(slot, uid, &request, &pin)?;
                    let name = if request.common_name.trim().is_empty() { crate::csr::addresses(&request)?.first().copied().unwrap_or_default() } else { request.common_name.trim() };
                    result = Some((pem, suggest_path(&file_name(name), "csr")));
                    Ok(Done { message: tr("Certificate request created.").into(), level: Level::Ok, focus: Focus::Keep, keep_dialog: true })
                });
                if let Some((pem, path)) = result {
                    self.post(move |app| {
                        app.set_csr_pem(pem.into());
                        app.set_save_path(path.into());
                        app.set_dialog_error("".into());
                        app.set_dialog("csr-result".into());
                    });
                }
            }
            Command::CreateSelfSigned { key, request, days, pin } => self.run(tr("Signing the certificate on the token…"), true, |w| {
                let slot = w.slot()?;
                let entry = w.view()?.keys.get(key).ok_or(tr("This key is no longer on the token."))?;
                let uid = entry.private_uid.ok_or(tr("The private key is not visible. Unlock the token."))?;
                let before = w.view()?.certs.iter().map(|c| c.der.clone()).collect();
                let message = w.backend.create_self_signed(slot, uid, &request, days, &pin)?;
                Ok(Done { message, level: Level::Ok, focus: Focus::NewCertificate(before), keep_dialog: false })
            }),
            Command::ExportPublicKey { key, path, format } => self.run(tr("Exporting…"), true, |w| {
                let entry = w.view()?.keys.get(key).ok_or(tr("This key is no longer on the token."))?;
                let format = *PublicKeyFormat::ALL.get(format).ok_or(tr("Unknown format."))?;
                let data = pubkey::export(&entry.algorithm, format, &entry.label)?;
                let path = expand(&path);
                std::fs::write(&path, data).map_err(|e| tr!("Could not write {path}: {e}", path = path.display(), e = e))?;
                Ok(Done::new(tr!("Public key exported to {0}.", path.display())))
            }),
            Command::CheckRevocation(uid) => {
                // Nothing on the token changes: no need to read it again.
                self.set_busy(Some(tr("Asking the issuer whether the certificate was revoked…")));
                let shown = self.view().and_then(|view| {
                    let cert = view.certs.iter().find(|c| c.uid == uid).ok_or(tr("This certificate is no longer on the token."))?;
                    Ok((fingerprint(cert), cert.der.clone()))
                });
                let found = shown.and_then(|(print, der)| {
                    if self.personal_shown {
                        let others: Vec<Vec<u8>> = self.personal.iter().map(|c| c.der.clone()).collect();
                        return Ok((print, self.backend.revocation_of(&der, &others)));
                    }
                    let slot = self.slot()?;
                    Ok((print, self.backend.check_revocation(slot, uid)?))
                });
                match found {
                    Ok((print, checks)) => {
                        let worst = checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok);
                        self.status(worst, match worst {
                            Level::Fail => tr("The certificate was revoked. See its checks."),
                            Level::Warn => tr("The revocation list is out of date. See the certificate's checks."),
                            Level::Unknown => tr("Revocation could not be looked up. See the certificate's checks."),
                            // No list to look in, or one whose signature could not be verified
                            Level::Info => tr("Revocation could not be fully checked. See the certificate's checks."),
                            Level::Ok => tr("Revocation looked up: nothing was revoked."),
                        });
                        self.post(move |app| {
                            app.set_online(check_items(&checks));
                            app.set_online_for(print.into());
                        });
                    }
                    Err(error) => self.status(Level::Fail, error),
                }
                self.set_busy(None);
            }
            Command::FetchIssuers(uid) => self.run(tr("Downloading the issuer's certificate…"), false, |w| {
                let slot = w.slot()?;
                Ok(Done::new(w.backend.fetch_issuers(slot, uid)?))
            }),
            Command::SaveText { path, text } => self.run(tr("Saving…"), true, |_| {
                let path = expand(&path);
                std::fs::write(&path, text).map_err(|e| tr!("Could not write {path}: {e}", path = path.display(), e = e))?;
                Ok(Done::new(tr!("Saved to {0}.", path.display())))
            }),
            Command::OpenFile { path, password } => {
                self.file = None;
                let mut opened = None;
                self.run(tr("Reading the file…"), true, |w| {
                    let file = expand(&path);
                    let data = std::fs::read(&file).map_err(|e| tr!("Could not read {path}: {e}", path = file.display(), e = e))?;
                    let found = if w.personal_shown {
                        personal::open_file(&*w.windows, &w.backend.trust_store(), &data, &password)?
                    } else {
                        let slot = w.slot()?;
                        w.backend.open_file(slot, &data, &password)?
                    };
                    if let OpenedFile::Contents { entries, .. } = &found {
                        w.file = Some((data, entries.iter().map(|e| e.der.clone()).collect()));
                    }
                    opened = Some(found);
                    Ok(Done { keep_dialog: true, ..Done::new("") })
                });
                let in_windows = self.personal_shown;
                self.post(move |app| {
                    let Some(opened) = opened else {
                        app.set_file_items(model(Vec::new()));
                        return;
                    };
                    app.set_dialog_error("".into());
                    app.set_file_needs_password(opened == OpenedFile::NeedsPassword || !password.is_empty());
                    let (items, note) = match &opened {
                        OpenedFile::NeedsPassword => (Vec::new(), ""),
                        OpenedFile::Contents { entries, key_left_out, encryption } => (
                            entries.iter().zip(suggested(entries, certinfo::now())).map(|(entry, chosen)| file_item(entry, chosen, in_windows)).collect(),
                            if *encryption == OldEncryption::KeyExposed {
                                // The warning says what to do with the file.
                                ""
                            } else if in_windows && entries.iter().any(|e| e.role == FileRole::WithKey) {
                                tr("The private key is copied too, and Windows is told not to hand it out again. Keep the file as your backup, or delete it safely.")
                            } else if entries.iter().any(|e| e.role == FileRole::WithKey) {
                                tr("The private key is copied too, and stored so that it cannot be read out again. Keep the file as your backup, or delete it safely.")
                            } else if *key_left_out {
                                tr("The private key in this file is not imported: that works only with .p12 files.")
                            } else {
                                ""
                            },
                        ),
                    };
                    let any = |wanted: fn(&FileEntry) -> bool| matches!(&opened, OpenedFile::Contents { entries, .. } if entries.iter().any(wanted));
                    app.set_file_needs_slot(any(|e| e.needs_slot));
                    app.set_file_writes(any(|e| !e.on_token && matches!(e.role, FileRole::WithKey | FileRole::KeyOnToken)));
                    app.set_file_has_key(matches!(&opened, OpenedFile::Contents { entries, .. } if entries.iter().any(|e| e.role == FileRole::WithKey)));
                    app.set_file_items(model(items));
                    app.set_file_note(note.into());
                    let warning = match &opened {
                        OpenedFile::Contents { encryption: OldEncryption::Outdated, .. } => tr("This file has an outdated encryption, as older programs used it. It can be imported all the same. For a backup, better export it again with a current program."),
                        OpenedFile::Contents { encryption: OldEncryption::KeyExposed, .. } => tr("This file has an outdated encryption that can be broken without the password: whoever has a copy can get at the private key. It can be imported all the same. Delete the file safely afterwards, or keep it only where nobody else can read it."),
                        _ => "",
                    };
                    app.set_file_warning(warning.into());
                    app.set_file_shown_path(path.into());
                });
            }
            Command::ImportFile { password, chosen, .. } if self.personal_shown => self.run(tr("Importing…"), true, |w| {
                let (data, certificates) = w.file.as_ref().ok_or(tr("Show the contents of the file first."))?;
                let chosen: Vec<Vec<u8>> = certificates.iter().zip(chosen).filter(|(_, chosen)| *chosen).map(|(der, _)| der.clone()).collect();
                let before = w.personal.iter().map(|c| c.der.clone()).collect();
                let imported = personal::import(&*w.windows, data, &password, &chosen);
                // Windows may have a new intermediate authority.
                w.backend.forget_trust_store();
                let imported = imported?;
                w.file = None;
                Ok(Done { focus: Focus::NewCertificate(before), level: if imported.complete { Level::Ok } else { Level::Warn }, ..Done::new(imported.message) })
            }),
            Command::ImportFile { password, chosen, label } => self.run(tr("Importing…"), true, |w| {
                let slot = w.slot()?;
                let (data, certificates) = w.file.as_ref().ok_or(tr("Show the contents of the file first."))?;
                let chosen: Vec<Vec<u8>> = certificates.iter().zip(chosen).filter(|(_, chosen)| *chosen).map(|(der, _)| der.clone()).collect();
                let before = w.view.iter().flat_map(|v| v.certs.iter().map(|c| c.der.clone())).collect();
                let imported = w.backend.import_file(slot, data, &password, &chosen, &label)?;
                w.file = None;
                Ok(Done { focus: Focus::NewCertificate(before), level: if imported.complete { Level::Ok } else { Level::Warn }, ..Done::new(imported.message) })
            }),
            Command::ImportToYubikey { password, chosen, write } => self.run(tr("Importing…"), true, |w| {
                let slot = w.slot()?;
                let (data, certificates) = w.file.as_ref().ok_or(tr("Show the contents of the file first."))?;
                let chosen: Vec<Vec<u8>> = certificates.iter().zip(chosen).filter(|(_, chosen)| *chosen).map(|(der, _)| der.clone()).collect();
                let before = w.view.iter().flat_map(|v| v.certs.iter().map(|c| c.der.clone())).collect();
                let target = w.view.as_ref().and_then(|v| write.target(v));
                let imported = w.backend.import_file_to_yubikey(slot, data, &password, &chosen, target.as_ref(), &write.admin())?;
                w.file = None;
                Ok(Done { focus: Focus::NewCertificate(before), level: if imported.complete { Level::Ok } else { Level::Warn }, ..Done::new(imported.message) })
            }),
            Command::ExportCertificate { uid, path, format } => self.run(tr("Exporting…"), true, |w| {
                let cert = w.view()?.certs.iter().find(|c| c.uid == uid).ok_or(tr("This certificate is no longer on the token."))?;
                let path = expand(&path);
                let data = match format {
                    CertificateFormat::Pem => crate::der::pem("CERTIFICATE", &cert.der).into_bytes(),
                    CertificateFormat::Der => cert.der.clone(),
                    CertificateFormat::Chain => cert.chain.iter().map(|link| crate::der::pem("CERTIFICATE", &link.der)).collect::<String>().into_bytes(),
                };
                std::fs::write(&path, data).map_err(|e| tr!("Could not write {path}: {e}", path = path.display(), e = e))?;
                if let (CertificateFormat::Chain, Some(issuer)) = (&format, &cert.missing_issuer) {
                    return Ok(Done::new(tr!("Chain exported to {path}, but without {issuer}, whose certificate is missing.", path = path.display(), issuer = issuer)));
                }
                Ok(Done::new(tr!("Certificate exported to {0}.", path.display())))
            }),
            Command::DeleteCertificate { uid, with_key } if self.personal_shown => self.run(tr("Deleting…"), true, |w| {
                let cert = w.windows_certificate(uid)?;
                let name = if let (true, Ok(info)) = (cert.label.is_empty(), &cert.info) { crate::p12::display_name(info) } else { cert.label.clone() };
                personal::delete(&*w.windows, &cert.der, with_key)?;
                Ok(Done::new(if with_key { tr!("“{0}” and its key were deleted.", name) } else { tr!("“{0}” was deleted.", name) }))
            }),
            Command::DeleteCertificate { uid, with_key } => self.run(tr("Deleting…"), true, |w| {
                let slot = w.slot()?;
                let view = w.view()?;
                let cert = view.certs.iter().find(|c| c.uid == uid).ok_or(tr("This certificate is no longer on the token."))?;
                let mut uids = vec![uid];
                if with_key && !cert.id.is_empty() {
                    for key in view.keys.iter().filter(|k| k.id == cert.id) {
                        uids.extend(key.private_uid);
                        uids.extend(key.public_uid);
                    }
                }
                let message = if uids.len() > 1 { tr!("“{0}” and its key were deleted.", cert.label) } else { tr!("“{0}” was deleted.", cert.label) };
                w.backend.delete_objects(slot, &uids)?;
                Ok(Done::new(message))
            }),
            Command::DeleteKey(index) => self.run(tr("Deleting…"), true, |w| {
                let slot = w.slot()?;
                let key = w.view()?.keys.get(index).ok_or(tr("This key is no longer on the token."))?;
                let uids: Vec<u64> = key.private_uid.into_iter().chain(key.public_uid).collect();
                let message = tr!("The key “{0}” was deleted.", key.label);
                w.backend.delete_objects(slot, &uids)?;
                Ok(Done::new(message))
            }),
            Command::Edit { target, label, .. } if self.personal_shown => self.run(tr("Saving…"), true, |w| {
                let der = &w.windows_certificate(target as u64)?.der;
                w.windows.rename(der, label.trim())?;
                Ok(Done::new(tr("Saved.")))
            }),
            Command::Edit { kind, target, label, id } => self.run(tr("Saving…"), true, |w| {
                let slot = w.slot()?;
                let view = w.view()?;
                let id = parse_id(&id)?;
                let (uids, old_label, old_id): (Vec<u64>, &str, &[u8]) = if kind == "key" {
                    let key = view.keys.get(target).ok_or(tr("This key is no longer on the token."))?;
                    (key.private_uid.into_iter().chain(key.public_uid).collect(), &key.label, &key.id)
                } else {
                    let cert = view.certs.iter().find(|c| c.uid == target as u64).ok_or(tr("This certificate is no longer on the token."))?;
                    (vec![cert.uid], &cert.label, &cert.id)
                };
                let new_label = (label.trim() != old_label).then_some(label.trim());
                let new_id = (id != old_id).then_some(id.as_slice());
                w.backend.update_objects(slot, &uids, new_label, new_id)?;
                Ok(Done::new(tr("Saved.")))
            }),
            Command::Repair(uid) => self.run(tr("Pairing certificate and key…"), false, |w| {
                let slot = w.slot()?;
                Ok(Done::new(w.backend.repair_pairing(slot, uid)?))
            }),
            Command::SelfTest { uid, pin } => {
                let mut outcome: Option<(String, Vec<Check>)> = None;
                // The PIN of a key that wants it every time comes from a dialog.
                let in_dialog = !pin.is_empty();
                self.run(tr("Testing the key on the token…"), in_dialog, |w| {
                    let slot = w.slot()?;
                    let cert = w.view()?.certs.iter().find(|c| c.uid == uid).ok_or(tr("This certificate is no longer on the token."))?;
                    let print = fingerprint(cert);
                    let checks = w.backend.self_test(slot, uid, &pin)?;
                    outcome = Some((print, checks));
                    Ok(Done::new(""))
                });
                if let Some((print, checks)) = outcome {
                    let worst = checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok);
                    self.status(worst, if worst == Level::Fail { tr("The key test failed. See the certificate's checks.") } else { tr("The key test passed: key and certificate work together.") });
                    self.post(move |app| {
                        app.set_self_test(check_items(&checks));
                        app.set_self_test_for(print.into());
                    });
                }
            }
            Command::ChangePin { old, new, security_officer } => self.run(tr("Changing the PIN…"), true, |w| {
                let slot = w.slot()?;
                w.backend.change_pin(slot, &old, &new, security_officer)?;
                Ok(Done::new(if security_officer { tr("The SO-PIN was changed. The token is locked now.") } else { tr("The PIN was changed.") }))
            }),
            Command::UnblockPin { so_pin, new } => self.run(tr("Setting the user PIN…"), true, |w| {
                let slot = w.slot()?;
                w.backend.unblock_pin(slot, &so_pin, &new)?;
                Ok(Done::new(tr("The user PIN was set. Unlock the token with the new PIN.")))
            }),
            Command::InitToken { so_pin, label, user_pin } => self.run(tr("Initialising the token…"), true, |w| {
                let slot = w.slot()?;
                w.backend.init_token(slot, &so_pin, &label, &user_pin)?;
                if w.loaded().is_some_and(devices::is_ykcs11) {
                    return Ok(Done { level: Level::Warn, ..Done::new(tr("The YubiKey was reset and has the new PIN. Its PUK is 12345678 now: change it with ykman piv access change-puk")) });
                }
                // Some modules give an initialised token another slot: follow it by its name.
                if let Ok(slots) = w.backend.slots() {
                    if let Some(found) = slots.iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == label.trim())) {
                        w.current = Some(found.slot_id);
                    }
                }
                Ok(Done::new(tr!("The token “{0}” is initialised. Unlock it with the new PIN.", label.trim())))
            }),
        }
    }
}

/// An ID typed as hexadecimal, with or without colons and spaces.
fn parse_id(text: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if cleaned.is_empty() || cleaned == "–" {
        return Ok(Vec::new());
    }
    hex::decode(&cleaned).map_err(|_| tr("The ID must be hexadecimal with an even number of digits, such as 01 or a1b2.").to_string())
}

/// A path as typed, with `~` standing for the home directory.
fn expand(path: &str) -> PathBuf {
    let path = path.trim();
    match (path.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

/// Where a file with this name would be saved by default.
fn suggest_path(name: &str, extension: &str) -> String {
    let directory = dirs::download_dir().filter(|d| d.is_dir()).or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from("."));
    directory.join(format!("{name}.{extension}")).to_string_lossy().to_string()
}

/// Asks for a file in a thread of its own and hands the answer to the window.
fn browse(ui: Weak<AppWindow>, kind: String, saving: bool, current: String, apply: fn(App<'_>, SharedString)) {
    std::thread::spawn(move || {
        let mut dialog = rfd::FileDialog::new();
        dialog = match kind.as_str() {
            "import" => dialog.add_filter(tr("Certificates"), &["pem", "crt", "cer", "der", "p7b", "p7c", "p12", "pfx"]),
            "cert" => dialog.add_filter(tr("Certificates"), &["pem", "crt", "cer", "der"]),
            "csr" => dialog.add_filter(tr("Certificate requests"), &["csr", "pem", "req"]),
            "pubkey" => dialog.add_filter(tr("Public keys"), &["pem", "pub", "der"]),
            "module" => dialog.add_filter(tr("PKCS#11 modules"), &["so", "dylib", "dll"]),
            _ => dialog,
        };
        dialog = dialog.add_filter(tr("All files"), &["*"]);
        let current = expand(&current);
        if saving {
            if let Some(parent) = current.parent().filter(|p| p.is_dir()) {
                dialog = dialog.set_directory(parent);
            }
            if let Some(name) = current.file_name() {
                dialog = dialog.set_file_name(name.to_string_lossy());
            }
        }
        let picked = if saving { dialog.save_file() } else { dialog.pick_file() };
        if let Some(path) = picked {
            let text: SharedString = path.to_string_lossy().to_string().into();
            let _ = ui.upgrade_in_event_loop(move |window| apply(window.global::<App>(), text));
        }
    });
}

fn worker_loop(mut worker: Worker, commands: Receiver<Command>) {
    for command in commands {
        if matches!(command, Command::Quit) {
            break;
        }
        worker.handle(command);
    }
    worker.interrupt_scan();
    worker.backend.unload();
}

/// Builds the window and starts the worker. `module` is loaded at once if given; otherwise
/// the module used last time is, or at the first start the one for the token plugged in.
pub fn build(module: Option<String>) -> Result<AppWindow, slint::PlatformError> {
    build_with(module, PathBuf::from(devices::USB_DEVICES), personal::system())
}

/// Like [`build`], with the list of USB devices taken from the directory `usb` and the user's
/// certificates in Windows from `windows`.
pub fn build_with(module: Option<String>, usb: PathBuf, windows: Box<dyn personal::Store>) -> Result<AppWindow, slint::PlatformError> {
    let language = i18n::init();
    crate::dates::init();
    let window = AppWindow::new()?;
    // Desktops find the icon and the name through the .desktop file of this name; on Wayland
    // there is no other way.
    if let Err(error) = slint::set_xdg_app_id(APP_ID) {
        eprintln!("pkcs11-manager: no application ID: {error}");
    }
    // The window's own texts: the same language as the messages, whatever Slint found.
    if let Err(error) = slint::select_bundled_translation(language) {
        eprintln!("pkcs11-manager: the window stays in English: {error}");
    }
    let app = window.global::<App>();
    let config = Config::load();

    show_key_specs(&app, &KeySpec::ALL);
    app.set_selected_cert(0);
    app.set_selected_key(0);

    let (tx, rx) = channel::<Command>();
    let busy = Arc::new(AtomicBool::new(false));
    let known = known_modules(&config);
    let connected = devices::connected(&usb);
    let plugged_in = devices::plugged_in(&usb);
    let mut worker = Worker {
        backend: Backend::new(),
        ui: window.as_weak(),
        config,
        slots: Vec::new(),
        current: None,
        view: None,
        windows,
        personal: Vec::new(),
        personal_shown: false,
        busy: busy.clone(),
        usb,
        modules: known,
        devices: Vec::new(),
        unseen: None,
        dismissed: Vec::new(),
        file: None,
        commands: tx.clone(),
        scan: None,
        scan_number: 0,
        awaited: Vec::new(),
        scan_wanted: true,
        scanned: HashMap::new(),
        gone: Vec::new(),
        created: Vec::new(),
        pending: None,
        rows: Vec::new(),
        listed: Vec::new(),
        looked_for: HashSet::new(),
        shown_modules: Vec::new(),
        plugged_in,
        token_number: 0,
        shown: Shown::default(),
        settling: false,
    };
    worker.backend.keep_issuers_in(issuers::directory());
    app.set_auto_issuers(worker.config.fetch_issuers);
    app.set_hide_empty(!worker.config.show_without_certificates);
    worker.match_devices(&connected);
    worker.shown_modules = worker.module_items();
    app.set_modules(model(worker.shown_modules.clone()));
    app.set_missing_modules(worker.missing_modules().into());
    let start = module.or_else(|| match worker.config.last_module.as_str() {
        "" => devices::module_for_first_start(&worker.devices),
        last => Some(last.to_string()).filter(|m| Path::new(m).is_file() && worker.config.is_on(m)),
    });
    std::thread::Builder::new().name("pkcs11".into()).spawn(move || worker_loop(worker, rx)).expect("the worker thread starts");

    let send = move |tx: &Sender<Command>, command: Command| {
        let _ = tx.send(command);
    };
    macro_rules! on {
        ($setter:ident, |$($arg:ident),*| $command:expr) => {{
            let tx = tx.clone();
            app.$setter(move |$($arg),*| send(&tx, $command));
        }};
    }
    // For what is done with the token shown
    macro_rules! on_token {
        ($setter:ident, |$($arg:ident),*| $command:expr) => {{
            let (tx, weak) = (tx.clone(), window.as_weak());
            app.$setter(move |$($arg),*| {
                if let Some(window) = weak.upgrade() {
                    send(&tx, Command::ForToken(window.global::<App>().get_token_number(), Box::new($command)));
                }
            });
        }};
    }
    on!(on_load_module, |path| Command::LoadModule { path: path.to_string(), chosen: true });
    on!(on_switch_through, |path| Command::SwitchThrough(path.to_string()));
    on!(on_switch_module, |path, on| Command::SwitchModule { path: path.to_string(), on });
    on!(on_retry_module, |path| Command::RetryModule(path.to_string()));
    on!(on_switch_auto_issuers, |on| Command::AutoIssuers(on));
    on!(on_switch_hide_empty, |hide| Command::HideEmpty(hide));
    on!(on_dismiss_notice, | | Command::DismissNotice);
    on!(on_lock_tokens, | | Command::LockTokens);
    on!(on_refresh, | | Command::Refresh);
    on!(on_select_slot, |index| Command::SelectSlot(index.max(0) as usize));
    on_token!(on_login, |pin| Command::Login(Secret::new(pin.to_string())));
    on_token!(on_logout, | | Command::Logout);
    on_token!(on_generate_key, |spec, label, then_request, pin_each_use| Command::GenerateKey { spec: spec.max(0) as usize, label: label.to_string(), then_request, pin_each_use });
    on_token!(on_generate_on_yubikey, |spec, write, then_request, pin_each_use| Command::GenerateOnYubikey { spec: spec.max(0) as usize, write: YubikeyWrite::new(write), then_request, pin_each_use });
    on_token!(on_create_csr, |key, fields, smime, pin| Command::CreateCsr { key: key.max(0) as usize, request: csr_request(fields, smime), pin: Secret::new(pin.to_string()) });
    on_token!(on_create_self_signed, |key, fields, smime, days, pin| Command::CreateSelfSigned { key: key.max(0) as usize, request: csr_request(fields, smime), days: days.max(0) as u32, pin: Secret::new(pin.to_string()) });
    on_token!(on_export_public_key, |key, path, format| Command::ExportPublicKey { key: key.max(0) as usize, path: path.to_string(), format: format.max(0) as usize });
    on_token!(on_check_online, |uid| Command::CheckRevocation(uid.max(0) as u64));
    on!(on_save_text, |path, text| Command::SaveText { path: path.to_string(), text: text.to_string() });
    on_token!(on_open_file, |path, password| Command::OpenFile { path: path.to_string(), password: Secret::new(password.to_string()) });
    on_token!(on_import_file, |password, items, label| Command::ImportFile { password: Secret::new(password.to_string()), chosen: items.iter().map(|i| i.chosen).collect(), label: label.to_string() });
    on_token!(on_import_to_yubikey, |password, items, write| Command::ImportToYubikey { password: Secret::new(password.to_string()), chosen: items.iter().map(|i| i.chosen).collect(), write: YubikeyWrite::new(write) });
    on_token!(on_export_certificate, |uid, path, format| Command::ExportCertificate {
        uid: uid.max(0) as u64,
        path: path.to_string(),
        format: match format {
            1 => CertificateFormat::Der,
            2 => CertificateFormat::Chain,
            _ => CertificateFormat::Pem,
        }
    });
    on_token!(on_delete_certificate, |uid, with_key| Command::DeleteCertificate { uid: uid.max(0) as u64, with_key });
    on_token!(on_delete_key, |index| Command::DeleteKey(index.max(0) as usize));
    on_token!(on_edit_object, |kind, target, label, id| Command::Edit { kind: kind.to_string(), target: target.max(0) as usize, label: label.to_string(), id: id.to_string() });
    on_token!(on_repair, |uid| Command::Repair(uid.max(0) as u64));
    on_token!(on_fetch_issuers, |uid| Command::FetchIssuers(uid.max(0) as u64));
    on_token!(on_run_self_test, |uid, pin| Command::SelfTest { uid: uid.max(0) as u64, pin: Secret::new(pin.to_string()) });
    on_token!(on_change_pin, |old, new, security_officer| Command::ChangePin { old: Secret::new(old.to_string()), new: Secret::new(new.to_string()), security_officer });
    on_token!(on_unblock_pin, |so_pin, new| Command::UnblockPin { so_pin: Secret::new(so_pin.to_string()), new: Secret::new(new.to_string()) });
    on_token!(on_init_token, |so_pin, label, user_pin| Command::InitToken { so_pin: Secret::new(so_pin.to_string()), label: label.to_string(), user_pin: Secret::new(user_pin.to_string()) });

    let weak = window.as_weak();
    app.on_search_edited(move || {
        if let Some(window) = weak.upgrade() {
            apply_search(&window.global::<App>());
        }
    });
    app.on_row_of(|rows, place| rows.iter().position(|row| row == place).map_or(-1, |row| row as i32));
    let weak = window.as_weak();
    app.on_command_copied(move || {
        if let Some(window) = weak.upgrade() {
            let app = window.global::<App>();
            app.set_status(tr("The command was copied.").into());
            app.set_status_level(level_number(Level::Ok));
        }
    });
    let weak = window.as_weak();
    app.on_pem_copied(move || {
        if let Some(window) = weak.upgrade() {
            let app = window.global::<App>();
            app.set_status(tr("The certificate was copied as PEM text.").into());
            app.set_status_level(level_number(Level::Ok));
        }
    });
    app.on_suggest_path(|name, extension| suggest_path(&name, &extension).into());
    let weak = window.as_weak();
    app.on_browse_module(move || browse(weak.clone(), "module".into(), false, String::new(), |app, path| app.set_module_entry(path)));
    let weak = window.as_weak();
    app.on_browse_open(move |kind| browse(weak.clone(), kind.to_string(), false, String::new(), |app, path| {
        app.set_picked_path(path.clone());
        // Its contents are shown at once.
        if app.get_dialog() == "import" {
            app.invoke_open_file(path, "".into());
        }
    }));
    let weak = window.as_weak();
    app.on_browse_save(move |kind| {
        let current = weak.upgrade().map(|w| w.global::<App>().get_save_path().to_string()).unwrap_or_default();
        browse(weak.clone(), kind.to_string(), true, current, |app, path| app.set_save_path(path));
    });

    // Notice tokens that come and go.
    let poll = slint::Timer::default();
    let poll_tx = tx.clone();
    poll.start(slint::TimerMode::Repeated, std::time::Duration::from_millis(2500), move || {
        if !busy.load(Ordering::SeqCst) {
            let _ = poll_tx.send(Command::Poll);
        }
    });
    // The timer must live as long as the window: the window's close handler keeps it.
    let keep = Rc::new((poll, Quit(tx.clone())));
    window.window().on_close_requested(move || {
        let _ = &keep;
        slint::CloseRequestResponse::HideWindow
    });

    if let Some(module) = start {
        app.set_module_entry(module.as_str().into());
        let _ = tx.send(Command::LoadModule { path: module, chosen: false });
    }
    // The first look for devices and the first scan
    let _ = tx.send(Command::Poll);
    Ok(window)
}

/// Runs the program until its window is closed.
pub fn run() -> Result<(), slint::PlatformError> {
    let module = std::env::args().nth(1).filter(|a| !a.starts_with('-')).or_else(|| std::env::var("PKCS11_MANAGER_MODULE").ok().filter(|m| !m.is_empty()));
    build(module)?.run()
}

/// How to get rid of an empty token, and the command for it if there is one. PKCS#11 has no
/// function to delete a token.
fn removal_hint(view: &TokenView, in_device: bool) -> (&'static str, String) {
    let token = &view.summary;
    let soft = token.manufacturer == "SoftHSM project";
    if !view.certs.is_empty() || !view.keys.is_empty() || !(soft || in_device) {
        return ("", String::new());
    }
    if !token.initialized {
        return (if soft { tr("SoftHSM always offers this entry for a new token, so it cannot be removed. The list leaves it out while tokens without certificates are hidden.") } else { "" }, String::new());
    }
    if token.login_required && view.login != LoginState::User {
        return (tr("This token looks empty, but keys may only show after the PIN was entered. Unlock it to see how to remove it."), String::new());
    }
    if !soft {
        return (tr("This token is empty. It belongs to a device and disappears from the list when you unplug the device or take out the card."), String::new());
    }
    // It goes into a shell, and it is the module that says what the serial number is.
    if token.serial.is_empty() || !token.serial.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return ("", String::new());
    }
    // By number, as several tokens may have the same name
    (tr("This token is empty. This program cannot remove it, but SoftHSM's own tool can (package softhsm2). Run this command in a terminal, then look for tokens again here (F5). It erases the token without asking:"), format!("softhsm2-util --delete-token --serial {}", token.serial))
}

#[cfg(test)]
mod tests {
    use super::{matches, removal_hint, slot_item, Row, APP_ID};
    use crate::model::{KeyAlgorithm, KeyEntry, LoginState, SlotEntry, TokenSummary, TokenView};

    #[test]
    fn only_tokens_with_a_pin_are_shown_as_locked() {
        let item = |initialized, login_required, login| {
            let token = TokenSummary { initialized, login_required, ..Default::default() };
            slot_item(&Row { module: "/usr/lib/softhsm/libsofthsm2.so".into(), loaded: true, slot: SlotEntry { token: Some(token), login, ..Default::default() }, also: Vec::new(), without_certificates: false })
        };
        let shown = |i: crate::SlotItem| (i.login, i.needs_pin);
        assert_eq!(shown(item(true, true, LoginState::Public)), (0, true));
        assert_eq!(shown(item(true, true, LoginState::User)), (1, true));
        assert_eq!(shown(item(true, true, LoginState::SecurityOfficer)), (2, true));
        assert_eq!(shown(item(true, false, LoginState::Public)), (0, false));
        assert_eq!(shown(item(false, true, LoginState::Public)), (0, false));
    }

    #[test]
    fn only_empty_tokens_get_a_removal_hint() {
        let summary = TokenSummary { manufacturer: "SoftHSM project".into(), serial: "3f0c51b27a9e6d14".into(), initialized: true, login_required: true, ..Default::default() };
        let view = TokenView { slot_id: 1, summary, login: LoginState::User, read_only: false, certs: vec![], keys: vec![], mechanisms: vec![], info: vec![], yubikey: None };
        assert_eq!(removal_hint(&view, false).1, "softhsm2-util --delete-token --serial 3f0c51b27a9e6d14");

        let locked = TokenView { login: LoginState::Public, ..view.clone() };
        let (hint, command) = removal_hint(&locked, false);
        assert!(hint.contains("Unlock it") && command.is_empty(), "keys may be hidden");

        let mut other = view.clone();
        other.summary.serial = "1; rm -rf ~".into();
        assert_eq!(removal_hint(&other, false), ("", String::new()), "nothing for a shell to trip over");

        let mut card = view.clone();
        card.summary.manufacturer = "Yubico".into();
        assert!(removal_hint(&card, true).0.contains("unplug") && removal_hint(&card, true).1.is_empty());
        assert_eq!(removal_hint(&card, false).0, "", "a module nothing is known about");

        let key = KeyEntry {
            label: String::new(), id: vec![1], algorithm: KeyAlgorithm::Rsa { modulus: vec![], exponent: vec![] }, kind: String::new(), private_uid: Some(1), public_uid: None,
            can_sign: true, can_decrypt: true, can_derive: false, sensitive: true, extractable: false, local: true, always_authenticate: false, certificate: None,
        };
        assert_eq!(removal_hint(&TokenView { keys: vec![key], ..view }, false).0, "");
    }

    #[test]
    fn desktop_file_fits_the_application_id() {
        let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        let entry = std::fs::read_to_string(assets.join(format!("{APP_ID}.desktop"))).unwrap();
        for line in [format!("Icon={APP_ID}"), format!("StartupWMClass={APP_ID}")] {
            assert!(entry.lines().any(|l| l == line), "{line}");
        }
        assert!(assets.join(format!("{APP_ID}.svg")).is_file());
    }

    #[test]
    fn search_words_and_numbers() {
        let words = "ada lovelace\nada@example.org · issued by example ca\nexpires soon";
        let numbers = "4f00adab12cd";
        assert!(matches("", words, numbers));
        assert!(matches("Lovelace ADA", words, numbers));
        assert!(matches("soon ada@", words, numbers));
        assert!(!matches("ada grace", words, numbers));
        assert!(matches("AD:AB:12", words, numbers) && matches("adab12", words, numbers));
        // Too short to look for in the numbers
        assert!(!matches("4f00", words, numbers));
    }
}
