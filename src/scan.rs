//! Asking every module what it sees, each in a process of its own.
//!
//! A module is foreign code that can crash or hang. So the program starts itself once more
//! with `--probe MODULE`; that process loads the module, prints what is in its slots as one
//! line, and ends. It never logs in, so it cannot use up attempts at a PIN.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::backend::Backend;
use crate::devices;
use crate::model::SlotEntry;
use crate::modules::known_name;

/// How long a module may take. Reading a slow card takes a few seconds.
pub const PATIENCE: Duration = Duration::from_secs(10);

const ARGUMENT: &str = "--probe";
/// Starts the line with the report: modules may print lines of their own.
const MARK: &str = "pkcs11-manager-probe-1 ";

/// What came of asking one module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Its slots, also the empty ones.
    Slots(Vec<SlotEntry>),
    /// It could not be loaded, in words.
    Refused(String),
    Crashed,
    TimedOut,
    /// The question was never put: it says nothing about the module.
    NotAsked,
}

#[derive(Serialize, Deserialize)]
enum Report {
    /// Its slots. The certificates on them are still to be counted.
    Slots(Vec<SlotEntry>),
    Counted(Vec<SlotEntry>),
    Refused(String),
}

/// The other end of [`probe`]: if this process was started to ask a module, does so and ends.
/// Every program that scans must call this first.
pub fn answer_if_asked() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|a| a != ARGUMENT) {
        return;
    }
    let Some(module) = args.next() else { std::process::exit(2) };
    // Should the program that asked be gone, nobody else would end this process.
    std::thread::spawn(|| {
        std::thread::sleep(PATIENCE * 2);
        std::process::exit(3);
    });
    let mut backend = Backend::new();
    // On a line of its own, whatever the module printed before
    let tell = |report: &Report| {
        println!("\n{MARK}{}", serde_json::to_string(report).expect("a report is plain data"));
        let _ = std::io::stdout().flush();
    };
    match backend.load_module(&module.to_string_lossy()).and_then(|_| backend.slots()) {
        Ok(mut slots) => {
            // Counting can take long on a slow card: what is known by now goes first.
            tell(&Report::Slots(slots.clone()));
            for slot in &mut slots {
                slot.certificates = backend.count_certificates(slot);
            }
            tell(&Report::Counted(slots));
        }
        Err(error) => tell(&Report::Refused(error)),
    }
    backend.unload();
    std::process::exit(0);
}

/// This program, to start it once more.
pub fn this_program() -> PathBuf {
    // On Linux also right after an update has replaced the file
    let own = Path::new("/proc/self/exe");
    if own.exists() {
        return own.to_path_buf();
    }
    std::env::current_exe().unwrap_or_default()
}

/// Has `program` ask the module at `path`, until `cancel` is set.
pub fn probe(program: &Path, path: &str, patience: Duration, cancel: &AtomicBool) -> Outcome {
    let started = Command::new(program).arg(ARGUMENT).arg(path).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let Ok(mut child) = started else { return Outcome::NotAsked };
    let output = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let lines = BufReader::new(output).split(b'\n').map_while(Result::ok);
        for report in lines.filter_map(|line| serde_json::from_slice::<Report>(line.strip_prefix(MARK.as_bytes())?).ok()) {
            if tx.send(report).is_err() {
                return;
            }
        }
    });
    let end = Instant::now() + patience;
    let mut uncounted = None;
    let outcome = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Report::Slots(slots)) => uncounted = Some(slots),
            Ok(Report::Counted(slots)) => break Outcome::Slots(slots),
            Ok(Report::Refused(error)) => break Outcome::Refused(error),
            // It ended before its report was complete
            Err(RecvTimeoutError::Disconnected) => break Outcome::Crashed,
            Err(RecvTimeoutError::Timeout) if cancel.load(Ordering::SeqCst) => break Outcome::NotAsked,
            Err(RecvTimeoutError::Timeout) if Instant::now() >= end => break uncounted.map_or(Outcome::TimedOut, Outcome::Slots),
            Err(RecvTimeoutError::Timeout) => {}
        }
    };
    // With the report in, let it take leave of the card, but do not wait for a module that hangs.
    let end = Instant::now() + Duration::from_secs(1);
    while matches!(outcome, Outcome::Slots(_) | Outcome::Refused(_)) && Instant::now() < end && !cancel.load(Ordering::SeqCst) {
        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    outcome
}

/// Whether a module reaches its tokens through the system's smartcard service, as all do that
/// are not known to be otherwise.
pub fn uses_cards(path: &str) -> bool {
    !matches!(
        known_name(path),
        "libsofthsm2.so" | "libtpm2_pkcs11.so" | "libtpm2_pkcs11.so.1" | "libnethsm_pkcs11.so" | "libkmsp11.so" | "yubihsm_pkcs11.so" | "libyubihsm_pkcs11.so" | "libCryptoki2_64.so" | "libcs_pkcs11_R3.so" | "libcknfast.so"
    )
}

/// Whether a module learns only when it is loaded which tokens there are. Those that were
/// created or deleted by another program since then show in another process.
pub fn reads_tokens_once(path: &str) -> bool {
    known_name(path) == "libsofthsm2.so"
}

/// The serial number of an initialised token.
pub fn serial(slot: &SlotEntry) -> Option<&str> {
    slot.token.as_ref().filter(|t| t.initialized && !t.serial.is_empty()).map(|t| t.serial.as_str())
}

/// The slots in `these` whose token is not in `those`.
pub fn only_in(these: &[SlotEntry], those: &[SlotEntry]) -> Vec<SlotEntry> {
    these.iter().filter(|s| serial(s).is_some_and(|n| !those.iter().any(|o| serial(o) == Some(n)))).cloned().collect()
}

/// A scan under way.
pub struct Scan {
    cancel: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Scan {
    /// Asks all `modules` and passes on each outcome as it comes in. Those that use cards take
    /// turns, so that they do not get in each other's way at the same card.
    pub fn start(program: &Path, modules: Vec<String>, tell: impl Fn(String, Outcome) + Clone + Send + 'static) -> Scan {
        let cancel = Arc::new(AtomicBool::new(false));
        let (cards, others): (Vec<String>, Vec<String>) = modules.into_iter().partition(|m| uses_cards(m));
        let lanes = others.into_iter().map(|m| vec![m]).chain([cards]).filter(|lane| !lane.is_empty());
        let threads = lanes
            .map(|lane| {
                let (program, cancel, tell) = (program.to_path_buf(), cancel.clone(), tell.clone());
                std::thread::spawn(move || {
                    for module in lane {
                        if cancel.load(Ordering::SeqCst) {
                            return;
                        }
                        let outcome = probe(&program, &module, PATIENCE, &cancel);
                        tell(module, outcome);
                    }
                })
            })
            .collect();
        Scan { cancel, threads }
    }

    /// Ends the scan and the processes it started, and waits until they are gone.
    pub fn stop(self) {
        self.cancel.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

/// What one module shows.
pub struct Source<'a> {
    pub module: &'a str,
    pub slots: &'a [SlotEntry],
    /// The module in use: what it shows is never hidden in favour of another.
    pub loaded: bool,
}

/// One line of the list of tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub module: String,
    /// Whether the module in use shows it, and not only its copy in another process.
    pub loaded: bool,
    pub slot: SlotEntry,
    /// The other modules that show the same device.
    pub also: Vec<String>,
    /// Whether no module finds a certificate on it. In doubt it is not so.
    pub without_certificates: bool,
}

/// Whether a slot is named by the system's smartcard service: such names end in two numbers of
/// two digits and are the same in every module, unless they were cut off at 64 characters.
fn is_reader_name(name: &str) -> bool {
    let mut words = name.rsplit(' ');
    let mut number = || words.next().is_some_and(|w| w.len() == 2 && w.bytes().all(|b| b.is_ascii_hexdigit()));
    name.len() < 64 && number() && number()
}

/// Whether two slots of different modules are the same device. In doubt they are not: showing
/// a token twice is better than hiding one.
fn same_device(one: &SlotEntry, other: &SlotEntry) -> bool {
    let (Some(a), Some(b)) = (&one.token, &other.token) else { return false };
    let same_token = a.initialized && b.initialized && !a.serial.is_empty() && a.serial == b.serial && !a.label.is_empty() && a.label == b.label;
    one.description == other.description && (is_reader_name(&one.description) || same_token)
}

/// Puts what all modules show into one list, each device once: as the loaded module shows it,
/// or else the module that suits it best, or else the first one.
pub fn merge(sources: &[Source<'_>]) -> Vec<Row> {
    // Lower is better
    let in_use = |source: usize| sources.iter().any(|s| s.loaded && s.module == sources[source].module);
    let rank = |source: usize, slot: &SlotEntry| (!in_use(source), devices::rank(&slot.description, sources[source].module), source);
    let shows = |source: usize, slot: &SlotEntry| sources[source].slots.iter().any(|s| same_device(s, slot));
    let mut rows = Vec::new();
    for (this, source) in sources.iter().enumerate() {
        for slot in source.slots {
            // An empty reader is worth a line only where a card put in would show up.
            if slot.token.is_none() && !source.loaded {
                continue;
            }
            let others: Vec<usize> = (0..sources.len()).filter(|other| *other != this && shows(*other, slot)).collect();
            if others.iter().any(|other| rank(*other, slot) < rank(this, slot)) {
                continue;
            }
            let ready = slot.token.as_ref().is_some_and(|t| t.initialized);
            let found_elsewhere = || others.iter().flat_map(|o| sources[*o].slots).any(|s| same_device(s, slot) && s.certificates.is_some_and(|n| n > 0));
            let without_certificates = !ready || (slot.certificates == Some(0) && !found_elsewhere());
            rows.push(Row { loaded: source.loaded, without_certificates, module: source.module.to_string(), slot: slot.clone(), also: others.iter().map(|o| sources[*o].module.to_string()).collect() });
        }
    }
    rows
}

/// How many tokens a module shows, and which modules the list shows all of them through
/// instead, if it does.
pub fn tally(rows: &[Row], module: &str, slots: &[SlotEntry]) -> (usize, Vec<String>) {
    let tokens = slots.iter().filter(|s| s.token.is_some()).count();
    if rows.iter().any(|r| r.module == module) {
        return (tokens, Vec::new());
    }
    let through: BTreeSet<&str> = rows.iter().filter(|r| r.also.iter().any(|a| a == module)).map(|r| r.module.as_str()).collect();
    (tokens, through.into_iter().map(str::to_string).collect())
}

/// Finds a token again after its module was loaded, or in another module.
pub fn find_again<'a>(slots: &'a [SlotEntry], wanted: &SlotEntry) -> Option<&'a SlotEntry> {
    let there = || slots.iter().filter(|s| s.token.is_some());
    let named = |s: &&SlotEntry| matches!((&s.token, &wanted.token), (Some(a), Some(b)) if a.serial == b.serial && a.label == b.label);
    there().filter(|s| s.description == wanted.description).find(named).or_else(|| there().find(|s| same_device(s, wanted))).or_else(|| there().find(named))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::file_name;
    use crate::model::TokenSummary;

    const YUBIKEY: &str = "Yubico YubiKey OTP+FIDO+CCID 00 00";
    const SECOND: &str = "Yubico YubiKey OTP+FIDO+CCID 01 00";
    const YKCS11: &str = "/usr/lib/libykcs11.so";
    const OPENSC: &str = "/usr/lib/opensc-pkcs11.so";

    fn slot(description: &str, label: &str, serial: &str) -> SlotEntry {
        SlotEntry { description: description.into(), token: Some(TokenSummary { label: label.into(), serial: serial.into(), initialized: true, ..Default::default() }), ..Default::default() }
    }

    fn list(sources: &[(&str, &[SlotEntry], bool)]) -> Vec<(String, String, usize)> {
        let sources: Vec<Source> = sources.iter().map(|(module, slots, loaded)| Source { module, slots, loaded: *loaded }).collect();
        merge(&sources).into_iter().map(|r| (file_name(&r.module).to_string(), r.slot.token.map(|t| t.label).unwrap_or_default(), r.also.len())).collect()
    }

    fn row(module: &str, label: &str, also: usize) -> (String, String, usize) {
        (module.into(), label.into(), also)
    }

    #[test]
    fn a_device_is_listed_once() {
        let opensc = [slot(YUBIKEY, "PIV_II", "00f1"), slot(SECOND, "PIV_II", "00f2")];
        let ykcs11 = [slot(YUBIKEY, "YubiKey PIV #1", "1"), slot(SECOND, "YubiKey PIV #2", "2")];
        assert_eq!(list(&[(OPENSC, &opensc, false), (YKCS11, &ykcs11, false)]), [row("libykcs11.so", "YubiKey PIV #1", 1), row("libykcs11.so", "YubiKey PIV #2", 1)], "the better module wins");
        assert_eq!(list(&[(OPENSC, &opensc, true), (YKCS11, &ykcs11, false)]), [row("opensc-pkcs11.so", "PIV_II", 1), row("opensc-pkcs11.so", "PIV_II", 1)], "the loaded module wins");
        assert_eq!(list(&[(OPENSC, &opensc, false), (YKCS11, &ykcs11[..1], false)]), [row("opensc-pkcs11.so", "PIV_II", 0), row("libykcs11.so", "YubiKey PIV #1", 1)], "one module shows less");
    }

    #[test]
    fn several_tokens_of_one_card_stay() {
        let reader = "Gemalto PC Twin Reader 00 00";
        let opensc = [slot(reader, "Card (User PIN)", "7"), slot(reader, "Card (Signature PIN)", "7")];
        assert_eq!(list(&[(OPENSC, &opensc, false)]).len(), 2);
        assert_eq!(list(&[(OPENSC, &opensc, false), ("/opt/vendor.so", &[slot(reader, "Vendor", "x")], false)]), [row("opensc-pkcs11.so", "Card (User PIN)", 1), row("opensc-pkcs11.so", "Card (Signature PIN)", 1)]);
    }

    #[test]
    fn in_doubt_both_are_listed() {
        let two = |name: &str, other: &SlotEntry| list(&[("/a.so", &[slot(name, "A", "1")], false), ("/b.so", std::slice::from_ref(other), false)]).len();
        assert_eq!(two("Slot 0", &slot("Slot 0", "B", "2")), 2, "a name any vendor may use");
        assert_eq!(two("Slot 0", &slot("Slot 0", "A", "1")), 1, "but the same token in it");
        let long = format!("{:x<58} 00 00", "Reader");
        assert_eq!(long.len(), 64);
        assert_eq!(two(&long, &slot(&long, "B", "2")), 2, "perhaps cut off");
        assert_eq!(two(YUBIKEY, &slot(SECOND, "B", "2")), 2);
    }

    #[test]
    fn empty_readers_show_in_the_loaded_module_only() {
        let empty = [SlotEntry { description: YUBIKEY.into(), ..Default::default() }];
        assert_eq!(list(&[(OPENSC, &empty, false)]), []);
        assert_eq!(list(&[(OPENSC, &empty, true)]), [row("opensc-pkcs11.so", "", 0)]);
    }

    #[test]
    fn tokens_without_certificates_are_told_apart() {
        let with = |certificates: Option<usize>| [SlotEntry { certificates, ..slot(YUBIKEY, "PIV_II", "1") }];
        let without = |sources: &[(&str, &[SlotEntry])]| {
            let sources: Vec<Source> = sources.iter().map(|(module, slots)| Source { module, slots, loaded: false }).collect();
            merge(&sources).iter().map(|r| r.without_certificates).collect::<Vec<_>>()
        };
        assert_eq!(without(&[(YKCS11, &with(Some(0)))]), [true]);
        assert_eq!(without(&[(YKCS11, &with(Some(2)))]), [false]);
        assert_eq!(without(&[(YKCS11, &with(None))]), [false], "not counted");
        assert_eq!(without(&[(YKCS11, &with(Some(0))), (OPENSC, &with(Some(1)))]), [false], "another module finds one");
        let mut new = with(None);
        new[0].token.as_mut().unwrap().initialized = false;
        assert_eq!(without(&[(YKCS11, &new)]), [true], "not initialised");
    }

    #[test]
    fn duplicates_are_explained() {
        let opensc = [slot(YUBIKEY, "PIV_II", "00f1")];
        let ykcs11 = [slot(YUBIKEY, "YubiKey PIV #1", "1")];
        let rows = merge(&[Source { module: OPENSC, slots: &opensc, loaded: false }, Source { module: YKCS11, slots: &ykcs11, loaded: false }]);
        assert_eq!(tally(&rows, YKCS11, &ykcs11), (1, vec![]));
        assert_eq!(tally(&rows, OPENSC, &opensc), (1, vec![YKCS11.to_string()]));
        assert_eq!(tally(&rows, "/other.so", &[]), (0, vec![]));
    }

    #[test]
    fn tokens_from_outside_are_told_apart() {
        let (one, two, three) = (slot("Slot 0", "A", "1"), slot("Slot 1", "A", "2"), slot("Slot 1", "A", "3"));
        let mut free = slot("Slot 2", "", "");
        free.token.as_mut().unwrap().initialized = false;
        let here = [one.clone(), two.clone(), free.clone()];
        let fresh = [one, three.clone(), free];
        assert_eq!(only_in(&here, &fresh), [two], "deleted");
        assert_eq!(only_in(&fresh, &here), std::slice::from_ref(&three), "created");
        let three = [three];
        let rows = merge(&[Source { module: "/proxy.so", slots: &three, loaded: false }, Source { module: "/s.so", slots: &here, loaded: true }, Source { module: "/s.so", slots: &three, loaded: false }]);
        assert_eq!(rows.iter().map(|r| (r.module.as_str(), r.loaded)).collect::<Vec<_>>(), [("/s.so", true), ("/s.so", true), ("/s.so", true), ("/s.so", false)]);
    }

    #[test]
    fn tokens_are_found_again() {
        let slots = [slot(YUBIKEY, "PIV_II", "00f1"), slot(SECOND, "PIV_II", "00f2")];
        assert_eq!(find_again(&slots, &slot(SECOND, "YubiKey PIV #2", "2")), Some(&slots[1]), "in another module");
        assert_eq!(find_again(&slots, &slot("Reader moved 02 00", "PIV_II", "00f2")), Some(&slots[1]), "in another reader");
        assert_eq!(find_again(&slots, &slot("Slot 5", "Other", "9")), None);
    }
}
