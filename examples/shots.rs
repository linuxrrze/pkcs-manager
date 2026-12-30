//! Drives the real window against a SoftHSM token and saves screenshots of each view.
//!
//!     xvfb-run -a cargo run --example shots -- /path/to/libsofthsm2.so out-dir
//!
//! With `--docs` after the directory it saves only the pictures of the usage guide, under the
//! names the guide uses, and shows the paths of an ordinary installation instead of this
//! computer's:
//!
//!     xvfb-run -a -s "-screen 0 1400x1200x24" cargo run --example shots -- /path/to/libsofthsm2.so docs/images --docs
//!
//! Needs `openssl`. Uses a throwaway token directory and settings directory.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[path = "../tests/stand_in/mod.rs"]
mod stand_in;

use pkcs11_manager::personal::{Certificate, Key};
use stand_in::StandIn;
use pkcs11_manager::backend::Backend;
use pkcs11_manager::model::{CsrRequest, KeySpec};
use pkcs11_manager::{App, AppWindow, RequestFields};
use slint::{ComponentHandle, Model};

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl runs");
    assert!(output.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

/// A token with a few certificates in different states.
fn prepare(module: &str, dir: &Path) {
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(dir.join("softhsm2.conf"), format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", dir.join("tokens").display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", dir.join("softhsm2.conf"));
    std::env::set_var("XDG_CONFIG_HOME", dir.join("config"));
    std::env::set_var("XDG_CACHE_HOME", dir.join("cache"));
    openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650", "-subj", "/CN=Example University Mail CA/O=Example University/C=DE"]);

    let mut backend = Backend::new();
    backend.load_module(module).unwrap();
    let slot = backend.slots().unwrap()[0].slot_id;
    backend.init_token(slot, "87654321", "My certificates", "123456").unwrap();
    let slot = backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == "My certificates")).unwrap().slot_id;
    backend.login(slot, "123456", false).unwrap();

    let issue = |backend: &mut Backend, spec: KeySpec, label: &str, email: &str, days: &str, file: &str| {
        let id = backend.generate_key_pair(slot, spec, label, false).unwrap();
        let view = backend.token_view(slot).unwrap();
        let key = view.keys.iter().find(|k| k.id == id).unwrap();
        let request = CsrRequest { common_name: "Ada Lovelace".into(), email: email.into(), organization: "Example University".into(), country: "DE".into(), smime_extensions: true, ..Default::default() };
        let csr = backend.create_csr(slot, key.private_uid.unwrap(), &request, "").unwrap();
        std::fs::write(dir.join(format!("{file}.csr")), csr).unwrap();
        openssl(dir, &["x509", "-req", "-in", &format!("{file}.csr"), "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", days, "-copy_extensions", "copyall", "-out", &format!("{file}.pem")]);
        backend.import_certificates(slot, &std::fs::read(dir.join(format!("{file}.pem"))).unwrap(), "").unwrap();
    };
    issue(&mut backend, KeySpec::Rsa(3072), "Ada Lovelace 2026", "ada.lovelace@example.edu", "730", "current");
    issue(&mut backend, KeySpec::Rsa(2048), "Ada Lovelace 2024", "ada.lovelace@example.edu", "12", "old");
    issue(&mut backend, KeySpec::EcP256, "Ada Lovelace (EC)", "ada@lovelace.example", "400", "ec");
    backend.import_certificates(slot, &std::fs::read(dir.join("ca.pem")).unwrap(), "").unwrap();
    // A certificate from elsewhere, whose issuer cannot be reached; it is imported later on
    openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other.pem", "-days", "3650", "-subj", "/CN=Other University CA"]);
    let port = serve_issuer(dir.join("other.pem"));
    std::fs::write(dir.join("other.ext"), format!("authorityInfoAccess = caIssuers;URI:http://127.0.0.1:{port}/ca.cer\n")).unwrap();
    openssl(dir, &["x509", "-req", "-in", "current.csr", "-CA", "other.pem", "-CAkey", "other.key", "-CAcreateserial", "-days", "900", "-copy_extensions", "copyall", "-extfile", "other.ext", "-out", "elsewhere.pem"]);
    // A file from elsewhere, with everything up to the root and one certificate too many
    std::fs::write(dir.join("mail.ext"), "basicConstraints = critical,CA:TRUE\n").unwrap();
    std::fs::write(dir.join("grace.ext"), "subjectAltName = email:grace.hopper@example.edu\nextendedKeyUsage = emailProtection\n").unwrap();
    for (name, subject, issuer, extensions) in [("mail", "/CN=Example University Mail CA 2", "ca", "mail.ext"), ("grace", "/CN=Grace Hopper", "mail", "grace.ext")] {
        openssl(dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.csr"), "-subj", subject]);
        openssl(dir, &["x509", "-req", "-in", &format!("{name}.csr"), "-CA", &format!("{issuer}.pem"), "-CAkey", &format!("{issuer}.key"), "-CAcreateserial", "-days", "700", "-extfile", extensions, "-out", &format!("{name}.pem")]);
    }
    // A certificate for a key on the token, with its issuer
    openssl(dir, &["x509", "-req", "-in", "current.csr", "-CA", "mail.pem", "-CAkey", "mail.key", "-CAcreateserial", "-days", "690", "-copy_extensions", "copyall", "-out", "mine.pem"]);
    let mine: String = ["mine", "mail"].iter().map(|n| std::fs::read_to_string(dir.join(format!("{n}.pem"))).unwrap()).collect();
    std::fs::write(dir.join("mine.pem"), mine).unwrap();
    let bundle: String = ["mail", "ca", "other"].iter().map(|n| std::fs::read_to_string(dir.join(format!("{n}.pem"))).unwrap()).collect();
    std::fs::write(dir.join("bundle.pem"), bundle).unwrap();
    openssl(dir, &["pkcs12", "-export", "-inkey", "grace.key", "-in", "grace.pem", "-certfile", "bundle.pem", "-name", "Grace Hopper", "-passout", "pass:secret", "-out", "grace.p12"]);
    // A key that waits for its certificate
    backend.generate_key_pair(slot, KeySpec::Rsa(2048), "New key for 2027", false).unwrap();
    // A certificate whose pairing is broken
    let view = backend.token_view(slot).unwrap();
    let old = view.certs.iter().find(|c| c.label == "Ada Lovelace 2024").unwrap();
    backend.update_objects(slot, &[old.uid], None, Some(&[0x2a])).unwrap();
    backend.unload();
}

/// Whether the issuer from elsewhere hands out its certificate.
static ISSUER_ANSWERS: AtomicBool = AtomicBool::new(false);

/// The web server of the issuer from elsewhere; returns its port.
fn serve_issuer(certificate: PathBuf) -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let (status, body) = if ISSUER_ANSWERS.load(Ordering::SeqCst) { ("200 OK", std::fs::read(&certificate).unwrap()) } else { ("404 Not Found", Vec::new()) };
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(&body);
        }
    });
    port
}

/// The pictures of `docs/usage.md`: the step they are taken at, and their name there.
const DOCS: [(&str, &str); 18] = [
    ("01-choose-module", "choose-module"),
    ("02-locked", "locked"),
    ("05-self-test", "key-test"),
    ("58-chain", "certificate-chain"),
    ("07-not-paired", "not-paired"),
    ("10-keys", "keys"),
    ("11-token", "token"),
    ("12-generate-dialog", "new-key"),
    ("13-request-dialog", "request"),
    ("15-request-result", "request-result"),
    ("16-import-p12-dialog", "import-p12"),
    ("18-init-dialog", "initialise"),
    ("20-settings", "settings"),
    ("21-renew-dialog", "renew"),
    ("27-export-key-dialog", "export-public-key"),
    ("34-import-certificate-dialog", "import-certificate"),
    ("68-yubikey-generate", "yubikey-new-key"),
    ("71-yubikey-import", "yubikey-import"),
];
const DOCS_MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";

/// The modules on a computer with a YubiKey, SoftHSM perhaps in use.
fn usual_modules(loaded: bool) -> slint::ModelRc<pkcs11_manager::ModuleItem> {
    let item = |name: &str, path: &str, suits: &str, on: bool, result: &str| pkcs11_manager::ModuleItem { name: name.into(), path: path.into(), suits: suits.into(), on, loaded: loaded && path == DOCS_MODULE, broken: false, result: result.into() };
    let modules = [
        item("OpenSC (smartcards, Nitrokey, YubiKey PIV)", "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "", true, "1 token, listed via YKCS11"),
        item("YubiKey PIV (YKCS11)", "/usr/lib/x86_64-linux-gnu/libykcs11.so", "YubiKey", true, "1 token"),
        item("SoftHSM 2 (software token)", DOCS_MODULE, "", true, "2 tokens"),
        item("p11-kit proxy (all configured modules)", "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so", "", false, "Switched off"),
    ];
    slint::ModelRc::new(slint::VecModel::from(modules.to_vec()))
}

/// Shows the paths of an ordinary installation instead of this computer's.
fn neutral_paths(app: &App) {
    app.set_module_path(DOCS_MODULE.into());
    if let Some(home) = std::env::var("HOME").ok().filter(|h| !h.is_empty()) {
        let path = app.get_save_path().to_string();
        if let Some(rest) = path.strip_prefix(&home) {
            app.set_save_path(format!("~/Downloads/{}", rest.rsplit('/').next().unwrap_or(rest)).into());
        }
    }
}

/// Puts a stand-in for YKCS11 with a token of its own aside: SoftHSM that reads its settings
/// from another variable, behind the rules of Yubico's module.
fn prepare_yubikey(module: &str, dir: &Path) {
    let mut code = std::fs::read(module).unwrap();
    let name = b"SOFTHSM2_CONF";
    let places: Vec<usize> = code.windows(name.len()).enumerate().filter(|(_, w)| w == name).map(|(i, _)| i).collect();
    assert!(!places.is_empty());
    for place in places {
        code[place + 7] = b'3';
    }
    let stand_in = dir.join("softhsm3.so");
    std::fs::write(&stand_in, code).unwrap();
    std::fs::create_dir_all(dir.join("yubikey")).unwrap();
    std::fs::write(dir.join("softhsm3.conf"), format!("directories.tokendir = {}\nlog.level = ERROR\n", dir.join("yubikey").display())).unwrap();
    std::env::set_var("SOFTHSM3_CONF", dir.join("softhsm3.conf"));
    let mut backend = Backend::new();
    backend.load_module(stand_in.to_str().unwrap()).unwrap();
    let slot = backend.slots().unwrap()[0].slot_id;
    backend.init_token(slot, "87654321", "YubiKey PIV #12345678", "123456").unwrap();
    backend.unload();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/ykcs11.c");
    let define = format!("-DMODULE=\"{}\"", stand_in.display());
    assert!(Command::new("cc").args(["-shared", "-fPIC", define.as_str(), "-o", "ykcs11-aside.so", source.to_str().unwrap(), "-ldl"]).current_dir(dir).status().unwrap().success());
}

/// What the stand-in takes as its management key (see `tests/data/ykcs11.c`)
const MANAGEMENT_KEY: &str = "010203040506070801020304050607080102030405060708";

fn yubikey_write(slot: i32, replace: bool, management_key: &str) -> pkcs11_manager::PivWrite {
    pkcs11_manager::PivWrite { slot, replace, management_key: management_key.into(), pin: "123456".into() }
}

/// For the guide: the stand-in under the names a real YubiKey has, and nothing else beside it.
fn like_a_yubikey(app: &App) {
    let slot = pkcs11_manager::SlotItem { kind: pkcs11_manager::TokenKind::Yubikey, title: "YubiKey PIV #12345678".into(), subtitle: "YubiKey YK5 · 12345678".into(), present: true, initialized: true, login: 1, needs_pin: true, source: "via YKCS11".into() };
    app.set_slots(slint::ModelRc::new(slint::VecModel::from(vec![slot])));
    app.set_current_slot(0);
    app.set_empty_slots(0);
    app.set_token_subtitle("Yubico (www.yubico.com) · YubiKey YK5 · 12345678".into());
    app.set_tab(0);
}

/// Fills the stand-in for Windows' store: a certificate with a key, and one without.
fn fill(windows: &StandIn, dir: &Path) {
    let read = |name: &str| pkcs11_manager::backend::read_certificates(&std::fs::read(dir.join(name)).unwrap()).unwrap().remove(0);
    let key = Key { provider: stand_in::KEEPER.into(), container: "grace".into() };
    let mut content = windows.0.lock().unwrap();
    content.exists = true;
    content.own = vec![Certificate { der: read("grace.pem"), name: "Work mail".into(), key: Some(key) }, Certificate { der: read("elsewhere.pem"), name: String::new(), key: None }];
}

fn selected(app: &App) -> pkcs11_manager::CertItem {
    app.get_certs().row_data(app.get_selected_cert() as usize).unwrap_or_default()
}

/// The line of the token of this name, and the module it is shown through.
fn token_line(app: &App, title: &str) -> Option<(i32, String)> {
    app.get_slots().iter().enumerate().find(|(_, s)| s.title == title).map(|(i, s)| (i as i32, s.source.to_string()))
}

/// The place of the entry for the certificates in Windows.
fn windows_line(app: &App) -> Option<i32> {
    app.get_slots().iter().position(|s| s.kind == pkcs11_manager::TokenKind::Personal).map(|i| i as i32)
}

fn module_line(app: &App, file: &str) -> pkcs11_manager::ModuleItem {
    app.get_modules().iter().find(|m| m.path.ends_with(file)).unwrap_or_default()
}

/// Lists a YubiKey among the USB devices the program sees.
fn plug_in_yubikey(dir: &Path) {
    let device = dir.join("usb/1-1");
    let interface = dir.join("usb/1-1:1.2");
    std::fs::create_dir_all(&interface).unwrap();
    std::fs::write(interface.join("bInterfaceClass"), "0b\n").unwrap();
    std::fs::create_dir_all(&device).unwrap();
    std::fs::write(device.join("idVendor"), "1050\n").unwrap();
    std::fs::write(device.join("idProduct"), "0407\n").unwrap();
}

fn save_png(path: &Path, buffer: &slint::SharedPixelBuffer<slint::Rgba8Pixel>) {
    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
    use image::ImageEncoder;
    // The window is opaque: without the alpha channel the files are smaller.
    let rgb: Vec<u8> = buffer.as_bytes().as_chunks::<4>().0.iter().flat_map(|p| [p[0], p[1], p[2]]).collect();
    let file = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    PngEncoder::new_with_quality(file, CompressionType::Best, FilterType::Adaptive).write_image(&rgb, buffer.width(), buffer.height(), image::ExtendedColorType::Rgb8).unwrap();
}

/// Presses and releases one key in the window, as the keyboard would.
fn key(window: &AppWindow, text: impl Into<slint::SharedString>) {
    let text = text.into();
    window.window().dispatch_event(slint::platform::WindowEvent::KeyPressed { text: text.clone() });
    window.window().dispatch_event(slint::platform::WindowEvent::KeyReleased { text });
}

/// Clicks with the mouse at a place in the window.
fn click(window: &AppWindow, x: f32, y: f32) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = slint::LogicalPosition::new(x, y);
    window.window().dispatch_event(WindowEvent::PointerMoved { position });
    window.window().dispatch_event(WindowEvent::PointerPressed { position, button: PointerEventButton::Left });
    window.window().dispatch_event(WindowEvent::PointerReleased { position, button: PointerEventButton::Left });
}

fn keys(window: &AppWindow, which: &[slint::platform::Key]) {
    for one in which {
        key(window, *one);
    }
}

fn key_with_control(window: &AppWindow, text: &str) {
    let control: slint::SharedString = slint::platform::Key::Control.into();
    window.window().dispatch_event(slint::platform::WindowEvent::KeyPressed { text: control.clone() });
    key(window, text);
    window.window().dispatch_event(slint::platform::WindowEvent::KeyReleased { text: control });
}

fn main() {
    pkcs11_manager::scan::answer_if_asked();
    if let [_, what, module] = std::env::args().collect::<Vec<_>>().as_slice() {
        if what == "--create-token" {
            let mut backend = Backend::new();
            backend.load_module(module).unwrap();
            let free = backend.slots().unwrap().into_iter().find(|s| s.token.as_ref().is_some_and(|t| !t.initialized)).unwrap();
            backend.init_token(free.slot_id, "87654321", "From outside", "123456").unwrap();
            return;
        }
    }
    let mut args = std::env::args().skip(1);
    let module = args.next().expect("the SoftHSM module path");
    let out = PathBuf::from(args.next().unwrap_or_else(|| "shots".into()));
    let docs = args.next().is_some_and(|a| a == "--docs");
    // English unless asked for otherwise, whatever this computer speaks,
    // and with the times of no particular place
    if std::env::var_os("PKCS11_MANAGER_LANG").is_none() {
        std::env::set_var("PKCS11_MANAGER_LANG", "en");
        std::env::set_var("TZ", "UTC");
    }
    std::fs::create_dir_all(&out).unwrap();
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-shots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    prepare(&module, &dir);
    // Where modules turn up later on
    std::env::set_var("PKCS11_MODULE_PATH", dir.join("libykcs11.so"));
    std::env::set_var("SOFTHSM2_MODULE", dir.join("opensc-pkcs11.so"));
    std::env::set_var("PKCS11_MANAGER_MODULE", dir.join("crash.so"));
    prepare_yubikey(&module, &dir);
    if docs {
        // In the guide the example authority is one the computer trusts.
        std::env::set_var("SSL_CERT_FILE", dir.join("ca.pem"));
    }

    let windows = StandIn::default();
    let window = pkcs11_manager::app::build_with(None, dir.join("usb"), Box::new(windows.clone())).unwrap();
    window.window().set_size(slint::LogicalSize::new(1240.0, 800.0));
    window.show().unwrap();

    type Step = Box<dyn Fn(&AppWindow)>;
    let shot = |name: &'static str| -> Step {
        let out = out.clone();
        Box::new(move |w: &AppWindow| {
            let app = w.global::<App>();
            if docs {
                neutral_paths(&app);
            }
            let file = if docs { DOCS.iter().find(|(step, _)| *step == name).map(|(_, file)| *file) } else { Some(name) };
            if let Some(file) = file {
                assert!(!docs || app.get_status().is_empty() || app.get_status_level() != 4, "the guide's picture {file} shows an error: {}", app.get_status());
                save_png(&out.join(format!("{file}.png")), &w.window().take_snapshot().expect("snapshot"));
            }
            println!(
                "{name}: tab={} cert={} key={} dialog={:?} error={:?} status={:?}",
                app.get_tab(),
                app.get_selected_cert(),
                app.get_selected_key(),
                app.get_dialog(),
                app.get_dialog_error(),
                app.get_status()
            );
        })
    };
    use slint::platform::Key;
    use Key::Tab;
    let failures = Rc::new(std::cell::Cell::new(0usize));
    let expect = |what: &'static str, holds: fn(&App) -> bool| -> Step {
        let failures = failures.clone();
        Box::new(move |w: &AppWindow| {
            let app = w.global::<App>();
            if holds(&app) {
                println!("ok: {what}");
            } else {
                failures.set(failures.get() + 1);
                println!("FAILED: {what} (tab={} cert={} key={} dialog={:?} status={:?})", app.get_tab(), app.get_selected_cert(), app.get_selected_key(), app.get_dialog(), app.get_status());
            }
        })
    };
    // The worker looks for devices every 2.5 s: waits for what it should find, or that many seconds.
    type Awaited = Option<(std::time::Instant, fn(&App) -> bool)>;
    let awaited: Rc<std::cell::Cell<Awaited>> = Rc::default();
    let wait = |seconds: u64, for_what: fn(&App) -> bool| -> Step {
        let awaited = awaited.clone();
        Box::new(move |_| awaited.set(Some((std::time::Instant::now() + Duration::from_secs(seconds), for_what))))
    };
    let module_for_step = module.clone();
    let elsewhere = dir.join("elsewhere.pem").to_string_lossy().to_string();
    let steps: Vec<Step> = vec![
        Box::new(move |w| {
            if docs {
                w.global::<App>().set_modules(usual_modules(false));
                let token = |title: &str, subtitle: &str, initialized: bool, source: &str| pkcs11_manager::SlotItem { kind: if source.contains("SoftHSM") { pkcs11_manager::TokenKind::SoftHsm } else { pkcs11_manager::TokenKind::Yubikey }, title: title.into(), subtitle: subtitle.into(), present: true, initialized, login: 0, needs_pin: true, source: source.into() };
                let tokens = [
                    token("YubiKey PIV #12345678", "YubiKey YK5 · 12345678", true, "via YKCS11"),
                    token("My certificates", "SoftHSM v2 · 3f0c51b27a9e6d14", true, "via SoftHSM 2"),
                ];
                w.global::<App>().set_slots(slint::ModelRc::new(slint::VecModel::from(tokens.to_vec())));
                w.global::<App>().set_empty_slots(1);
            }
        }),
        shot("01-choose-module"),
        Box::new(move |w| {
            if !docs {
                // What the list says of a token: locked, unlocked, with the SO-PIN, nothing to unlock
                let tokens: Vec<pkcs11_manager::SlotItem> = [("Locked", 0, true), ("Unlocked", 1, true), ("Security officer", 2, true), ("Without a PIN", 0, false)]
                    .map(|(title, login, needs_pin)| pkcs11_manager::SlotItem { kind: pkcs11_manager::TokenKind::SoftHsm, title: title.into(), subtitle: "SoftHSM v2 · 3f0c51b27a9e6d14".into(), present: true, initialized: true, login, needs_pin, source: "via SoftHSM 2".into() })
                    .to_vec();
                w.global::<App>().set_slots(slint::ModelRc::new(slint::VecModel::from(tokens)));
            }
        }),
        if docs { Box::new(|_| {}) } else { shot("79-token-states") },
        Box::new(move |w| w.global::<App>().invoke_load_module(module_for_step.as_str().into())),
        shot("02-locked"),
        expect("Entries without certificates are hidden at first", |app| app.get_hide_empty() && app.get_empty_slots() == 1 && app.get_slots().row_count() == 1 && app.get_token_title() == "My certificates"),
        Box::new(|w| w.global::<App>().invoke_login("000000".into())),
        shot("03-wrong-pin"),
        Box::new(|w| w.global::<App>().invoke_login("123456".into())),
        shot("04-certificates"),
        Box::new(|w| {
            let app = w.global::<App>();
            use slint::Model;
            let uid = app.get_certs().row_data(0).unwrap().uid;
            app.invoke_run_self_test(uid, "".into());
            // Tall enough for the result, which stands below the other checks
            w.window().set_size(slint::LogicalSize::new(1240.0, 1040.0));
        }),
        shot("05-self-test"),
        expect("The chain leads to the issuer on the token", |app| {
            let chain: Vec<_> = selected(app).chain.iter().collect();
            chain.len() == 2 && chain[1].title == "Example University Mail CA" && chain.iter().all(|c| !c.missing && c.source.contains("oken") && c.details.row_count() >= 8)
        }),
        Box::new({
            let dir = dir.clone();
            move |w| {
                let app = w.global::<App>();
                app.invoke_export_certificate(selected(&app).uid, dir.join("chain.pem").to_string_lossy().to_string().into(), 2);
            }
        }),
        expect("The chain can be exported", |_| {
            let file = std::env::temp_dir().join(format!("pkcs11-manager-shots-{}", std::process::id())).join("chain.pem");
            std::fs::read_to_string(file).is_ok_and(|text| text.matches("BEGIN CERTIFICATE").count() == 2)
        }),
        Box::new(move |w| {
            if docs {
                // The way from a certificate to a public authority
                let app = w.global::<App>();
                let mut cert = selected(&app);
                let link = |title: &str, subtitle: &str, source: &str, state: &str| pkcs11_manager::ChainItem { title: title.into(), subtitle: subtitle.into(), source: source.into(), state: state.into(), ..Default::default() };
                cert.chain = slint::ModelRc::new(slint::VecModel::from(vec![
                    link("Ada Lovelace", "This certificate · until 2028-12-24", "On the token", ""),
                    link("GEANT S/MIME RSA 1", "Intermediate authority · until 2039-12-31", "Downloaded", ""),
                    link("HARICA Client RSA Root CA 2021", "Root authority · until 2045-02-13", "Mozilla's list for mail", "Trusted"),
                ]));
                let checks = cert.checks.iter().filter(|c| c.title != "Issuer on the token").map(|mut c| {
                    if c.title == "Trusted issuer" {
                        c.detail = "Every signature in the chain verifies and it ends at HARICA Client RSA Root CA 2021, which this computer trusts: Ada Lovelace ← GEANT S/MIME RSA 1 ← HARICA Client RSA Root CA 2021.".into();
                    }
                    c
                });
                cert.checks = slint::ModelRc::new(slint::VecModel::from(checks.collect::<Vec<_>>()));
                app.get_certs().set_row_data(app.get_selected_cert() as usize, cert);
                app.set_status("".into());
            }
            w.window().set_size(slint::LogicalSize::new(1240.0, 1400.0));
        }),
        shot("58-chain"),
        // What a dialog asks for that was opened for another token must not happen to this one
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_open("delete-key".into());
            let number = app.get_token_number();
            app.set_token_number(number + 100);
            app.invoke_delete_key(0);
            app.set_token_number(number);
        }),
        wait(3, |app| app.get_dialog().is_empty()),
        expect("Nothing is deleted from another token than the one shown", |app| {
            app.get_dialog().is_empty() && app.get_status_level() == 4 && app.get_status().contains(pkcs11_manager::i18n::tr("The token or what is on it changed in the meantime, so nothing was done. Please try again.")) && app.get_keys().row_count() == 4
        }),
        Box::new(|w| w.window().set_size(slint::LogicalSize::new(1240.0, 800.0))),
        Box::new(|w| {
            let app = w.global::<App>();
            // The refusal belongs to the test above, not into the next pictures.
            app.set_status("".into());
            app.set_status_level(0);
            app.set_selected_cert(1);
        }),
        shot("06-ec-certificate"),
        Box::new(|w| w.global::<App>().set_selected_cert(2)),
        shot("07-not-paired"),
        Box::new(|w| {
            let app = w.global::<App>();
            use slint::Model;
            app.invoke_repair(app.get_certs().row_data(2).unwrap().uid);
        }),
        shot("08-repaired"),
        Box::new(|w| w.global::<App>().set_selected_cert(3)),
        shot("09-issuer"),
        Box::new(|w| w.global::<App>().set_tab(1)),
        shot("10-keys"),
        Box::new(|w| w.global::<App>().set_tab(2)),
        shot("11-token"),
        Box::new(|w| w.global::<App>().invoke_open("generate".into())),
        shot("12-generate-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_csr_fields(RequestFields { name: "Grace Hopper".into(), email: "grace.hopper@example.edu".into(), organization: "Example University".into(), country: "DE".into(), ..Default::default() });
            app.invoke_generate_key(3, "Grace Hopper".into(), true, false);
        }),
        shot("13-request-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_create_csr(app.get_target(), RequestFields { name: "Grace Hopper".into(), email: "grace".into(), ..Default::default() }, true, "".into());
        }),
        shot("14-request-error"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_create_csr(app.get_target(), RequestFields { name: "Grace Hopper".into(), email: "grace.hopper@example.edu".into(), organization: "Example University".into(), country: "DE".into(), ..Default::default() }, true, "".into());
        }),
        shot("15-request-result"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.set_tab(0);
            app.set_selected_cert(0);
            app.invoke_open("import".into());
        }),
        Box::new({
            let file = dir.join("grace.p12").to_string_lossy().to_string();
            move |w| {
                let app = w.global::<App>();
                app.set_picked_path(file.as_str().into());
                app.invoke_open_file(file.as_str().into(), "".into());
            }
        }),
        wait(3, |app| app.get_file_needs_password()),
        expect("A password is asked for only when it is needed", |app| app.get_file_needs_password() && app.get_dialog_error().is_empty() && app.get_file_items().row_count() == 0),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_open_file(app.get_picked_path(), "wrong".into());
        }),
        wait(3, |app| !app.get_dialog_error().is_empty()),
        expect("A wrong password shows no contents", |app| !app.get_dialog_error().is_empty() && app.get_file_items().row_count() == 0),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_open_file(app.get_picked_path(), "secret".into());
        }),
        wait(3, |app| app.get_file_items().row_count() > 0),
        expect("A file's contents are shown before the import", |app| {
            let items: Vec<_> = app.get_file_items().iter().collect();
            let chosen: Vec<bool> = items.iter().map(|i| i.chosen).collect();
            app.get_dialog() == "import" && app.get_dialog_error().is_empty() && chosen == [true, true, false, false] && items[1].title == "Example University Mail CA 2" && !items[2].can_choose && app.get_keys().row_count() == 5
        }),
        Box::new(move |w| {
            if docs {
                let app = w.global::<App>();
                app.set_file_shown_path("~/Downloads/Grace_Hopper.p12".into());
                app.set_picked_path("~/Downloads/Grace_Hopper.p12".into());
            }
        }),
        shot("16-import-p12-dialog"),
        // From the password, which has the keyboard since it is asked for, to the first certificate
        Box::new(|w| {
            keys(w, &[Tab]);
            key(w, " ");
        }),
        expect("Space unticks a certificate of the file", |app| app.get_file_items().iter().map(|i| i.chosen).collect::<Vec<_>>() == [false, true, false, false]),
        Box::new(|w| w.global::<App>().invoke_open("delete-cert".into())),
        shot("17-delete-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_edit_kind("so".into());
            app.invoke_open("init".into());
        }),
        shot("18-init-dialog"),
        Box::new(|w| w.global::<App>().invoke_open("unblock".into())),
        shot("63-unblock-dialog"),
        expect("Another module is not Yubico's", |app| !app.get_yubikey_module()),
        // What came with the second round: renewal, self-signed certificates, public keys,
        // revocation, and a key that asks for the PIN on every use
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.set_selected_cert(2);
            app.invoke_open("renew".into());
        }),
        shot("21-renew-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            use slint::Model;
            let cert = app.get_certs().row_data(2).unwrap();
            app.set_csr_fields(cert.renew);
            app.set_csr_mode("request".into());
            app.set_target(cert.key_index);
            app.invoke_open("csr".into());
        }),
        shot("22-renew-request"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.set_tab(1);
            app.set_selected_key(4);
            app.set_target(4);
            app.set_csr_fields(RequestFields { name: "Grace Hopper".into(), ..Default::default() });
            app.set_csr_mode("self".into());
            app.invoke_open("csr".into());
        }),
        shot("23-self-signed-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_create_self_signed(4, RequestFields { name: "Grace Hopper".into(), email: "grace.hopper@example.edu".into(), ..Default::default() }, true, 365, "".into());
        }),
        shot("24-self-signed"),
        Box::new(|w| {
            let app = w.global::<App>();
            use slint::Model;
            app.invoke_check_online(app.get_certs().row_data(app.get_selected_cert() as usize).unwrap().uid);
        }),
        shot("25-self-signed-online"),
        Box::new(|w| {
            let app = w.global::<App>();
            use slint::Model;
            app.set_selected_cert(0);
            app.invoke_check_online(app.get_certs().row_data(0).unwrap().uid);
        }),
        shot("26-revocation"),
        // The example certificates name no revocation list: that must not read as "not revoked"
        expect("A check without a list is not called clean", |app| app.get_status() == pkcs11_manager::i18n::tr("Revocation could not be fully checked. See the certificate's checks.")),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_tab(1);
            app.set_selected_key(0);
            app.set_target(0);
            app.set_save_path("~/Downloads/Ada_Lovelace_2026-public.pem".into());
            app.invoke_open("export-key".into());
        }),
        shot("27-export-key-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.invoke_generate_key(2, "Careful key".into(), true, true);
        }),
        shot("28-pin-each-use-request"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_create_self_signed(app.get_target(), RequestFields { name: "Careful".into(), email: "careful@example.edu".into(), ..Default::default() }, true, 365, "".into());
        }),
        shot("29-pin-missing"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_create_self_signed(app.get_target(), RequestFields { name: "Careful".into(), email: "careful@example.edu".into(), ..Default::default() }, true, 365, "123456".into());
        }),
        shot("30-pin-each-use-certificate"),
        Box::new(|w| {
            let app = w.global::<App>();
            use slint::Model;
            let cert = app.get_certs().row_data(app.get_selected_cert() as usize).unwrap();
            assert!(cert.key_pin, "the new certificate's key asks for the PIN");
            app.set_target(cert.uid);
            app.invoke_open("key-pin".into());
        }),
        shot("31-key-pin-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_run_self_test(app.get_target(), "000000".into());
        }),
        shot("32-key-pin-wrong"),
        expect("A wrong PIN for the key stays in its dialog", |app| app.get_dialog() == "key-pin" && app.get_dialog_error() == pkcs11_manager::i18n::tr("The PIN is wrong.")),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_run_self_test(app.get_target(), "123456".into());
        }),
        shot("33-key-pin-tested"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.set_file_items(Default::default());
            app.invoke_open("import".into());
        }),
        Box::new({
            let file = dir.join("mine.pem").to_string_lossy().to_string();
            move |w| {
                let app = w.global::<App>();
                app.set_picked_path(file.as_str().into());
                app.invoke_open_file(file.as_str().into(), "".into());
            }
        }),
        wait(3, |app| app.get_file_items().row_count() > 0),
        expect("The same dialog shows a file without keys", |app| {
            !app.get_file_needs_password() && !app.get_file_has_key() && app.get_file_items().iter().map(|i| i.chosen).collect::<Vec<_>>() == [true, true]
        }),
        Box::new(move |w| {
            if docs {
                let app = w.global::<App>();
                app.set_file_shown_path("~/Downloads/Ada_Lovelace.pem".into());
                app.set_picked_path("~/Downloads/Ada_Lovelace.pem".into());
            }
        }),
        shot("34-import-certificate-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p12/rc4-40.p12");
            app.set_picked_path(file.into());
            app.invoke_open_file(file.into(), "Gehäim".into());
        }),
        wait(3, |app| app.get_file_has_key()),
        shot("64-old-encryption"),
        expect("An old encryption is warned about, but no obstacle", |app| {
            !app.get_file_warning().is_empty() && app.get_dialog_error().is_empty() && app.get_file_items().iter().map(|i| i.chosen).collect::<Vec<_>>() == [true, false]
        }),
        Box::new(|w| w.global::<App>().invoke_close()),

        // The keyboard alone. Tab order in the main window: refresh, the token, show those
        // without certificates, settings, lock, the three tabs, then the view.
        Box::new(|w| {
            w.global::<App>().set_selected_cert(0);
            keys(w, &[Tab; 7]);
            key(w, Key::Return);
        }),
        expect("Enter on the Keys tab", |app| app.get_tab() == 1),
        Box::new(|w| {
            key_with_control(w, "3");
        }),
        expect("Ctrl+3", |app| app.get_tab() == 2),
        Box::new(|w| {
            key_with_control(w, "1");
            // From the Keys tab on: Token tab, the two buttons, the search, the list
            keys(w, &[Tab; 5]);
            key(w, Key::DownArrow);
        }),
        expect("Down in the list", |app| app.get_selected_cert() == 1),
        shot("40-list-focus"),
        Box::new(|w| key(w, Key::End)),
        expect("End in the list", |app| app.get_selected_cert() == app.get_certs().row_count() as i32 - 1),
        Box::new(|w| key(w, Key::Home)),
        expect("Home in the list", |app| app.get_selected_cert() == 0),
        Box::new(|w| {
            // The first button of the certificate: test the key
            key(w, Tab);
            key(w, " ");
        }),
        expect("Space on Test the key", |app| app.get_certs().row_data(0).is_some_and(|c| c.fingerprint == app.get_self_test_for())),
        shot("41-button-focus"),
        Box::new(|w| {
            // Back over the list, the search and one button to New request
            keys(w, &[Key::Backtab; 4]);
            key(w, Key::Return);
        }),
        expect("Enter on New request", |app| app.get_dialog() == "generate"),
        Box::new(|w| {
            // Into the name, then once round the dialog: key type, two boxes, Cancel, Generate,
            // the dialog itself, and the name again
            key(w, Tab);
            key(w, "K");
            keys(w, &[Tab; 6]);
        }),
        shot("42-dialog-tab-came-round"),
        Box::new(|w| {
            key(w, Tab);
            key(w, "b");
        }),
        shot("43-dialog-tab-stays-inside"),
        expect("Tab stays in the dialog", |app| app.get_dialog() == "generate" && app.get_tab() == 0),
        Box::new(|w| {
            // Enter from a text field confirms
            key(w, Key::Return);
        }),
        wait(5, |app| app.get_dialog() == "csr"),
        // (Tabbing into a field selects its text, so the "b" replaced the "K".)
        expect("Enter confirms the dialog", |app| app.get_dialog() == "csr" && app.get_csr_fields().name == "b"),
        shot("44-request-after-keyboard"),
        Box::new(|w| key(w, Key::Escape)),
        expect("Escape closes the dialog", |app| app.get_dialog().is_empty()),

        // A key for SSH: the last type in the list, and no request after it
        Box::new(|w| w.global::<App>().invoke_open("generate".into())),
        Box::new(|w| {
            key(w, Tab);
            key(w, "S");
            key(w, Tab);
            keys(w, &[Key::DownArrow; 5]);
        }),
        shot("76-generate-for-ssh"),
        Box::new(|w| {
            key(w, Key::Backtab);
            key(w, Key::Return);
        }),
        wait(5, |app| app.get_dialog().is_empty()),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_tab(1);
            if let Some(made) = app.get_keys().iter().position(|k| k.kind == "Ed25519") {
                app.set_selected_key(made as i32);
            }
        }),
        shot("77-key-for-ssh"),
        expect("An Ed25519 key is made without a request", |app| {
            let key = app.get_keys().row_data(app.get_selected_key() as usize).unwrap();
            app.get_dialog().is_empty() && key.kind == "Ed25519" && key.public_ssh.starts_with("ssh-ed25519 ") && !key.for_certificates
        }),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_target(app.get_selected_key());
            app.set_edit_kind("key".into());
            app.set_save_path("~/Downloads/ssh.pub".into());
            app.invoke_open("export-key".into());
        }),
        shot("78-export-for-ssh"),
        Box::new(|w| w.global::<App>().invoke_close()),

        // Searching, and copying to the clipboard
        Box::new(|w| key_with_control(w, "1")),
        expect("Shortcuts work after a dialog", |app| app.get_tab() == 0),
        Box::new(|w| {
            key_with_control(w, "f");
            for letter in ["n", "o", "t", " ", "p", "a", "i", "r"] {
                key(w, letter);
            }
        }),
        expect("Ctrl+F leads to the search", |app| app.get_search() == "not pair"),
        Box::new(|w| {
            // Whatever the language: an address that one certificate has
            let app = w.global::<App>();
            app.set_search("LOVELACE.example".into());
            app.invoke_search_edited();
        }),
        expect("The search shows and selects what matches", |app| app.get_cert_rows().row_count() == 1 && app.get_cert_rows().row_data(0) == Some(app.get_selected_cert())),
        shot("45-search"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_search("nobody".into());
            app.invoke_search_edited();
        }),
        shot("46-nothing-found"),
        Box::new(|w| key(w, Key::Escape)),
        expect("Escape clears the search", |app| app.get_search().is_empty() && app.get_cert_rows().row_count() == app.get_certs().row_count()),
        Box::new(|w| {
            // The list, its first row, then: test, revocation, renew, export, rename, delete,
            // export the chain, its two certificates, copy
            w.global::<App>().set_selected_cert(0);
            keys(w, &[Tab; 11]);
            key(w, " ");
        }),
        expect("Space on Copy as PEM", |app| app.get_status() == pkcs11_manager::i18n::tr("The certificate was copied as PEM text.")),
        Box::new(|w| {
            key_with_control(w, "f");
            key_with_control(w, "v");
        }),
        expect("The certificate is on the clipboard", |app| app.get_search().starts_with("-----BEGIN CERTIFICATE-----")),
        Box::new(|w| key(w, Key::Escape)),
        Box::new(move |w| w.global::<App>().invoke_open_file(elsewhere.as_str().into(), "".into())),
        wait(3, |app| app.get_file_items().row_count() == 1),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_import_file("".into(), app.get_file_items(), "".into());
        }),
        shot("47-issuer-missing"),
        expect("A missing issuer is offered", |app| selected(app).can_fetch_issuer && selected(app).chain.iter().last().is_some_and(|c| c.missing && c.title == "Other University CA")),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_fetch_issuers(app.get_certs().row_data(app.get_selected_cert() as usize).unwrap().uid);
        }),
        shot("48-issuer-unreachable"),
        expect("A failed download is reported", |app| app.get_status().contains("127.0.0.1") && app.get_status_level() == 4),
        // With the setting on, the certificate is there without a click, though not on the token.
        Box::new(|w| {
            ISSUER_ANSWERS.store(true, Ordering::SeqCst);
            w.global::<App>().invoke_switch_auto_issuers(true);
        }),
        wait(10, |app| selected(app).can_store_issuer),
        shot("56-issuer-downloaded"),
        expect("A missing issuer is downloaded unasked", |app| selected(app).can_store_issuer && !selected(app).can_fetch_issuer && app.get_status_level() == 0),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_fetch_issuers(selected(&app).uid);
        }),
        expect("It can be put on the token", |app| !selected(app).can_store_issuer && !selected(app).can_fetch_issuer && app.get_status_level() == 0),
        // SoftHSM's entry for a new token
        Box::new(|w| w.global::<App>().invoke_switch_hide_empty(false)),
        shot("57-without-certificates"),
        expect("Entries without certificates can be shown", |app| app.get_slots().iter().any(|s| !s.initialized) && app.get_empty_slots() == 1),
        Box::new(|w| w.global::<App>().invoke_logout()),
        shot("19-locked-again"),
        Box::new(move |w| {
            let app = w.global::<App>();
            if docs {
                app.set_modules(usual_modules(true));
            }
            app.set_choosing_module(true);
        }),
        shot("20-settings"),
        Box::new(|w| key(w, Key::Escape)),
        expect("Escape leaves the settings", |app| !app.get_choosing_module()),
        // A YubiKey is plugged in while SoftHSM is loaded. Its module is not installed at first,
        // then it is (a copy of SoftHSM stands in for it).
        Box::new({
            let dir = dir.clone();
            move |w| {
                w.global::<App>().set_choosing_module(false);
                plug_in_yubikey(&dir);
            }
        }),
        wait(12, |app| !app.get_notice().is_empty()),
        shot("49-module-missing"),
        expect("A missing module is named", |app| app.get_notice().contains("ykcs11") && !app.get_notice_settings() && !app.get_missing_modules().is_empty()),
        Box::new(|w| w.global::<App>().invoke_dismiss_notice()),
        wait(6, |_| false),
        expect("The notice stays dismissed", |app| app.get_notice().is_empty()),
        Box::new({
            let dir = dir.clone();
            move |_| std::fs::remove_dir_all(dir.join("usb")).unwrap()
        }),
        wait(12, |app| app.get_missing_modules().is_empty()),
        Box::new({
            let dir = dir.clone();
            move |_| plug_in_yubikey(&dir)
        }),
        wait(16, |app| !app.get_notice().is_empty()),
        expect("Plugged in again, it is noticed again", |app| app.get_notice().contains("ykcs11")),
        // A module for it that crashes
        Box::new({
            let dir = dir.clone();
            move |w| {
                std::fs::write(dir.join("bad.c"), "void abort(void); long C_GetFunctionList(void **list) { abort(); }").unwrap();
                assert!(Command::new("cc").args(["-shared", "-fPIC", "-w", "-o", "libykcs11.so", "bad.c"]).current_dir(&dir).status().unwrap().success());
                w.global::<App>().invoke_refresh();
            }
        }),
        wait(16, |app| app.get_notice_settings() && !app.get_notice().is_empty()),
        shot("67-module-trouble"),
        expect("It says what is wrong with the module of a device", |app| app.get_notice().contains("YKCS11") && app.get_notice().contains(module_line(app, "/libykcs11.so").result.as_str()) && module_line(app, "/libykcs11.so").broken),
        // Its module is installed: the token joins the list, whichever module is loaded.
        Box::new({
            let dir = dir.clone();
            move |w| {
                std::fs::rename(dir.join("ykcs11-aside.so"), dir.join("libykcs11.so")).unwrap();
                w.global::<App>().invoke_refresh();
            }
        }),
        wait(16, |app| token_line(app, "YubiKey PIV #12345678").is_some() && app.get_notice().is_empty()),
        shot("50-two-modules"),
        expect("Tokens of two modules are listed", |app| {
            token_line(app, "YubiKey PIV #12345678").is_some_and(|(_, via)| via.contains("YKCS11"))
                && token_line(app, "My certificates").is_some_and(|(i, via)| via.contains("SoftHSM") && i == app.get_current_slot())
                && app.get_notice().is_empty()
        }),
        // The YubiKey has no certificate, as its module said when it was asked
        Box::new(|w| w.global::<App>().invoke_switch_hide_empty(true)),
        shot("60-hidden"),
        expect("A token without certificates is hidden", |app| app.get_empty_slots() == 3 && app.get_slots().row_count() == 1 && token_line(app, "My certificates").is_some_and(|(i, _)| i == app.get_current_slot())),
        Box::new(|w| w.global::<App>().invoke_switch_hide_empty(false)),
        expect("And shown again", |app| token_line(app, "YubiKey PIV #12345678").is_some()),
        // A second module for the first token, and one that crashes
        Box::new({
            let (dir, module) = (dir.clone(), module.clone());
            move |w| {
                std::fs::copy(&module, dir.join("opensc-pkcs11.so")).unwrap();
                std::fs::write(dir.join("crash.c"), "void abort(void); long C_GetFunctionList(void **list) { abort(); }").unwrap();
                assert!(Command::new("cc").args(["-shared", "-fPIC", "-w", "-o", "crash.so", "crash.c"]).current_dir(&dir).status().unwrap().success());
                w.global::<App>().invoke_refresh();
            }
        }),
        wait(16, |app| app.get_also_through().row_count() > 0 && module_line(app, "/crash.so").broken),
        expect("A token two modules show is listed once", |app| app.get_slots().iter().filter(|s| s.title == "My certificates").count() == 1 && app.get_also_through().iter().any(|m| m.name == "OpenSC")),
        Box::new(|w| w.global::<App>().set_tab(2)),
        shot("53-also-through"),
        Box::new(|w| w.global::<App>().set_choosing_module(true)),
        shot("51-modules"),
        expect("Its module is recommended", |app| module_line(app, "/libykcs11.so").suits == "YubiKey"),
        expect("A module that crashes is left alone", |app| {
            let crash = module_line(app, "/crash.so");
            crash.broken && !crash.result.is_empty() && app.get_module_loaded()
        }),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_load_module(module_line(&app, "/crash.so").path);
        }),
        wait(3, |app| app.get_status_level() == 4),
        shot("54-crash-refused"),
        expect("Nor is it loaded", |app| !app.get_module_loaded() && app.get_status_level() == 4 && token_line(app, "My certificates").is_some()),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_open("delete-cert".into());
            app.invoke_select_slot(token_line(&app, "YubiKey PIV #12345678").unwrap().0);
        }),
        wait(3, |app| app.get_module_loaded()),
        expect("A dialog closes when its token goes", |app| app.get_dialog().is_empty()),
        expect("Choosing a token loads its module", |app| {
            app.get_module_path().ends_with("/libykcs11.so") && app.get_token_title() == "YubiKey PIV #12345678" && token_line(app, "My certificates").is_some() && !app.get_choosing_module()
        }),
        shot("52-switched"),
        expect("Yubico's module is known by its name", |app| app.get_yubikey_module()),
        shot("61-yubikey-token"),
        Box::new(|w| w.global::<App>().invoke_open("init".into())),
        shot("62-yubikey-init"),
        Box::new(|w| w.global::<App>().invoke_close()),
        // Another module could make the card forget the PIN: no scan while it is unlocked.
        wait(12, |app| !app.get_scanning()),
        Box::new(|w| w.global::<App>().invoke_login("123456".into())),
        Box::new({
            let dir = dir.clone();
            move |w| {
                // The module that crashed is repaired, as far as saying no: worth another question.
                std::fs::write(dir.join("crash.c"), "long C_GetFunctionList(void **list) { return 5; }").unwrap();
                std::fs::remove_file(dir.join("crash.so")).unwrap();
                assert!(Command::new("cc").args(["-shared", "-fPIC", "-w", "-o", "crash.so", "crash.c"]).current_dir(&dir).status().unwrap().success());
                w.global::<App>().invoke_refresh();
            }
        }),
        wait(6, |_| false),
        expect("An unlocked card is not disturbed", |app| app.get_token_login() == 1 && app.get_status_level() == 1 && module_line(app, "/crash.so").result.is_empty()),
        Box::new(|w| w.global::<App>().invoke_logout()),
        wait(12, |app| !module_line(app, "/crash.so").result.is_empty()),
        expect("Once it is locked the others are asked", |app| app.get_token_login() == 0 && !module_line(app, "/crash.so").result.is_empty() && !module_line(app, "/crash.so").broken),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_select_slot(token_line(&app, "My certificates").unwrap().0);
        }),
        wait(3, |app| app.get_token_title() == "My certificates"),
        Box::new(|w| {
            let app = w.global::<App>();
            let other = app.get_also_through().row_data(0).expect("another module shows it");
            app.invoke_switch_through(other.path);
        }),
        wait(3, |app| app.get_token_title() == "My certificates"),
        expect("The other module shows the same token", |app| app.get_token_title() == "My certificates" && app.get_also_through().row_count() == 1),
        // The import itself, with what is suggested
        Box::new(|w| w.global::<App>().invoke_login("123456".into())),
        wait(3, |app| app.get_token_login() == 1),
        Box::new({
            let file = dir.join("grace.p12").to_string_lossy().to_string();
            move |w| {
                let app = w.global::<App>();
                app.set_picked_path(file.as_str().into());
                app.invoke_open("import".into());
                app.invoke_open_file(file.as_str().into(), "secret".into());
            }
        }),
        wait(3, |app| app.get_file_items().row_count() > 0),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_import_file("secret".into(), app.get_file_items(), "".into());
        }),
        wait(5, |app| app.get_dialog().is_empty()),
        // (a picture for the guide changes the module path, which the next steps need)
        if docs { Box::new(|_| {}) } else { shot("59-p12-imported") },
        expect("What was chosen is on the token", |app| {
            let there = |name: &str| app.get_certs().iter().any(|c| c.title == name);
            app.get_dialog().is_empty() && app.get_status().contains("Mail CA 2") && selected(app).title == "Grace Hopper" && selected(app).has_key && there("Example University Mail CA 2") && !there("Other University CA 2")
        }),
        expect("No hint how to remove a token in use", |app| app.get_removal_hint().is_empty()),
        // Another module would lock this token: that needs a yes
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_select_slot(token_line(&app, "YubiKey PIV #12345678").unwrap().0);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        if docs { Box::new(|_| {}) } else { shot("68-other-module") },
        expect("It asks before a token of another module locks this one", |app| app.get_dialog() == "lock-tokens" && app.get_pending_token().starts_with("YubiKey") && app.get_pending_module().contains("YKCS11")),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.invoke_switch_through(app.get_also_through().row_data(0).expect("another module shows it").path);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        expect("And before the same token is used through another", |app| app.get_dialog() == "lock-tokens" && app.get_pending_token() == "My certificates" && !app.get_pending_module().is_empty()),
        Box::new(|w| w.global::<App>().invoke_close()),
        wait(1, |_| false),
        // The same in the settings
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_choosing_module(true);
            app.invoke_load_module(module_line(&app, "/libykcs11.so").path);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        expect("It asks before the settings load a module", |app| app.get_dialog() == "lock-tokens" && app.get_pending_kind() == 1 && app.get_pending_module().contains("YKCS11")),
        Box::new(|w| w.global::<App>().invoke_close()),
        if docs { Box::new(|_| {}) } else { shot("69-settings-unlocked") },
        // With the mouse, as a click also moves the switch itself. The loaded module is the one
        // in a blue frame; right of its switch there is nothing else blue.
        Box::new(|w| {
            let picture = w.window().take_snapshot().unwrap();
            let blue = |y: &usize| {
                let pixel = picture.as_slice()[y * picture.width() as usize + 1029];
                i32::from(pixel.b) - i32::from(pixel.r) > 120
            };
            let frame: Vec<usize> = (0..picture.height() as usize).filter(blue).collect();
            let (top, bottom) = (frame.first().expect("the frame of the loaded module"), frame.last().unwrap());
            click(w, 1002.0, (top + bottom) as f32 / 2.0);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        if docs { Box::new(|_| {}) } else { shot("70-switch-off") },
        expect("And before they switch the module off", |app| app.get_dialog() == "lock-tokens" && app.get_pending_kind() == 2 && module_line(app, app.get_module_path().as_str()).on),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
        }),
        if docs { Box::new(|_| {}) } else { shot("71-still-on") },
        Box::new(|w| w.global::<App>().set_choosing_module(false)),
        wait(1, |_| false),
        expect("Without a yes nothing changes", |app| app.get_dialog().is_empty() && app.get_token_login() == 1 && app.get_token_title() == "My certificates"),
        // An empty token, and how to get rid of it
        Box::new(|w| {
            let app = w.global::<App>();
            let free = app.get_slots().iter().position(|s| !s.initialized && s.source.contains("SoftHSM")).expect("SoftHSM offers a free slot");
            app.invoke_select_slot(free as i32);
        }),
        wait(3, |app| !app.get_token_initialized()),
        expect("The entry for a new token cannot be removed", |app| !app.get_removal_hint().is_empty() && app.get_removal_command().is_empty()),
        Box::new(|w| w.global::<App>().invoke_init_token("87654321".into(), "Empty".into(), "123456".into())),
        wait(5, |app| app.get_token_title() == "Empty"),
        Box::new(|w| w.global::<App>().invoke_logout()),
        wait(3, |app| app.get_token_login() == 0),
        expect("A locked token may hold more than it shows", |app| app.get_token_title() == "Empty" && !app.get_removal_hint().is_empty() && app.get_removal_command().is_empty()),
        Box::new(|w| w.global::<App>().invoke_login("123456".into())),
        wait(3, |app| app.get_token_login() == 1),
        Box::new(|w| w.global::<App>().set_tab(2)),
        if docs { Box::new(|_| {}) } else { shot("65-empty-token") },
        expect("An empty token comes with the command to remove it", |app| {
            app.get_removal_command().strip_prefix("softhsm2-util --delete-token --serial ").is_some_and(|serial| serial.len() == 16 && app.get_token_subtitle().contains(serial))
        }),
        // Another program deletes it and creates another, while two tokens are unlocked
        Box::new({
            let dir = dir.clone();
            move |w| {
                let app = w.global::<App>();
                let command = app.get_removal_command().to_string();
                let serial = command.rsplit(' ').next().unwrap();
                let made = Command::new(std::env::current_exe().unwrap()).args(["--create-token", app.get_module_path().as_str()]).status().unwrap();
                assert!(made.success());
                let folder = std::fs::read_dir(dir.join("tokens")).unwrap().map(|d| d.unwrap().path()).find(|d| d.to_string_lossy().replace('-', "").ends_with(serial)).expect("the folder of the token");
                std::fs::remove_dir_all(folder).unwrap();
                app.invoke_refresh();
            }
        }),
        wait(5, |app| token_line(app, "From outside").is_some()),
        expect("Reload notices a deleted and a created token", |app| {
            token_line(app, "Empty").is_none() && token_line(app, "From outside").is_some() && app.get_slots().iter().all(|s| s.present)
        }),
        expect("The other token stays unlocked", |app| app.get_slots().iter().any(|s| s.title == "My certificates" && s.login == 1)),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_select_slot(token_line(&app, "From outside").unwrap().0);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        if docs { Box::new(|_| {}) } else { shot("66-lock-tokens") },
        expect("It asks before it locks the others", |app| app.get_dialog() == "lock-tokens" && app.get_pending_token() == "From outside" && app.get_slots().iter().any(|s| s.login == 1)),
        Box::new(|w| w.global::<App>().invoke_lock_tokens()),
        wait(5, |app| app.get_token_title() == "From outside"),
        expect("Then the new token is open", |app| {
            app.get_token_title() == "From outside" && app.get_dialog().is_empty() && app.get_slots().iter().all(|s| s.login == 0) && app.get_slots().iter().filter(|s| s.title == "From outside" && s.source.contains("SoftHSM")).count() == 1
        }),
        Box::new(|w| w.global::<App>().invoke_login("123456".into())),
        wait(3, |app| app.get_token_login() == 1),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_select_slot(token_line(&app, "YubiKey PIV #12345678").unwrap().0);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        Box::new(|w| w.global::<App>().invoke_lock_tokens()),
        wait(5, |app| app.get_token_title().starts_with("YubiKey")),
        expect("With a yes the other module's token opens", |app| app.get_token_title().starts_with("YubiKey") && app.get_module_path().ends_with("/libykcs11.so") && app.get_dialog().is_empty() && app.get_token_login() == 0),
        Box::new(|w| w.global::<App>().invoke_login("123456".into())),
        wait(3, |app| app.get_token_login() == 1),
        // Making a key in a slot of the YubiKey
        Box::new(|w| {
            w.window().set_size(slint::LogicalSize::new(1240.0, 900.0));
            let app = w.global::<App>();
            app.set_status("".into());
            app.invoke_open_generate();
        }),
        Box::new(move |w| {
            if docs {
                like_a_yubikey(&w.global::<App>());
            }
        }),
        shot("68-yubikey-generate"),
        expect("For a YubiKey the slots are offered", |app| app.get_dialog() == "generate-yubikey" && app.get_piv_slots().row_count() == 23 && app.get_piv_for_new() == 0),
        Box::new(|w| w.global::<App>().invoke_generate_on_yubikey(2, yubikey_write(0, false, &"ff".repeat(24)), true, false)),
        wait(5, |app| !app.get_dialog_error().is_empty()),
        expect("A wrong management key changes nothing", |app| app.get_dialog() == "generate-yubikey" && !app.get_dialog_error().is_empty() && app.get_keys().row_count() == 0 && app.get_token_login() == 1),
        Box::new(|w| w.global::<App>().invoke_generate_on_yubikey(2, yubikey_write(0, false, MANAGEMENT_KEY), true, false)),
        wait(15, |app| app.get_dialog() == "csr"),
        expect("The new key goes on to its request", |app| app.get_dialog() == "csr" && app.get_keys().row_count() == 1 && app.get_token_login() == 1),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_close();
            app.set_tab(0);
        }),
        if docs { Box::new(|_| {}) } else { shot("69-yubikey-placeholder") },
        expect("The placeholder is called one", |app| app.get_certs().row_count() == 1 && selected(app).verdict_text == pkcs11_manager::i18n::tr("Placeholder") && !selected(app).can_renew),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_piv_for_new(0);
            app.invoke_open_generate();
        }),
        if docs { Box::new(|_| {}) } else { shot("70-yubikey-replace") },
        Box::new(|w| w.global::<App>().invoke_generate_on_yubikey(3, yubikey_write(0, false, MANAGEMENT_KEY), true, false)),
        wait(5, |app| !app.get_dialog_error().is_empty()),
        expect("A key is not replaced without consent", |app| app.get_dialog_error().contains("9a") && app.get_keys().iter().all(|k| k.kind.contains("RSA"))),
        // A key from a file
        Box::new({
            let file = dir.join("grace.p12").to_string_lossy().to_string();
            move |w| {
                let app = w.global::<App>();
                app.set_status("".into());
                app.set_picked_path(file.as_str().into());
                app.invoke_open("import".into());
                app.invoke_open_file(file.as_str().into(), "secret".into());
            }
        }),
        wait(3, |app| app.get_file_items().row_count() > 0),
        Box::new(move |w| {
            if docs {
                let app = w.global::<App>();
                like_a_yubikey(&app);
                app.set_picked_path("~/Downloads/grace.p12".into());
                app.set_file_shown_path("~/Downloads/grace.p12".into());
            }
        }),
        shot("71-yubikey-import"),
        expect("Its key is offered the slot for decryption", |app| app.get_file_needs_slot() && app.get_file_writes() && app.get_piv_slots().row_data(app.get_piv_for_file() as usize).unwrap().name == "9d"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_import_to_yubikey("secret".into(), app.get_file_items(), yubikey_write(app.get_piv_for_file(), false, MANAGEMENT_KEY));
        }),
        wait(8, |app| app.get_dialog().is_empty()),
        expect("Key and certificate are in it", |app| app.get_dialog().is_empty() && selected(app).title == "Grace Hopper" && selected(app).has_key && app.get_keys().row_count() == 2 && app.get_status().contains("9d")),
        if docs { Box::new(|_| {}) } else { shot("72-yubikey-imported") },
        // The certificates in Windows, beside a token that stays unlocked
        expect("On a computer without such a store there is no entry for it", |app| windows_line(app).is_none() && app.get_tokens_listed() == app.get_slots().row_count() as i32),
        Box::new({
            let (windows, dir) = (windows.clone(), dir.clone());
            move |w| {
                fill(&windows, &dir);
                w.global::<App>().set_tab(1);
            }
        }),
        wait(6, |app| windows_line(app).is_some()),
        expect("They get an entry after the tokens", |app| windows_line(app) == Some(app.get_tokens_listed()) && !app.get_personal_shown() && app.get_token_login() == 1),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_select_slot(windows_line(&app).unwrap_or(-1));
        }),
        wait(3, |app| app.get_personal_shown()),
        if docs { Box::new(|_| {}) } else { shot("80-windows-certificates") },
        expect("They are shown, whichever tab was open", |app| {
            let certs: Vec<_> = app.get_certs().iter().collect();
            let grace = certs.iter().find(|c| c.title == "Grace Hopper");
            app.get_personal_shown() && app.get_showing_token() && app.get_current_slot() == app.get_tokens_listed() && certs.len() == 2 && app.get_keys().row_count() == 0 && grace.is_some_and(|c| c.has_key && c.label == "Work mail" && c.details.iter().any(|d| d.value.contains("Key Storage Provider")))
        }),
        expect("What needs a token is not offered", |app| app.get_certs().iter().all(|c| !c.can_test && !c.can_renew && !c.can_repair && !c.can_fetch_issuer && !c.can_store_issuer && c.can_delete_key == c.has_key)),
        Box::new(|w| {
            let app = w.global::<App>();
            let elsewhere = app.get_certs().iter().position(|c| !c.has_key).unwrap();
            app.set_selected_cert(elsewhere as i32);
            app.set_target(selected(&app).uid);
            app.set_edit_kind("cert".into());
            app.set_edit_label("Old one".into());
            app.set_edit_id("".into());
            app.invoke_open("edit".into());
        }),
        if docs { Box::new(|_| {}) } else { shot("81-windows-rename") },
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_edit_object("cert".into(), app.get_target(), "Old one".into(), "".into());
        }),
        wait(3, |app| app.get_dialog().is_empty()),
        expect("One can be renamed", |app| app.get_dialog().is_empty() && selected(app).label == "Old one"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_delete_certificate(selected(&app).uid, true);
        }),
        wait(3, |app| !app.get_dialog_error().is_empty() || app.get_status_level() == 4),
        expect("A key that is not there cannot be deleted with it", |app| app.get_certs().row_count() == 2),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_selected_cert(app.get_certs().iter().position(|c| c.has_key).unwrap() as i32);
            app.set_target(selected(&app).uid);
            app.invoke_open("delete-cert".into());
        }),
        if docs { Box::new(|_| {}) } else { shot("82-windows-delete") },
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_delete_certificate(app.get_target(), true);
        }),
        wait(3, |app| app.get_dialog().is_empty()),
        expect("One can be deleted with its key", |app| app.get_dialog().is_empty() && app.get_certs().row_count() == 1 && app.get_status().contains("Work mail")),
        Box::new({
            let dir = dir.clone();
            move |w| {
                let app = w.global::<App>();
                let path: slint::SharedString = dir.join("grace.p12").to_string_lossy().to_string().into();
                app.set_file_items(slint::ModelRc::default());
                app.set_file_shown_path("".into());
                app.set_picked_path(path.clone());
                app.invoke_open("import".into());
                app.invoke_open_file(path, "secret".into());
            }
        }),
        wait(5, |app| app.get_file_items().row_count() > 0),
        if docs { Box::new(|_| {}) } else { shot("83-windows-import") },
        expect("A file for Windows is shown, and no slot of the YubiKey asked for", |app| app.get_file_items().row_count() > 0 && !app.get_file_needs_slot() && app.get_dialog_error().is_empty()),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_import_file("secret".into(), app.get_file_items(), "".into());
        }),
        wait(5, |app| app.get_dialog().is_empty()),
        expect("It is imported with its key and shown", |app| app.get_dialog().is_empty() && app.get_personal_shown() && app.get_certs().row_count() == 2 && selected(app).title == "Grace Hopper" && selected(app).has_key),
        Box::new({
            let dir = dir.clone();
            move |w| {
                let app = w.global::<App>();
                app.invoke_export_certificate(selected(&app).uid, dir.join("windows.pem").to_string_lossy().to_string().into(), 0);
            }
        }),
        expect("One can be exported", |_| {
            let file = std::env::temp_dir().join(format!("pkcs11-manager-shots-{}", std::process::id())).join("windows.pem");
            std::fs::read_to_string(file).is_ok_and(|text| text.contains("BEGIN CERTIFICATE"))
        }),
        Box::new(|w| {
            let app = w.global::<App>();
            let token = app.get_slots().iter().position(|s| s.login == 1).map_or(-1, |i| i as i32);
            app.invoke_select_slot(token);
        }),
        wait(5, |app| !app.get_personal_shown()),
        expect("The token is as it was: unlocked, with everything on it", |app| !app.get_personal_shown() && app.get_token_login() == 1 && app.get_keys().row_count() == 2 && app.get_certs().row_count() == 2),
        Box::new({
            let windows = windows.clone();
            move |w| {
                windows.0.lock().unwrap().own.clear();
                w.global::<App>().set_tab(0);
            }
        }),
        wait(6, |app| app.get_slots().iter().any(|s| s.kind == pkcs11_manager::TokenKind::Personal && s.subtitle.starts_with('0'))),
        expect("The entry stays without any, to import some", |app| windows_line(app).is_some()),
        Box::new(|w| {
            let app = w.global::<App>();
            // Not the path in the window: for the guide's pictures that is another one.
            app.invoke_switch_module(module_line(&app, "/libykcs11.so").path, false);
        }),
        wait(3, |app| !app.get_dialog().is_empty()),
        Box::new(|w| w.global::<App>().invoke_lock_tokens()),
        wait(3, |app| !app.get_module_loaded()),
        shot("55-switched-off"),
        expect("Switched off, a module is let go", |app| !app.get_module_loaded() && app.get_modules().iter().filter(|m| !m.on).count() == 1 && token_line(app, "My certificates").is_some()),
    ];

    let steps = Rc::new(steps);
    let index = Rc::new(std::cell::Cell::new(0usize));
    let timer = slint::Timer::default();
    let weak = window.as_weak();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        let Some(window) = weak.upgrade() else { return };
        // Wait for the worker to finish what the last step started.
        let app = window.global::<App>();
        if app.get_busy() || awaited.get().is_some_and(|(until, holds)| std::time::Instant::now() < until && !holds(&app)) {
            return;
        }
        awaited.set(None);
        let i = index.get();
        if i >= steps.len() {
            slint::quit_event_loop().unwrap();
            return;
        }
        steps[i](&window);
        index.set(i + 1);
    });
    slint::run_event_loop().unwrap();
    drop(window);

    // The first start: no settings yet, and the YubiKey still plugged in.
    std::fs::remove_dir_all(dir.join("config")).unwrap();
    let window = pkcs11_manager::app::build_with(None, dir.join("usb"), Box::new(windows.clone())).unwrap();
    window.show().unwrap();
    let first_start = expect("At the first start the module for the YubiKey is loaded", |app| app.get_module_loaded() && app.get_module_path().ends_with("/libykcs11.so"));
    let weak = window.as_weak();
    slint::Timer::single_shot(Duration::from_secs(4), move || {
        first_start(&weak.unwrap());
        slint::quit_event_loop().unwrap();
    });
    slint::run_event_loop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    if failures.get() > 0 {
        eprintln!("{} checks failed", failures.get());
        std::process::exit(1);
    }
}
