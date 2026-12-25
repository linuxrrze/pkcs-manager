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
use std::time::Duration;

use pkcs11_manager::backend::Backend;
use pkcs11_manager::model::{CsrRequest, KeySpec};
use pkcs11_manager::{App, AppWindow, RequestFields};
use slint::ComponentHandle;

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
    openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650", "-subj", "/CN=Example University Mail CA/O=Example University/C=DE"]);

    let mut backend = Backend::new();
    backend.load_module(module).unwrap();
    let slot = backend.slots().unwrap()[0].slot_id;
    backend.init_token(slot, "87654321", "MailCraft", "123456").unwrap();
    let slot = backend.slots().unwrap().iter().find(|s| s.token.as_ref().is_some_and(|t| t.label == "MailCraft")).unwrap().slot_id;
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
    std::fs::write(dir.join("other.ext"), "authorityInfoAccess = caIssuers;URI:http://127.0.0.1:9/ca.cer\n").unwrap();
    openssl(dir, &["x509", "-req", "-in", "current.csr", "-CA", "other.pem", "-CAkey", "other.key", "-CAcreateserial", "-days", "900", "-copy_extensions", "copyall", "-extfile", "other.ext", "-out", "elsewhere.pem"]);
    // A key that waits for its certificate
    backend.generate_key_pair(slot, KeySpec::Rsa(2048), "New key for 2027", false).unwrap();
    // A certificate whose pairing is broken
    let view = backend.token_view(slot).unwrap();
    let old = view.certs.iter().find(|c| c.label == "Ada Lovelace 2024").unwrap();
    backend.update_objects(slot, &[old.uid], None, Some(&[0x2a])).unwrap();
    backend.unload();
}

/// The pictures of `docs/usage.md`: the step they are taken at, and their name there.
const DOCS: [(&str, &str); 14] = [
    ("01-choose-module", "choose-module"),
    ("02-locked", "locked"),
    ("05-self-test", "key-test"),
    ("07-not-paired", "not-paired"),
    ("10-keys", "keys"),
    ("11-token", "token"),
    ("12-generate-dialog", "new-key"),
    ("13-request-dialog", "request"),
    ("15-request-result", "request-result"),
    ("16-import-p12-dialog", "import-p12"),
    ("18-init-dialog", "initialise"),
    ("21-renew-dialog", "renew"),
    ("27-export-key-dialog", "export-public-key"),
    ("34-import-certificate-dialog", "import-certificate"),
];
const DOCS_MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";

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
    std::env::set_var("PKCS11_MODULE_PATH", dir.join("libykcs11.so"));
    if docs {
        // In the guide the example authority is one the computer trusts.
        std::env::set_var("SSL_CERT_FILE", dir.join("ca.pem"));
    }

    let window = pkcs11_manager::app::build_with(None, dir.join("usb")).unwrap();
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
    use slint::Model;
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
                let found = pkcs11_manager::ModuleItem { name: "SoftHSM 2 (software token)".into(), path: DOCS_MODULE.into(), suits: "".into() };
                let others = [("OpenSC (smartcards, Nitrokey, YubiKey PIV)", "opensc-pkcs11.so", ""), ("YubiKey PIV (YKCS11)", "libykcs11.so", "YubiKey")];
                let others = others.map(|(name, file, suits)| pkcs11_manager::ModuleItem { name: name.into(), path: format!("/usr/lib/x86_64-linux-gnu/{file}").into(), suits: suits.into() });
                w.global::<App>().set_modules(slint::ModelRc::new(slint::VecModel::from(others.into_iter().chain([found]).collect::<Vec<_>>())));
            }
        }),
        shot("01-choose-module"),
        Box::new(move |w| w.global::<App>().invoke_load_module(module_for_step.as_str().into())),
        shot("02-locked"),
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
        Box::new(|w| w.window().set_size(slint::LogicalSize::new(1240.0, 800.0))),
        Box::new(|w| w.global::<App>().set_selected_cert(1)),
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
            app.invoke_open("import-p12".into());
        }),
        shot("16-import-p12-dialog"),
        Box::new(|w| w.global::<App>().invoke_open("delete-cert".into())),
        shot("17-delete-dialog"),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_edit_kind("so".into());
            app.invoke_open("init".into());
        }),
        shot("18-init-dialog"),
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
            app.set_picked_path("~/Downloads/Ada_Lovelace.pem".into());
            app.invoke_open("import-cert".into());
        }),
        shot("34-import-certificate-dialog"),
        Box::new(|w| w.global::<App>().invoke_close()),

        // The keyboard alone. Tab order in the main window: refresh, the two tokens, change
        // module, lock, the three tabs, then the view.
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
            // From the Keys tab on: Token tab, the three buttons, the search, the list
            keys(w, &[Tab; 6]);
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
            // Back over the list, the search and two buttons to New request
            keys(w, &[Key::Backtab; 5]);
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
        // (Tabbing into a field selects its text, so the "b" replaced the "K".)
        expect("Enter confirms the dialog", |app| app.get_dialog() == "csr" && app.get_csr_fields().name == "b"),
        shot("44-request-after-keyboard"),
        Box::new(|w| key(w, Key::Escape)),
        expect("Escape closes the dialog", |app| app.get_dialog().is_empty()),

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
            // MailCraft's command, copy
            w.global::<App>().set_selected_cert(0);
            keys(w, &[Tab; 9]);
            key(w, " ");
        }),
        expect("Space on Copy as PEM", |app| app.get_status() == pkcs11_manager::i18n::tr("The certificate was copied as PEM text.")),
        Box::new(|w| {
            key_with_control(w, "f");
            key_with_control(w, "v");
        }),
        expect("The certificate is on the clipboard", |app| app.get_search().starts_with("-----BEGIN CERTIFICATE-----")),
        Box::new(|w| key(w, Key::Escape)),
        Box::new(move |w| w.global::<App>().invoke_import_certificate(elsewhere.as_str().into(), "".into())),
        shot("47-issuer-missing"),
        expect("A missing issuer is offered", |app| app.get_certs().row_data(app.get_selected_cert() as usize).is_some_and(|c| c.can_fetch_issuer)),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_fetch_issuers(app.get_certs().row_data(app.get_selected_cert() as usize).unwrap().uid);
        }),
        shot("48-issuer-unreachable"),
        expect("A failed download is reported", |app| app.get_status().contains("127.0.0.1") && app.get_status_level() == 4),
        Box::new(|w| w.global::<App>().invoke_logout()),
        shot("19-locked-again"),
        Box::new(|w| w.global::<App>().set_choosing_module(true)),
        shot("20-change-module"),
        // A YubiKey is plugged in while SoftHSM is loaded. Its module is not installed at first,
        // then it is (a copy of SoftHSM stands in for it).
        Box::new({
            let dir = dir.clone();
            move |w| {
                w.global::<App>().set_choosing_module(false);
                plug_in_yubikey(&dir);
            }
        }),
        wait(12, |app| !app.get_offer().is_empty()),
        shot("49-module-missing"),
        expect("A missing module is named", |app| app.get_offer().contains("ykcs11") && app.get_offer_module().is_empty() && !app.get_missing_modules().is_empty()),
        Box::new({
            let (dir, module) = (dir.clone(), module.clone());
            move |_| {
                std::fs::copy(&module, dir.join("libykcs11.so")).unwrap();
            }
        }),
        wait(12, |app| !app.get_offer_module().is_empty()),
        shot("50-switch-offered"),
        expect("The right module is offered", |app| app.get_offer_module().ends_with("/libykcs11.so") && app.get_missing_modules().is_empty()),
        Box::new(|w| w.global::<App>().invoke_dismiss_offer()),
        wait(6, |_| false),
        expect("The offer stays dismissed", |app| app.get_offer().is_empty()),
        Box::new({
            let dir = dir.clone();
            move |_| std::fs::remove_dir_all(dir.join("usb")).unwrap()
        }),
        wait(12, |app| app.get_modules().iter().all(|m| m.suits.is_empty())),
        Box::new({
            let dir = dir.clone();
            move |_| plug_in_yubikey(&dir)
        }),
        wait(12, |app| !app.get_offer().is_empty()),
        expect("Plugged in again, it is offered again", |app| app.get_offer_module().ends_with("/libykcs11.so")),
        Box::new(|w| w.global::<App>().set_choosing_module(true)),
        shot("51-recommended"),
        expect("Its module is recommended", |app| app.get_modules().iter().any(|m| m.suits == "YubiKey" && m.path.ends_with("/libykcs11.so"))),
        Box::new(|w| {
            let app = w.global::<App>();
            app.set_choosing_module(false);
            app.invoke_load_module(app.get_offer_module());
        }),
        wait(6, |_| false),
        expect("After switching nothing is offered", |app| app.get_module_path().ends_with("/libykcs11.so") && app.get_offer().is_empty() && app.get_status_level() == 0),
        shot("52-switched"),
    ];

    let steps = Rc::new(steps);
    let index = Rc::new(std::cell::Cell::new(0usize));
    let timer = slint::Timer::default();
    let weak = window.as_weak();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(350), move || {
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
    let window = pkcs11_manager::app::build_with(None, dir.join("usb")).unwrap();
    window.show().unwrap();
    let first_start = expect("At the first start the module for the YubiKey is loaded", |app| app.get_module_loaded() && app.get_module_path().ends_with("/libykcs11.so"));
    let weak = window.as_weak();
    slint::Timer::single_shot(Duration::from_secs(2), move || {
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
