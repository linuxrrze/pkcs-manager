//! Drives the real window against a SoftHSM token and saves screenshots of each view.
//!
//!     xvfb-run -a cargo run --example shots -- /path/to/libsofthsm2.so out-dir
//!
//! Needs `openssl`. Uses a throwaway token directory and settings directory.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::Duration;

use hsm_manager::backend::Backend;
use hsm_manager::model::{CsrRequest, KeySpec};
use hsm_manager::{App, AppWindow, RequestFields};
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
    // A key that waits for its certificate
    backend.generate_key_pair(slot, KeySpec::Rsa(2048), "New key for 2027", false).unwrap();
    // A certificate whose pairing is broken
    let view = backend.token_view(slot).unwrap();
    let old = view.certs.iter().find(|c| c.label == "Ada Lovelace 2024").unwrap();
    backend.update_objects(slot, &[old.uid], None, Some(&[0x2a])).unwrap();
    backend.unload();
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
    std::fs::create_dir_all(&out).unwrap();
    let dir = std::env::temp_dir().join(format!("hsm-manager-shots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    prepare(&module, &dir);

    let window = hsm_manager::app::build(None).unwrap();
    window.window().set_size(slint::LogicalSize::new(1240.0, 800.0));
    window.show().unwrap();

    type Step = Box<dyn Fn(&AppWindow)>;
    let shot = |name: &'static str| -> Step {
        let out = out.clone();
        Box::new(move |w: &AppWindow| {
            let buffer = w.window().take_snapshot().expect("snapshot");
            image::save_buffer(out.join(format!("{name}.png")), buffer.as_bytes(), buffer.width(), buffer.height(), image::ColorType::Rgba8).unwrap();
            let app = w.global::<App>();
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
    let module_for_step = module.clone();
    let steps: Vec<Step> = vec![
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
        }),
        shot("05-self-test"),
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
        Box::new(|w| w.global::<App>().invoke_generate_key(3, "Grace Hopper".into(), true, false)),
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
        expect("A wrong PIN for the key stays in its dialog", |app| app.get_dialog() == "key-pin" && app.get_dialog_error() == "The PIN is wrong."),
        Box::new(|w| {
            let app = w.global::<App>();
            app.invoke_run_self_test(app.get_target(), "123456".into());
        }),
        shot("33-key-pin-tested"),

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
            // From the Keys tab on: Token tab, the three buttons, the list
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
            // Back over the list and two buttons to New request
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
        // (Tabbing into a field selects its text, so the "b" replaced the "K".)
        expect("Enter confirms the dialog", |app| app.get_dialog() == "csr" && app.get_csr_fields().name == "b"),
        shot("44-request-after-keyboard"),
        Box::new(|w| key(w, Key::Escape)),
        expect("Escape closes the dialog", |app| app.get_dialog().is_empty()),
        Box::new(|w| w.global::<App>().invoke_logout()),
        shot("19-locked-again"),
        Box::new(|w| w.global::<App>().set_choosing_module(true)),
        shot("20-change-module"),
    ];

    let steps = Rc::new(steps);
    let index = Rc::new(std::cell::Cell::new(0usize));
    let timer = slint::Timer::default();
    let weak = window.as_weak();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(700), move || {
        let Some(window) = weak.upgrade() else { return };
        // Wait for the worker to finish what the last step started.
        if window.global::<App>().get_busy() {
            return;
        }
        let i = index.get();
        if i >= steps.len() {
            slint::quit_event_loop().unwrap();
            return;
        }
        steps[i](&window);
        index.set(i + 1);
    });
    slint::run_event_loop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    if failures.get() > 0 {
        eprintln!("{} keyboard checks failed", failures.get());
        std::process::exit(1);
    }
}
