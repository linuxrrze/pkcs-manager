fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_bundled_translations("lang")
        // One entry per text, shared with the messages made in Rust (src/i18n.rs)
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    println!("cargo:rerun-if-changed=lang");
    slint_build::compile_with_config("ui/app.slint", config).expect("Slint UI failed to compile");
    #[cfg(windows)]
    describe_program();
}

/// Gives the program its icon and what Windows shows about it.
#[cfg(windows)]
fn describe_program() {
    println!("cargo:rerun-if-changed=assets/pkcs11-manager.ico");
    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon("assets/pkcs11-manager.ico")
        .set("ProductName", "PKCS#11 Manager")
        // The name in the task manager
        .set("FileDescription", "PKCS#11 Manager")
        .set("OriginalFilename", "pkcs11-manager.exe")
        .set("LegalCopyright", "2026 Marcel Ritter, GPL-3.0-only");
    resource.compile_for("pkcs11-manager").expect("the program's icon is built in");
}
