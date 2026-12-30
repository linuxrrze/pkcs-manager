//! What the program asks Windows for: the language, the region, plugged-in devices and the
//! certificate stores. On Linux files and the environment have these.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_GETIDLIST_FILTER_CLASS, CM_GETIDLIST_FILTER_ENUMERATOR, CM_GETIDLIST_FILTER_PRESENT, CR_SUCCESS,
};
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, CRYPT_E_NOT_FOUND, ERROR_INVALID_PASSWORD, HMODULE, NTE_BAD_KEYSET};
use windows_sys::Win32::Globalization::{GetUserDefaultLocaleName, GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
use windows_sys::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertAddEncodedCertificateToStore, CertCloseStore, CertDeleteCertificateFromStore, CertDuplicateCertificateContext, CertEnumCertificatesInStore,
    CertFreeCertificateContext, CertGetCertificateContextProperty, CertGetEnhancedKeyUsage, CertOpenSystemStoreW, CertSetCertificateContextProperty, CryptAcquireContextW,
    CryptFindCertificateKeyProvInfo, NCryptDeleteKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, PFXImportCertStore, CERT_CONTEXT, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG,
    CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID, CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_ADD_USE_EXISTING, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, CRYPT_DELETEKEYSET,
    CRYPT_FIND_SILENT_KEYSET_FLAG, CRYPT_FIND_USER_KEYSET_FLAG, CRYPT_INTEGER_BLOB, CRYPT_KEY_PROV_INFO, CRYPT_MACHINE_KEYSET, CRYPT_USER_KEYSET, CTL_USAGE, HCERTSTORE, X509_ASN_ENCODING,
};
use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
use windows_sys::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX};
use windows_sys::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR};

use zeroize::Zeroizing;

use crate::i18n::tr;
use crate::personal;

/// The setup class of smartcard readers and of tokens that act like one.
const SMARTCARD_READERS: &str = "{50dd5230-ba8a-11d1-bf5d-0000f805f530}";
/// The purpose "e-mail protection"
const MAIL: &[u8] = b"1.3.6.1.5.5.7.3.4";

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// The texts in a buffer where each ends with a zero.
fn texts(buffer: &[u16]) -> Vec<String> {
    buffer.split(|c| *c == 0).filter(|t| !t.is_empty()).map(String::from_utf16_lossy).collect()
}

/// The languages the user reads, such as `de-DE`, the preferred one first.
pub fn languages() -> Vec<String> {
    let (mut count, mut length) = (0, 0);
    // SAFETY: without a buffer the call only tells the length needed; then the buffer has it.
    unsafe {
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, null_mut(), &mut length) == 0 {
            return Vec::new();
        }
        let mut buffer = vec![0u16; length as usize];
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, buffer.as_mut_ptr(), &mut length) == 0 {
            return Vec::new();
        }
        texts(&buffer)
    }
}

/// The region whose form of dates the user chose, such as `en-GB`.
pub fn region() -> Option<String> {
    let mut buffer = [0u16; 85]; // LOCALE_NAME_MAX_LENGTH
    // SAFETY: the buffer has the length given.
    unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
    texts(&buffer).into_iter().next()
}

fn device_ids(filter: &str, kind: u32) -> Vec<String> {
    let (filter, flags) = (wide(filter), kind | CM_GETIDLIST_FILTER_PRESENT);
    // Something may be plugged in between the two calls: the buffer is too small then.
    for _ in 0..3 {
        let mut length = 0;
        // SAFETY: the filter ends with a zero, and the buffer has the length given.
        unsafe {
            if CM_Get_Device_ID_List_SizeW(&mut length, filter.as_ptr(), flags) != CR_SUCCESS {
                return Vec::new();
            }
            let mut buffer = vec![0u16; length as usize];
            if CM_Get_Device_ID_ListW(filter.as_ptr(), buffer.as_mut_ptr(), length, flags) == CR_SUCCESS {
                return texts(&buffer);
            }
        }
    }
    Vec::new()
}

/// The USB devices that are plugged in, as `USB\VID_1050&PID_0407\…`.
pub fn usb_devices() -> Vec<String> {
    device_ids("USB", CM_GETIDLIST_FILTER_ENUMERATOR)
}

/// The smartcard readers that are plugged in, in the same form.
pub fn smartcard_readers() -> Vec<String> {
    device_ids(SMARTCARD_READERS, CM_GETIDLIST_FILTER_CLASS)
}

/// What `read` makes of each certificate in the user's store of this name, which on Windows
/// includes the computer's. `read` gets the certificate, valid only during the call, and its DER.
fn certificates<T>(store: &str, read: impl Fn(*const CERT_CONTEXT, Vec<u8>) -> Option<T>) -> Vec<T> {
    let mut found = Vec::new();
    // SAFETY: the store is open until the end. Each certificate is valid until it is given
    // back for the next one, and is only read before that.
    unsafe {
        let store = CertOpenSystemStoreW(0, wide(store).as_ptr());
        if store.is_null() {
            return found;
        }
        let mut certificate = CertEnumCertificatesInStore(store, null());
        while !certificate.is_null() {
            let c = &*certificate;
            if !c.pbCertEncoded.is_null() {
                found.extend(read(certificate, std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()));
            }
            certificate = CertEnumCertificatesInStore(store, certificate);
        }
        CertCloseStore(store, 0);
    }
    found
}

/// The certificates this computer must not trust, whatever other store they are in.
fn distrusted() -> Vec<Vec<u8>> {
    certificates("Disallowed", |_, der| Some(der))
}

/// The authorities in the user's and the computer's store of trusted roots that Windows
/// accepts for mail, as DER.
pub fn mail_roots() -> Vec<Vec<u8>> {
    let distrusted = distrusted();
    // SAFETY: the certificate is one from the store, valid during the call.
    certificates("ROOT", |certificate, der| (!distrusted.contains(&der) && unsafe { is_for_mail(certificate) }).then_some(der))
}

/// The intermediate authorities Windows knows, as DER.
pub fn intermediates() -> Vec<Vec<u8>> {
    let distrusted = distrusted();
    certificates("CA", |_, der| (!distrusted.contains(&der)).then_some(der))
}

/// The user's certificates in Windows.
pub struct UserStore;

/// One of the user's stores, open for reading and writing.
struct Open(HCERTSTORE);

impl Open {
    fn new(name: &str) -> Result<Open, String> {
        // SAFETY: the name ends with a zero.
        let store = unsafe { CertOpenSystemStoreW(0, wide(name).as_ptr()) };
        if store.is_null() { Err(last_error()) } else { Ok(Open(store)) }
    }

    /// The certificate with this content.
    fn find(&self, der: &[u8]) -> Option<Context> {
        // SAFETY: each certificate is valid until it is given back for the next one. The one
        // found is kept, and given back when the `Context` goes.
        unsafe {
            let mut certificate = CertEnumCertificatesInStore(self.0, null());
            while !certificate.is_null() {
                if encoded(certificate) == der {
                    return Some(Context(certificate));
                }
                certificate = CertEnumCertificatesInStore(self.0, certificate);
            }
        }
        None
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: it is open, and closed once. Certificates still held keep what they need.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// A certificate held on to.
struct Context(*const CERT_CONTEXT);

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: it is valid, and given back once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// What Windows says about the call that just failed.
fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

/// # Safety
/// The certificate must be a valid one, and stay so while the result is used.
unsafe fn encoded<'a>(certificate: *const CERT_CONTEXT) -> &'a [u8] {
    let c = &*certificate;
    if c.pbCertEncoded.is_null() { &[] } else { std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize) }
}

/// Where the private key of a certificate is, if Windows knows one.
///
/// # Safety
/// The certificate must be a valid one.
unsafe fn key_of(certificate: *const CERT_CONTEXT) -> Option<personal::Key> {
    // The structure's texts are in the same buffer, and end with a zero.
    let buffer = property(certificate, CERT_KEY_PROV_INFO_PROP_ID)?;
    let info = &*buffer.as_ptr().cast::<CRYPT_KEY_PROV_INFO>();
    Some(personal::Key { provider: text(info.pwszProvName), container: text(info.pwszContainerName) })
}

/// Deletes the private key of a certificate for good. One that is gone already is no error.
///
/// # Safety
/// The certificate must be a valid one.
unsafe fn delete_key(certificate: *const CERT_CONTEXT) -> Result<(), String> {
    let Some(buffer) = property(certificate, CERT_KEY_PROV_INFO_PROP_ID) else { return Ok(()) };
    let info = &*buffer.as_ptr().cast::<CRYPT_KEY_PROV_INFO>();
    // Without a name it would be the default key, which may be another one.
    if text(info.pwszContainerName).is_empty() {
        return Err(tr("Windows does not say which private key it is.").into());
    }
    // The flag for a key of the computer instead of the user is the same in both interfaces.
    let machine = info.dwFlags & CRYPT_MACHINE_KEYSET;
    let result = if info.dwProvType != 0 {
        // The older interface. Nothing is opened: there is no handle to give back.
        let mut handle = 0;
        if CryptAcquireContextW(&mut handle, info.pwszContainerName, info.pwszProvName, info.dwProvType, CRYPT_DELETEKEYSET | machine) != 0 { 0 } else { GetLastError() as i32 }
    } else {
        let (mut provider, mut key) = (0, 0);
        let mut result = NCryptOpenStorageProvider(&mut provider, info.pwszProvName, 0);
        if result == 0 {
            result = NCryptOpenKey(provider, &mut key, info.pwszContainerName, info.dwKeySpec, machine);
            if result == 0 {
                // This also gives the key's handle back, if it works.
                result = NCryptDeleteKey(key, 0);
                if result != 0 {
                    NCryptFreeObject(key);
                }
            }
            NCryptFreeObject(provider);
        }
        result
    };
    if result == 0 || result == NTE_BAD_KEYSET { Ok(()) } else { Err(std::io::Error::from_raw_os_error(result).to_string()) }
}

impl personal::Store for UserStore {
    fn exists(&self) -> bool {
        true
    }

    fn read(&self) -> Vec<personal::Certificate> {
        personal()
    }

    fn intermediates(&self) -> Vec<Vec<u8>> {
        intermediates()
    }

    fn add_with_keys(&self, file: &[u8], password: &str, chosen: &[Vec<u8>]) -> Result<(), String> {
        let mine = Open::new("MY")?;
        let before: Vec<personal::Key> = personal().into_iter().filter_map(|c| c.key).collect();
        let secret = Zeroizing::new(wide(password));
        let blob = CRYPT_INTEGER_BLOB { cbData: file.len() as u32, pbData: file.as_ptr().cast_mut() };
        // SAFETY: the file is only read, and the password ends with a zero. The certificates
        // are held by `imported` or by a `Context` while they are used.
        unsafe {
            // This puts all keys of the file into the user's key store, not to be exported
            // again. It overwrites none: one of the same name is an error.
            let mut imported = PFXImportCertStore(&blob, secret.as_ptr(), CRYPT_USER_KEYSET);
            if imported.is_null() && password.is_empty() {
                // An empty password and none are not the same.
                imported = PFXImportCertStore(&blob, null(), CRYPT_USER_KEYSET);
            }
            if imported.is_null() {
                if GetLastError() == ERROR_INVALID_PASSWORD {
                    return Err(tr("The file could not be opened: wrong password, or the file is damaged.").into());
                }
                return Err(tr!("Windows did not take the private key: {0}", last_error()));
            }
            let imported = Open(imported);
            let mut found = Vec::new();
            let mut certificate = CertEnumCertificatesInStore(imported.0, null());
            while !certificate.is_null() {
                found.push(Context(CertDuplicateCertificateContext(certificate)));
                certificate = CertEnumCertificatesInStore(imported.0, certificate);
            }

            let mut failed = None;
            // The keys that stay: those of before, and those a certificate now has.
            let mut kept = before;
            for certificate in &found {
                if !chosen.iter().any(|der| der == encoded(certificate.0)) {
                    continue;
                }
                if CertAddCertificateContextToStore(mine.0, certificate.0, CERT_STORE_ADD_REPLACE_EXISTING, null_mut()) == 0 {
                    failed.get_or_insert_with(last_error);
                } else {
                    kept.extend(key_of(certificate.0));
                }
            }
            for certificate in &found {
                if key_of(certificate.0).is_some_and(|key| !kept.iter().any(|k| k.container.eq_ignore_ascii_case(&key.container))) {
                    if let Err(error) = delete_key(certificate.0) {
                        failed.get_or_insert(error);
                    }
                }
            }
            if let Some(error) = failed {
                return Err(tr!("Windows did not take everything: {0}", error));
            }
        }
        // The file may not say which key is whose.
        for der in chosen {
            self.add(der, personal::Place::Personal)?;
        }
        let now = personal();
        if chosen.iter().all(|der| now.iter().any(|c| c.der == *der && c.key.is_some())) {
            Ok(())
        } else {
            Err(tr("Windows took the certificate, but does not find its private key.").into())
        }
    }

    fn add(&self, der: &[u8], place: personal::Place) -> Result<(), String> {
        let store = Open::new(match place {
            personal::Place::Personal => "MY",
            personal::Place::Intermediate => "CA",
        })?;
        let mut added = null_mut();
        // SAFETY: the certificate is read with its length. The one in the store is given back
        // when `added` goes.
        unsafe {
            if CertAddEncodedCertificateToStore(store.0, X509_ASN_ENCODING, der.as_ptr(), der.len() as u32, CERT_STORE_ADD_USE_EXISTING, &mut added) == 0 {
                return Err(last_error());
            }
            let added = Context(added);
            if place == personal::Place::Personal && key_of(added.0).is_none() {
                // Looks among the user's keys, and notes the right one with the certificate.
                // It is no error that there is none.
                CryptFindCertificateKeyProvInfo(added.0, CRYPT_FIND_USER_KEYSET_FLAG | CRYPT_FIND_SILENT_KEYSET_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, null());
            }
        }
        Ok(())
    }

    fn rename(&self, der: &[u8], name: &str) -> Result<(), String> {
        let store = Open::new("MY")?;
        let certificate = store.find(der).ok_or_else(personal::gone)?;
        let mut name = wide(name);
        let blob = CRYPT_INTEGER_BLOB { cbData: size_of_val(name.as_slice()) as u32, pbData: name.as_mut_ptr().cast() };
        // SAFETY: the certificate is held, and the name is copied with its length in bytes.
        if unsafe { CertSetCertificateContextProperty(certificate.0, CERT_FRIENDLY_NAME_PROP_ID, 0, (&raw const blob).cast()) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn delete(&self, der: &[u8], with_key: bool) -> Result<(), String> {
        let store = Open::new("MY")?;
        let certificate = store.find(der).ok_or_else(personal::gone)?;
        // SAFETY: the certificate is held. Deleting gives back what it gets, so it gets a
        // reference of its own.
        unsafe {
            if with_key {
                delete_key(certificate.0)?;
            }
            if CertDeleteCertificateFromStore(CertDuplicateCertificateContext(certificate.0)) == 0 {
                return Err(last_error());
            }
        }
        Ok(())
    }
}

/// The user's own certificates. Their keys are not touched, so nothing asks for a PIN.
pub fn personal() -> Vec<personal::Certificate> {
    certificates("MY", |certificate, der| {
        // SAFETY: the certificate is one from the store, valid during the call. Windows gives
        // the name as a text that ends with a zero.
        unsafe {
            let name = property(certificate, CERT_FRIENDLY_NAME_PROP_ID).map(|buffer| text(buffer.as_ptr().cast())).unwrap_or_default();
            Some(personal::Certificate { der, name, key: key_of(certificate) })
        }
    })
}

/// What Windows keeps beside a certificate under this number, in units of 8 bytes, as it may
/// start with a pointer. The buffer ends with a zero.
///
/// # Safety
/// The certificate must be a valid one from a store.
unsafe fn property(certificate: *const CERT_CONTEXT, which: u32) -> Option<Vec<u64>> {
    let mut length = 0u32;
    if CertGetCertificateContextProperty(certificate, which, null_mut(), &mut length) == 0 {
        return None;
    }
    let mut buffer = vec![0u64; (length as usize).max(size_of::<CRYPT_KEY_PROV_INFO>()).div_ceil(8) + 1];
    (CertGetCertificateContextProperty(certificate, which, buffer.as_mut_ptr().cast(), &mut length) != 0).then_some(buffer)
}

/// # Safety
/// `start` must be null or point to a text that ends with a zero.
unsafe fn text(start: *const u16) -> String {
    if start.is_null() {
        return String::new();
    }
    let length = (0..).take_while(|i| *start.add(*i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(start, length))
}

/// Whether the store limits the authority to purposes without mail. Without a limit it is
/// trusted for everything.
///
/// # Safety
/// The certificate must be a valid one from a store.
unsafe fn is_for_mail(certificate: *const CERT_CONTEXT) -> bool {
    let mut length = 0u32;
    if CertGetEnhancedKeyUsage(certificate, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, null_mut(), &mut length) == 0 {
        return GetLastError() == CRYPT_E_NOT_FOUND as u32;
    }
    // In units of 8 bytes, as the structure at the start holds a pointer
    let mut buffer = vec![0u64; (length as usize).div_ceil(8).max(size_of::<CTL_USAGE>().div_ceil(8))];
    let usage = buffer.as_mut_ptr().cast::<CTL_USAGE>();
    if CertGetEnhancedKeyUsage(certificate, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, usage, &mut length) == 0 {
        return GetLastError() == CRYPT_E_NOT_FOUND as u32;
    }
    let usage = &*usage;
    if usage.cUsageIdentifier == 0 {
        // Either no limit, or no purpose at all
        return GetLastError() == CRYPT_E_NOT_FOUND as u32;
    }
    std::slice::from_raw_parts(usage.rgpszUsageIdentifier, usage.cUsageIdentifier as usize).iter().any(|purpose| std::ffi::CStr::from_ptr(purpose.cast()).to_bytes() == MAIL)
}

/// A library held loaded together with those it needs from its own directory. Windows does
/// not look there by itself, and Yubico's module needs `libykpiv.dll` from beside it.
pub struct Held(HMODULE);

impl Held {
    /// `path` must be absolute. If it cannot be loaded, whoever loads it next learns why.
    pub fn new(path: &Path) -> Held {
        // SAFETY: the path ends with a zero. Loading runs the module's code, as loading it always does.
        Held(unsafe { LoadLibraryExW(wide(path).as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: it was loaded in `new`, and is given back once.
            unsafe { FreeLibrary(self.0) };
        }
    }
}

/// After a crash Windows must not keep a copy of the memory, nor show a message of its own.
pub fn no_crash_reports() {
    // SAFETY: the call only sets a flag of this process, which those it starts inherit.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
}

/// Lets what is printed appear in the console the program was started from, if there is one.
pub fn use_console() {
    // SAFETY: no memory is involved. Without a console it fails, and nothing changes.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certinfo;
    use crate::model::{FoundIn, Verdict};
    use crate::trust::TrustStore;

    /// Needs the certificates that the CI job puts into the stores.
    #[test]
    #[ignore = "needs certificates in the user's stores"]
    fn the_stores_are_read() {
        let named = |der: &Vec<u8>, name: &str| certinfo::parse(der).is_ok_and(|i| i.common_name == name);
        let found = personal();
        let own = found.iter().find(|c| named(&c.der, "Store Test Mail")).expect("the user's certificate");
        assert_eq!(own.name, "Test for mail");
        assert!(own.key.as_ref().is_some_and(|k| k.provider.contains("Provider") && !k.container.is_empty()), "{:?}", own.key);
        let public = found.iter().find(|c| named(&c.der, "Store Test Public")).expect("the one without a key");
        assert_eq!(public.key, None);
        assert!(intermediates().iter().any(|der| named(der, "Store Test Intermediate")));

        let view = personal::view(std::slice::from_ref(own), &TrustStore::system(), certinfo::now());
        let cert = &view.certs[0];
        assert!(matches!(cert.verdict, Verdict::Ready | Verdict::ReadyWithWarnings), "{:#?}", cert.checks);
        assert_eq!(cert.chain[1].info.common_name, "Store Test Intermediate");
        assert_eq!(cert.chain[1].sources, [FoundIn::WindowsIntermediate]);
        assert!(!mail_roots().is_empty());
    }

    /// Needs `openssl`, and cleans up after itself.
    #[test]
    #[ignore = "writes to the user's stores"]
    fn the_stores_are_written() {
        use crate::personal::{delete, import, key_can_go, Store};
        let dir = std::env::temp_dir().join(format!("pkcs11-manager-stores-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let openssl = |args: &str| {
            let output = std::process::Command::new("openssl").args(args.split(' ')).current_dir(&dir).output().expect("openssl runs");
            assert!(output.status.success(), "openssl {args}: {}", String::from_utf8_lossy(&output.stderr));
        };
        std::fs::write(dir.join("ca.ext"), "basicConstraints = critical,CA:TRUE\n").unwrap();
        std::fs::write(dir.join("mail.ext"), "subjectAltName = email:write@example.org\nextendedKeyUsage = emailProtection\n").unwrap();
        openssl("req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 900 -subj /CN=Write-Root");
        for (name, issuer, extensions, kind) in [("middle", "root", "ca.ext", "rsa:2048"), ("rsa", "middle", "mail.ext", "rsa:2048"), ("ec", "middle", "mail.ext", "ec -pkeyopt ec_paramgen_curve:P-256")] {
            openssl(&format!("req -newkey {kind} -nodes -keyout {name}.key -out {name}.csr -subj /CN=Write-{name}"));
            openssl(&format!("x509 -req -in {name}.csr -CA {issuer}.pem -CAkey {issuer}.key -CAcreateserial -days 800 -extfile {extensions} -out {name}.pem"));
        }
        let chain = ["middle.pem", "root.pem"].map(|f| std::fs::read_to_string(dir.join(f)).unwrap()).concat();
        std::fs::write(dir.join("chain.pem"), chain).unwrap();
        let file = |name: &str| std::fs::read(dir.join(name)).unwrap();
        let der = |name: &str| crate::backend::read_certificates(&file(name)).unwrap().remove(0);
        let (root, middle) = (der("root.pem"), der("middle.pem"));
        let store = UserStore;
        let mine = |der: &Vec<u8>| store.read().into_iter().find(|c| c.der == *der);

        for name in ["rsa", "ec"] {
            openssl(&format!("pkcs12 -export -inkey {name}.key -in {name}.pem -certfile chain.pem -name From-file -passout pass:secret -out {name}.p12"));
            let (p12, own) = (file(&format!("{name}.p12")), der(&format!("{name}.pem")));
            assert!(import(&store, &p12, "wrong", std::slice::from_ref(&own)).is_err());
            assert!(import(&store, &p12, "secret", std::slice::from_ref(&root)).is_err(), "no root");
            assert_eq!(mine(&own), None);

            let imported = import(&store, &p12, "secret", &[own.clone(), middle.clone()]).unwrap();
            assert!(imported.complete, "{}", imported.message);
            let there = mine(&own).expect("the certificate");
            let key = there.key.clone().expect("its key");
            assert!(key_can_go(&store.read(), &there), "{key:?}");
            assert!(intermediates().contains(&middle) && !mail_roots().contains(&root));

            store.rename(&own, "Größe 2").unwrap();
            assert_eq!(mine(&own).unwrap().name, "Größe 2");

            // Without its key, and back to it
            delete(&store, &own, false).unwrap();
            assert_eq!(mine(&own), None);
            import(&store, &file(&format!("{name}.pem")), "", std::slice::from_ref(&own)).unwrap();
            assert_eq!(mine(&own).unwrap().key.map(|k| k.container), Some(key.container), "the {name} key is found again");

            // With its key: then there is none to find
            delete(&store, &own, true).unwrap();
            import(&store, &file(&format!("{name}.pem")), "", std::slice::from_ref(&own)).unwrap();
            assert_eq!(mine(&own).unwrap().key, None, "the {name} key is gone");
            delete(&store, &own, false).unwrap();
            assert!(delete(&store, &own, false).is_err());
        }
        let authorities = Open::new("CA").unwrap();
        let certificate = authorities.find(&middle).unwrap();
        // SAFETY: as in `delete` above.
        assert_ne!(unsafe { CertDeleteCertificateFromStore(CertDuplicateCertificateContext(certificate.0)) }, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
