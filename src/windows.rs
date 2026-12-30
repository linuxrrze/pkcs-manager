//! What the program asks Windows for: the language, the region, plugged-in devices and the
//! certificate stores. On Linux files and the environment have these.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_GETIDLIST_FILTER_CLASS, CM_GETIDLIST_FILTER_ENUMERATOR, CM_GETIDLIST_FILTER_PRESENT, CR_SUCCESS,
};
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, CRYPT_E_NOT_FOUND, HMODULE};
use windows_sys::Win32::Globalization::{GetUserDefaultLocaleName, GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty, CertGetEnhancedKeyUsage, CertOpenSystemStoreW, CERT_CONTEXT, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG,
    CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID, CRYPT_KEY_PROV_INFO, CTL_USAGE,
};
use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
use windows_sys::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX};
use windows_sys::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR};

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

/// The user's own certificates. Their keys are not touched, so nothing asks for a PIN.
pub fn personal() -> Vec<personal::Certificate> {
    certificates("MY", |certificate, der| {
        // SAFETY: the certificate is one from the store, valid during the call. Windows gives
        // the name as a text that ends with a zero, and the key's place as a structure whose
        // texts are in the same buffer.
        unsafe {
            let name = property(certificate, CERT_FRIENDLY_NAME_PROP_ID).map(|buffer| text(buffer.as_ptr().cast())).unwrap_or_default();
            let key = property(certificate, CERT_KEY_PROV_INFO_PROP_ID).map(|buffer| text((*buffer.as_ptr().cast::<CRYPT_KEY_PROV_INFO>()).pwszProvName));
            Some(personal::Certificate { der, name, key })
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
        assert!(own.key.as_ref().is_some_and(|k| k.contains("Provider")), "{:?}", own.key);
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
}
