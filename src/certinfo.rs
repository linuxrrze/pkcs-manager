//! Reading X.509 certificates and judging whether they are fit for S/MIME mail.

use crate::dates::format_date;
use crate::i18n::{tr, translated_list};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::der;
use crate::model::{Finding, bit_length, CertInfo, Check, CsrRequest, KeyAlgorithm, Level, Verdict, ED25519};

/// Certificates that expire within this many days get a warning.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// Parses one DER certificate.
pub fn parse(der_bytes: &[u8]) -> Result<CertInfo, String> {
    let (_, cert) = X509Certificate::from_der(der_bytes).map_err(|e| tr!("not a readable X.509 certificate ({e})", e = e))?;

    let first_text = |mut it: Box<dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue> + '_>| {
        visible(it.next().and_then(|a| a.as_str().ok()).unwrap_or_default())
    };
    let common_name = first_text(Box::new(cert.subject().iter_common_name()));
    let issuer_common_name = {
        let cn = first_text(Box::new(cert.issuer().iter_common_name()));
        if cn.is_empty() {
            first_text(Box::new(cert.issuer().iter_organization()))
        } else {
            cn
        }
    };

    let mut emails: Vec<String> = Vec::new();
    let mut add_email = |email: &str| {
        let email = visible(email.trim());
        if !email.is_empty() && !emails.iter().any(|e| e.eq_ignore_ascii_case(&email)) {
            emails.push(email);
        }
    };
    let mut other_names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::RFC822Name(email) => add_email(email),
                GeneralName::DNSName(dns) => other_names.push(tr!("DNS: {dns}", dns = visible(dns))),
                GeneralName::URI(uri) => other_names.push(tr!("URI: {uri}", uri = visible(uri))),
                _ => {}
            }
        }
    }
    for attribute in cert.subject().iter_email() {
        if let Ok(email) = attribute.as_str() {
            add_email(email);
        }
    }

    let key_algorithm = key_algorithm(&cert);
    let renewal = CsrRequest {
        common_name: common_name.clone(),
        email: emails.join(", "),
        organization: first_text(Box::new(cert.subject().iter_organization())),
        organizational_unit: first_text(Box::new(cert.subject().iter_organizational_unit())),
        locality: first_text(Box::new(cert.subject().iter_locality())),
        state: first_text(Box::new(cert.subject().iter_state_or_province())),
        country: first_text(Box::new(cert.subject().iter_country())),
        smime_extensions: true,
    };

    let key_usage = match cert.key_usage() {
        Ok(Some(usage)) => {
            let u = usage.value;
            let names: Vec<String> = [
                (u.digital_signature(), n!("Digital signature")),
                (u.non_repudiation(), n!("Non-repudiation")),
                (u.key_encipherment(), n!("Key encipherment")),
                (u.data_encipherment(), n!("Data encipherment")),
                (u.key_agreement(), n!("Key agreement")),
                (u.key_cert_sign(), n!("Certificate signing")),
                (u.crl_sign(), n!("CRL signing")),
            ]
            .iter()
            .filter(|(set, _)| *set)
            .map(|(_, name)| name.to_string())
            .collect();
            Some(names)
        }
        _ => None,
    };

    let extended_key_usage = match cert.extended_key_usage() {
        Ok(Some(eku)) => {
            let e = eku.value;
            let mut names: Vec<String> = [
                (e.any, n!("Any purpose")),
                (e.email_protection, n!("E-mail protection")),
                (e.client_auth, n!("Client authentication")),
                (e.server_auth, n!("Server authentication")),
                (e.code_signing, n!("Code signing")),
                (e.time_stamping, n!("Time stamping")),
                (e.ocsp_signing, n!("OCSP signing")),
            ]
            .iter()
            .filter(|(set, _)| *set)
            .map(|(_, name)| name.to_string())
            .collect();
            names.extend(e.other.iter().map(|oid| oid.to_id_string()));
            Some(names)
        }
        _ => None,
    };

    let is_ca = cert.is_ca();
    let subject_der = cert.subject().as_raw().to_vec();
    let issuer_der = cert.issuer().as_raw().to_vec();
    let self_signed = subject_der == issuer_der;

    let mut extra: Vec<(String, String)> = Vec::new();
    if !other_names.is_empty() {
        extra.push((tr("Other names").into(), other_names.join(", ")));
    }
    if let Ok(Some(bc)) = cert.basic_constraints() {
        let text = match (bc.value.ca, bc.value.path_len_constraint) {
            (true, Some(len)) => tr!("Certificate authority, path length {len}", len = len),
            (true, None) => tr("Certificate authority").into(),
            (false, _) => tr("End entity (not a certificate authority)").into(),
        };
        extra.push((tr("Basic constraints").into(), text));
    }
    for extension in cert.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => {
                extra.push((tr("Subject key identifier").into(), colon_hex(id.0)));
            }
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                if let Some(id) = &aki.key_identifier {
                    extra.push((tr("Authority key identifier").into(), colon_hex(id.0)));
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for description in &aia.accessdescs {
                    if let GeneralName::URI(uri) = &description.access_location {
                        let label = match description.access_method.to_id_string().as_str() {
                            "1.3.6.1.5.5.7.48.1" => tr("OCSP responder"),
                            "1.3.6.1.5.5.7.48.2" => tr("Issuer certificate"),
                            _ => tr("Authority information"),
                        };
                        extra.push((label.into(), visible(uri)));
                    }
                }
            }
            ParsedExtension::CRLDistributionPoints(points) => {
                for point in points.iter() {
                    if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                        for name in names {
                            if let GeneralName::URI(uri) = name {
                                extra.push((tr("Revocation list").into(), visible(uri)));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let signature_algorithm = signature_name(&cert.signature_algorithm.algorithm.to_id_string());

    Ok(CertInfo {
        common_name,
        subject: visible(&cert.subject().to_string()),
        issuer: visible(&cert.issuer().to_string()),
        issuer_common_name,
        serial: colon_hex(cert.raw_serial()),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        emails,
        key_algorithm,
        signature_algorithm,
        key_usage,
        extended_key_usage,
        is_ca,
        self_signed,
        sha1: colon_hex(&Sha1::digest(der_bytes)),
        sha256: colon_hex(&Sha256::digest(der_bytes)),
        subject_der,
        issuer_der,
        serial_der: der::tlv(der::INTEGER, cert.raw_serial()),
        extra,
        renewal,
    })
}

/// The public key of a certificate.
pub fn key_algorithm(cert: &X509Certificate<'_>) -> KeyAlgorithm {
    let spki = cert.public_key();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => KeyAlgorithm::Rsa { modulus: strip_zeros(rsa.modulus), exponent: strip_zeros(rsa.exponent) },
        Ok(PublicKey::EC(point)) => {
            // The curve is the algorithm identifier's parameter: SEQ { SEQ { OID, params }, BIT STRING }.
            let params = der::read(spki.raw)
                .and_then(|(outer, _)| outer.children())
                .and_then(|parts| parts.first().ok_or_else(|| "empty".to_string())?.children())
                .ok()
                .and_then(|alg| alg.get(1).map(|p| p.raw.to_vec()))
                .unwrap_or_default();
            KeyAlgorithm::Ec { params, point: point.data().to_vec() }
        }
        _ if spki.algorithm.algorithm.to_id_string() == ED25519 => KeyAlgorithm::Ed25519 { public: spki.subject_public_key.data.to_vec() },
        _ => KeyAlgorithm::Other(match spki.algorithm.algorithm.to_id_string().as_str() {
            "1.3.101.113" => "Ed448".into(),
            "1.2.840.10040.4.1" => "DSA".into(),
            other => other.to_string(),
        }),
    }
}

fn strip_zeros(bytes: &[u8]) -> Vec<u8> {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    bytes[skip..].to_vec()
}

fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => tr("RSA with SHA-1").into(),
        "1.2.840.113549.1.1.11" => tr("RSA with SHA-256").into(),
        "1.2.840.113549.1.1.12" => tr("RSA with SHA-384").into(),
        "1.2.840.113549.1.1.13" => tr("RSA with SHA-512").into(),
        "1.2.840.113549.1.1.10" => "RSA-PSS".into(),
        "1.2.840.10045.4.3.2" => tr("ECDSA with SHA-256").into(),
        "1.2.840.10045.4.3.3" => tr("ECDSA with SHA-384").into(),
        "1.2.840.10045.4.3.4" => tr("ECDSA with SHA-512").into(),
        "1.3.101.112" => "Ed25519".into(),
        other => other.to_string(),
    }
}

/// A text from a certificate or token as it can be shown: characters that are not seen, break
/// the line or turn the direction of writing could make one name look like another.
pub fn visible(text: &str) -> String {
    let hides = |c: char| c.is_control() || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    text.chars().map(|c| if hides(c) { char::REPLACEMENT_CHARACTER } else { c }).collect()
}

/// `AB:CD:EF`.
pub fn colon_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// What the token says about the private key of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPresence {
    /// A private key with the certificate's ID is on the token.
    Present {
        /// Whether its public part equals the certificate's, when that can be told.
        matches: Option<bool>,
        can_sign: bool,
        can_decrypt: bool,
        can_derive: bool,
    },
    /// The token is unlocked and has no private key with the certificate's ID.
    Missing,
    /// Private keys cannot be seen until the token is unlocked.
    Locked,
    /// The certificate is not on a token but in Windows' store, which names a private key for it.
    InWindows,
    /// The same without a private key.
    NotInWindows,
}

/// The checks that need neither the key nor the issuers. What the chain of issuers says is
/// added by [`crate::trust::checks`].
pub fn readiness(info: &CertInfo, key: KeyPresence, now: i64) -> Vec<Check> {
    let mut checks = Vec::new();

    if info.is_ca {
        checks.push(Check::new(
            Level::Info,
            tr("Certificate authority"),
            tr("This certificate belongs to an issuer. Mail programs use it to build the chain; it is not used for signing mail itself."),
        ));
    }

    // Private key
    match key {
        KeyPresence::Present { matches, .. } => match matches {
            Some(true) => checks.push(Check::new(Level::Ok, tr("Private key on the token"), tr("A private key with the same ID is on the token and belongs to this certificate."))),
            Some(false) => checks.push(Check::new(
                Level::Fail,
                tr("Private key does not match"),
                tr("The private key with the same ID has a different public key. Mail signed with it would not verify against this certificate."),
            ).finding(Finding::WrongPrivateKey)),
            None => checks.push(Check::new(
                Level::Ok,
                tr("Private key on the token"),
                tr("A private key with the same ID is on the token. Run the self-test to prove that it belongs to this certificate."),
            )),
        },
        KeyPresence::Missing | KeyPresence::NotInWindows if info.is_ca => {}
        KeyPresence::Missing => checks.push(Check::new(
            Level::Fail,
            tr("No private key"),
            tr("No private key on the token has this certificate's ID. Without it the certificate can neither sign nor decrypt."),
        ).finding(Finding::NoPrivateKey)),
        KeyPresence::InWindows => checks.push(Check::new(Level::Ok, tr("Private key in Windows"), tr("Windows has a private key for this certificate. Whether it works was not tried."))),
        KeyPresence::NotInWindows => checks.push(
            Check::new(Level::Fail, tr("No private key"), tr("Windows knows no private key for this certificate. Without it the certificate can neither sign nor decrypt.")).finding(Finding::NoPrivateKey),
        ),
        KeyPresence::Locked => checks.push(Check::new(Level::Unknown, tr("Private key not visible"), tr("Unlock the token with its PIN to see whether the private key is there."))),
    }

    // Validity
    let day = 86_400;
    if now < info.not_before {
        checks.push(Check::new(Level::Fail, tr("Not valid yet"), tr!("Valid from {0}.", format_date(info.not_before))));
    } else if now > info.not_after {
        checks.push(Check::new(
            Level::Fail,
            tr("Expired"),
            tr!("Expired on {0}. Keep it to read older encrypted mail, but it no longer signs.", format_date(info.not_after)),
        ).finding(Finding::Expired));
    } else {
        let days = (info.not_after - now) / day;
        if days <= EXPIRY_WARNING_DAYS {
            checks.push(Check::new(
                Level::Warn,
                tr("Expires soon"),
                tr!("Expires on {0} ({1} left). Request a new certificate now.", format_date(info.not_after), days_left(days)),
            ).finding(Finding::ExpiresSoon));
        } else {
            checks.push(Check::new(Level::Ok, tr("Valid"), tr!("Valid until {0} ({1} left).", format_date(info.not_after), days_left(days))));
        }
    }

    if info.is_ca {
        return checks;
    }

    // Address
    if info.emails.is_empty() {
        checks.push(Check::new(
            Level::Fail,
            tr("No e-mail address"),
            tr("The certificate names no e-mail address, so mail programs cannot tie it to a sender."),
        ));
    } else {
        checks.push(Check::new(Level::Ok, tr("E-mail address"), info.emails.join(", ")));
    }

    // Signing
    let may = |name: &str| info.key_usage.as_ref().is_none_or(|u| u.iter().any(|n| n == name));
    if may("Digital signature") || may("Non-repudiation") {
        let detail = match key {
            KeyPresence::Present { can_sign: false, .. } => {
                checks.push(Check::new(Level::Fail, tr("Key may not sign"), tr("The certificate allows signing, but the private key on the token is not marked for signing (CKA_SIGN).")));
                None
            }
            _ => Some(tr("The certificate may be used to sign mail.")),
        };
        if let Some(detail) = detail {
            checks.push(Check::new(Level::Ok, tr("Signing"), detail));
        }
    } else {
        checks.push(Check::new(Level::Warn, tr("No signing"), tr("The key usage does not include digital signature: this certificate cannot sign mail.")));
    }

    // Encryption
    match &info.key_algorithm {
        KeyAlgorithm::Rsa { modulus, .. } => {
            if !may("Key encipherment") {
                checks.push(Check::new(Level::Warn, tr("No encryption"), tr("The key usage does not include key encipherment: others cannot encrypt mail to this certificate.")));
            } else if matches!(key, KeyPresence::Present { can_decrypt: false, .. }) {
                checks.push(Check::new(Level::Fail, tr("Key may not decrypt"), tr("The certificate allows encryption, but the private key on the token is not marked for decryption (CKA_DECRYPT).")));
            } else {
                checks.push(Check::new(Level::Ok, tr("Encryption"), tr("Others can encrypt mail to this certificate and the RSA key decrypts it.")));
            }
            let bits = bit_length(modulus);
            if bits < 2048 {
                checks.push(Check::new(Level::Fail, tr("Weak key"), tr!("RSA {bits} is too short. Use at least 2048 bits.", bits = bits)));
            }
        }
        KeyAlgorithm::Ec { .. } => {}
        other => {
            checks.push(Check::new(Level::Warn, tr("Unusual key type"), tr!("{0} keys are not widely supported for S/MIME.", other.describe())));
        }
    }

    // Purpose
    match &info.extended_key_usage {
        None => checks.push(Check::new(Level::Ok, tr("Purpose"), tr("No extended key usage: the certificate is not restricted to a purpose."))),
        Some(purposes) if purposes.iter().any(|p| p == "E-mail protection" || p == "Any purpose") => {
            checks.push(Check::new(Level::Ok, tr("Purpose"), tr("Issued for e-mail protection (S/MIME).")))
        }
        Some(purposes) => checks.push(Check::new(
            Level::Fail,
            tr("Not issued for mail"),
            tr!("The extended key usage ({0}) does not include e-mail protection.", translated_list(purposes)),
        )),
    }

    checks
}

fn days_left(days: i64) -> String {
    if days == 1 {
        tr("1 day").to_string()
    } else {
        tr!("{0} days", days)
    }
}

/// The overall judgement from the single checks.
pub fn verdict(info: &CertInfo, checks: &[Check]) -> Verdict {
    if info.is_ca {
        return Verdict::Authority;
    }
    let worst = checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok);
    match worst {
        Level::Fail => Verdict::NotUsable,
        Level::Warn => Verdict::ReadyWithWarnings,
        Level::Unknown => Verdict::Locked,
        Level::Ok | Level::Info => Verdict::Ready,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_hide_anything() {
        assert_eq!(visible("Ada Lovelace – Größe 測試"), "Ada Lovelace – Größe 測試");
        assert_eq!(visible("Ada\u{202e}live\nMallory\0"), "Ada\u{fffd}live\u{fffd}Mallory\u{fffd}");
    }
}
