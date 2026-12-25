//! Reading X.509 certificates and judging whether they are fit for S/MIME mail.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::der;
use crate::model::{bit_length, CertInfo, Check, CsrRequest, KeyAlgorithm, Level, Verdict};

/// Certificates that expire within this many days get a warning.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// Parses one DER certificate.
pub fn parse(der_bytes: &[u8]) -> Result<CertInfo, String> {
    let (_, cert) = X509Certificate::from_der(der_bytes).map_err(|e| format!("not a readable X.509 certificate ({e})"))?;

    let first_text = |mut it: Box<dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue> + '_>| {
        it.next().and_then(|a| a.as_str().ok()).unwrap_or_default().to_string()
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
        let email = email.trim().to_string();
        if !email.is_empty() && !emails.iter().any(|e| e.eq_ignore_ascii_case(&email)) {
            emails.push(email);
        }
    };
    let mut other_names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::RFC822Name(email) => add_email(email),
                GeneralName::DNSName(dns) => other_names.push(format!("DNS: {dns}")),
                GeneralName::URI(uri) => other_names.push(format!("URI: {uri}")),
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
        email: emails.first().cloned().unwrap_or_default(),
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
                (u.digital_signature(), "Digital signature"),
                (u.non_repudiation(), "Non-repudiation"),
                (u.key_encipherment(), "Key encipherment"),
                (u.data_encipherment(), "Data encipherment"),
                (u.key_agreement(), "Key agreement"),
                (u.key_cert_sign(), "Certificate signing"),
                (u.crl_sign(), "CRL signing"),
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
                (e.any, "Any purpose"),
                (e.email_protection, "E-mail protection"),
                (e.client_auth, "Client authentication"),
                (e.server_auth, "Server authentication"),
                (e.code_signing, "Code signing"),
                (e.time_stamping, "Time stamping"),
                (e.ocsp_signing, "OCSP signing"),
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
        extra.push(("Other names".into(), other_names.join(", ")));
    }
    if let Ok(Some(bc)) = cert.basic_constraints() {
        let text = match (bc.value.ca, bc.value.path_len_constraint) {
            (true, Some(len)) => format!("Certificate authority, path length {len}"),
            (true, None) => "Certificate authority".into(),
            (false, _) => "End entity (not a certificate authority)".into(),
        };
        extra.push(("Basic constraints".into(), text));
    }
    for extension in cert.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => {
                extra.push(("Subject key identifier".into(), colon_hex(id.0)));
            }
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                if let Some(id) = &aki.key_identifier {
                    extra.push(("Authority key identifier".into(), colon_hex(id.0)));
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for description in &aia.accessdescs {
                    if let GeneralName::URI(uri) = &description.access_location {
                        let label = match description.access_method.to_id_string().as_str() {
                            "1.3.6.1.5.5.7.48.1" => "OCSP responder",
                            "1.3.6.1.5.5.7.48.2" => "Issuer certificate",
                            _ => "Authority information",
                        };
                        extra.push((label.into(), uri.to_string()));
                    }
                }
            }
            ParsedExtension::CRLDistributionPoints(points) => {
                for point in points.iter() {
                    if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                        for name in names {
                            if let GeneralName::URI(uri) = name {
                                extra.push(("Revocation list".into(), uri.to_string()));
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
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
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
        _ => KeyAlgorithm::Other(match spki.algorithm.algorithm.to_id_string().as_str() {
            "1.3.101.112" => "Ed25519".into(),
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
        "1.2.840.113549.1.1.5" => "RSA with SHA-1".into(),
        "1.2.840.113549.1.1.11" => "RSA with SHA-256".into(),
        "1.2.840.113549.1.1.12" => "RSA with SHA-384".into(),
        "1.2.840.113549.1.1.13" => "RSA with SHA-512".into(),
        "1.2.840.113549.1.1.10" => "RSA-PSS".into(),
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256".into(),
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384".into(),
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512".into(),
        "1.3.101.112" => "Ed25519".into(),
        other => other.to_string(),
    }
}

/// `AB:CD:EF`.
pub fn colon_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// A date as `2026-12-24`.
pub fn format_date(timestamp: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(timestamp) {
        Ok(t) => format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()),
        Err(_) => "?".into(),
    }
}

/// A date and time as `2026-12-24 13:05 UTC`.
pub fn format_date_time(timestamp: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(timestamp) {
        Ok(t) => format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute()),
        Err(_) => "?".into(),
    }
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
}

/// The checks that need neither the key nor the issuers. What the chain of issuers says is
/// added by [`crate::trust::checks`].
pub fn readiness(info: &CertInfo, key: KeyPresence, now: i64) -> Vec<Check> {
    let mut checks = Vec::new();

    if info.is_ca {
        checks.push(Check::new(
            Level::Info,
            "Certificate authority",
            "This certificate belongs to an issuer. Mail programs use it to build the chain; it is not used for signing mail itself.",
        ));
    }

    // Private key
    match key {
        KeyPresence::Present { matches, .. } => match matches {
            Some(true) => checks.push(Check::new(Level::Ok, "Private key on the token", "A private key with the same ID is on the token and belongs to this certificate.")),
            Some(false) => checks.push(Check::new(
                Level::Fail,
                "Private key does not match",
                "The private key with the same ID has a different public key. Mail signed with it would not verify against this certificate.",
            )),
            None => checks.push(Check::new(
                Level::Ok,
                "Private key on the token",
                "A private key with the same ID is on the token. Run the self-test to prove that it belongs to this certificate.",
            )),
        },
        KeyPresence::Missing if info.is_ca => {}
        KeyPresence::Missing => checks.push(Check::new(
            Level::Fail,
            "No private key",
            "No private key on the token has this certificate's ID. Without it the certificate can neither sign nor decrypt.",
        )),
        KeyPresence::Locked => checks.push(Check::new(Level::Unknown, "Private key not visible", "Unlock the token with its PIN to see whether the private key is there.")),
    }

    // Validity
    let day = 86_400;
    if now < info.not_before {
        checks.push(Check::new(Level::Fail, "Not valid yet", format!("Valid from {}.", format_date(info.not_before))));
    } else if now > info.not_after {
        checks.push(Check::new(
            Level::Fail,
            "Expired",
            format!("Expired on {}. Keep it on the token to read older encrypted mail, but it no longer signs.", format_date(info.not_after)),
        ));
    } else {
        let days = (info.not_after - now) / day;
        if days <= EXPIRY_WARNING_DAYS {
            checks.push(Check::new(
                Level::Warn,
                "Expires soon",
                format!("Expires on {} ({} left). Request a new certificate now.", format_date(info.not_after), plural(days, "day")),
            ));
        } else {
            checks.push(Check::new(Level::Ok, "Valid", format!("Valid until {} ({} left).", format_date(info.not_after), plural(days, "day"))));
        }
    }

    if info.is_ca {
        return checks;
    }

    // Address
    if info.emails.is_empty() {
        checks.push(Check::new(
            Level::Fail,
            "No e-mail address",
            "The certificate names no e-mail address, so mail programs cannot tie it to a sender.",
        ));
    } else {
        checks.push(Check::new(Level::Ok, "E-mail address", info.emails.join(", ")));
    }

    // Signing
    let may = |name: &str| info.key_usage.as_ref().is_none_or(|u| u.iter().any(|n| n == name));
    if may("Digital signature") || may("Non-repudiation") {
        let detail = match key {
            KeyPresence::Present { can_sign: false, .. } => {
                checks.push(Check::new(Level::Fail, "Key may not sign", "The certificate allows signing, but the private key on the token is not marked for signing (CKA_SIGN)."));
                None
            }
            _ => Some("The certificate may be used to sign mail."),
        };
        if let Some(detail) = detail {
            checks.push(Check::new(Level::Ok, "Signing", detail));
        }
    } else {
        checks.push(Check::new(Level::Warn, "No signing", "The key usage does not include digital signature: this certificate cannot sign mail."));
    }

    // Encryption
    match &info.key_algorithm {
        KeyAlgorithm::Rsa { modulus, .. } => {
            if !may("Key encipherment") {
                checks.push(Check::new(Level::Warn, "No encryption", "The key usage does not include key encipherment: others cannot encrypt mail to this certificate."));
            } else if matches!(key, KeyPresence::Present { can_decrypt: false, .. }) {
                checks.push(Check::new(Level::Fail, "Key may not decrypt", "The certificate allows encryption, but the private key on the token is not marked for decryption (CKA_DECRYPT)."));
            } else {
                checks.push(Check::new(Level::Ok, "Encryption", "Others can encrypt mail to this certificate and the RSA key decrypts it."));
            }
            let bits = bit_length(modulus);
            if bits < 2048 {
                checks.push(Check::new(Level::Fail, "Weak key", format!("RSA {bits} is too short. Use at least 2048 bits.")));
            }
        }
        KeyAlgorithm::Ec { .. } => {
            checks.push(Check::new(
                Level::Warn,
                "Signing only with MailCraft",
                "This is an elliptic-curve key. MailCraft signs with EC keys but decrypts only with RSA keys; choose RSA if you want to receive encrypted mail.",
            ));
        }
        other => {
            checks.push(Check::new(Level::Warn, "Unusual key type", format!("{} keys are not widely supported for S/MIME.", other.describe())));
        }
    }

    // Purpose
    match &info.extended_key_usage {
        None => checks.push(Check::new(Level::Ok, "Purpose", "No extended key usage: the certificate is not restricted to a purpose.")),
        Some(purposes) if purposes.iter().any(|p| p == "E-mail protection" || p == "Any purpose") => {
            checks.push(Check::new(Level::Ok, "Purpose", "Issued for e-mail protection (S/MIME)."))
        }
        Some(purposes) => checks.push(Check::new(
            Level::Fail,
            "Not issued for mail",
            format!("The extended key usage ({}) does not include e-mail protection.", purposes.join(", ")),
        )),
    }

    checks
}

fn plural(count: i64, unit: &str) -> String {
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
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
