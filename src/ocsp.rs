//! Asking an issuer's OCSP responder about one certificate (RFC 6960): the question, and
//! reading the signed answer.

use sha1::{Digest, Sha1};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::certinfo;
use crate::der::{self, Tlv};
use crate::i18n::tr;
use crate::trust::verify_signature;

const SHA1: &str = "1.3.14.3.2.26";
const BASIC_RESPONSE: &str = "1.3.6.1.5.5.7.48.1.1";
/// How far a responder's clock may be ahead of ours, in seconds.
const CLOCK_SKEW: i64 = 300;
/// How old an answer may be that does not say until when it holds.
const MAX_AGE: i64 = 86_400;

/// What identifies the certificate to the responder.
pub struct Question {
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked { at: i64, reason: Option<u8> },
    /// The responder does not know the certificate.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub status: Status,
    /// When the responder last knew this to be so.
    pub as_of: i64,
}

impl Question {
    pub fn new(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Self {
        Question {
            name_hash: Sha1::digest(cert.issuer().as_raw()).to_vec(),
            key_hash: Sha1::digest(&issuer.public_key().subject_public_key.data).to_vec(),
            serial: cert.raw_serial().to_vec(),
        }
    }

    /// The `OCSPRequest`. SHA-1 only names the issuer here; it is what every responder knows.
    pub fn to_der(&self) -> Vec<u8> {
        let algorithm = der::seq(&[&der::oid(SHA1), &der::null()]);
        let cert_id = der::seq(&[&algorithm, &der::octet_string(&self.name_hash), &der::octet_string(&self.key_hash), &der::tlv(der::INTEGER, &self.serial)]);
        let list = der::seq(&[&der::seq(&[&cert_id])]);
        der::seq(&[&der::seq(&[&list])])
    }

    fn is_about(&self, cert_id: &Tlv<'_>) -> bool {
        let Ok(parts) = cert_id.children() else { return false };
        let [algorithm, name, key, serial] = parts.as_slice() else { return false };
        let sha1 = algorithm.children().ok().and_then(|a| a.first().map(|oid| der::oid_to_string(oid.content))).as_deref() == Some(SHA1);
        sha1 && name.content == self.name_hash && key.content == self.key_hash && serial.content == self.serial
    }
}

fn unreadable<E>(_: E) -> String {
    tr("not a readable OCSP answer").to_string()
}

/// `20261224130500Z`
fn time(item: &Tlv<'_>) -> Result<i64, String> {
    item.expect(0x18).map_err(unreadable)?;
    let text = std::str::from_utf8(item.content).map_err(unreadable)?;
    chrono::NaiveDateTime::parse_from_str(text, "%Y%m%d%H%M%SZ").map(|t| t.and_utc().timestamp()).map_err(unreadable)
}

/// The one element inside an explicit tag.
fn inner<'a>(item: &Tlv<'a>) -> Result<Tlv<'a>, String> {
    der::read(item.content).map(|(inner, _)| inner).map_err(unreadable)
}

/// Whether `issuer` let the owner of `cert` answer in its place.
fn is_delegate(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>, now: i64) -> bool {
    let may_sign = matches!(cert.extended_key_usage(), Ok(Some(usage)) if usage.value.ocsp_signing);
    let valid = cert.validity().not_before.timestamp() <= now + CLOCK_SKEW && now <= cert.validity().not_after.timestamp();
    let issued = cert.issuer().as_raw() == issuer.subject().as_raw()
        && verify_signature(&certinfo::key_algorithm(issuer), &cert.signature_algorithm.algorithm.to_id_string(), cert.tbs_certificate.as_ref(), cert.signature_value.as_ref()) == Some(true);
    may_sign && valid && issued
}

/// Reads the responder's answer. An answer that is not signed by the issuer (or by someone it
/// appointed), is about another certificate, or is out of date is an error.
pub fn read(question: &Question, data: &[u8], issuer: &X509Certificate<'_>, now: i64) -> Result<Answer, String> {
    let (response, _) = der::read(data).map_err(unreadable)?;
    let parts = response.expect(der::SEQUENCE).and_then(|r| r.children()).map_err(unreadable)?;
    let status = parts.first().filter(|s| s.tag == 0x0a).ok_or(()).map_err(unreadable)?;
    match status.content {
        [0] => {}
        [6] => return Err(tr("the responder does not answer about this certificate (unauthorized)").into()),
        [code] => return Err(tr!("the responder refused to answer (code {code})", code = code)),
        _ => return Err(unreadable(())),
    }
    let bytes = parts.get(1).filter(|b| b.tag == 0xa0).ok_or(()).map_err(unreadable)?;
    let bytes = inner(bytes)?.children().map_err(unreadable)?;
    let [kind, basic] = bytes.as_slice() else { return Err(unreadable(())) };
    if der::oid_to_string(kind.content) != BASIC_RESPONSE {
        return Err(unreadable(()));
    }

    let basic = inner(basic)?.children().map_err(unreadable)?;
    let [signed, algorithm, signature, rest @ ..] = basic.as_slice() else { return Err(unreadable(())) };
    let algorithm = algorithm.children().map_err(unreadable)?.first().map(|oid| der::oid_to_string(oid.content)).unwrap_or_default();
    let signature = signature.expect(der::BIT_STRING).map_err(unreadable)?.content.get(1..).unwrap_or_default();
    let made_by = |cert: &X509Certificate<'_>| verify_signature(&certinfo::key_algorithm(cert), &algorithm, signed.raw, signature);
    let delegates = match rest.first() {
        Some(list) if list.tag == 0xa0 => inner(list)?.children().map_err(unreadable)?,
        _ => Vec::new(),
    };
    let by_issuer = made_by(issuer);
    let by_delegate = || delegates.iter().filter_map(|d| X509Certificate::from_der(d.raw).ok()).any(|(_, cert)| made_by(&cert) == Some(true) && is_delegate(&cert, issuer, now));
    if by_issuer != Some(true) && !by_delegate() {
        return Err(tr("the signature on the OCSP answer could not be verified").into());
    }

    // ResponseData: [0] version, responder, produced at, answers, [1] extensions
    let fields = signed.children().map_err(unreadable)?;
    let answers = fields.iter().find(|f| f.tag == der::SEQUENCE).ok_or(()).map_err(unreadable)?;
    for single in answers.children().map_err(unreadable)? {
        let parts = single.children().map_err(unreadable)?;
        let [cert_id, status, this_update, rest @ ..] = parts.as_slice() else { return Err(unreadable(())) };
        if !question.is_about(cert_id) {
            continue;
        }
        let as_of = time(this_update)?;
        let until = match rest.first() {
            Some(next) if next.tag == 0xa0 => time(&inner(next)?)?,
            _ => as_of + MAX_AGE,
        };
        if as_of > now + CLOCK_SKEW || until < now - CLOCK_SKEW {
            return Err(tr("the OCSP answer is out of date").into());
        }
        let status = match status.tag {
            0x80 => Status::Good,
            0xa1 => {
                let revoked = status.children().map_err(unreadable)?;
                let at = time(revoked.first().ok_or(()).map_err(unreadable)?)?;
                let reason = revoked.get(1).and_then(|r| inner(r).ok()).and_then(|r| r.content.first().copied());
                Status::Revoked { at, reason }
            }
            0x82 => Status::Unknown,
            _ => return Err(unreadable(())),
        };
        return Ok(Answer { status, as_of });
    }
    Err(tr("the OCSP answer is about another certificate").into())
}
