//! A small DER writer and reader: just enough for certificate requests, public keys and the
//! private keys found in PKCS#12 files. Tags are single-byte (tag numbers below 31).

use zeroize::Zeroizing;

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const IA5_STRING: u8 = 0x16;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// One tag-length-value element.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SET, &parts.concat())
}

/// An object identifier from its dotted form, e.g. `"1.2.840.113549.1.1.11"`.
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().expect("valid OID arc")).collect();
    assert!(arcs.len() >= 2, "an OID has at least two arcs");
    let mut content = Vec::new();
    push_base128(&mut content, arcs[0] * 40 + arcs[1]);
    for arc in &arcs[2..] {
        push_base128(&mut content, *arc);
    }
    tlv(OID, &content)
}

fn push_base128(out: &mut Vec<u8>, mut value: u64) {
    let mut stack = [0u8; 10];
    let mut n = 0;
    loop {
        stack[n] = (value & 0x7f) as u8;
        n += 1;
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        out.push(stack[i] | if i == 0 { 0 } else { 0x80 });
    }
}

/// A non-negative INTEGER from big-endian magnitude bytes.
pub fn uint(magnitude: &[u8]) -> Vec<u8> {
    let skip = magnitude.iter().take_while(|b| **b == 0).count();
    let trimmed = &magnitude[skip..];
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    tlv(INTEGER, &content)
}

pub fn small_int(value: u8) -> Vec<u8> {
    uint(&[value])
}

/// A BIT STRING holding whole bytes.
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0);
    content.extend_from_slice(bytes);
    tlv(BIT_STRING, &content)
}

/// A BIT STRING of named bits (bit 0 is the most significant of the first byte), in its
/// shortest form as DER asks.
pub fn named_bits(bits: &[u8]) -> Vec<u8> {
    let Some(max) = bits.iter().max() else { return tlv(BIT_STRING, &[0]) };
    let mut bytes = vec![0u8; *max as usize / 8 + 1];
    for bit in bits {
        bytes[*bit as usize / 8] |= 0x80 >> (bit % 8);
    }
    let unused = bytes.last().map_or(0, |b| b.trailing_zeros().min(7)) as u8;
    let mut content = vec![unused];
    content.extend_from_slice(&bytes);
    tlv(BIT_STRING, &content)
}

pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(OCTET_STRING, bytes)
}

pub fn null() -> Vec<u8> {
    vec![NULL, 0]
}

pub fn boolean(value: bool) -> Vec<u8> {
    vec![0x01, 0x01, if value { 0xff } else { 0x00 }]
}

pub fn utf8(text: &str) -> Vec<u8> {
    tlv(UTF8_STRING, text.as_bytes())
}

pub fn printable(text: &str) -> Vec<u8> {
    tlv(PRINTABLE_STRING, text.as_bytes())
}

pub fn ia5(text: &str) -> Vec<u8> {
    tlv(IA5_STRING, text.as_bytes())
}

/// A context-specific tag `[n]`.
pub fn context(number: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    tlv(0x80 | if constructed { 0x20 } else { 0 } | number, content)
}

/// One element read from DER.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// The whole element, tag and length included.
    pub raw: &'a [u8],
}

impl<'a> Tlv<'a> {
    pub fn children(&self) -> Result<Vec<Tlv<'a>>, String> {
        children(self.content)
    }

    /// The content of an INTEGER without its sign byte.
    pub fn uint_bytes(&self) -> Result<&'a [u8], String> {
        if self.tag != INTEGER {
            return Err(format!("expected an INTEGER, found tag {:#04x}", self.tag));
        }
        let skip = self.content.iter().take_while(|b| **b == 0).count();
        Ok(&self.content[skip..])
    }

    pub fn expect(&self, tag: u8) -> Result<&Self, String> {
        if self.tag == tag {
            Ok(self)
        } else {
            Err(format!("expected tag {:#04x}, found {:#04x}", tag, self.tag))
        }
    }
}

/// Reads one element and returns it with what follows.
pub fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    let truncated = || "truncated DER data".to_string();
    let tag = *input.first().ok_or_else(truncated)?;
    if tag & 0x1f == 0x1f {
        return Err("multi-byte DER tags are not supported".into());
    }
    let first = *input.get(1).ok_or_else(truncated)?;
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err("unsupported DER length".into());
        }
        let bytes = input.get(2..2 + n).ok_or_else(truncated)?;
        (bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize), 2 + n)
    };
    let end = header.checked_add(len).ok_or_else(truncated)?;
    let content = input.get(header..end).ok_or_else(truncated)?;
    Ok((Tlv { tag, content, raw: &input[..end] }, &input[end..]))
}

/// All elements in `content`, one after the other.
pub fn children(mut content: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (item, rest) = read(content)?;
        out.push(item);
        content = rest;
    }
    Ok(out)
}

/// The dotted form of an OID's content bytes.
pub fn oid_to_string(content: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for byte in content {
        value = (value << 7) | (byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// Deeper nesting than any real file has
const MAX_DEPTH: usize = 40;

/// The first element of `data` with every length given and every octet string in one piece, as
/// DER asks. Older programs leave lengths open, up to an end marker, and split long strings
/// (BER). What is DER already comes out unchanged; the content of an octet string is not
/// looked at.
pub fn to_definite(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    Ok(definite(data, MAX_DEPTH)?.0)
}

fn definite(input: &[u8], depth: usize) -> Result<(Zeroizing<Vec<u8>>, &[u8]), String> {
    const CONSTRUCTED: u8 = 0x20;
    let depth = depth.checked_sub(1).ok_or("the data is nested too deeply")?;
    let tag = *input.first().ok_or("truncated data")?;
    let open = input.get(1) == Some(&0x80);
    if tag & CONSTRUCTED == 0 || tag & 0x1f == 0x1f {
        let (item, rest) = read(input)?;
        return Ok((Zeroizing::new(tlv(tag, item.content)), rest));
    }
    let (mut inside, after) = if open { (&input[2..], None) } else { read(input).map(|(item, rest)| (item.content, Some(rest)))? };
    let mut content = Zeroizing::new(Vec::with_capacity(inside.len()));
    let rest = loop {
        match after {
            Some(rest) if inside.is_empty() => break rest,
            None if inside.starts_with(&[0, 0]) => break &inside[2..],
            _ => {}
        }
        let (item, rest) = definite(inside, depth)?;
        if tag == OCTET_STRING | CONSTRUCTED {
            content.extend_from_slice(read(&item)?.0.expect(OCTET_STRING)?.content);
        } else {
            content.extend_from_slice(&item);
        }
        inside = rest;
    };
    let tag = if tag == OCTET_STRING | CONSTRUCTED { OCTET_STRING } else { tag };
    Ok((Zeroizing::new(tlv(tag, &content)), rest))
}

/// The certificates in a PKCS#7 bundle (`.p7b`, `.p7c`); `None` if it is something else.
pub fn pkcs7_certificates(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let definite = to_definite(data);
    let der = definite.as_ref().map_or(data, |d| d.as_slice());
    let (outer, _) = read(der).ok()?;
    let parts = outer.expect(SEQUENCE).ok()?.children().ok()?;
    let [kind, content] = parts.as_slice() else { return None };
    if kind.tag != OID || oid_to_string(kind.content) != "1.2.840.113549.1.7.2" {
        return None;
    }
    let (signed_data, _) = read(content.content).ok()?;
    let fields = signed_data.children().ok()?;
    // version, digest algorithms, content, then [0] the certificates
    let certificates = fields.get(3..)?.iter().find(|f| f.tag == 0xa0)?;
    Some(certificates.children().ok()?.iter().filter(|c| c.tag == SEQUENCE).map(|c| c.raw.to_vec()).collect())
}

/// PEM armour around DER.
pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Every PEM block with this label in `text`, decoded.
pub fn pem_blocks(text: &str, label: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(&end) else { break };
        let body: String = after[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body) {
            out.push(der);
        }
        rest = &after[stop + end.len()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_lengths_are_closed() {
        let closed = |data: &str| to_definite(&hex::decode(data).unwrap()).map(|d| hex::encode(&*d));
        assert_eq!(closed("3080020103308004010000000000").unwrap(), "30080201033003040100");
        assert_eq!(closed("2480040161248004016200000401630000").unwrap(), "0403616263", "a string in pieces");
        assert_eq!(closed("30820003020103").unwrap(), "3003020103", "a length longer than needed");
        assert_eq!(closed("04023080").unwrap(), "04023080", "the content of a string stays");
        for bad in ["", "30", "3080", "3080020103", "308002010300", "0480010000", "24800201030000"] {
            assert!(closed(bad).is_err(), "{bad}");
        }
        assert!(to_definite(&[0x30, 0x80].repeat(100_000)).is_err(), "nested too deeply");
        let certificate = pem_blocks(include_str!("../tests/data/harica-geant-smime-r1.pem"), "CERTIFICATE").remove(0);
        assert_eq!(*to_definite(&certificate).unwrap(), certificate);
        let bundle = pkcs7_certificates(include_bytes!("../tests/data/p12/open.p7b")).unwrap();
        assert_eq!(bundle.len(), 2);
        assert!(bundle.iter().all(|c| crate::certinfo::parse(c).is_ok()));
    }

    #[test]
    fn oid_round_trip() {
        let encoded = oid("1.2.840.113549.1.1.11");
        assert_eq!(hex::encode(&encoded), "06092a864886f70d01010b");
        let (item, rest) = read(&encoded).unwrap();
        assert!(rest.is_empty());
        assert_eq!(oid_to_string(item.content), "1.2.840.113549.1.1.11");
    }

    #[test]
    fn integers_and_lengths() {
        assert_eq!(uint(&[0x00, 0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(uint(&[0x7f]), vec![0x02, 0x01, 0x7f]);
        assert_eq!(uint(&[]), vec![0x02, 0x01, 0x00]);
        let long = tlv(OCTET_STRING, &[0u8; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let (item, _) = read(&long).unwrap();
        assert_eq!(item.content.len(), 300);
    }

    #[test]
    fn key_usage_bits() {
        // digitalSignature + keyEncipherment
        assert_eq!(named_bits(&[0, 2]), vec![0x03, 0x02, 0x05, 0xa0]);
        // digitalSignature only
        assert_eq!(named_bits(&[0]), vec![0x03, 0x02, 0x07, 0x80]);
    }

    #[test]
    fn pem_round_trip() {
        let text = pem("CERTIFICATE", &[1, 2, 3, 4]);
        assert_eq!(pem_blocks(&text, "CERTIFICATE"), vec![vec![1, 2, 3, 4]]);
    }
}
