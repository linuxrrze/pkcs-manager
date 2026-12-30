//! The languages of the program.
//!
//! English is written in the source; every other language is a gettext catalogue in
//! `lang/<language>/LC_MESSAGES/pkcs11-manager.po`, built into the program. The same catalogue
//! serves the window (`@tr("…")` in the `.slint` files) and the messages made in Rust:
//!
//! - `tr("Locked")` looks up a fixed text,
//! - `tr!("Expired on {0}.", date)` or `tr!("Saved to {path}.", path = p)` fills in values,
//! - `n!("Key agreement")` marks a text that is kept in English and looked up when shown.
//!
//! `tests/translations.rs` checks that nothing marked this way lacks a translation.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The translations there are: language and catalogue.
const CATALOGUES: &[(&str, &str)] = &[("de", include_str!("../lang/de/LC_MESSAGES/pkcs11-manager.po"))];

struct Language {
    code: &'static str,
    texts: HashMap<String, String>,
}

static LANGUAGE: OnceLock<Language> = OnceLock::new();

/// The language asked for by the environment: `PKCS11_MANAGER_LANG`, or else the system's
/// settings in the order gettext takes them.
fn wanted() -> Vec<String> {
    let value = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    if let Some(own) = value("PKCS11_MANAGER_LANG") {
        return vec![own];
    }
    #[cfg(windows)]
    if ["LC_ALL", "LC_MESSAGES", "LANG"].iter().all(|name| value(name).is_none()) {
        return crate::windows::languages();
    }
    let locale = value("LC_ALL").or_else(|| value("LC_MESSAGES")).or_else(|| value("LANG")).unwrap_or_default();
    // LANGUAGE is a list of preferences, and does not count in the C locale.
    match value("LANGUAGE") {
        Some(list) if !locale.is_empty() && locale != "C" && locale != "POSIX" => list.split(':').map(str::to_string).collect(),
        _ => vec![locale],
    }
}

/// The first of the wanted languages that the program speaks, `"en"` if there is none.
fn choose(wanted: &[String]) -> &'static str {
    for locale in wanted {
        let base = locale.split(['_', '-', '.', '@']).next().unwrap_or_default().to_ascii_lowercase();
        if base == "en" {
            return "en";
        }
        if let Some((code, _)) = CATALOGUES.iter().find(|(code, _)| *code == base) {
            return code;
        }
    }
    "en"
}

/// Settles the language for the rest of the run and returns its code. Texts looked up without
/// this are English.
pub fn init() -> &'static str {
    LANGUAGE
        .get_or_init(|| {
            let code = choose(&wanted());
            let texts = CATALOGUES.iter().find(|(c, _)| *c == code).map(|(_, po)| parse(po).into_iter().collect()).unwrap_or_default();
            Language { code, texts }
        })
        .code
}

/// The text in the current language; itself if there is no translation.
pub fn tr(text: &str) -> &str {
    match LANGUAGE.get().and_then(|l| l.texts.get(text)) {
        Some(translated) => translated,
        None => text,
    }
}

/// Texts kept in English (see `n!`), translated and joined.
pub fn translated_list(texts: &[String]) -> String {
    texts.iter().map(|t| tr(t)).collect::<Vec<_>>().join(", ")
}

/// Puts values in the places of a text (`{0}`, `{name}`). Values are not looked into for
/// further places.
pub fn fill(template: &str, values: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let found = after.find('}').and_then(|end| values.iter().find(|(name, _)| *name == &after[..end]).map(|(_, value)| (end, value)));
        match found {
            Some((end, value)) => {
                out.push_str(value);
                rest = &after[end + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A translated text with values filled in, as a `String`.
#[macro_export]
macro_rules! tr {
    ($text:literal, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::i18n::fill($crate::i18n::tr($text), &[$((stringify!($name), ($value).to_string())),+])
    };
    ($text:literal, $($value:expr),+ $(,)?) => {{
        let values: Vec<String> = vec![$(($value).to_string()),+];
        let numbers: Vec<String> = (0..values.len()).map(|i| i.to_string()).collect();
        let pairs: Vec<(&str, String)> = numbers.iter().map(String::as_str).zip(values).collect();
        $crate::i18n::fill($crate::i18n::tr($text), &pairs)
    }};
}

/// Marks a text for translation without looking it up.
#[macro_export]
macro_rules! n {
    ($text:literal) => {
        $text
    };
}

/// The entries of a `.po` file that have a translation, without the header. Contexts and
/// plural forms are not used here.
pub fn parse(po: &str) -> Vec<(String, String)> {
    #[derive(PartialEq)]
    enum In {
        Nothing,
        Id,
        Text,
    }
    let unquote = |line: &str| -> String {
        let inner = line.trim().strip_prefix('"').and_then(|l| l.strip_suffix('"')).unwrap_or_default();
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match (c, c == '\\') {
                (_, true) => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => {}
                },
                (c, _) => out.push(c),
            }
        }
        out
    };
    let mut entries = Vec::new();
    let (mut id, mut text, mut place) = (String::new(), String::new(), In::Nothing);
    for line in po.lines().chain(["msgid \"\""]) {
        if let Some(rest) = line.strip_prefix("msgid ") {
            if !id.is_empty() && !text.is_empty() {
                entries.push((std::mem::take(&mut id), std::mem::take(&mut text)));
            }
            id = unquote(rest);
            text.clear();
            place = In::Id;
        } else if let Some(rest) = line.strip_prefix("msgstr ") {
            text = unquote(rest);
            place = In::Text;
        } else if line.starts_with('"') {
            match place {
                In::Id => id.push_str(&unquote(line)),
                In::Text => text.push_str(&unquote(line)),
                In::Nothing => {}
            }
        } else {
            place = In::Nothing;
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_are_chosen() {
        let choose = |list: &[&str]| super::choose(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(choose(&["de_DE.UTF-8"]), "de");
        assert_eq!(choose(&["de"]), "de");
        assert_eq!(choose(&["C.UTF-8"]), "en");
        assert_eq!(choose(&[""]), "en");
        assert_eq!(choose(&["fr_FR", "de_AT", "en"]), "de");
        assert_eq!(choose(&["en_GB", "de_DE"]), "en");
    }

    #[test]
    fn values_are_filled_in_once() {
        let values = [("0", "{1}".to_string()), ("1", "b".to_string())];
        assert_eq!(fill("{1} and {0}, {else}", &values), "b and {1}, {else}");
        let (path, count) = ("/tmp/x", 3);
        assert_eq!(tr!("Saved {count} to {path}.", path = path, count = count), "Saved 3 to /tmp/x.");
        assert_eq!(tr!("{0}: {1}", "a", 2), "a: 2");
    }

    #[test]
    fn catalogues_are_read() {
        let po = "msgid \"\"\nmsgstr \"\"\n\"Language: de\\n\"\n\n#: x\nmsgid \"One \\\"two\\\"\"\nmsgstr \"\"\n\"Eins \"\n\"zwei\"\n\nmsgid \"Open\"\nmsgstr \"\"\n";
        assert_eq!(parse(po), vec![("One \"two\"".to_string(), "Eins zwei".to_string())]);
    }
}
