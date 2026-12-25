//! Every text marked for translation in `src` and `ui` must be in every catalogue under
//! `lang`, with the same places for values, and no catalogue may hold texts that are gone.
//!
//! After a change to the texts, `cargo test --test translations` names what is missing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkcs11_manager::i18n;

/// The texts marked with `tr("…")`, `tr!("…", …)`, `n!("…")` or `@tr("…")`, with the file each is in.
fn marked() -> BTreeMap<String, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut texts = BTreeMap::new();
    for directory in ["src", "ui"] {
        for entry in std::fs::read_dir(root.join(directory)).unwrap().flatten() {
            let path = entry.path();
            if !path.is_file() || path.ends_with("src/i18n.rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            let source = source.split("#[cfg(test)]").next().unwrap();
            for marker in ["tr(", "tr!(", "n!("] {
                for (at, _) in source.match_indices(marker) {
                    // Not the end of a longer name, such as `println!(`
                    if source[..at].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        continue;
                    }
                    if let Some(literal) = source[at + marker.len()..].trim_start().strip_prefix('"') {
                        texts.insert(unescape(literal), path.file_name().unwrap().to_string_lossy().to_string());
                    }
                }
            }
        }
    }
    texts
}

/// The text of a string literal, up to its closing quote.
fn unescape(literal: &str) -> String {
    let mut out = String::new();
    let mut chars = literal.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => {}
            },
            c => out.push(c),
        }
    }
    out
}

/// The places for values in a text, in alphabetical order.
fn places(text: &str) -> Vec<&str> {
    let mut found: Vec<&str> = text.split('{').skip(1).filter_map(|rest| rest.split_once('}')).map(|(name, _)| name).collect();
    found.sort_unstable();
    found
}

#[test]
fn catalogues_are_complete() {
    let marked = marked();
    assert!(marked.len() > 300, "only {} texts found: is the search still right?", marked.len());
    let lang = Path::new(env!("CARGO_MANIFEST_DIR")).join("lang");
    let mut problems = Vec::new();
    for entry in std::fs::read_dir(lang).unwrap().flatten() {
        let language = entry.file_name().to_string_lossy().to_string();
        let entries = i18n::parse(&std::fs::read_to_string(entry.path().join("LC_MESSAGES/pkcs11-manager.po")).unwrap());
        let mut seen = BTreeSet::new();
        for (text, translation) in &entries {
            if !seen.insert(text.as_str()) {
                problems.push(format!("{language}: twice: {text:?}"));
            }
            if !marked.contains_key(text) {
                problems.push(format!("{language}: not used any more: {text:?}"));
            }
            if places(text) != places(translation) {
                problems.push(format!("{language}: other places for values: {text:?} / {translation:?}"));
            }
        }
        for (text, file) in &marked {
            if !seen.contains(text.as_str()) {
                problems.push(format!("{language}: missing ({file}): {text:?}"));
            }
        }
    }
    assert!(problems.is_empty(), "{} problems:\n{}", problems.len(), problems.join("\n"));
}
