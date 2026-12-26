//! Compares the texts in the code with the files of translations.

#[path = "../build/po.rs"]
mod po;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::LitStr;

/// The languages in which every text must be translated.
const COMPLETE: [&str; 1] = ["uk"];

fn files(folder: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path, extension));
        } else if path.extension().is_some_and(|own| own == extension) {
            found.push(path);
        }
    }
    found.sort();
    found
}

fn tokens(path: &Path) -> TokenStream {
    fs::read_to_string(path).unwrap().parse().unwrap()
}

fn string(token: TokenTree) -> Option<String> {
    syn::parse2::<LitStr>(token.into())
        .ok()
        .map(|text| text.value())
}

/// Collects the first string of every `tr!` and `mark!`.
fn collect(stream: TokenStream, texts: &mut BTreeSet<String>) {
    let mut names = [String::new(), String::new()];
    for token in stream {
        if let TokenTree::Group(group) = &token {
            if ["tr", "mark"].contains(&names[0].as_str()) && names[1] == "!" {
                texts.extend(group.stream().into_iter().find_map(string));
            }
            collect(group.stream(), texts);
        }
        names = [std::mem::take(&mut names[1]), token.to_string()];
    }
}

/// Collects the Cyrillic strings outside the modules of tests.
fn cyrillic(stream: TokenStream, found: &mut Vec<String>) {
    let mut is_test = false;
    for token in stream {
        match &token {
            TokenTree::Group(group) if group.to_string().replace(' ', "") == "[cfg(test)]" => {
                is_test = true;
            }
            TokenTree::Group(_) if is_test => is_test = false,
            TokenTree::Group(group) => cyrillic(group.stream(), found),
            TokenTree::Punct(sign) if sign.as_char() == ';' => is_test = false,
            _ => found.extend(Some(token.to_string()).filter(|text| {
                text.chars()
                    .any(|sign| ('\u{400}'..='\u{4ff}').contains(&sign))
            })),
        }
    }
}

#[test]
fn every_text_has_its_translation() {
    let mut texts = BTreeSet::from(["English".to_owned()]);
    for path in files("src".as_ref(), "rs") {
        collect(tokens(&path), &mut texts);
    }
    for path in files("locales".as_ref(), "po") {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let own = po::parse(&fs::read_to_string(&path).unwrap()).unwrap();
        let extra: Vec<_> = own.keys().filter(|text| !texts.contains(*text)).collect();
        assert!(
            extra.is_empty(),
            "{name} translates what is not in the code: {extra:#?}"
        );
        let missing: Vec<_> = texts
            .iter()
            .filter(|text| !own.contains_key(*text))
            .collect();
        if !missing.is_empty() {
            println!("\n# {}", path.display());
        }
        for text in &missing {
            println!("\nmsgid {text:?}\nmsgstr \"\"");
        }
        assert!(
            missing.is_empty() || !COMPLETE.contains(&name),
            "{name}: {} texts",
            missing.len()
        );
    }
    assert!(texts.len() > 250, "{}", texts.len());
}

#[test]
fn the_code_is_in_english() {
    for path in files("src".as_ref(), "rs") {
        let mut found = Vec::new();
        if !path.starts_with("src/detect/tests") {
            cyrillic(tokens(&path), &mut found);
        }
        assert!(found.is_empty(), "{}: {found:#?}", path.display());
    }
}
