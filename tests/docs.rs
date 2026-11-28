// SPDX-License-Identifier: MIT OR Apache-2.0
//! Doc guard: every name declared `pub` in the `.rs` files directly under
//! `src/` is named in `docs/API.md`, and every name the ```rust blocks of
//! `docs/API.md` declare is in those files. Two readers run when the test runs;
//! nothing is stored beforehand.
//!
//! The source reader reads every `.rs` file directly under `src/`, modules
//! declared without `pub` included, and gives: free functions, types (struct,
//! enum, trait, alias) and constants declared `pub`, by their name; the `pub`
//! methods and constants of an inherent `impl Type` as `Type::name`; the
//! variants of a `pub` enum as `Enum::Variant`; the `pub` fields of a `pub`
//! struct as `Struct.field`. It also gives the name of every module `src/lib.rs`
//! declares `pub mod`. Items under `#[cfg(test)]`, trait impls and `pub use`
//! give no names. A `pub` item of a kind the reader does not know is listed as
//! it stands, so it fails the test rather than passing.
//!
//! The document reader gives the names declared in the ```rust blocks of
//! `docs/API.md` by the same rules, where an `impl Type` block also names
//! `Type`. It also reads the backticked spans outside the fenced blocks, the
//! Python section included: every run of letters, digits, `_`, `:` and `.` in a
//! span, with `:` and `.` trimmed from its ends, is a name as written, and the
//! part after its last `:` or `.` is kept as its last segment.
//!
//! Code to document: every name from the source is declared in a block or
//! written in backticks whole, so a method as `Type::name`, and a module, a free
//! function, a type or a constant by its name. A field or a variant also passes
//! on its last segment, on its own or at the end of a longer name, as where the
//! document lists a type's fields. Document to code: every name declared in a
//! block is in the source.
//!
//! What the test does not see:
//! - a parameter or return type that changes under the same name;
//! - where a free function, type, constant or module is named: its bare name in
//!   backticks anywhere in the document passes, so the module it stands under
//!   is not checked, and a name that equals another backticked word passes;
//! - which type a field or variant is named under: its last word in backticks
//!   anywhere passes, so one type's list covers another type's field of the
//!   same name;
//! - an item of another crate re-exported with `pub use`, and a module declared
//!   inside a module file: neither is read;
//! - whether the Python section matches `nettls-py/`;
//! - a name in a table or in prose that the code no longer has;
//! - what the text says about behaviour, which is read against the code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn ident_prefix(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// How a name from the source may be matched by a name written in backticks.
enum Matched {
    /// Only as written: modules, functions, methods, types, constants.
    Whole,
    /// As written, or by its last segment: fields and variants.
    OrByLastSegment,
}

/// Names, each with the way it may be matched.
type Names = BTreeMap<String, Matched>;

/// The text with comments removed and the contents of string and char literals
/// blanked, so a brace, a semicolon or a `//` inside them is not read.
fn strip_comments_and_literals(src: &str) -> Vec<char> {
    let c: Vec<char> = src.chars().collect();
    let past = |from: usize, pat: &[char]| {
        (from..c.len())
            .find(|&k| c[k..].starts_with(pat))
            .map_or(c.len(), |k| k + pat.len())
    };
    let mut out = Vec::with_capacity(c.len());
    let mut i = 0;
    while i < c.len() {
        let hashes = c[i + 1..].iter().take_while(|&&h| h == '#').count();
        let after_ident = i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_');
        if c[i..].starts_with(&['/', '/']) {
            i = past(i, &['\n']);
            out.push('\n');
        } else if c[i..].starts_with(&['/', '*']) {
            i = past(i + 2, &['*', '/']);
        } else if c[i] == 'r' && !after_ident && c.get(i + 1 + hashes) == Some(&'"') {
            let close: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            i = past(i + 2 + hashes, &close);
            out.extend(['"', '"']);
        } else if c[i] == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.extend(['"', '"']);
        } else if c[i] == '\'' && c.get(i + 1) == Some(&'\\') {
            i = past(i + 3, &['\'']);
            out.extend(['\'', '\'']);
        } else if c[i] == '\'' && c.get(i + 2) == Some(&'\'') {
            i += 3;
            out.extend(['\'', '\'']);
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

/// The index of the bracket that closes the one at `open`.
fn closing(text: &[char], open: usize, o: char, c: char) -> usize {
    let mut depth = 0;
    for (k, &ch) in text.iter().enumerate().skip(open) {
        if ch == o {
            depth += 1;
        } else if ch == c {
            depth -= 1;
            if depth == 0 {
                return k;
            }
        }
    }
    let near: String = text[open..].iter().take(60).collect();
    panic!("no `{c}` closes the `{o}` at: {near:?}");
}

/// The members of a struct or enum body: split at the commas outside `()`, `[]`
/// and `{}`, trimmed, with attributes left out. A comma inside `<…>` splits a
/// field's type, and the second piece, not starting with `pub `, names nothing.
fn members(body: &[char]) -> Vec<String> {
    let mut pieces = vec![String::new()];
    let (mut depth, mut k) = (0, 0);
    while k < body.len() {
        match body[k] {
            '#' if depth == 0 => k = closing(body, k + 1, '[', ']'),
            ',' if depth == 0 => pieces.push(String::new()),
            ch => {
                depth += i32::from(matches!(ch, '(' | '[' | '{'));
                depth -= i32::from(matches!(ch, ')' | ']' | '}'));
                pieces.last_mut().expect("never empty").push(ch);
            }
        }
        k += 1;
    }
    pieces.iter().map(|p| p.trim().to_string()).collect()
}

/// Reads the items of one scope (a source file, a ```rust block, the body of an
/// inherent `impl`) and adds the names of the public ones to `out`. `owner` is
/// the type of the enclosing `impl`; `impl_names_type` makes an `impl Type`
/// block name `Type`, as it does in the document. An item ends at its first `;`
/// or `{…}` outside brackets; a constant whose value holds braces leaves a
/// remainder that names nothing.
fn read_items(text: &[char], owner: Option<&str>, impl_names_type: bool, out: &mut Names) {
    let mut i = 0;
    while i < text.len() {
        let (mut attrs, mut header, mut depth) = (String::new(), String::new(), 0);
        while i < text.len() {
            match text[i] {
                '#' if depth == 0 => {
                    let close = closing(text, i + 1, '[', ']');
                    attrs.extend(&text[i..=close]);
                    i = close;
                }
                ';' | '{' if depth == 0 => break,
                ch => {
                    depth += i32::from(matches!(ch, '(' | '[' | '{'));
                    depth -= i32::from(matches!(ch, ')' | ']' | '}'));
                    header.push(ch);
                }
            }
            i += 1;
        }
        let header = header.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut body = None;
        if i < text.len() && text[i] == '{' {
            let close = closing(text, i, '{', '}');
            body = Some(&text[i + 1..close]);
            i = close;
        }
        i += 1;
        if !attrs.contains("cfg(test)") && !header.is_empty() {
            declare(&header, body, owner, impl_names_type, out);
        }
    }
}

/// Adds the names one item header (and its body) gives to `out`.
fn declare(
    header: &str,
    body: Option<&[char]>,
    owner: Option<&str>,
    impl_names_type: bool,
    out: &mut Names,
) {
    if let Some(rest) = header.strip_prefix("impl")
        && (rest.starts_with('<') || rest.starts_with(' '))
    {
        if !header.contains(" for ")
            && let Some(body) = body
        {
            let mut generics = 0;
            let outside_generics: String = rest
                .chars()
                .filter(|&ch| {
                    generics += i32::from(ch == '<') - i32::from(ch == '>');
                    generics == 0 && ch != '>'
                })
                .collect();
            let ty = ident_prefix(outside_generics.trim_start());
            if impl_names_type {
                out.insert(ty.clone(), Matched::Whole);
            }
            read_items(body, Some(&ty), impl_names_type, out);
        }
        return;
    }
    let Some(rest) = header.strip_prefix("pub ") else {
        return;
    };
    let function_or_constant = rest
        .strip_prefix("const fn ")
        .or(rest.strip_prefix("fn "))
        .or(rest.strip_prefix("const "));
    if let Some(r) = function_or_constant {
        let name = ident_prefix(r);
        let name = owner.map_or(name.clone(), |ty| format!("{ty}::{name}"));
        out.insert(name, Matched::Whole);
    } else if let Some((kind, r)) = rest.split_once(' ')
        && ["struct", "enum", "trait", "type"].contains(&kind)
    {
        let name = ident_prefix(r);
        for m in body.map(members).unwrap_or_default() {
            let field = m.strip_prefix("pub ").map(ident_prefix).unwrap_or_default();
            let member = match kind {
                "enum" if !ident_prefix(&m).is_empty() => format!("{name}::{}", ident_prefix(&m)),
                "struct" if !field.is_empty() => format!("{name}.{field}"),
                _ => continue,
            };
            out.insert(member, Matched::OrByLastSegment);
        }
        out.insert(name, Matched::Whole);
    } else if !rest.starts_with("use ") && !rest.starts_with("mod ") {
        // A public item of another kind is listed by its whole header.
        out.insert(format!("item {rest}"), Matched::Whole);
    }
}

/// The names declared `pub` in the `.rs` files directly under `src/`, and the
/// name of every module `src/lib.rs` declares `pub mod`.
fn names_in_the_source() -> Names {
    let mut out = Names::new();
    let dir = format!("{}/src", env!("CARGO_MANIFEST_DIR"));
    for entry in fs::read_dir(&dir).unwrap_or_else(|e| panic!("cannot list src/: {e}")) {
        let path = entry
            .unwrap_or_else(|e| panic!("cannot list src/: {e}"))
            .path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            read_items(&strip_comments_and_literals(&text), None, false, &mut out);
        }
    }
    for line in read("src/lib.rs").lines() {
        if let Some(rest) = line.trim().strip_prefix("pub mod ") {
            out.insert(ident_prefix(rest), Matched::Whole);
        }
    }
    out
}

/// The part of a name after its last `:` or `.`.
fn last_segment(name: &str) -> &str {
    name.rsplit([':', '.']).next().unwrap_or(name)
}

/// The names of `docs/API.md`: those declared in its ```rust blocks; and, from
/// the backticked spans outside every fenced block, the names as written and
/// their last segments.
fn names_in_the_document() -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let (mut declared, mut written, mut segments) =
        (Names::new(), BTreeSet::new(), BTreeSet::new());
    let mut block: Option<(bool, String)> = None;
    for line in read("docs/API.md").lines() {
        let fence = line.trim_start().starts_with("```");
        match block.take() {
            Some((true, text)) if fence => {
                read_items(
                    &strip_comments_and_literals(&text),
                    None,
                    true,
                    &mut declared,
                );
            }
            Some(_) if fence => {}
            Some((rust, text)) => block = Some((rust, text + line + "\n")),
            None if fence => block = Some((line.trim() == "```rust", String::new())),
            None => {
                for span in line.split('`').skip(1).step_by(2) {
                    let runs = span.split(|c: char| !(c.is_alphanumeric() || "_:.".contains(c)));
                    for name in runs.map(|r| r.trim_matches([':', '.'])) {
                        if !name.is_empty() {
                            segments.insert(last_segment(name).to_string());
                            written.insert(name.to_string());
                        }
                    }
                }
            }
        }
    }
    (declared.into_keys().collect(), written, segments)
}

#[test]
fn the_api_document_names_what_the_code_has_and_nothing_else() {
    let code = names_in_the_source();
    let (declared, written, segments) = names_in_the_document();
    assert!(
        code.len() >= 150 && declared.len() >= 150 && written.len() >= 150,
        "the readers found suspiciously few names ({} in src/, {} declared and {} written \
         in docs/API.md) — is one of them broken?",
        code.len(),
        declared.len(),
        written.len()
    );
    let missing: Vec<&String> = code
        .iter()
        .filter(|(name, how)| {
            let last = last_segment(name);
            let by_last_segment =
                matches!(how, Matched::OrByLastSegment) && segments.contains(last);
            !declared.contains(*name) && !written.contains(*name) && !by_last_segment
        })
        .map(|(name, _)| name)
        .collect();
    let extra: Vec<&String> = declared.iter().filter(|n| !code.contains_key(*n)).collect();
    let list = |names: &[&String]| names.iter().map(|n| format!("\n  {n}")).collect::<String>();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "in the code, not in the document ({}):{}\nin the document, not in the code ({}):{}",
        missing.len(),
        list(&missing),
        extra.len(),
        list(&extra)
    );
}
