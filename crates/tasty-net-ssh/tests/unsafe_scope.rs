//! The crate root denies `unsafe_code`, and only an Android module may allow it
//! (docs/design/crates.md "unsafe 규칙", director 2937). With the root `deny`, an `unsafe`
//! block elsewhere does not compile, so no allowance outside that module means no `unsafe`
//! outside it.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Whether `path` (under `src`) is the Android module: `src/android.rs` or `src/android/…`.
fn is_android_module(src: &Path, path: &Path) -> bool {
    path.strip_prefix(src)
        .ok()
        .and_then(|p| p.components().next())
        .is_some_and(|c| {
            let c = c.as_os_str().to_string_lossy();
            c == "android" || c == "android.rs"
        })
}

/// `text` without its comments (line, block and nested block comments become a space), so
/// that a comment and a line break are both token boundaries. String and character literals
/// are kept as they are, and a comment start inside one is no comment.
fn without_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while chars.get(i).is_some_and(|&c| c != '\n') {
                i += 1;
            }
            out.push(' ');
        } else if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            loop {
                match (chars.get(i).copied(), chars.get(i + 1).copied()) {
                    (Some('/'), Some('*')) => {
                        depth += 1;
                        i += 2;
                    }
                    (Some('*'), Some('/')) => {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    }
                    (Some(_), _) => i += 1,
                    (None, _) => break,
                }
            }
            out.push(' ');
        } else if c == '"' {
            // A plain string to its closing quote (escapes skipped). A raw string's text has no
            // escapes and, in this crate, no quote inside.
            out.push(c);
            i += 1;
            while let Some(&s) = chars.get(i) {
                out.push(s);
                i += 1;
                if s == '\\' {
                    if let Some(&e) = chars.get(i) {
                        out.push(e);
                        i += 1;
                    }
                } else if s == '"' {
                    break;
                }
            }
        } else if c == '\'' && (chars.get(i + 2) == Some(&'\'') || next == Some('\\')) {
            // A character literal ('x' or an escape); a lifetime is code.
            out.push(c);
            i += 1;
            while let Some(&s) = chars.get(i) {
                out.push(s);
                i += 1;
                if s == '\\' {
                    if let Some(&e) = chars.get(i) {
                        out.push(e);
                        i += 1;
                    }
                } else if s == '\'' {
                    break;
                }
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// How many `unsafe_code` tokens `text` has outside its comments.
fn unsafe_code_tokens(text: &str) -> usize {
    let code = without_comments(text);
    let word = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices("unsafe_code")
        .filter(|(at, found)| {
            let before = code[..*at].chars().next_back();
            let after = code[at + found.len()..].chars().next();
            !before.is_some_and(word) && !after.is_some_and(word)
        })
        .count()
}

/// The crate root's own `#![deny(unsafe_code)]`, the one place outside the Android module
/// where the token may be.
const ROOT_DENY: &str = "#![deny(unsafe_code)]";

#[test]
fn the_token_is_found_through_comments_and_line_breaks() {
    for text in [
        "#![allow(unsafe_code)]",
        "#[allow(dead_code, unsafe_code)]",
        "#[allow(dead_code, /* the reason */ unsafe_code)]",
        "#\n[allow(unsafe_code)]\nfn f() {}",
        "#[allow(\n    dead_code, // the reason\n    unsafe_code,\n)]",
        "#![cfg_attr(test, expect(unsafe_code))]",
        "let s = \"/*\"; #[warn(unsafe_code)] fn f() {}",
        "let c = '\"'; #[allow(unsafe_code)] fn f() {}",
    ] {
        assert_eq!(unsafe_code_tokens(text), 1, "{text}");
    }
    for text in [
        "// #[allow(unsafe_code)]",
        "/* #[allow(unsafe_code)] */",
        "/* outer /* inner */ unsafe_code */",
        "#[allow(dead_code)]",
        "#[allow(unsafe_codes, not_unsafe_code)]",
        "fn f<'a>(x: &'a str) {} // unsafe_code",
    ] {
        assert_eq!(unsafe_code_tokens(text), 0, "{text}");
    }
}

#[test]
fn unsafe_code_is_denied_and_allowed_only_in_the_android_module() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib = std::fs::read_to_string(src.join("lib.rs")).expect("lib.rs");
    assert!(
        lib.lines().any(|l| l.trim() == ROOT_DENY),
        "the crate root denies unsafe_code"
    );
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() > 1, "{files:?}");
    let mut found = Vec::new();
    let mut in_android = 0;
    for file in &files {
        let mut text = std::fs::read_to_string(file).expect("read");
        if file == &src.join("lib.rs") {
            text = text.replacen(ROOT_DENY, "", 1);
        }
        let tokens = unsafe_code_tokens(&text);
        if is_android_module(&src, file) {
            in_android += tokens;
        } else if tokens > 0 {
            found.push(format!("{}: {tokens}", file.display()));
        }
    }
    assert!(
        found.is_empty(),
        "unsafe_code outside the Android module and the root deny: {found:#?}"
    );
    // The same scan finds the Android module's own allowance.
    assert!(in_android > 0, "{} files", files.len());
}
