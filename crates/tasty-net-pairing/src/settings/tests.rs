use super::*;

/// The rows of the first table after the heading `heading` of a design document, as
/// (key, cells by column name).
fn table_rows(doc: &str, heading: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/design")
        .join(doc);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let mut lines = text
        .lines()
        .skip_while(|l| !(l.starts_with('#') && l.trim_start_matches('#').trim() == heading));
    assert!(lines.next().is_some(), "{doc}: no heading {heading}");
    let mut table = lines
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'));
    let cells = |l: &str| -> Vec<String> {
        l.trim()
            .trim_matches('|')
            .split('|')
            .map(|c| c.trim().to_owned())
            .collect()
    };
    let header = cells(table.next().expect("table header"));
    table.next(); // the |---| line
    table
        .map(|l| {
            let row = cells(l);
            let key = row[0].trim_matches('`').to_owned();
            (key, header.iter().cloned().zip(row).collect())
        })
        .collect()
}

/// The comparable form of a design cell: the text before a parenthesis, without backticks and
/// without the spaces that group digits.
fn normalize(cell: &str) -> String {
    let head = cell.split('(').next().unwrap_or(cell).replace('`', "");
    let chars: Vec<char> = head.trim().chars().collect();
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        let between_digits = *c == ' '
            && i > 0
            && chars[i - 1].is_ascii_digit()
            && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit());
        if !between_digits {
            out.push(*c);
        }
    }
    out
}

#[test]
fn defaults_match_design_tables() {
    let rows = table_rows("pairing.md", "설정값");
    let doc_keys: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    let code_keys: Vec<&str> = DEFAULTS.iter().map(|s| s.key).collect();
    assert_eq!(code_keys, doc_keys, "the keys and their order");
    for ((key, cells), s) in rows.iter().zip(DEFAULTS) {
        assert_eq!(
            normalize(&s.default.to_string()),
            normalize(&cells["기본"]),
            "{key}: default"
        );
        assert_eq!(s.range_text(), normalize(&cells["범위"]), "{key}: range");
    }
}

#[test]
fn settings_are_checked_and_show_their_source() {
    let mut s = PairingSettings::new();
    s.set("pairing.approval_timeout", secs(5)).unwrap();
    assert_eq!(s.approval_timeout(), Duration::from_secs(5));
    assert_eq!(s.invite_ttl(), Duration::from_secs(300));
    assert_eq!(s.clock_skew(), Duration::from_secs(120));
    assert_eq!(s.max_requests_per_invite(), 3);
    assert_eq!(s.message_timeout(), Duration::from_secs(10));
    for e in s.entries() {
        let configured = e.key == "pairing.approval_timeout";
        assert_eq!(e.source == Source::Configured, configured, "{e}");
    }
    assert_eq!(
        s.get("pairing.invite_ttl").unwrap().to_string(),
        "pairing.invite_ttl = 5 min (default)"
    );
    let before = s.clone();
    assert!(matches!(
        s.set("other", secs(1)),
        Err(SettingsError::UnknownKey(_))
    ));
    assert!(matches!(
        s.set("pairing.invite_ttl", Value::Count(1)),
        Err(SettingsError::WrongType { .. })
    ));
    for (key, value) in [
        ("pairing.invite_ttl", secs(0)),
        ("pairing.invite_ttl", secs(86_401)),
        ("pairing.max_requests_per_invite", Value::Count(0)),
        ("pairing.message_timeout", secs(0)),
    ] {
        assert!(
            matches!(s.set(key, value), Err(SettingsError::OutOfRange { .. })),
            "{key}"
        );
    }
    assert_eq!(s, before);
}
