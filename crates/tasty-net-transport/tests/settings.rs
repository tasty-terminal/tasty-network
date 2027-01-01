//! The settings of this crate: the link timeouts, the connection table, the redialer and the
//! P2P listener (docs/design/crates.md "설정값 규칙", docs/design/testing.md "설정값 시험").

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tasty_net_transport::settings::{DEFAULTS, Setting, SettingSource, SettingValue};
use tasty_net_transport::{
    AcceptConfig, ConnectionTable, ConnectionTableConfig, DomainAccept, DomainPolicy, DomainReject,
    LinkTimeouts, Redialer, RedialerConfig,
};
#[cfg(feature = "p2p")]
use tasty_net_transport::{P2pListener, P2pListenerConfig};

/// An SSH transport whose attempts never run: only its settings are read.
#[cfg(feature = "ssh")]
fn ssh_transport() -> tasty_net_transport::SshTransport {
    tasty_net_transport::SshTransport::from_connector(
        tasty_net_ssh::SshConnector::new(tasty_net_ssh::SshSettings::new()),
        tasty_net_ssh::PortDiscoveryConfig {
            remote_program: "netprog".into(),
            remote_args: vec!["port".into()],
            data_dir: ".netprog".into(),
            port_file: "record".into(),
            explicit_port_file: None,
        },
        tasty_net_ssh::PortMode::FileUnix,
    )
}

/// The settings of an SSH transport: `configured` with `transport`, else every default.
#[cfg(feature = "ssh")]
fn ssh_shown(transport: Option<tasty_net_transport::SshTransport>) -> Vec<Setting> {
    transport.unwrap_or_else(ssh_transport).settings()
}

/// Without SSH there is no SSH transport: its keys are left out of the comparison.
#[cfg(not(feature = "ssh"))]
fn ssh_shown(_: Option<()>) -> Vec<Setting> {
    Vec::new()
}

/// The defaults this build can show.
fn defaults() -> impl Iterator<Item = &'static tasty_net_transport::settings::DefaultSetting> {
    DEFAULTS
        .iter()
        .filter(|d| cfg!(feature = "ssh") || !d.key.starts_with("ssh_transport."))
        .filter(|d| cfg!(feature = "p2p") || !d.key.starts_with("p2p."))
}

/// Every setting the link timeouts, the accepting end, the connection table, a redialer, a P2P
/// listener and an SSH transport show, in the order of [`DEFAULTS`].
fn shown(
    link: &LinkTimeouts,
    accept: &AcceptConfig,
    table: &ConnectionTable,
    redialer: &Redialer,
    p2p: Vec<Setting>,
    ssh: Vec<Setting>,
) -> Vec<Setting> {
    link.settings()
        .into_iter()
        .chain(accept.settings())
        .chain(ssh)
        .chain(table.settings())
        .chain(redialer.settings())
        .chain(p2p)
        .collect()
}

/// Takes nothing: the listeners here never get a stream.
struct NoPolicy;

impl DomainPolicy for NoPolicy {
    fn accept_attach(
        &self,
        _request: &tasty_net_transport::AttachRequest<'_>,
    ) -> Result<DomainAccept, DomainReject> {
        Err(DomainReject::new("no"))
    }

    fn accept_bulk(
        &self,
        _request: &tasty_net_transport::BulkRequest<'_>,
    ) -> Result<DomainAccept, DomainReject> {
        Err(DomainReject::new("no"))
    }
}

/// An accepting end that takes nothing.
fn accept(seed: u8) -> AcceptConfig {
    let key = tasty_net_identity::DeviceKey::from_seed([seed; 32]);
    AcceptConfig::new(key, "settings", None, Arc::new(NoPolicy)).expect("instance ID")
}

/// A P2P listener on an endpoint that is off (it takes nothing), with `settings`.
#[cfg(feature = "p2p")]
fn listener(seed: u8, settings: P2pListenerConfig) -> std::io::Result<P2pListener> {
    let key = tasty_net_identity::DeviceKey::from_seed([seed; 32]);
    let off = tasty_net_p2p::P2pEndpoint::bind(tasty_net_p2p::P2pConfig::new(
        key,
        Arc::new(tasty_net_p2p::PairingList::new()),
    ))
    .expect("an endpoint that is off");
    P2pListener::with_config(off, accept(seed), settings)
}

/// The settings of a P2P listener: with `settings`, else every default.
#[cfg(feature = "p2p")]
fn p2p_shown(seed: u8, settings: Option<P2pListenerConfig>) -> Vec<Setting> {
    listener(seed, settings.unwrap_or_default())
        .expect("valid")
        .settings()
}

/// Without P2P there is no P2P listener: its keys are left out of the comparison.
#[cfg(not(feature = "p2p"))]
fn p2p_shown(_: u8, _: Option<()>) -> Vec<Setting> {
    Vec::new()
}

#[test]
fn settings_list_matches_query() {
    // Untouched: every key of the defaults, with its default value and source.
    let table = ConnectionTable::default();
    let redialer = Redialer::new(&table, RedialerConfig::new()).expect("defaults");
    let untouched = p2p_shown(1, None);
    let link = LinkTimeouts::new();
    let acceptor = accept(4);
    let listed: Vec<_> = defaults().map(|d| (d.key, d.value)).collect();
    let queried: Vec<_> = shown(
        &link,
        &acceptor,
        &table,
        &redialer,
        untouched.clone(),
        ssh_shown(None),
    )
    .iter()
    .map(|s| (s.key, s.value))
    .collect();
    assert_eq!(queried, listed);
    assert!(
        shown(
            &link,
            &acceptor,
            &table,
            &redialer,
            untouched,
            ssh_shown(None)
        )
        .iter()
        .all(|s| s.source == SettingSource::Default)
    );
    assert_eq!(link, LinkTimeouts::default());

    // Each value given: that key is configured with the value, the others stay default. A
    // value equal to its default is configured too (link.handshake_timeout).
    let given: [(&str, SettingValue); 14] = [
        (
            "lifecycle.ssh_on_network_change",
            SettingValue::Word("keep"),
        ),
        ("lifecycle.home_background", SettingValue::Word("keep")),
        ("lifecycle.background_redial", SettingValue::Word("keep")),
        (
            "ssh_transport.local_connect_timeout",
            SettingValue::Duration(Duration::from_millis(700)),
        ),
        ("accept.max_handshakes", SettingValue::Count(64)),
        (
            "accept.proposal_poll",
            SettingValue::Duration(Duration::from_millis(5)),
        ),
        (
            "link.read_timeout",
            SettingValue::Duration(Duration::from_millis(600)),
        ),
        (
            "link.heartbeat_interval",
            SettingValue::Duration(Duration::from_secs(2)),
        ),
        (
            "link.handshake_timeout",
            SettingValue::Duration(Duration::from_secs(10)),
        ),
        ("connections.history_limit", SettingValue::Count(4)),
        ("connections.event_queue_limit", SettingValue::Count(9)),
        (
            "redial.initial",
            SettingValue::Duration(Duration::from_millis(250)),
        ),
        ("redial.jitter", SettingValue::Ratio(0.5)),
        ("p2p.accept_queue_limit", SettingValue::Count(3)),
    ];
    let table = ConnectionTable::new(
        ConnectionTableConfig::new()
            .with_home_background(tasty_net_transport::InBackground::Keep)
            .with_ssh_on_network_change(tasty_net_transport::OnNetworkChange::Keep)
            .with_history_limit(4)
            .with_event_queue_limit(9),
    );
    let config = RedialerConfig::new()
        .with_background_redial(tasty_net_transport::InBackground::Keep)
        .with_initial(Duration::from_millis(250))
        .with_jitter(0.5);
    assert_eq!(config.initial(), Duration::from_millis(250));
    assert_eq!(config.multiplier(), 2.0, "not given: the default");
    let redialer = Redialer::new(&table, config).expect("valid");
    #[cfg(feature = "p2p")]
    let p2p = {
        let listener_config = P2pListenerConfig::new().with_queue_limit(3);
        assert_eq!(listener_config.queue_limit(), 3);
        p2p_shown(2, Some(listener_config))
    };
    #[cfg(not(feature = "p2p"))]
    let p2p = p2p_shown(2, None);
    let link = LinkTimeouts::new()
        .with_read_timeout(Duration::from_millis(600))
        .with_heartbeat_interval(Duration::from_secs(2))
        .with_handshake_timeout(Duration::from_secs(10));
    assert_eq!(link.read_timeout(), Duration::from_millis(600));
    assert_eq!(
        link.handshake_timeout(),
        LinkTimeouts::new().handshake_timeout(),
        "the same value as the default"
    );
    assert_ne!(
        link,
        link.with_handshake_timeout(Duration::from_secs(11)),
        "a given value is part of the value"
    );
    assert_eq!(link.write_timeout(), Duration::from_secs(30), "not given");
    // A sixth of the read timeout is shorter than the interval asked for.
    assert_eq!(
        link.effective_heartbeat_interval(),
        Duration::from_millis(100)
    );
    let acceptor = accept(5)
        .with_max_handshakes(64)
        .with_proposal_poll(Duration::from_millis(5));
    assert_eq!(
        acceptor.max_handshakes(),
        64,
        "the same value as the default"
    );
    assert_eq!(acceptor.proposal_poll(), Duration::from_millis(5));
    assert_eq!(accept(6).proposal_poll(), Duration::from_millis(50));
    #[cfg(feature = "ssh")]
    let ssh = {
        let given = ssh_transport().with_local_connect_timeout(Duration::from_millis(700));
        assert_eq!(given.local_connect_timeout(), Duration::from_millis(700));
        assert_eq!(
            ssh_transport().local_connect_timeout(),
            Duration::from_secs(5)
        );
        ssh_shown(Some(given))
    };
    #[cfg(not(feature = "ssh"))]
    let ssh = ssh_shown(None);
    let queried = shown(&link, &acceptor, &table, &redialer, p2p, ssh);
    assert_eq!(
        queried.iter().map(|s| s.key).collect::<Vec<_>>(),
        defaults().map(|d| d.key).collect::<Vec<_>>()
    );
    for setting in &queried {
        match given.iter().find(|(key, _)| *key == setting.key) {
            Some((_, value)) => {
                assert_eq!(setting.value, *value, "{}", setting.key);
                assert_eq!(setting.source, SettingSource::Configured, "{}", setting.key);
            }
            None => {
                let default = DEFAULTS
                    .iter()
                    .find(|d| d.key == setting.key)
                    .expect("listed");
                assert_eq!(setting.value, default.value, "{}", setting.key);
                assert_eq!(setting.source, SettingSource::Default, "{}", setting.key);
            }
        }
    }
    assert_eq!(SettingSource::Configured.as_str(), "configured");
    assert_eq!(SettingSource::Default.as_str(), "default");
    // Out of range: a listener keeps at least one channel waiting.
    #[cfg(feature = "p2p")]
    {
        let refused = listener(3, P2pListenerConfig::new().with_queue_limit(0))
            .expect_err("a queue limit of 0");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::InvalidInput,
            "{refused}"
        );
        let invalid = refused
            .get_ref()
            .and_then(|e| e.downcast_ref::<tasty_net_transport::settings::InvalidSetting>())
            .expect("the invalid setting");
        assert_eq!(invalid.key, "p2p.accept_queue_limit");
    }
}

/// A value cell of the design table: `32`, `500 ms`, `30 s`, `0.2`, or a number followed by
/// a note in parentheses.
fn parse_cell(cell: &str) -> SettingValue {
    for word in ["pause", "keep", "reconnect"] {
        if cell.trim_matches('`') == word {
            return SettingValue::Word(word);
        }
    }
    let number: String = cell
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let unit = cell[number.len()..].trim_start();
    if unit.starts_with("ms") {
        SettingValue::Duration(Duration::from_millis(number.parse().expect("ms")))
    } else if unit.starts_with('s') && !unit.starts_with("s(") {
        SettingValue::Duration(Duration::from_secs(number.parse().expect("s")))
    } else if number.contains('.') {
        SettingValue::Ratio(number.parse().expect("ratio"))
    } else {
        SettingValue::Count(number.parse().expect("count"))
    }
}

/// The rows of the table under the heading `heading` in `doc`: the key in backticks and
/// the value cell.
fn table_rows(doc: &str, heading: &str) -> Vec<(String, String)> {
    let section = doc
        .split_once(heading)
        .map(|(_, rest)| rest)
        .expect("the heading is in the document");
    let section = section.split("\n#").next().unwrap_or(section);
    section
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let key = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
            Some((key.to_string(), cells.get(2)?.to_string()))
        })
        .collect()
}

#[test]
fn defaults_match_design_tables() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/design/transport.md");
    let doc = std::fs::read_to_string(&path).expect("docs/design/transport.md");
    let mut rows = table_rows(&doc, "## 전송 설정값");
    rows.extend(table_rows(&doc, "### 보관 상한과 재연결 도우미"));
    rows.extend(table_rows(&doc, "### P2P 받는 쪽 대기 상한"));
    assert_eq!(
        rows.iter()
            .map(|(k, _)| k.as_str())
            .collect::<BTreeSet<_>>(),
        DEFAULTS.iter().map(|d| d.key).collect::<BTreeSet<_>>(),
        "the design table and settings::DEFAULTS name the same keys"
    );
    for (key, cell) in &rows {
        let default = DEFAULTS.iter().find(|d| d.key == key).expect("listed");
        let documented = parse_cell(cell);
        let same = match (documented, default.value) {
            (SettingValue::Count(a), SettingValue::Ratio(b)) => a as f64 == b,
            (a, b) => a == b,
        };
        assert!(
            same,
            "{key}: the design table says {cell}, the code {}",
            default.value
        );
    }
}
