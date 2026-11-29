//! The SSH transport over the embedded backend uses a discovered record only for a tunnel to
//! the target the discovery reached, a new tunnel or a shared one (docs/design/ssh-backends.md
//! "포트 발견과 터널의 대상 일치"). The transport runs in this process over the test-only Rust
//! SSH server, which lets in any user and answers the discovery, to a `demo-server` process;
//! the transport tests have no SSH server that answers a discovery.
#![cfg(all(unix, feature = "embedded-ssh"))]

mod support;

use std::path::Path;
use std::time::Duration;

use support::TempDir;
use support::russh_server::RusshServer;
use support::scene::{Scene, one_at_a_time};
use tasty_net_identity::DeviceKey;
use tasty_net_ssh::{PortDiscoveryConfig, PortMode, SshConnector, SshSettings, SshTarget};
use tasty_net_transport::{
    AttemptCancel, ConnectError, DialConfig, Holder, SshTransport, Transport, dial_handshake,
};

/// The client configuration of the embedded backend: `h.example` is the test SSH server as
/// `user`. `front` comes before the `Host *` block (a `Match` block).
fn write_config(path: &Path, front: &str, port: u16, user: &str, key: &Path, known: &Path) {
    std::fs::write(
        path,
        format!(
            "{front}Host *\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n  IdentityFile \"{}\"\n  \
             IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile \"{}\"\n  \
             StrictHostKeyChecking accept-new\n",
            key.display(),
            known.display()
        ),
    )
    .expect("the client configuration");
}

#[test]
fn a_shared_embedded_tunnel_is_not_reused_for_another_target() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (server, _ready) = scene.start_server();
    let dir = TempDir::new("shared-tunnel");
    let key = dir.path().join("id_test");
    let ssh = RusshServer::start(&key).expect("the test SSH server");
    let (config, known) = (dir.path().join("config"), dir.path().join("known_hosts"));
    write_config(&config, "", ssh.port(), "first", &key, &known);
    let mut settings = SshSettings::new();
    let home = dir.path().to_string_lossy().into_owned();
    let file = config.to_string_lossy().into_owned();
    for (name, value) in [
        ("ssh.backend", "embedded"),
        ("embedded.config_file", file.as_str()),
        ("embedded.system_config_file", "none"),
        ("embedded.home", home.as_str()),
        ("embedded.local_user", "u"),
    ] {
        settings.set_text(name, value).expect(name);
    }
    let discovery = PortDiscoveryConfig {
        remote_program: "demo-server".into(),
        remote_args: Vec::new(),
        data_dir: String::new(),
        port_file: String::new(),
        explicit_port_file: Some(scene.record.display().to_string()),
    };
    let transport =
        SshTransport::from_connector(SshConnector::new(settings), discovery, PortMode::FileUnix);
    let target = SshTarget::parse("h.example");
    let cancel = AttemptCancel::new();
    let dial = DialConfig::new(DeviceKey::generate().expect("device key"), "shared-tunnel")
        .expect("instance ID")
        .with_timeouts(tasty_net_demo::link_timeouts(Duration::from_secs(10)));
    let conn = transport.connect(&target, &cancel).expect("connect");
    let link = dial_handshake(conn, &dial, Holder::Dialer, None, &cancel).expect("handshake");
    assert_eq!(transport.live_tunnels(), 1);
    // The same shared key now resolves to another user.
    write_config(&config, "", ssh.port(), "second", &key, &known);
    match transport.connect(&target, &cancel) {
        Err(ConnectError::TargetMismatch { discovery, tunnel }) => {
            assert_eq!(discovery.user, "second");
            assert_eq!(tunnel.user, "first");
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the tunnel to user first was reused for user second"),
    }
    assert_eq!(transport.live_tunnels(), 1);
    drop(link);
    ssh.stop();
    Scene::stop_server(server);
    scene.finish();
}

#[test]
fn an_embedded_discovery_of_another_target_opens_no_tunnel() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (server, _ready) = scene.start_server();
    let dir = TempDir::new("discovery-target");
    let key = dir.path().join("id_test");
    let ssh = RusshServer::start(&key).expect("the test SSH server");
    let (config, known) = (dir.path().join("config"), dir.path().join("known_hosts"));
    // The discovery runs a command (`sessiontype exec`) and goes to another user than the
    // tunnel (`sessiontype none`).
    write_config(
        &config,
        "Match sessiontype exec\n  User second\n",
        ssh.port(),
        "first",
        &key,
        &known,
    );
    let mut settings = SshSettings::new();
    let home = dir.path().to_string_lossy().into_owned();
    let file = config.to_string_lossy().into_owned();
    for (name, value) in [
        ("ssh.backend", "embedded"),
        ("embedded.config_file", file.as_str()),
        ("embedded.system_config_file", "none"),
        ("embedded.home", home.as_str()),
        ("embedded.local_user", "u"),
    ] {
        settings.set_text(name, value).expect(name);
    }
    let discovery = PortDiscoveryConfig {
        remote_program: "demo-server".into(),
        remote_args: Vec::new(),
        data_dir: String::new(),
        port_file: String::new(),
        explicit_port_file: Some(scene.record.display().to_string()),
    };
    let transport =
        SshTransport::from_connector(SshConnector::new(settings), discovery, PortMode::FileUnix);
    let cancel = AttemptCancel::new();
    match transport.connect(&SshTarget::parse("h.example"), &cancel) {
        Err(ConnectError::TargetMismatch { discovery, tunnel }) => {
            assert_eq!(discovery.user, "second");
            assert_eq!(tunnel.user, "first");
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("a tunnel to user first carried the record user second read"),
    }
    assert_eq!(transport.live_tunnels(), 0);
    ssh.stop();
    Scene::stop_server(server);
    scene.finish();
}
