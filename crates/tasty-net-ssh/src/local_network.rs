//! The direct LAN check of the embedded backend (docs/design/mobile.md "직접 LAN 연결",
//! android 요구 #14): before the first SSH hop's socket is opened, the application says
//! whether a connection to the local network may be made.

use std::net::IpAddr;

/// Says whether the embedded backend may connect to a host on the local network
/// ([`crate::SshConnector::with_local_network_check`]). Android asks the user for the local
/// network permission before such a connection; the application asks here and answers.
///
/// It is asked once per new session, before the socket of the first SSH hop (the first jump
/// host under `ProxyJump`) is opened, on a blocking worker of the embedded backend's runtime,
/// as [`crate::SshPrompt`] is. The answer is waited for up to
/// `embedded.local_network_check_timeout`, and that time does not count against the
/// connection's timeouts. No answer in that time is a refusal. The system backend does not
/// ask: its `ssh` opens its own sockets.
pub trait LocalNetworkCheck: Send + Sync {
    /// Whether to connect to `host`, the hop's effective `HostName`. `addr` is the local
    /// network address it resolved to, or `None` for a name that ends in `.local`, which is
    /// asked before the name is looked up (its lookup is on the local network too). `false`
    /// ends the connection with [`crate::SshBackendError::LocalNetworkDenied`] before any socket
    /// is opened.
    fn allow(&self, host: &str, addr: Option<IpAddr>) -> bool;
}

/// Whether `host` is a multicast DNS name (`.local`, RFC 6762), with or without the root's
/// dot, in any case.
#[cfg(feature = "embedded-ssh")]
pub(crate) fn is_mdns_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    let suffix = ".local";
    name.len() > suffix.len()
        && name
            .get(name.len() - suffix.len()..)
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

/// Whether `ip` is a local network address the check is asked for: the private IPv4 ranges
/// (RFC 1918: 10/8, 172.16/12, 192.168/16), link-local addresses (169.254/16, fe80::/10) and
/// unique local IPv6 addresses (fc00::/7). Loopback and the shared address space of carrier
/// NAT (100.64/10) are not; an IPv4 address mapped into IPv6 is judged as its IPv4 address.
#[cfg(feature = "embedded-ssh")]
pub(crate) fn is_local_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local_address(IpAddr::V4(v4)),
            None => v6.is_unicast_link_local() || v6.is_unique_local(),
        },
    }
}

#[cfg(all(test, feature = "embedded-ssh"))]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect(text)
    }

    #[test]
    fn the_local_ranges_are_local_and_their_neighbours_are_not() {
        for local in [
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "169.254.0.0",
            "169.254.255.255",
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:192.168.1.1",
            "::ffff:10.1.2.3",
        ] {
            assert!(is_local_address(ip(local)), "{local}");
        }
        for other in [
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "169.253.255.255",
            "169.255.0.0",
            // Loopback and carrier NAT are not the local network.
            "127.0.0.1",
            "100.64.0.0",
            "100.127.255.255",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:100.64.0.1",
            "fec0::",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::",
            "8.8.8.8",
            "2001:db8::1",
            "0.0.0.0",
            "::",
        ] {
            assert!(!is_local_address(ip(other)), "{other}");
        }
        assert!(is_local_address(IpAddr::V4(Ipv4Addr::new(192, 168, 7, 9))));
        assert!(!is_local_address(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn a_local_name_is_one_that_ends_in_the_local_label() {
        for name in ["printer.local", "Printer.LOCAL", "a.b.local.", "x.Local"] {
            assert!(is_mdns_name(name), "{name}");
        }
        for name in [
            "local",
            ".local",
            "local.",
            "printer.locals",
            "printer.local.example",
            "printerlocal",
            "printer.loca",
            "10.0.0.1",
            "",
        ] {
            assert!(!is_mdns_name(name), "{name}");
        }
    }
}
