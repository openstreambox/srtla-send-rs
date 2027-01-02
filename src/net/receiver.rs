//! The receiver a bond dials, and whether it is ever looked up (ADR-005).

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail};

use super::ResolvedAddrs;

/// Version of the `--receiver-ipv6` contract the capability probe advertises.
pub const RECEIVER_ENDPOINT_PAIR_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Receiver {
    /// `SRTLA_HOST` as given, a hostname or an address literal. Looked up at
    /// startup, when a reload adds a family the bond has no address for, by the
    /// reconnect drift check and before a whole-bond re-home.
    Host { host: String, port: u16 },
    /// `--receiver-ipv6`: two literals for one receiver on one port, fixed for
    /// the process and never looked up.
    Pair {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        port: u16,
    },
}

impl Receiver {
    pub fn host(host: &str, port: u16) -> Self {
        Self::Host {
            host: host.to_owned(),
            port,
        }
    }

    /// The `--receiver-ipv6` pair, checked before anything is bound or written.
    pub fn pair(host: &str, ipv6: &str, port: u16) -> Result<Self> {
        let Ok(ipv4) = host.parse::<Ipv4Addr>() else {
            bail!("--receiver-ipv6 needs SRTLA_HOST to be an IPv4 address, not {host:?}");
        };
        let ipv6 = match ipv6.parse::<Ipv6Addr>() {
            Ok(ip) if ip.to_ipv4_mapped().is_none() => ip,
            _ => bail!(
                "--receiver-ipv6 takes one native IPv6 address without brackets, zone or port, \
                 not {ipv6:?}"
            ),
        };
        if port == 0 {
            bail!("--receiver-ipv6 needs a nonzero SRTLA_PORT");
        }
        Ok(Self::Pair { ipv4, ipv6, port })
    }

    pub fn port(&self) -> u16 {
        match *self {
            Self::Host { port, .. } | Self::Pair { port, .. } => port,
        }
    }

    /// The hostname to look up, or `None` for a pair.
    pub fn lookup_host(&self) -> Option<&str> {
        match self {
            Self::Host { host, .. } => Some(host),
            Self::Pair { .. } => None,
        }
    }

    /// A pair's addresses, IPv4 first. A hostname pins nothing until it is
    /// looked up.
    pub fn pinned(&self) -> ResolvedAddrs {
        match *self {
            Self::Host { .. } => ResolvedAddrs::new(),
            Self::Pair { ipv4, ipv6, port } => smallvec::smallvec![
                SocketAddr::from((ipv4, port)),
                SocketAddr::from((ipv6, port))
            ],
        }
    }

    /// The host part of the label of an uplink dialing `remote`: the hostname
    /// as given, or the pair literal that uplink dials.
    pub(crate) fn label_host(&self, remote: SocketAddr) -> Cow<'_, str> {
        match (self, remote.ip()) {
            (Self::Host { host, .. }, _) => bracketed(host),
            (Self::Pair { .. }, IpAddr::V4(ip)) => Cow::Owned(ip.to_string()),
            (Self::Pair { .. }, IpAddr::V6(ip)) => Cow::Owned(format!("[{ip}]")),
        }
    }
}

/// The host as it stands in front of `:port`: an IPv6 literal needs brackets.
fn bracketed(host: &str) -> Cow<'_, str> {
    if host.parse::<Ipv6Addr>().is_ok() {
        Cow::Owned(format!("[{host}]"))
    } else {
        Cow::Borrowed(host)
    }
}

impl fmt::Display for Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host { host, port } => write!(f, "{}:{port}", bracketed(host)),
            Self::Pair { ipv4, ipv6, port } => write!(f, "{ipv4}:{port} and [{ipv6}]:{port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_pins_both_literals_on_one_port_and_is_never_looked_up() {
        let pair = Receiver::pair("203.0.113.5", "2001:db8::5", 5000).unwrap();
        let v4: SocketAddr = "203.0.113.5:5000".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::5]:5000".parse().unwrap();
        assert_eq!(pair.pinned().as_slice(), [v4, v6]);
        assert_eq!(pair.lookup_host(), None);
        assert_eq!(pair.port(), 5000);
        assert_eq!(pair.to_string(), "203.0.113.5:5000 and [2001:db8::5]:5000");
        assert_eq!(pair.label_host(v4), "203.0.113.5");
        assert_eq!(pair.label_host(v6), "[2001:db8::5]");
    }

    #[test]
    fn a_host_is_looked_up_and_labels_exactly_as_given() {
        let host = Receiver::host("rec.example", 5000);
        assert_eq!(host.lookup_host(), Some("rec.example"));
        assert!(host.pinned().is_empty());
        assert_eq!(host.to_string(), "rec.example:5000");
        assert_eq!(
            host.label_host("[2001:db8::5]:5000".parse().unwrap()),
            "rec.example"
        );
    }

    #[test]
    fn an_ipv6_literal_host_has_brackets_in_front_of_its_port() {
        let host = Receiver::host("2001:db8::5", 5000);
        assert_eq!(host.lookup_host(), Some("2001:db8::5"));
        assert_eq!(host.to_string(), "[2001:db8::5]:5000");
        assert_eq!(
            host.label_host("[2001:db8::5]:5000".parse().unwrap()),
            "[2001:db8::5]"
        );
    }

    #[test]
    fn only_an_ipv4_literal_and_a_native_ipv6_literal_on_a_real_port_form_a_pair() {
        for (host, ipv6, port) in [
            ("rec.example", "2001:db8::5", 5000),
            ("2001:db8::4", "2001:db8::5", 5000),
            ("::ffff:203.0.113.5", "2001:db8::5", 5000),
            ("203.0.113.5:5000", "2001:db8::5", 5000),
            ("203.0.113.5", "[2001:db8::5]", 5000),
            ("203.0.113.5", "fe80::5%eth0", 5000),
            ("203.0.113.5", "[2001:db8::5]:5000", 5000),
            ("203.0.113.5", "::ffff:203.0.113.5", 5000),
            ("203.0.113.5", "203.0.113.5", 5000),
            ("203.0.113.5", "rec.example", 5000),
            ("203.0.113.5", "", 5000),
            ("203.0.113.5", "2001:db8::5", 0),
        ] {
            let refused = Receiver::pair(host, ipv6, port).unwrap_err().to_string();
            assert!(
                refused.contains("--receiver-ipv6"),
                "{host} {ipv6} {port}: {refused}"
            );
        }
    }
}
