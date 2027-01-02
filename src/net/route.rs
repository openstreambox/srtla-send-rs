//! Read-only per-interface default-route observation.
//!
//! A device-bound socket does not fail when its interface loses its default
//! route. `SO_BINDTODEVICE` forces the packet out of that interface, and with no
//! matching route IPv4 falls back to treating the destination as **on-link**: it
//! ARPs for the receiver's public address, gets no answer, and drops the packet.
//! `sendto` still returns success, so the link looks healthy right up until the
//! bond notices it has stopped delivering. That silent blackhole is why the
//! route invariant is an explicit, separately-reported health signal instead of
//! something inferred from send success or from ACK liveness.
//!
//! This module only ever **reads** `/proc/net/route` and `/proc/net/ipv6_route`.
//! It installs no rule, no route, and no policy-routing table — an observation
//! that mutated the routing table would be a different (and much more
//! dangerous) feature.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether the interface backing a link still has a default route.
///
/// Deliberately distinct from ACK liveness (`SrtlaConnection::is_timed_out`):
/// a link can be ACK-live and route-blackholed, or route-healthy and dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteHealth {
    /// Not observed: no interface is bound, or the host exposes no route table.
    #[default]
    Unknown,
    /// The interface has a default route; egress can leave the link.
    DefaultRoutePresent,
    /// The interface has no default route — traffic pinned to it will be
    /// silently blackholed rather than rejected.
    NoDefaultRoute,
}

impl RouteHealth {
    /// The operator-facing token for this state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::DefaultRoutePresent => "default_route_present",
            Self::NoDefaultRoute => "no_default_route",
        }
    }
}

/// What an operator must be told when the route invariant moves.
///
/// The invariant is re-read every housekeeping tick but only *printed* in the
/// periodic status log, so without a transition report a blackhole that is
/// detected in one second stays unsaid for up to one status interval — long
/// enough for the operator to blame the bond instead of the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTransition {
    /// The interface just lost its default route.
    Blackholed,
    /// The interface just regained it.
    Restored,
    /// Nothing worth an unsolicited line: unchanged, or in or out of
    /// [`RouteHealth::Unknown`], which asserts nothing either way.
    Quiet,
}

/// Classify a change in the route invariant.
///
/// `Unknown` on either side stays [`RouteTransition::Quiet`]: an unreadable
/// route table is not evidence that a route appeared or vanished, and the first
/// observation of every link crosses out of `Unknown`.
#[must_use]
pub const fn classify_route_transition(before: RouteHealth, after: RouteHealth) -> RouteTransition {
    match (before, after) {
        (RouteHealth::DefaultRoutePresent, RouteHealth::NoDefaultRoute) => {
            RouteTransition::Blackholed
        }
        (RouteHealth::NoDefaultRoute, RouteHealth::DefaultRoutePresent) => {
            RouteTransition::Restored
        }
        _ => RouteTransition::Quiet,
    }
}

/// Path of the kernel's IPv4 route table.
const PROC_NET_ROUTE: &str = "/proc/net/route";

/// Interface names that currently hold an IPv4 default route.
///
/// The table is whitespace-separated with a header line; a default route is the
/// row whose destination *and* genmask are both all-zero. Columns after the mask
/// are ignored, so a kernel that adds fields does not break the parse.
#[must_use]
pub fn parse_default_route_ifaces(table: &str) -> HashSet<String> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let iface = fields.next()?;
            let destination = fields.next()?;
            let mask = fields.nth(5)?; // gateway, flags, refcnt, use, metric, mask
            let is_default = destination.trim_start_matches('0').is_empty()
                && mask.trim_start_matches('0').is_empty();
            is_default.then(|| iface.to_string())
        })
        .collect()
}

/// Path of the kernel's IPv6 route table.
const PROC_NET_IPV6_ROUTE: &str = "/proc/net/ipv6_route";

/// Interface names that currently hold a usable IPv6 default route.
///
/// Each row is destination, prefix length, source, source prefix, next hop,
/// metric, refcnt, use, flags and device, with no header. A default route is
/// `::/0`; one flagged `RTF_REJECT` (the kernel's `unreachable default` on
/// `lo`) routes nothing.
fn parse_default_route6_ifaces(table: &str) -> HashSet<String> {
    const RTF_REJECT: u32 = 0x0200;
    table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [destination, prefix, _, _, _, _, _, _, flags, iface, ..] = fields[..] else {
                return None;
            };
            let flags = u32::from_str_radix(flags, 16).ok()?;
            let is_default = destination.trim_start_matches('0').is_empty()
                && prefix == "00"
                && flags & RTF_REJECT == 0;
            is_default.then(|| iface.to_string())
        })
        .collect()
}

/// Observe whether `iface` holds an IPv4 default route right now.
///
/// [`RouteHealth::Unknown`] when the route table cannot be read at all (a
/// non-Linux host, a container without `/proc`) — an unreadable table is not
/// evidence of a missing route.
#[must_use]
pub fn observe_default_route(iface: &str) -> RouteHealth {
    observe_default_route_for(iface, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Observe whether `iface` holds a default route in the family of `source`, the
/// link's own address: the IPv6 table for a native IPv6 source, the IPv4 table
/// otherwise (an IPv4-mapped source is IPv4).
#[must_use]
pub fn observe_default_route_for(iface: &str, source: IpAddr) -> RouteHealth {
    route_health_for(iface, source, |path| std::fs::read_to_string(path).ok())
}

fn route_health_for(
    iface: &str,
    source: IpAddr,
    read: impl FnOnce(&str) -> Option<String>,
) -> RouteHealth {
    let (path, parse): (_, fn(&str) -> HashSet<String>) = if source.to_canonical().is_ipv4() {
        (PROC_NET_ROUTE, parse_default_route_ifaces)
    } else {
        (PROC_NET_IPV6_ROUTE, parse_default_route6_ifaces)
    };
    match read(path) {
        Some(table) if parse(&table).contains(iface) => RouteHealth::DefaultRoutePresent,
        Some(_) => RouteHealth::NoDefaultRoute,
        None => RouteHealth::Unknown,
    }
}

/// Path of the kernel's IPv6 interface address table.
const PROC_NET_IF_INET6: &str = "/proc/net/if_inet6";

/// Whether a socket's bound native IPv6 source address is still assigned on the host.
///
/// Unlike IPv4, Linux allows a connected UDPv6 socket to keep sending packets from a
/// source address after that address has been removed from its interface. Observing
/// `/proc/net/if_inet6` on housekeeping ticks lets the sender stop emitting traffic
/// from a removed IPv6 address before a reload replaces the bind map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAddressHealth {
    /// Not observed (IPv4, IPv4-mapped, unspecified, or `/proc/net/if_inet6` unreadable).
    Unknown,
    /// The address is currently assigned (and on the expected interface when mapped).
    Present,
    /// The address is no longer assigned.
    Absent,
}

/// Parse `/proc/net/if_inet6` into `(address, iface_name)` pairs.
///
/// Each row is `<32-hex-addr> <ifindex> <prefixlen> <scope> <flags> <ifname>`.
#[must_use]
pub fn parse_if_inet6_addrs(table: &str) -> Vec<(Ipv6Addr, String)> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let hex_addr = fields.next()?;
            let _ifindex = fields.next()?;
            let _prefix_len = fields.next()?;
            let _scope = fields.next()?;
            let _flags = fields.next()?;
            let iface = fields.next()?;
            if hex_addr.len() != 32 {
                return None;
            }
            let bits = u128::from_str_radix(hex_addr, 16).ok()?;
            Some((Ipv6Addr::from(bits), iface.to_string()))
        })
        .collect()
}

/// Observe whether `source` is currently assigned on the host (and on `iface`
/// when mapped for a non-loopback address).
///
/// Returns [`SourceAddressHealth::Unknown`] for IPv4, IPv4-mapped, or unspecified
/// addresses, or when `/proc/net/if_inet6` cannot be read.
#[must_use]
pub fn observe_ipv6_source_address(source: IpAddr, iface: Option<&str>) -> SourceAddressHealth {
    source_address_health_for(source, iface, |path| std::fs::read_to_string(path).ok())
}

fn source_address_health_for(
    source: IpAddr,
    iface: Option<&str>,
    read: impl FnOnce(&str) -> Option<String>,
) -> SourceAddressHealth {
    let IpAddr::V6(v6) = source.to_canonical() else {
        return SourceAddressHealth::Unknown;
    };
    if v6.is_unspecified() {
        return SourceAddressHealth::Unknown;
    }
    let Some(table) = read(PROC_NET_IF_INET6) else {
        return SourceAddressHealth::Unknown;
    };
    let entries = parse_if_inet6_addrs(&table);
    let present = match iface {
        Some(expected) if !v6.is_loopback() => entries
            .iter()
            .any(|(addr, dev)| *addr == v6 && dev == expected),
        _ => entries.iter().any(|(addr, _)| *addr == v6),
    };
    if present {
        SourceAddressHealth::Present
    } else {
        SourceAddressHealth::Absent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real two-interface table: `eth0` carries the default route, `wwan0`
    /// only has its on-link subnet.
    const TABLE: &str = r"Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0102A8C0	0003	0	0	100	00000000	0	0	0
eth0	0002A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
wwan0	0008A8C0	00000000	0001	0	0	700	00FFFFFF	0	0	0
";

    #[test]
    fn an_interface_with_a_default_route_is_reported_as_healthy() {
        // Given: a route table in which eth0 holds the 0.0.0.0/0 entry.
        // When: the default-route set is parsed.
        let defaults = parse_default_route_ifaces(TABLE);

        // Then: only that interface is named.
        assert!(defaults.contains("eth0"));
        assert_eq!(defaults.len(), 1);
    }

    #[test]
    fn an_interface_with_only_an_on_link_subnet_has_no_default_route() {
        // Given: wwan0 appears in the table but only with a /24.
        // When/Then: it is absent from the default-route set — this is the
        // silent-blackhole case the check exists to name.
        assert!(!parse_default_route_ifaces(TABLE).contains("wwan0"));
    }

    #[test]
    fn a_header_only_table_names_no_interface() {
        // Given: a route table with no routes at all (header line only).
        let header = TABLE.lines().next().unwrap();

        // When/Then: nothing is claimed to have a default route.
        assert!(parse_default_route_ifaces(header).is_empty());
    }

    #[test]
    fn a_truncated_row_is_skipped_rather_than_misread() {
        // Given: a row that ends before the mask column.
        let table = format!(
            "{}\nwwan1\t00000000\t00000000\n",
            TABLE.lines().next().unwrap()
        );

        // When/Then: the short row cannot be proven to be a default route, so
        // it is not reported as one.
        assert!(parse_default_route_ifaces(&table).is_empty());
    }

    #[test]
    fn losing_and_regaining_a_default_route_are_both_announced() {
        // Given: a link whose route invariant moves in each direction.
        // When/Then: both crossings are worth an unsolicited line, because the
        // periodic status log is up to one interval away.
        assert_eq!(
            classify_route_transition(
                RouteHealth::DefaultRoutePresent,
                RouteHealth::NoDefaultRoute
            ),
            RouteTransition::Blackholed
        );
        assert_eq!(
            classify_route_transition(
                RouteHealth::NoDefaultRoute,
                RouteHealth::DefaultRoutePresent
            ),
            RouteTransition::Restored
        );
    }

    #[test]
    fn an_unchanged_invariant_is_never_announced() {
        // Given: the tick that re-reads the same answer it read a second ago.
        // When/Then: silence — otherwise every link would log once per second.
        for health in [
            RouteHealth::Unknown,
            RouteHealth::DefaultRoutePresent,
            RouteHealth::NoDefaultRoute,
        ] {
            assert_eq!(
                classify_route_transition(health, health),
                RouteTransition::Quiet
            );
        }
    }

    #[test]
    fn crossing_into_or_out_of_unknown_claims_nothing() {
        // Given: an unreadable route table on one side of the comparison — the
        // first observation of a link, or a table that stopped being readable.
        // When/Then: neither direction may be reported as a route change; an
        // absent observation is not evidence of an absent route.
        for known in [
            RouteHealth::DefaultRoutePresent,
            RouteHealth::NoDefaultRoute,
        ] {
            assert_eq!(
                classify_route_transition(RouteHealth::Unknown, known),
                RouteTransition::Quiet
            );
            assert_eq!(
                classify_route_transition(known, RouteHealth::Unknown),
                RouteTransition::Quiet
            );
        }
    }

    /// `/proc/net/ipv6_route`: destination, prefix length, source, source
    /// prefix, next hop, metric, refcnt, use, flags, device. `wwan0` holds
    /// `::/0`, `eth0` only a /64, and `lo` the kernel's `unreachable default`,
    /// whose RTF_REJECT flag means it routes nothing.
    const TABLE6: &str =
        "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
         fe800000000000000000000000000001 00000400 00000001 00000000 00000003    wwan0
20010db8000000010000000000000000 40 00000000000000000000000000000000 00 \
         00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000001 80 00000000000000000000000000000000 00 \
         00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo
00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
         00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";

    #[test]
    fn an_ipv6_default_route_is_named_but_a_reject_default_is_not() {
        let defaults = parse_default_route6_ifaces(TABLE6);
        assert!(defaults.contains("wwan0"));
        assert_eq!(defaults.len(), 1, "{defaults:?}");
    }

    /// `eth0` has only an IPv4 default and `wwan0` only an IPv6 one, so each
    /// link must be read from its own family's table.
    #[test]
    fn a_link_is_judged_by_the_route_table_of_its_own_family() {
        let tables = |path: &str| {
            Some(
                if path == PROC_NET_ROUTE {
                    TABLE
                } else {
                    TABLE6
                }
                .to_owned(),
            )
        };
        let ipv4: IpAddr = "192.168.2.10".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.168.2.10".parse().unwrap();
        let ipv6: IpAddr = "2001:db8:1::10".parse().unwrap();
        assert_eq!(
            route_health_for("eth0", ipv4, tables),
            RouteHealth::DefaultRoutePresent
        );
        assert_eq!(
            route_health_for("eth0", mapped, tables),
            RouteHealth::DefaultRoutePresent
        );
        assert_eq!(
            route_health_for("eth0", ipv6, tables),
            RouteHealth::NoDefaultRoute
        );
        assert_eq!(
            route_health_for("wwan0", ipv6, tables),
            RouteHealth::DefaultRoutePresent
        );
        assert_eq!(
            route_health_for("wwan0", ipv4, tables),
            RouteHealth::NoDefaultRoute
        );
        assert_eq!(
            route_health_for("wwan0", ipv6, |_| None),
            RouteHealth::Unknown
        );
    }

    #[test]
    fn losing_only_the_ipv6_default_blackholes_an_ipv6_link_but_not_an_ipv4_one() {
        let ipv4_default =
            format!("{TABLE}wwan0\t00000000\t0101A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0\n");
        let ipv6_gone: String = TABLE6
            .lines()
            .filter(|row| !row.ends_with("wwan0"))
            .map(|row| format!("{row}\n"))
            .collect();
        let tables = |ipv6: &str| {
            let (ipv4, ipv6) = (ipv4_default.clone(), ipv6.to_owned());
            move |path: &str| {
                Some(if path == PROC_NET_ROUTE {
                    ipv4.clone()
                } else {
                    ipv6.clone()
                })
            }
        };
        for (source, expected) in [
            ("2001:db8:1::10", RouteTransition::Blackholed),
            ("192.168.2.10", RouteTransition::Quiet),
        ] {
            let source: IpAddr = source.parse().unwrap();
            let before = route_health_for("wwan0", source, tables(TABLE6));
            let after = route_health_for("wwan0", source, tables(&ipv6_gone));
            assert_eq!(
                classify_route_transition(before, after),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn an_unreadable_route_table_reports_unknown_not_missing() {
        // Given: a host whose route table cannot be read (non-Linux, or no
        // /proc). Then: the observation must not claim the route is absent.
        if std::fs::read_to_string(PROC_NET_ROUTE).is_err() {
            assert_eq!(observe_default_route("eth0"), RouteHealth::Unknown);
        }
    }

    const IF_INET6_TABLE: &str = r"00000000000000000000000000000001 01 80 10 80       lo
20010db800a000000000000000000100 03 40 00 80    wwan0
fe800000000000000000000000000001 03 40 20 80    wwan0
";

    #[test]
    fn if_inet6_reports_present_and_absent_ipv6_addresses() {
        let present: IpAddr = "2001:db8:a0::100".parse().unwrap();
        let removed: IpAddr = "2001:db8:a0::200".parse().unwrap();

        assert_eq!(
            source_address_health_for(present, Some("wwan0"), |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Present
        );
        assert_eq!(
            source_address_health_for(present, Some("wwan1"), |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Absent
        );
        assert_eq!(
            source_address_health_for(present, None, |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Present
        );
        assert_eq!(
            source_address_health_for(removed, Some("wwan0"), |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Absent
        );
        assert_eq!(
            source_address_health_for(removed, None, |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Absent
        );
    }

    #[test]
    fn if_inet6_ignores_ipv4_mapped_unspecified_and_unreadable_proc() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v4_mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let unspec: IpAddr = "::".parse().unwrap();
        let v6: IpAddr = "2001:db8:a0::100".parse().unwrap();

        assert_eq!(
            source_address_health_for(v4, Some("wwan0"), |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Unknown
        );
        assert_eq!(
            source_address_health_for(v4_mapped, Some("wwan0"), |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Unknown
        );
        assert_eq!(
            source_address_health_for(unspec, Some("wwan0"), |_| Some(IF_INET6_TABLE.into())),
            SourceAddressHealth::Unknown
        );
        assert_eq!(
            source_address_health_for(v6, Some("wwan0"), |_| None),
            SourceAddressHealth::Unknown
        );
    }
}
