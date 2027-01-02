//! Uplink socket I/O (shell).
//!
//! The batched UDP socket (`recvmmsg`/`sendmmsg`), the egress-binding
//! strategies, and socket construction. This is the I/O layer the pure
//! connection/scheduler core sits on top of; it depends on the core (for the
//! shared `BATCH_SEND_SIZE`) and on `protocol` (for `MTU`), never the reverse.

// Darwin steers egress by interface index rather than by source address, so
// Apple targets need their own binder instead of `SourceIpBinder`.
#[cfg(target_vendor = "apple")]
pub mod apple;
pub mod batch_recv;
// ADR-003: the egress-binding half of an uplink's lifecycle, the read-only
// route invariant it is deliberately distinct from, and the identity/socket-key
// split the bind-map introduces.
pub mod egress;
mod receiver;
pub mod route;
mod socket;
mod spec;

#[cfg(target_vendor = "apple")]
pub use apple::AppleInterfaceBinder;
pub use batch_recv::{BatchUdpSocket, RecvMmsgBuffer, recv_udp_batch};
pub use egress::{
    EgressFault, EgressLifecycle, EgressPoll, IfaceResolver, LinkState, SystemIfaceResolver,
};
pub use receiver::{RECEIVER_ENDPOINT_PAIR_VERSION, Receiver};
pub use route::{
    RouteHealth, RouteTransition, SourceAddressHealth, classify_route_transition,
    observe_default_route, observe_default_route_for, observe_ipv6_source_address,
};
// Host-side binder for platforms that steer egress by network handle (Android).
// Exported for library consumers; the CLI binary does not construct it. Unix
// only: it binds by raw fd, which Windows does not have.
#[cfg(unix)]
pub use socket::CallbackBinder;
#[cfg(target_os = "linux")]
pub use socket::DeviceBinder;
#[cfg(any(test, feature = "test-internals"))]
pub use socket::StubResolver;
pub use socket::{
    DnsResolver, ReceiverResolver, ResolvedAddrs, SourceIpBinder, UplinkBinder,
    create_uplink_socket, resolve_remote_all, select_remote_for_source,
};
pub use spec::{SocketKey, UplinkSpec};
use srtla_core::connection::BATCH_SEND_SIZE;

/// How far a batch flush got before the socket refused it.
///
/// A batch is several datagrams and `sendmmsg` reports a short send rather than
/// blocking, so a failure lands *mid-batch*: `sent` datagrams are confirmed
/// away and the remaining `total - sent` never left the host. The shell needs
/// that split to describe the failure truthfully — see
/// `sender::packet_handler::flush_connection`, which is where the unconfirmed
/// remainder is accounted for.
#[derive(Debug)]
pub struct BatchSendError {
    /// Datagrams the kernel confirmed before the failure.
    pub sent: usize,
    /// Datagrams the flush offered.
    pub total: usize,
    /// The error that ended the flush.
    pub source: std::io::Error,
}

impl std::fmt::Display for BatchSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} of {} datagrams sent before the socket failed: {}",
            self.sent, self.total, self.source
        )
    }
}

impl std::error::Error for BatchSendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Return the accepted and offered prefix lengths without waiting for room.
/// Only a positive write can advance the loop. The next timer handles a stall.
pub fn send_all_datagrams(
    socket: &BatchUdpSocket,
    peer: std::net::SocketAddr,
    bufs: &[&[u8]],
) -> Result<(usize, usize), BatchSendError> {
    let total = bufs.len();
    let mut sent = 0;
    while sent < total {
        let limit = if cfg!(target_os = "linux") {
            BATCH_SEND_SIZE
        } else {
            1
        };
        let offered = total.min(sent + limit);
        match socket.try_send_batch(&bufs[sent..offered], peer) {
            Ok(0) => return Ok((sent, offered)),
            Ok(n) => sent += n,
            Err(e) if buffer_full(&e) => return Ok((sent, offered)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Ok((sent, sent)),
            Err(e) => {
                return Err(BatchSendError {
                    sent,
                    total,
                    source: e,
                });
            }
        }
    }
    Ok((sent, sent))
}

pub(crate) fn buffer_full(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ENOBUFS) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(10055) {
        // WSAENOBUFS
        return true;
    }
    false
}
