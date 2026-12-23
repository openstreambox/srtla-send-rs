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
    RouteHealth, RouteTransition, classify_route_transition, observe_default_route,
    observe_default_route_for,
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

/// The bytes of `bufs` the kernel accepted, given how their send ended: all of
/// them, or the confirmed prefix of a failed send.
pub fn accepted_bytes(bufs: &[&[u8]], result: &Result<(), BatchSendError>) -> u64 {
    let confirmed = match result {
        Ok(()) => bufs.len(),
        Err(e) => e.sent.min(bufs.len()),
    };
    bufs[..confirmed].iter().map(|b| b.len() as u64).sum()
}

/// Send every datagram to the link's peer, chunking into `sendmmsg` syscalls.
///
/// This is the I/O half of a batch flush: the pure [`srtla_core::connection::BatchSender`]
/// drains the queue, and this transmits the bytes. `sendmmsg` may accept fewer
/// datagrams than offered (a short send once the socket buffer fills), so it
/// loops until the whole batch is away. A no-progress send (`Ok(0)`) is treated
/// as an error so the link is retried rather than livelocked.
///
/// On failure the error carries how many datagrams were confirmed sent first,
/// so the caller never has to claim a whole batch was delivered when only a
/// prefix of it was.
pub async fn send_all_datagrams(
    socket: &BatchUdpSocket,
    bufs: &[&[u8]],
) -> Result<(), BatchSendError> {
    let total = bufs.len();
    let mut sent = 0;
    while sent < total {
        let take = (total - sent).min(BATCH_SEND_SIZE);
        match socket.send_batch(&bufs[sent..sent + take]).await {
            Ok(0) => {
                return Err(BatchSendError {
                    sent,
                    total,
                    source: std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "sendmmsg accepted no datagrams",
                    ),
                });
            }
            Ok(n) => sent += n,
            Err(e) => {
                return Err(BatchSendError {
                    sent,
                    total,
                    source: e,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod accepted_bytes_tests {
    use super::{BatchSendError, accepted_bytes};

    fn failed_after(sent: usize, total: usize) -> Result<(), BatchSendError> {
        Err(BatchSendError {
            sent,
            total,
            source: std::io::Error::from(std::io::ErrorKind::WouldBlock),
        })
    }

    #[test]
    fn a_whole_send_counts_every_datagram() {
        let bufs: [&[u8]; 3] = [&[0; 1316], &[0; 1316], &[0; 24]];
        assert_eq!(accepted_bytes(&bufs, &Ok(())), 2_656);
    }

    #[test]
    fn a_failed_send_counts_only_the_confirmed_prefix() {
        let bufs: [&[u8]; 3] = [&[0; 1316], &[0; 100], &[0; 24]];
        assert_eq!(accepted_bytes(&bufs, &failed_after(2, 3)), 1_416);
        assert_eq!(accepted_bytes(&bufs, &failed_after(0, 3)), 0);
    }

    #[test]
    fn a_confirmed_count_past_the_batch_is_held_to_the_batch() {
        let bufs: [&[u8]; 2] = [&[0; 1316], &[0; 24]];
        assert_eq!(accepted_bytes(&bufs, &failed_after(5, 2)), 1_340);
    }
}
