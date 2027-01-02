use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;

use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use srtla_core::registration::SrtlaRegistrationManager;
use srtla_protocol::MIN_CONTROL_PKT_LEN;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use tokio::time::Duration;
use tracing::{debug, warn};

use crate::net::{
    BatchUdpSocket, EgressLifecycle, RecvMmsgBuffer, RouteHealth, UplinkBinder, UplinkSpec,
};

pub type ConnectionId = u64;

/// The I/O half of an uplink, lifted out of the pure [`SrtlaConnection`] so the
/// connection owns no socket. Held shell-side in a [`ConnIoMap`] keyed by
/// `conn_id` — the same stable-id lifecycle as [`ReaderHandle`]s, so no index
/// stays in lockstep with the connections vec. `binder`/`remote` are retained
/// for reconnect, which re-creates the socket in place.
///
/// `spec`, `egress`, and `route_health` are the ADR-003 half. They live here
/// rather than on [`SrtlaConnection`] because they are interface facts about
/// the socket, not protocol state: the pure core is deliberately unaware that
/// an uplink can be pinned to a device at all.
pub struct ConnIo {
    pub socket: Arc<BatchUdpSocket>,
    pub binder: Arc<dyn UplinkBinder>,
    pub remote: SocketAddr,
    /// Identity (`link_id`) plus current socket key (`ip`, `iface`).
    pub spec: UplinkSpec,
    /// Ifindex staleness for a device-bound link; inert for an unmapped one.
    pub egress: EgressLifecycle,
    /// Last observed per-interface default-route invariant. Distinct from ACK
    /// liveness: a link can be ACK-live and route-blackholed at the same time.
    pub route_health: RouteHealth,
    /// True while a native IPv6 socket's bound source address is absent from the
    /// host, so sends are paused until the address returns or a reload replaces it.
    pub source_lost: bool,
}

impl ConnIo {
    /// The I/O half of a legacy, unmapped uplink: source-IP bound, no identity,
    /// and no interface to re-resolve or observe a route on.
    ///
    /// The ADR-003 half is inert in this shape, which is what lets the tests and
    /// every `--bind-map`-less run share the pre-ADR-003 code path exactly.
    pub fn unmapped(
        socket: Arc<BatchUdpSocket>,
        binder: Arc<dyn UplinkBinder>,
        remote: SocketAddr,
        ip: std::net::IpAddr,
    ) -> Self {
        Self {
            socket,
            binder,
            remote,
            spec: UplinkSpec::unmapped(ip),
            egress: EgressLifecycle::unmapped(),
            route_health: RouteHealth::Unknown,
            source_lost: false,
        }
    }

    /// Whether the socket talks to the receiver this uplink belongs to now.
    /// After a re-home whose socket rebuild failed, the old socket still talks
    /// to the old receiver. Until it is rebuilt, the old receiver must get
    /// nothing from the new registration, and no reply from it may count.
    pub(super) fn reaches_receiver(&self) -> bool {
        self.socket.sends_to(self.remote)
    }

    /// Send a control-plane frame, zero-padding it to [`MIN_CONTROL_PKT_LEN`]
    /// when it is smaller.
    ///
    /// Mirrors the C `pad_sendto` (`srtla/src/protocol/pad_sendto.h`): frames
    /// already at or above the minimum go out unchanged; smaller ones go out as
    /// a 32-byte frame with trailing zeros. This attempts one send without
    /// waiting for the socket. `WouldBlock` means no datagram was queued.
    /// `AddrNotAvailable` means the socket still talks to the previous receiver.
    pub fn try_send_control_padded(&self, pkt: &[u8]) -> io::Result<usize> {
        if self.source_lost {
            return Err(io::Error::new(
                ErrorKind::AddrNotAvailable,
                "the socket's source address is no longer assigned",
            ));
        }
        if !self.reaches_receiver() {
            return Err(io::Error::new(
                ErrorKind::AddrNotAvailable,
                "the socket still sends to the previous receiver",
            ));
        }
        if pkt.len() >= MIN_CONTROL_PKT_LEN {
            self.socket.try_send(pkt)
        } else {
            let mut padded = [0u8; MIN_CONTROL_PKT_LEN];
            padded[..pkt.len()].copy_from_slice(pkt);
            self.socket.try_send(&padded)
        }
    }

    pub(super) fn try_send_reg1(
        &self,
        pkt: &[u8],
        conn_id: ConnectionId,
        reg: &mut SrtlaRegistrationManager,
        now: u64,
    ) -> io::Result<usize> {
        let result = self.try_send_control_padded(pkt);
        if let Err(e) = &result
            && matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::AddrNotAvailable
            )
        {
            reg.reg1_not_sent(conn_id, now);
            debug!("REG1 not sent on uplink {conn_id:x}: {e}");
        }
        result
    }
}

/// Shell-owned map from `conn_id` to its [`ConnIo`]. Lives entirely inside the
/// single event-loop task and is only ever accessed serially, so a plain
/// `HashMap` (not a concurrent map) is both correct and cheapest.
pub type ConnIoMap = HashMap<ConnectionId, ConnIo>;

pub(super) fn start_uplink_probes(
    reg: &mut SrtlaRegistrationManager,
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    now: u64,
) {
    for (conn_id, pkt) in reg.start_probing(connections, now) {
        let Some(io) = conn_io.get(&conn_id) else {
            reg.probe_not_sent(conn_id);
            continue;
        };
        if !io.reaches_receiver() || io.source_lost {
            reg.exclude_from_probing(conn_id);
        } else if io
            .try_send_control_padded(&pkt)
            .is_err_and(|e| e.kind() == ErrorKind::WouldBlock)
        {
            reg.probe_not_sent(conn_id);
        }
    }
}

#[cfg(unix)]
pub(super) fn has_live_registration(conn: &SrtlaConnection, io: &ConnIoMap, now: u64) -> bool {
    conn.connected
        && !conn.is_timed_out(now)
        && io.get(&conn.conn_id).is_some_and(|entry| {
            !entry.egress.is_removed() && !entry.egress.needs_rebind() && !entry.source_lost
        })
}

pub struct UplinkPacket {
    pub conn_id: ConnectionId,
    /// [`BatchUdpSocket::generation`] of the socket that received it. A link
    /// whose socket has since been rebuilt (possibly toward another receiver
    /// address) ignores it: a reply queued from the old socket must not count
    /// for the new one.
    pub generation: u64,
    pub bytes: SmallVec<u8, 64>,
}

pub struct ReaderHandle {
    pub handle: JoinHandle<()>,
}

/// Spawn a reader task for a connection.
///
/// On Unix: Uses `recvmmsg` via `BatchUdpSocket` to batch receive up to 32 packets
/// per syscall, significantly reducing syscall overhead at high packet rates.
///
/// On non-Unix: Falls back to tokio's async recv_from (one packet per call).
pub fn spawn_reader(
    conn_id: ConnectionId,
    label: String,
    socket: Arc<BatchUdpSocket>,
    packet_tx: UnboundedSender<UplinkPacket>,
) -> ReaderHandle {
    let generation = socket.generation();
    let handle = tokio::spawn(async move {
        // Allocate batch receive buffer on heap (large structure ~50KB on Unix)
        let mut recv_buffer = RecvMmsgBuffer::new();

        loop {
            // Wait for and receive packets (batched on Linux, single on other platforms).
            // Source addresses are unused on uplinks, so skip kernel sockaddr copies.
            match socket.recv_batch_no_addr(&mut recv_buffer).await {
                Ok(count) if count > 0 => {
                    for data in recv_buffer.iter_payloads() {
                        if data.is_empty() {
                            continue;
                        }
                        let packet = SmallVec::from_slice_copy(data);
                        if packet_tx
                            .send(UplinkPacket {
                                conn_id,
                                generation,
                                bytes: packet,
                            })
                            .is_err()
                        {
                            return; // Channel closed, exit task
                        }
                    }
                }
                Ok(_) => {
                    // No packets received (shouldn't happen after await returns)
                }
                Err(err) => {
                    warn!("{}: uplink recv error: {}", label, err);
                    // Send empty packet to signal error to handler
                    if packet_tx
                        .send(UplinkPacket {
                            conn_id,
                            generation,
                            bytes: SmallVec::new(),
                        })
                        .is_err()
                    {
                        return;
                    }
                    // Pause before retrying to avoid CPU-intensive tight error loops.
                    // 100ms is long enough to prevent spinning but short enough to
                    // recover quickly when the error resolves.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    ReaderHandle { handle }
}

pub fn sync_readers(
    connections: &[SrtlaConnection],
    conn_io: &ConnIoMap,
    readers: &mut HashMap<ConnectionId, ReaderHandle>,
    packet_tx: &UnboundedSender<UplinkPacket>,
) {
    for conn in connections {
        // The socket now lives in the I/O map; a connection with no ConnIo
        // entry (should not happen — they are created together) simply gets no
        // reader until one exists.
        if let Some(io) = conn_io.get(&conn.conn_id) {
            readers.entry(conn.conn_id).or_insert_with(|| {
                spawn_reader(
                    conn.conn_id,
                    conn.label.clone(),
                    io.socket.clone(),
                    packet_tx.clone(),
                )
            });
        }
    }

    readers.retain(|conn_id, reader| {
        if connections.iter().any(|c| c.conn_id == *conn_id) {
            true
        } else {
            reader.handle.abort();
            false
        }
    });
}

pub fn restart_reader_for(
    conn: &SrtlaConnection,
    socket: Arc<BatchUdpSocket>,
    readers: &mut HashMap<ConnectionId, ReaderHandle>,
    packet_tx: &UnboundedSender<UplinkPacket>,
) {
    if let Some(reader) = readers.remove(&conn.conn_id) {
        reader.handle.abort();
    }
    readers.insert(
        conn.conn_id,
        spawn_reader(conn.conn_id, conn.label.clone(), socket, packet_tx.clone()),
    );
}

pub fn create_uplink_channel() -> (
    UnboundedSender<UplinkPacket>,
    UnboundedReceiver<UplinkPacket>,
) {
    unbounded_channel::<UplinkPacket>()
}
