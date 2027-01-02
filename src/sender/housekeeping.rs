use std::collections::HashMap;

use anyhow::{Result, anyhow};
use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use srtla_core::registration::{DeferredRequest, DeferredWrite, SrtlaRegistrationManager};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, error, info, warn};

use super::connections::{reconnect_uplink, recover_connection};
use super::egress_tick::{TickFlow, handle_egress};
use super::rehome::RehomeGate;
use super::sequence::SequenceTracker;
use super::uplink::{
    ConnIo, ConnIoMap, ConnectionId, ReaderHandle, UplinkPacket, restart_reader_for,
};

pub const GLOBAL_TIMEOUT_MS: u64 = 10_000;

/// Handle periodic housekeeping tasks.
///
/// With the ring buffer sequence tracker, we no longer need periodic cleanup
/// since old entries are naturally overwritten.
///
/// `receiver_host` is `None` for a `--receiver-ipv6` pair: nothing to look up
/// for drift, and no hostname for a re-home to follow.
#[allow(clippy::too_many_arguments)]
pub async fn handle_housekeeping(
    connections: &mut SmallVec<SrtlaConnection, 4>,
    conn_io: &mut ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    seq_tracker: &mut SequenceTracker,
    receiver_host: Option<&str>,
    classic: bool,
    now_ms: u64,
    all_failed_at: &mut Option<u64>,
    reader_handles: &mut HashMap<ConnectionId, ReaderHandle>,
    packet_tx: &UnboundedSender<UplinkPacket>,
    rehome: &mut RehomeGate,
) -> Result<()> {
    // If we're waiting on a REG2 response past the timeout, proactively retry REG1
    let current_ms = now_ms;
    let _ = reg.clear_pending_if_timed_out(current_ms);

    if reg.is_probing() {
        let was_probing = true;
        reg.check_probing_complete(current_ms);
        // If probing just completed, reset grace period for the selected connection
        if !reg.is_probing()
            && was_probing
            && let Some(selected) = reg.selected_conn_id()
            && let Some(conn) = connections.iter_mut().find(|c| c.conn_id == selected)
        {
            conn.reset_startup_grace(current_ms);
            debug!(
                "{}: Reset grace period after being selected for initial registration",
                conn.label
            );
        }
    }

    // housekeeping: drive registration, send keepalives
    for conn in connections.iter_mut() {
        // Re-resolve the egress interface by NAME and re-read the route
        // invariant before anything else touches this link's socket. A replug
        // leaves the socket holding an ifindex that no longer names the device,
        // and neither the liveness timeout nor a send error would report it in
        // time. Inert for an unmapped link.
        if let Some(io) = conn_io.get_mut(&conn.conn_id) {
            match handle_egress(
                conn,
                io,
                reader_handles,
                packet_tx,
                seq_tracker,
                receiver_host,
                current_ms,
            )
            .await
            {
                TickFlow::Continue => {}
                TickFlow::Skip => continue,
                TickFlow::Rebound => {
                    register_recovering_link(conn, Some(io), reg, current_ms).await;
                    continue;
                }
            }
        }

        // Simple reconnect-on-timeout, then allow reg driver to proceed
        if conn.is_timed_out(current_ms) {
            if conn.try_begin_reconnect(current_ms) {
                let label = conn.label.clone();
                if conn.telemetry(current_ms).connection_established_ms == 0 {
                    debug!("{} initial registration timed out; retrying", label);
                } else {
                    warn!("{} timed out; attempting full socket reconnection", label);
                }
                // Perform full socket reconnection (re-opens the socket in the
                // I/O map; the connection itself owns no socket).
                match conn_io.get_mut(&conn.conn_id) {
                    Some(io) => {
                        if let Err(e) =
                            reconnect_uplink(conn, io, receiver_host, seq_tracker, current_ms).await
                        {
                            warn!("{} failed to reconnect: {}", label, e);
                            // Fall back to recovery if reconnect fails
                            recover_connection(conn, seq_tracker);
                        } else {
                            restart_reader_for(conn, io.socket.clone(), reader_handles, packet_tx);
                        }
                    }
                    None => {
                        warn!("{} has no I/O entry; marking for recovery", label);
                        recover_connection(conn, seq_tracker);
                    }
                }

                register_recovering_link(conn, conn_io.get(&conn.conn_id), reg, current_ms).await;
            } else {
                debug!("{} timed out but in retry interval", conn.label);
            }
            continue;
        }

        if let Some(ka) = conn.housekeeping_tick(classic, current_ms)
            && let Some(io) = conn_io.get(&conn.conn_id)
        {
            let _ = io.send_control_padded(&ka).await;
        }

        // The reader task self-heals via CONN_TIMEOUT, but a task death
        // (panic / early return) would otherwise go undetected until that window.
        // Poll its handle cheaply each tick and respawn it for a still-active link
        // so inbound ACK/NAK/keepalive traffic resumes immediately, not seconds later.
        let reader_dead = reader_handles
            .get(&conn.conn_id)
            .is_some_and(|reader| reader.handle.is_finished());
        if reader_dead && let Some(io) = conn_io.get(&conn.conn_id) {
            warn!("{}: uplink reader task ended; restarting", conn.label);
            restart_reader_for(conn, io.socket.clone(), reader_handles, packet_tx);
        }
    }

    // Update active connections count (matches C implementation behavior)
    // C code resets active_connections=0 then counts non-timed-out connections
    reg.update_active_connections(connections);
    if connections.is_empty() || connections.iter().any(|conn| conn.connected) {
        rehome.clear_outage();
    }

    // Retry only probes and joins that never left their sockets. A
    // blocked group start is already retried by the normal driver below.
    let unsent: SmallVec<_, 4> = reg
        .deferred_writes()
        .iter()
        .filter(|write| !matches!(write.request, DeferredRequest::Start))
        .map(|write| write.conn_id)
        .collect();
    for id in unsent {
        retry_write(id, connections, conn_io, reg, current_ms, true).await;
    }

    // drive registration (send REG1/REG2 as needed)
    let sends = reg.reg_driver_pending_sends(connections, current_ms);
    if let Some((conn_id, pkt)) = sends.reg1
        && let Some(conn) = connections.iter().find(|c| c.conn_id == conn_id)
        && let Some(io) = conn_io.get(&conn.conn_id)
    {
        send_registration(conn, io, reg, &pkt, DeferredRequest::Start, true).await;
    }
    if let Some(pkt) = sends.broadcast_reg2 {
        for (i, conn) in connections.iter().enumerate() {
            let newly_armed = sends.broadcast_newly_armed.contains(&conn.conn_id);
            let Some(io) = conn_io.get(&conn.conn_id) else {
                reg.cancel_unsent_join(conn.conn_id, newly_armed);
                continue;
            };
            if send_registration(
                conn,
                io,
                reg,
                &pkt,
                DeferredRequest::Join { newly_armed },
                true,
            )
            .await
            {
                debug!("REG2 → uplink #{i} sent");
            }
        }
    }

    // Check for connection failures and output appropriate error messages
    // This matches the C implementation's connection_housekeeping logic
    let active_connections = connections
        .iter()
        .filter(|c| !c.is_timed_out(current_ms))
        .count();

    if connections.is_empty() {
        // Empty start: no uplinks are configured yet (missing/empty/all-invalid
        // ips file). There is nothing to fail, so keep the all-links-failed
        // timer disarmed and wait for a SIGHUP reload — otherwise a device that
        // boots before its modems appear would exit after one
        // GLOBAL_TIMEOUT_MS instead of waiting for them.
        *all_failed_at = None;
    } else if active_connections == 0 {
        if all_failed_at.is_none() {
            // Monotonic ms stamp on the single now_ms() clock; the all-links-failed
            // timeout below is a plain difference against the per-tick current_ms.
            *all_failed_at = Some(current_ms);
        }

        if reg.has_connected {
            error!("warning: no available connections");
        }

        // Timeout when all connections have failed. Measure elapsed-time-since-failure
        // so a transient all-down blip only trips after a full GLOBAL_TIMEOUT_MS of
        // sustained failure, not the instant uptime exceeds it.
        if let Some(failed_at) = all_failed_at
            && current_ms.saturating_sub(*failed_at) > GLOBAL_TIMEOUT_MS
        {
            // The bond is genuinely dead: every uplink is timed out and has
            // stayed that way for a full all-failed window. That, and only
            // that, is where a whole-bond re-home is allowed to consider
            // moving to a newly-resolved receiver address — see
            // `super::rehome` for why it is all-or-nothing and why a bond with
            // any live uplink is never touched. It also decides for itself
            // whether DNS actually drifted and whether the rate limit permits
            // an attempt; `false` means nothing changed and the existing
            // behaviour below stands.
            let dead_for_ms = current_ms.saturating_sub(*failed_at);
            if let Some(receiver_host) = receiver_host
                && rehome
                    .try_rehome(
                        connections,
                        conn_io,
                        reg,
                        seq_tracker,
                        reader_handles,
                        packet_tx,
                        receiver_host,
                        dead_for_ms,
                        current_ms,
                    )
                    .await
            {
                // The bond now points somewhere new and is re-registering from
                // REG1. Re-arm the timer so the fresh handshake gets a full
                // window before the bond is declared unrecoverable again.
                *all_failed_at = Some(current_ms);
                return Ok(());
            }

            if reg.has_connected {
                error!("Failed to re-establish any connections");
                return Err(anyhow!("Failed to re-establish any connections"));
            } else {
                error!("Failed to establish any initial connections");
                return Err(anyhow!("Failed to establish any initial connections"));
            }
        }
    } else {
        *all_failed_at = None;
    }

    // NOTE: With the ring buffer sequence tracker, no cleanup is needed.
    // Old entries are naturally overwritten when the buffer wraps around.

    Ok(())
}

pub(super) async fn start_probes(
    connections: &mut [SrtlaConnection],
    io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    now: u64,
) {
    let probes = reg.start_probing(connections, now);
    for (conn, (id, packet)) in connections.iter().zip(probes) {
        if let Some(link) = io.get(&id) {
            send_registration(conn, link, reg, &packet, DeferredRequest::Probe, true).await;
        }
    }
}

pub(super) async fn send_registration(
    conn: &SrtlaConnection,
    io: &ConnIo,
    reg: &mut SrtlaRegistrationManager,
    packet: &[u8],
    request: DeferredRequest,
    watch_writable: bool,
) -> bool {
    match io.send_control_padded(packet).await {
        Ok(_) => true,
        Err(error) => {
            if crate::net::buffer_full(&error) {
                reg.defer_write(DeferredWrite {
                    conn_id: conn.conn_id,
                    generation: io.socket.generation(),
                    request,
                    watch_writable,
                });
            } else {
                if let DeferredRequest::Join { newly_armed } = request {
                    reg.cancel_unsent_join(conn.conn_id, newly_armed);
                }
                warn!("{}: registration send failed: {error}", conn.label);
            }
            false
        }
    }
}

/// Snapshot write interests before select borrows the registration manager.
pub(super) fn writable_registration<'a>(
    reg: &SrtlaRegistrationManager,
    io: &'a ConnIoMap,
) -> impl Future<Output = u64> + use<'a> {
    let waiting: SmallVec<(u64, &tokio::net::UdpSocket), 4> = reg
        .deferred_writes()
        .iter()
        .filter(|write| write.watch_writable)
        .filter_map(|write| {
            let socket = &io.get(&write.conn_id)?.socket;
            (socket.generation() == write.generation).then_some((write.conn_id, socket.get_ref()))
        })
        .collect();
    std::future::poll_fn(move |cx| {
        for &(id, socket) in &waiting {
            if socket.poll_send_ready(cx).is_ready() {
                return std::task::Poll::Ready(id);
            }
        }
        std::task::Poll::Pending
    })
}

pub(super) async fn retry_write(
    id: u64,
    connections: &[SrtlaConnection],
    io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    now: u64,
    watch_writable: bool,
) {
    let Some(write) = reg.take_deferred_write(id) else {
        return;
    };
    let Some(conn) = connections.iter().find(|c| c.conn_id == id) else {
        return;
    };
    let Some(io) = io.get(&id) else {
        return;
    };
    if io.socket.generation() != write.generation
        || io.egress.needs_rebind()
        || io.egress.is_removed()
    {
        return;
    }
    let (packet, request) = match write.request {
        DeferredRequest::Probe => {
            let Some(probe) = reg.resume_probe(id, now) else {
                return;
            };
            (probe, DeferredRequest::Probe)
        }
        DeferredRequest::Start => {
            if reg.selected_conn_id() != Some(id) || connections.iter().any(|c| c.connected) {
                return;
            }
            (reg.build_reg1_for(id, now), DeferredRequest::Start)
        }
        DeferredRequest::Join { .. } if conn.connected => (
            reg.current_group_reg2(),
            DeferredRequest::Join { newly_armed: false },
        ),
        DeferredRequest::Join { .. } => {
            let (pkt, newly_armed) = reg.build_reg2_tracked(id);
            (pkt, DeferredRequest::Join { newly_armed })
        }
    };
    send_registration(conn, io, reg, &packet, request, watch_writable).await;
}

async fn register_recovering_link(
    conn: &SrtlaConnection,
    io: Option<&ConnIo>,
    reg: &mut SrtlaRegistrationManager,
    now: u64,
) {
    let label = &conn.label;
    match reg.pending_reg2_conn() {
        Some(id) if id == conn.conn_id => {
            info!("{label} marked for recovery; re-sending REG1");
            let pkt = reg.build_reg1_for(conn.conn_id, now);
            if let Some(io) = io {
                send_registration(conn, io, reg, &pkt, DeferredRequest::Start, true).await;
            }
        }
        Some(_) => debug!("{label} recovering but another uplink is awaiting REG2; deferring"),
        None => {
            info!("{label} marked for recovery; re-sending REG2");
            let (pkt, newly_armed) = reg.build_reg2_tracked(conn.conn_id);
            if let Some(io) = io {
                send_registration(
                    conn,
                    io,
                    reg,
                    &pkt,
                    DeferredRequest::Join { newly_armed },
                    true,
                )
                .await;
            } else {
                reg.cancel_unsent_join(conn.conn_id, newly_armed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use srtla_core::utils::now_ms;

    use super::*;
    use crate::net::StubResolver;
    use crate::sender::uplink::{create_uplink_channel, sync_readers};
    use crate::test_helpers::{
        create_test_conn_io_map, create_test_connection, create_test_connections,
    };

    #[cfg(target_os = "linux")]
    mod rebind;

    #[tokio::test]
    async fn dead_reader_is_restarted_for_active_connection() {
        let mut connections = smallvec::smallvec![create_test_connection().await];
        let conn_id = connections[0].conn_id;
        let mut conn_io = create_test_conn_io_map(&connections);
        let mut reg = SrtlaRegistrationManager::new();
        let mut all_failed_at: Option<u64> = None;
        let mut seq_tracker = SequenceTracker::new();

        let (packet_tx, _packet_rx) = create_uplink_channel();
        let mut reader_handles: HashMap<ConnectionId, ReaderHandle> = HashMap::new();
        sync_readers(&connections, &conn_io, &mut reader_handles, &packet_tx);

        // Abort the reader and let the runtime drive cancellation to completion,
        // reproducing a silently dead task (a handle that reports is_finished()).
        reader_handles.get(&conn_id).unwrap().handle.abort();
        for _ in 0..1000 {
            if reader_handles.get(&conn_id).unwrap().handle.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            reader_handles.get(&conn_id).unwrap().handle.is_finished(),
            "reader task should be dead after abort"
        );

        handle_housekeeping(
            &mut connections,
            &mut conn_io,
            &mut reg,
            &mut seq_tracker,
            Some("127.0.0.1"),
            false,
            now_ms(),
            &mut all_failed_at,
            &mut reader_handles,
            &packet_tx,
            &mut RehomeGate::new(false),
        )
        .await
        .expect("housekeeping on an active connection must not fail");

        // A finished handle can never un-finish itself; a live handle proves
        // housekeeping spawned a fresh reader in its place.
        assert!(
            !reader_handles.get(&conn_id).unwrap().handle.is_finished(),
            "housekeeping must respawn the dead reader for the still-active connection"
        );
    }

    /// The all-uplinks-failed timeout must measure time *since* the links failed,
    /// not the uptime captured at the moment of failure. With the buggy
    /// uptime-at-failure measure, the timer tripped on the first all-down pass as
    /// soon as total uptime exceeded `GLOBAL_TIMEOUT_MS`, erroring on a transient
    /// blip. Arming and the first re-check must not error; only a full
    /// `GLOBAL_TIMEOUT_MS` of sustained failure may fire it.
    ///
    /// `handle_housekeeping` takes `now` as an argument, so the elapsed-since-
    /// failure window is driven by the explicit timestamps passed here — no tokio
    /// virtual clock. `now_ms()` is monotonic and not tokio-controlled, so a paused
    /// clock could not drive this anymore.
    #[tokio::test]
    async fn all_failed_timeout_measures_elapsed_since_failure() {
        let mut connections = create_test_connections(2).await;
        let mut conn_io = create_test_conn_io_map(&connections);
        let mut reg = SrtlaRegistrationManager::new();
        // Models a stream that was established and then lost every link.
        reg.has_connected = true;
        let mut reader_handles: HashMap<ConnectionId, ReaderHandle> = HashMap::new();
        let (packet_tx, _packet_rx) = tokio::sync::mpsc::unbounded_channel::<UplinkPacket>();
        let mut all_failed_at: Option<u64> = None;
        let mut seq_tracker = SequenceTracker::new();

        let t0 = now_ms();

        // Drop all uplinks. Stamp the last reconnect attempt past the whole
        // test window so housekeeping reaches the timeout branch instead of
        // attempting a socket reconnection.
        for conn in connections.iter_mut() {
            conn.mark_for_recovery();
            conn.reconnection.last_reconnect_attempt_ms = t0 + 10 * GLOBAL_TIMEOUT_MS;
        }

        // Arm: first all-down pass. Uptime is irrelevant (only now - failed_at
        // matters), so arming must not error however long the process has run.
        let armed = handle_housekeeping(
            &mut connections,
            &mut conn_io,
            &mut reg,
            &mut seq_tracker,
            Some("127.0.0.1"),
            false,
            t0,
            &mut all_failed_at,
            &mut reader_handles,
            &packet_tx,
            &mut RehomeGate::new(false),
        )
        .await;
        assert!(armed.is_ok(), "arming the all-failed timer must not error");
        assert!(all_failed_at.is_some(), "the failure timer should be armed");

        // Still within the window: no error until a full GLOBAL_TIMEOUT_MS elapses.
        let within = handle_housekeeping(
            &mut connections,
            &mut conn_io,
            &mut reg,
            &mut seq_tracker,
            Some("127.0.0.1"),
            false,
            t0 + GLOBAL_TIMEOUT_MS - 1000,
            &mut all_failed_at,
            &mut reader_handles,
            &packet_tx,
            &mut RehomeGate::new(false),
        )
        .await;
        assert!(
            within.is_ok(),
            "no error until a full {GLOBAL_TIMEOUT_MS}ms has elapsed since the links failed"
        );

        // Past the window: fires.
        let fired = handle_housekeeping(
            &mut connections,
            &mut conn_io,
            &mut reg,
            &mut seq_tracker,
            Some("127.0.0.1"),
            false,
            t0 + GLOBAL_TIMEOUT_MS + 1000,
            &mut all_failed_at,
            &mut reader_handles,
            &packet_tx,
            &mut RehomeGate::new(false),
        )
        .await;
        assert!(
            fired.is_err(),
            "the all-failed timeout must fire once a full {GLOBAL_TIMEOUT_MS}ms has elapsed since \
             failure"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unsent_probe_cannot_win_or_outlive_the_original_round() {
        use std::sync::atomic::Ordering;

        use srtla_protocol::SRTLA_TYPE_REG2;

        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut bond = RehomeFixture::new(receiver.local_addr().unwrap()).await;
        let (a, b) = (bond.connections[0].conn_id, bond.connections[1].conn_id);
        let io = &bond.conn_io;
        let reg = &mut bond.reg;
        let links = &mut bond.connections;
        for conn in &mut *links {
            conn.connected = false;
        }
        let socket = &io[&b].socket;
        socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG2, Ordering::Relaxed);
        start_probes(links, io, reg, 100).await;
        let mut buf = [0; 1500];
        let (_, from) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(from, io[&a].socket.get_ref().local_addr().unwrap());
        assert_eq!(reg.deferred_writes().len(), 1);
        reg.handle_probe_response(b, 101);
        assert!(reg.check_probing_complete(2100));
        assert_eq!(reg.selected_conn_id(), Some(a));
        assert!(reg.deferred_writes().is_empty());
        retry_write(b, links, io, reg, 2101, false).await;
        assert_eq!(
            receiver.recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(!reg.is_awaiting_reg3(b));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_initial_probe_reaches_the_second_link_before_selection() {
        use std::sync::atomic::Ordering;
        use std::task::{Context, Poll, Waker};
        use std::time::Duration;

        use srtla_protocol::{SRTLA_TYPE_REG2, SRTLA_TYPE_REG2_LEN};
        use tokio::time::timeout;

        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut bond = RehomeFixture::new(receiver.local_addr().unwrap()).await;
        bond.reg.has_connected = false;
        for link in &mut bond.connections {
            link.connected = false;
        }
        let (a, b) = (bond.connections[0].conn_id, bond.connections[1].conn_id);
        let io = &bond.conn_io;
        let first = io[&a].socket.get_ref().local_addr().unwrap();
        let socket = &io[&b].socket;
        let second = socket.get_ref().local_addr().unwrap();
        socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG2, Ordering::Relaxed);
        let reg = &mut bond.reg;
        let links = &mut bond.connections;
        start_probes(links, io, reg, 10_000).await;
        assert_eq!(socket.refuse_control_once.load(Ordering::Relaxed), 0);
        let mut probe = [0; 1500];
        let (n, from) = receiver.recv_from(&mut probe).unwrap();
        assert_eq!((n, from), (SRTLA_TYPE_REG2_LEN, first));
        assert_eq!(probe[..2], SRTLA_TYPE_REG2.to_be_bytes());
        assert_ne!(probe[..n], reg.current_group_reg2());
        assert!(!reg.is_awaiting_reg3(b));

        let limit = Duration::from_secs(2);
        timeout(limit, socket.get_ref().writable())
            .await
            .unwrap()
            .unwrap();
        let ready = {
            let mut wait = std::pin::pin!(writable_registration(reg, io));
            wait.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        };
        if let Poll::Ready(id) = ready {
            assert_eq!(id, b);
            retry_write(id, links, io, reg, 10_010, false).await;
        }
        let mut buf = [0; 1500];
        let (len, peer) = receiver
            .recv_from(&mut buf)
            .expect("reachable second link lost its refused probe");
        assert_eq!(peer, second);
        assert_eq!(&buf[..len], &probe[..n]);
        assert!(!reg.is_awaiting_reg3(b));
        assert_eq!(reg.pending_timeout_at_ms(), 12_000);
        assert!(reg.deferred_writes().is_empty());
        assert_eq!(
            receiver.recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // A is silent. Only B answers the probe on the wire.
        receiver
            .send_to(&srtla_protocol::SRTLA_TYPE_REG_NGP.to_be_bytes(), peer)
            .unwrap();
        let response = socket.get_ref().recv_from(&mut buf);
        let (len, _) = timeout(limit, response).await.unwrap().unwrap();
        let reply = reg.process_registration_packet(b, &buf[..len], 10_020);
        assert!(reply.is_some());
        assert!(!reg.check_probing_complete(11_999));
        assert!(reg.check_probing_complete(12_000));
        assert_eq!(reg.selected_conn_id(), Some(b));
        let sends = reg.reg_driver_pending_sends(links, 12_000);
        assert_eq!(sends.reg1.unwrap().0, b);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn writable_reg1_resumes_before_housekeeping_without_replaying() {
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        use srtla_protocol::SRTLA_TYPE_REG1;

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut bond = RehomeFixture::new(peer.local_addr().unwrap()).await;
        let id = bond.connections[0].conn_id;
        for link in &mut bond.connections {
            link.connected = false;
        }
        let io = &bond.conn_io[&id];
        let pkt = bond.reg.build_reg1_for(id, 100);
        io.socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG1, Ordering::Relaxed);
        let conn = &bond.connections[0];
        let request = DeferredRequest::Start;
        assert!(!send_registration(conn, io, &mut bond.reg, &pkt, request, true).await);
        let ready = writable_registration(&bond.reg, &bond.conn_io);
        let limit = Duration::from_secs(2);
        assert_eq!(tokio::time::timeout(limit, ready).await.unwrap(), id);
        let links = &bond.connections;
        retry_write(id, links, &bond.conn_io, &mut bond.reg, 101, false).await;
        assert!(bond.reg.deferred_writes().is_empty());
        assert_eq!(bond.reg.pending_reg2_conn(), Some(id));
        let mut buf = [0; 1500];
        let n = tokio::time::timeout(limit, peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], pkt.as_slice());
        let next = bond.reg.reg_driver_pending_sends(links, 1100);
        assert!(next.reg1.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_second_reg1_refusal_yields_to_the_existing_tick() {
        use std::sync::atomic::Ordering;
        use std::task::{Context, Waker};
        use std::time::Duration;

        use srtla_protocol::SRTLA_TYPE_REG1;

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut bond = RehomeFixture::new(peer.local_addr().unwrap()).await;
        let mut gate = RehomeGate::new(false);
        bond.keep_all_uplinks_live(10_000);
        for conn in &mut bond.connections {
            conn.connected = false;
        }
        let id = bond.connections[0].conn_id;
        let socket = bond.conn_io[&id].socket.clone();
        let refuse = || {
            socket
                .refuse_control_once
                .store(SRTLA_TYPE_REG1, Ordering::Relaxed);
        };
        bond.reg.set_reg1_target_conn(Some(id));
        refuse();
        bond.tick(&mut gate, 10_000).await.unwrap();
        let ready = writable_registration(&bond.reg, &bond.conn_io);
        let limit = Duration::from_secs(2);
        assert_eq!(tokio::time::timeout(limit, ready).await.unwrap(), id);
        refuse();
        let links = &bond.connections;
        retry_write(id, links, &bond.conn_io, &mut bond.reg, 10_001, false).await;
        assert_eq!(socket.refuse_control_once.load(Ordering::Relaxed), 0);
        assert_eq!(bond.reg.pending_reg2_conn(), None);
        assert_eq!(bond.reg.pending_timeout_at_ms(), 0);
        {
            // The socket is writable, but the same readiness must not spin.
            let writable = socket.get_ref().writable();
            tokio::time::timeout(limit, writable)
                .await
                .unwrap()
                .unwrap();
            let mut ready = std::pin::pin!(writable_registration(&bond.reg, &bond.conn_io));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(ready.as_mut().poll(&mut cx).is_pending());
        }
        bond.tick(&mut gate, 11_000).await.unwrap();
        assert!(bond.reg.deferred_writes().is_empty());
        assert_eq!(bond.reg.pending_reg2_conn(), Some(id));
        assert_eq!(bond.reg.pending_timeout_at_ms(), 15_000);
        assert!(socket.last_sent_ms().is_some());
        let peer = peer.into_std().unwrap();
        let mut buf = [0; 1500];
        let mut starts = Vec::new();
        while let Ok((_, from)) = peer.recv_from(&mut buf) {
            if buf[..2] == SRTLA_TYPE_REG1.to_be_bytes() {
                starts.push(from);
            }
        }
        assert_eq!(starts, [socket.get_ref().local_addr().unwrap()]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_reg1_does_not_start_the_reply_timeout() {
        use std::sync::atomic::Ordering;

        use srtla_protocol::{REG2_TIMEOUT, SRTLA_TYPE_REG1, SRTLA_TYPE_REG1_LEN};

        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut bond = RehomeFixture::new(peer.local_addr().unwrap()).await;
        let removed = bond.connections.pop().unwrap();
        bond.conn_io.remove(&removed.conn_id);
        let mut gate = RehomeGate::new(false);
        let now = 10_000;
        bond.keep_all_uplinks_live(now);
        bond.connections[0].connected = false;
        bond.reg.has_connected = false;
        let id = bond.connections[0].conn_id;
        bond.reg.start_probing(&mut bond.connections, now);
        bond.reg.handle_probe_response(id, now + 1);
        let socket = bond.conn_io[&id].socket.clone();
        socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG1, Ordering::Relaxed);
        bond.tick(&mut gate, now + 2).await.unwrap();
        assert_eq!(socket.refuse_control_once.load(Ordering::Relaxed), 0);
        assert_eq!(bond.reg.pending_reg2_conn(), None);
        assert_eq!(bond.reg.pending_timeout_at_ms(), 0);
        assert_eq!(bond.reg.selected_conn_id(), Some(id));

        bond.tick(&mut gate, now + 1002).await.unwrap();
        assert_eq!(bond.reg.pending_reg2_conn(), Some(id));
        assert_eq!(
            bond.reg.pending_timeout_at_ms(),
            now + 1002 + REG2_TIMEOUT * 1000
        );
        let mut buf = [0; 1500];
        let mut starts = 0;
        while let Ok(n) = peer.recv(&mut buf) {
            if buf[..2] == SRTLA_TYPE_REG1.to_be_bytes() {
                assert_eq!(n, SRTLA_TYPE_REG1_LEN);
                starts += 1;
            }
        }
        assert_eq!(starts, 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_broadcast_only_retries_the_unsent_member() {
        use std::sync::atomic::Ordering;

        use srtla_protocol::SRTLA_TYPE_REG2;

        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut bond = RehomeFixture::new(peer.local_addr().unwrap()).await;
        let mut gate = RehomeGate::new(false);
        bond.keep_all_uplinks_live(10_000);
        for link in &mut bond.connections {
            link.connected = false;
        }
        let blocked = bond.connections[0].conn_id;
        let ready = bond.connections[1].conn_id;
        let socket = bond.conn_io[&blocked].socket.clone();
        socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG2, Ordering::Relaxed);
        bond.reg.set_broadcast_reg2_pending(true);
        bond.tick(&mut gate, 10_000).await.unwrap();
        assert_eq!(socket.refuse_control_once.load(Ordering::Relaxed), 0);
        assert!(!bond.reg.is_awaiting_reg3(blocked));
        assert!(bond.reg.is_awaiting_reg3(ready));
        bond.tick(&mut gate, 11_000).await.unwrap();
        assert!(bond.reg.is_awaiting_reg3(blocked));
        let mut sources = Vec::new();
        let mut buf = [0; 1500];
        while let Ok((n, from)) = peer.recv_from(&mut buf) {
            if buf[..n] == bond.reg.current_group_reg2() {
                sources.push(from);
            }
        }
        assert_eq!(sources.len(), 2);
        assert_ne!(sources[0], sources[1]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_broadcast_on_new_group_rejects_delayed_old_reg3_until_retried() {
        use std::sync::atomic::Ordering;

        use srtla_protocol::{RegPacket, SRTLA_ID_LEN, SRTLA_TYPE_REG2, SRTLA_TYPE_REG3};

        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut bond = RehomeFixture::new(peer.local_addr().unwrap()).await;
        let mut gate = RehomeGate::new(false);
        bond.keep_all_uplinks_live(10_000);
        for link in &mut bond.connections {
            link.connected = false;
        }
        let blocked = bond.connections[0].conn_id;
        let ready = bond.connections[1].conn_id;

        // Both links hold grants for old group A.
        let _ = bond.reg.build_reg1_for(ready, 10_000);
        let mut group_a = *bond.reg.srtla_id();
        group_a[SRTLA_ID_LEN / 2..].fill(0xaa);
        bond.reg
            .process_registration_packet(ready, &RegPacket::reg2(&group_a), 10_050);
        bond.tick(&mut gate, 10_100).await.unwrap();
        assert!(bond.reg.is_awaiting_reg3(blocked));
        assert!(bond.reg.is_awaiting_reg3(ready));

        // Ready link negotiates new group B; blocked link's B send hits WouldBlock.
        let _ = bond.reg.build_reg1_for(ready, 10_200);
        let mut group_b = *bond.reg.srtla_id();
        group_b[SRTLA_ID_LEN / 2..].fill(0xbb);
        bond.reg
            .process_registration_packet(ready, &RegPacket::reg2(&group_b), 10_250);
        let blocked_socket = bond.conn_io[&blocked].socket.clone();
        blocked_socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG2, Ordering::Relaxed);

        bond.tick(&mut gate, 10_300).await.unwrap();
        assert!(!bond.reg.is_awaiting_reg3(blocked));
        assert!(bond.reg.is_awaiting_reg3(ready));

        // Delayed REG3(A) on blocked link must be rejected; ready link accepts REG3(B).
        let reg3 = SRTLA_TYPE_REG3.to_be_bytes();
        assert!(
            bond.reg
                .process_registration_packet(blocked, &reg3, 10_350)
                .is_none()
        );
        assert!(
            bond.reg
                .process_registration_packet(ready, &reg3, 10_360)
                .is_some()
        );

        // Next tick retries blocked link's REG2(B) and arms its grant.
        bond.tick(&mut gate, 11_300).await.unwrap();
        assert!(bond.reg.is_awaiting_reg3(blocked));
        assert!(
            bond.reg
                .process_registration_packet(blocked, &reg3, 11_350)
                .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancelled_or_missing_io_broadcast_revokes_only_newly_armed_grants() {
        use std::sync::atomic::Ordering;

        use srtla_protocol::SRTLA_TYPE_REG2;

        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut bond = RehomeFixture::new(peer.local_addr().unwrap()).await;
        let mut gate = RehomeGate::new(false);
        bond.keep_all_uplinks_live(10_000);
        for link in &mut bond.connections {
            link.connected = false;
        }
        let missing_io = bond.connections[0].conn_id;
        let existing_grant = bond.connections[1].conn_id;

        // Pre-arm existing_grant for the same group ID; drop missing_io's socket.
        bond.reg.arm_reg3_gate(existing_grant);
        bond.conn_io.remove(&missing_io);
        bond.conn_io[&existing_grant]
            .socket
            .refuse_control_once
            .store(SRTLA_TYPE_REG2, Ordering::Relaxed);

        bond.reg.set_broadcast_reg2_pending(true);
        bond.tick(&mut gate, 10_000).await.unwrap();

        assert!(
            !bond.reg.is_awaiting_reg3(missing_io),
            "a link with no I/O socket must not keep a newly-armed REG3 grant"
        );
        assert!(
            bond.reg.is_awaiting_reg3(existing_grant),
            "a refused same-ID broadcast must preserve a pre-existing grant"
        );
    }

    /// A bond in the shape the re-home trigger cares about: uplinks on
    /// 127.0.0.1 (so a socket rebuild really binds), all pinned to `remote`.
    struct RehomeFixture {
        connections: SmallVec<SrtlaConnection, 4>,
        conn_io: ConnIoMap,
        reg: SrtlaRegistrationManager,
        seq_tracker: SequenceTracker,
        reader_handles: HashMap<ConnectionId, ReaderHandle>,
        all_failed_at: Option<u64>,
    }

    impl RehomeFixture {
        async fn new(remote: SocketAddr) -> Self {
            let connections = smallvec::smallvec![
                create_test_connection().await,
                create_test_connection().await,
            ];
            let mut conn_io = create_test_conn_io_map(&connections);
            for io in conn_io.values_mut() {
                io.remote = remote;
            }
            let mut reg = SrtlaRegistrationManager::new();
            // Models a stream that was established and then lost, so the
            // all-failed branch takes the "re-establish" path.
            reg.has_connected = true;
            Self {
                connections,
                conn_io,
                reg,
                seq_tracker: SequenceTracker::new(),
                reader_handles: HashMap::new(),
                all_failed_at: None,
            }
        }

        /// Keep every uplink live as of `now` (fresh delivery proof, grace
        /// window open), so the bond reads as healthy however far the test
        /// clock has advanced.
        fn keep_all_uplinks_live(&mut self, now: u64) {
            for conn in self.connections.iter_mut() {
                conn.connected = true;
                conn.last_received = Some(now);
                conn.reset_startup_grace(now);
            }
        }

        /// Drop every uplink and stamp its last reconnect attempt past the test
        /// window so housekeeping reaches the all-failed branch rather than
        /// spending the tick on per-link socket reconnections.
        fn kill_all_uplinks(&mut self, at: u64) {
            for conn in self.connections.iter_mut() {
                conn.mark_for_recovery();
                conn.reconnection.last_reconnect_attempt_ms = at + 10 * GLOBAL_TIMEOUT_MS;
            }
        }

        async fn tick(&mut self, gate: &mut RehomeGate, now: u64) -> Result<()> {
            self.tick_for(gate, now, Some("rec.example.com")).await
        }

        async fn tick_for(
            &mut self,
            gate: &mut RehomeGate,
            now: u64,
            receiver_host: Option<&str>,
        ) -> Result<()> {
            let (packet_tx, _packet_rx) = create_uplink_channel();
            handle_housekeeping(
                &mut self.connections,
                &mut self.conn_io,
                &mut self.reg,
                &mut self.seq_tracker,
                receiver_host,
                false,
                now,
                &mut self.all_failed_at,
                &mut self.reader_handles,
                &packet_tx,
                gate,
            )
            .await
        }

        fn remotes(&self) -> Vec<SocketAddr> {
            let mut remotes: Vec<SocketAddr> = self
                .connections
                .iter()
                .map(|c| self.conn_io.get(&c.conn_id).unwrap().remote)
                .collect();
            remotes.sort();
            remotes.dedup();
            remotes
        }
    }

    fn remote(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), 5000)
    }

    /// The most important half of the policy: a bond with a live uplink is never
    /// re-homed, however far the receiver's DNS has drifted. The lookup must not
    /// even happen — GeoDNS answers change constantly on a healthy bond.
    #[tokio::test]
    async fn a_healthy_bond_is_never_re_homed_however_much_dns_drifts() {
        let old = remote(1);
        let mut fixture = RehomeFixture::new(old).await;
        let resolver = StubResolver::new(vec![Some(vec![remote(9)])]);
        let mut gate = RehomeGate::with_resolver(true, resolver.clone());

        // Both uplinks stay live, so the all-failed timer never arms.
        let t0 = now_ms();
        for now in [t0, t0 + GLOBAL_TIMEOUT_MS * 3] {
            fixture.keep_all_uplinks_live(now);
            fixture
                .tick(&mut gate, now)
                .await
                .expect("a healthy bond must not error");
        }

        assert_eq!(resolver.calls(), 0, "a live bond must not even re-resolve");
        assert_eq!(fixture.remotes(), vec![old]);
        assert_eq!(gate.rehome_count(), 0);
        assert!(fixture.all_failed_at.is_none());
    }

    /// A dead bond alone is not enough: the receiver hostname must actually have
    /// stopped answering with the address we are pinned to. Otherwise the
    /// ordinary all-failed error path stands and normal reconnects continue.
    #[tokio::test]
    async fn a_dead_bond_with_unchanged_dns_is_not_re_homed() {
        let old = remote(1);
        let mut fixture = RehomeFixture::new(old).await;
        // Answer with a reordered multi-A set that still lists our address.
        let resolver = StubResolver::new(vec![Some(vec![remote(7), old])]);
        let mut gate = RehomeGate::with_resolver(true, resolver.clone());

        let t0 = now_ms();
        fixture.kill_all_uplinks(t0);
        fixture
            .tick(&mut gate, t0)
            .await
            .expect("arming must not error");
        let fired = fixture
            .tick(&mut gate, t0 + GLOBAL_TIMEOUT_MS + 1_000)
            .await;

        assert_eq!(resolver.calls(), 1, "the probe runs, and answers 'no move'");
        assert_eq!(fixture.remotes(), vec![old], "the bond must stay put");
        assert_eq!(gate.rehome_count(), 0);
        assert!(
            fired.is_err(),
            "without drift the pre-existing all-failed error must still fire"
        );
    }

    /// A dead bond must not be re-homed before the existing all-failed window
    /// has elapsed — a blip where every modem drops for a second or two is
    /// exactly what that window exists to absorb.
    #[tokio::test]
    async fn a_dead_bond_inside_the_all_failed_window_is_not_probed() {
        let old = remote(1);
        let mut fixture = RehomeFixture::new(old).await;
        let resolver = StubResolver::new(vec![Some(vec![remote(9)])]);
        let mut gate = RehomeGate::with_resolver(true, resolver.clone());

        let t0 = now_ms();
        fixture.kill_all_uplinks(t0);
        fixture
            .tick(&mut gate, t0)
            .await
            .expect("arming must not error");
        fixture
            .tick(&mut gate, t0 + GLOBAL_TIMEOUT_MS - 1_000)
            .await
            .expect("inside the window nothing fires");

        assert_eq!(resolver.calls(), 0, "no probe inside the all-failed window");
        assert_eq!(fixture.remotes(), vec![old]);
    }

    /// The whole trigger, end to end: dead past the window plus real drift moves
    /// every uplink together, re-arms the all-failed timer instead of erroring,
    /// and is then rate-limited even though DNS still says the receiver moved.
    #[tokio::test]
    async fn a_dead_bond_with_drift_re_homes_once_then_is_rate_limited() {
        let old = remote(1);
        let new = remote(9);
        let mut fixture = RehomeFixture::new(old).await;
        let resolver = StubResolver::new(vec![Some(vec![new]), Some(vec![new])]);
        let mut gate = RehomeGate::with_resolver(true, resolver.clone());

        let t0 = now_ms();
        fixture.kill_all_uplinks(t0);
        fixture
            .tick(&mut gate, t0)
            .await
            .expect("arming must not error");

        let moved_at = t0 + GLOBAL_TIMEOUT_MS + 1_000;
        fixture
            .tick(&mut gate, moved_at)
            .await
            .expect("a successful re-home replaces the all-failed error");

        assert_eq!(fixture.remotes(), vec![new], "every uplink moved together");
        assert_eq!(gate.rehome_count(), 1);
        assert_eq!(
            fixture.all_failed_at,
            Some(moved_at),
            "the fresh registration gets a full window before the bond is declared unrecoverable \
             again"
        );
        assert!(
            fixture.reg.is_probing(),
            "the bond re-registers from scratch, starting with RTT probing"
        );

        // Still dead and still drifting, but inside the rate-limit window.
        fixture.kill_all_uplinks(moved_at);
        let fired = fixture
            .tick(&mut gate, moved_at + GLOBAL_TIMEOUT_MS + 1_000)
            .await;
        assert_eq!(resolver.calls(), 1, "the rate limit gates the lookup too");
        assert_eq!(gate.rehome_count(), 1);
        assert!(fired.is_err(), "the all-failed error path stands meanwhile");
    }

    /// A `--receiver-ipv6` pair has no hostname, so even with re-home enabled a
    /// dead bond never asks the resolver and stays on its literals.
    #[tokio::test]
    async fn a_dead_pinned_pair_is_never_looked_up_or_re_homed() {
        let old = remote(1);
        let mut fixture = RehomeFixture::new(old).await;
        let resolver = StubResolver::new(vec![Some(vec![remote(9)])]);
        let mut gate = RehomeGate::with_resolver(true, resolver.clone());

        let t0 = now_ms();
        fixture.kill_all_uplinks(t0);
        fixture
            .tick_for(&mut gate, t0, None)
            .await
            .expect("arming must not error");
        let fired = fixture
            .tick_for(&mut gate, t0 + GLOBAL_TIMEOUT_MS + 1_000, None)
            .await;

        assert_eq!(resolver.calls(), 0);
        assert_eq!(gate.rehome_count(), 0);
        assert_eq!(fixture.remotes(), vec![old]);
        assert!(
            fired.is_err(),
            "the pre-existing all-failed error must fire"
        );
    }

    /// `--no-rehome` restores the pre-existing behaviour exactly.
    #[tokio::test]
    async fn the_opt_out_leaves_a_dead_drifted_bond_where_it_is() {
        let old = remote(1);
        let mut fixture = RehomeFixture::new(old).await;
        let resolver = StubResolver::new(vec![Some(vec![remote(9)])]);
        let mut gate = RehomeGate::with_resolver(false, resolver.clone());

        let t0 = now_ms();
        fixture.kill_all_uplinks(t0);
        fixture
            .tick(&mut gate, t0)
            .await
            .expect("arming must not error");
        let fired = fixture
            .tick(&mut gate, t0 + GLOBAL_TIMEOUT_MS + 1_000)
            .await;

        assert_eq!(resolver.calls(), 0);
        assert_eq!(fixture.remotes(), vec![old]);
        assert!(
            fired.is_err(),
            "the pre-existing all-failed error must fire"
        );
    }
}
