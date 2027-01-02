use std::collections::HashMap;
use std::io::ErrorKind;

use anyhow::{Result, anyhow};
use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use srtla_core::registration::{Reg2Broadcast, SrtlaRegistrationManager};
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
    let recovering_uplink = reg.group_recovery_uplink(current_ms);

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

    let has_delivering_path = connections
        .iter()
        .any(|conn| conn.can_carry_proven_data(current_ms));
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
                reg,
                receiver_host,
                current_ms,
            )
            .await
            {
                TickFlow::Continue => {}
                TickFlow::Skip => continue,
                TickFlow::Rebound => {
                    register_recovering_link(conn, Some(io), reg, current_ms);
                    continue;
                }
            }
        }

        // Simple reconnect-on-timeout, then allow reg driver to proceed
        if conn.is_timed_out(current_ms) {
            // Group recovery sent REG1 on this socket. Keep it through the
            // reply deadline, including before a queued reload is applied.
            if recovering_uplink == Some(conn.conn_id)
                || conn.defer_no_data_timeout(current_ms, has_delivering_path)
            {
                continue;
            }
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
                            reconnect_uplink(conn, io, receiver_host, seq_tracker, reg, current_ms)
                                .await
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

                register_recovering_link(conn, conn_io.get(&conn.conn_id), reg, current_ms);
            } else {
                debug!("{} timed out but in retry interval", conn.label);
            }
            continue;
        }

        if let Some(ka) = conn.housekeeping_tick(classic, current_ms)
            && let Some(io) = conn_io.get(&conn.conn_id)
        {
            let _ = io.try_send_control_padded(&ka);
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

    // No registered uplink has heard the receiver for a while: ask it, beside
    // the keepalives above, whether it still knows the group.
    if let Some(check) = reg.group_check(connections, current_ms) {
        for &conn_id in &check.links {
            let sent = match conn_io.get(&conn_id) {
                Some(io) => io.try_send_control_padded(&check.request).is_ok(),
                None => false,
            };
            if !sent {
                debug!("group check REG2 not sent on uplink {conn_id:x}");
                reg.group_check_not_sent(conn_id);
            }
        }
    }

    // Update active connections count (matches C implementation behavior)
    // C code resets active_connections=0 then counts non-timed-out connections
    reg.update_active_connections(connections);

    // An uplink that could not take its REG2 earlier asks to join now.
    retry_unsent_joins(connections, conn_io, reg);

    // drive registration (send REG1/REG2 as needed)
    let sends = reg.reg_driver_pending_sends(connections, current_ms);
    if let Some((conn_id, pkt)) = sends.reg1
        && let Some(conn) = connections.iter().find(|c| c.conn_id == conn_id)
        && let Some(io) = conn_io.get(&conn.conn_id)
        && let Err(e) = io.try_send_reg1(&pkt, conn_id, reg, current_ms)
        && !matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::AddrNotAvailable
        )
    {
        warn!("Failed to send REG1 to uplink {conn_id:x}: {e:?}");
    }
    if let Some(broadcast) = sends.broadcast_reg2 {
        broadcast_reg2(connections, conn_io, reg, &broadcast);
    }

    // Check for connection failures and output appropriate error messages
    // This matches the C implementation's connection_housekeeping logic
    // A link that never registered is no sign of life, although each retry gives
    // it a new startup grace.
    let active_connections = connections
        .iter()
        .filter(|c| c.connected && !c.is_timed_out(current_ms))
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

/// Send an accepted group's REG2 on every uplink. One that cannot take it now
/// keeps no REG3 grant from it, does not hold up the others, and is tried again
/// on the next tick.
pub(super) fn broadcast_reg2(
    connections: &[SrtlaConnection],
    conn_io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    broadcast: &Reg2Broadcast,
) {
    for conn in connections {
        let Some(io) = conn_io.get(&conn.conn_id) else {
            reg.broadcast_reg2_not_sent(broadcast, conn.conn_id);
            continue;
        };
        match io.try_send_control_padded(&broadcast.packet) {
            Ok(_) => debug!("REG2 → uplink {} sent", conn.label),
            Err(e) => {
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::AddrNotAvailable
                ) {
                    debug!("{}: REG2 not sent: {e}", conn.label);
                } else {
                    warn!("{}: failed to send REG2: {e}", conn.label);
                }
                reg.broadcast_reg2_not_sent(broadcast, conn.conn_id);
            }
        }
    }
}

/// Send the current group's REG2 again on every uplink whose last one did not
/// leave. This waits for neither the reply deadline nor the uplink's reconnect
/// backoff, and goes on when another uplink has registered.
fn retry_unsent_joins(
    connections: &[SrtlaConnection],
    conn_io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
) {
    for conn_id in reg.take_unsent_joins() {
        let Some(conn) = connections
            .iter()
            .find(|conn| conn.conn_id == conn_id && !conn.connected)
        else {
            continue;
        };
        let sent = match conn_io.get(&conn_id) {
            Some(io) if !io.egress.is_removed() && !io.egress.needs_rebind() && !io.source_lost => {
                io.try_send_control_padded(&reg.current_group_reg2())
            }
            _ => Err(ErrorKind::NotConnected.into()),
        };
        match sent {
            Ok(_) => reg.note_reg2_sent(conn_id),
            Err(e) => {
                debug!("{}: REG2 still not sent: {e}", conn.label);
                reg.join_not_sent(conn_id);
            }
        }
    }
}

fn register_recovering_link(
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
            if let Some(io) = io
                && let Err(e) = io.try_send_reg1(&pkt, conn.conn_id, reg, now)
                && e.kind() != ErrorKind::WouldBlock
            {
                warn!("Failed to send REG1 to {label}: {e:?}");
            }
        }
        Some(_) => debug!("{label} recovering but another uplink is awaiting REG2; deferring"),
        None => {
            info!("{label} marked for recovery; re-sending REG2");
            if let Some(io) = io {
                match io.try_send_control_padded(&reg.current_group_reg2()) {
                    Ok(_) => reg.note_reg2_sent(conn.conn_id),
                    Err(e) => {
                        warn!("Failed to send REG2 to {label}: {e:?}");
                        reg.join_not_sent(conn.conn_id);
                    }
                }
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
    mod group_check;
    #[cfg(target_os = "linux")]
    mod rebind;

    /// A REG2 the socket refused owes no REG3, and the next tick sends it
    /// again although the other uplink has registered in the meantime.
    #[tokio::test]
    async fn a_refused_join_is_sent_again_on_the_next_tick() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = receiver.local_addr().unwrap();
        let mut fixture = RehomeFixture::new(remote).await;
        let now = now_ms();
        fixture.keep_all_uplinks_live(now);
        let id = fixture.connections[0].conn_id;
        fixture.connections[0].mark_for_recovery();
        // In reconnect backoff, so no tick here rebuilds the socket.
        fixture.connections[0]
            .reconnection
            .last_reconnect_attempt_ms = now + 10 * GLOBAL_TIMEOUT_MS;

        let socket_to = |remote: SocketAddr| {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
            socket.bind(&any.into()).unwrap();
            socket.set_nonblocking(true).unwrap();
            std::sync::Arc::new(crate::net::BatchUdpSocket::new(socket, remote).unwrap())
        };
        // An IPv4 socket cannot send to an IPv6 peer, so every send fails.
        let refused: SocketAddr = "[::1]:9".parse().unwrap();
        let io = fixture.conn_io.get_mut(&id).unwrap();
        io.socket = socket_to(refused);
        io.remote = refused;

        let reg = &mut fixture.reg;
        register_recovering_link(&fixture.connections[0], fixture.conn_io.get(&id), reg, now);
        assert!(!reg.is_awaiting_reg3(id), "a failed send owes no REG3");
        reg.set_broadcast_reg2_pending(true);
        reg.update_active_connections(&fixture.connections);
        let broadcast = reg.take_reg2_broadcast(&fixture.connections).unwrap();
        broadcast_reg2(&fixture.connections, &fixture.conn_io, reg, &broadcast);
        assert!(!reg.is_awaiting_reg3(id), "a failed broadcast owes no REG3");

        let mut gate = RehomeGate::new(false);
        fixture.tick(&mut gate, now + 1_000).await.unwrap();
        assert!(!fixture.reg.is_awaiting_reg3(id), "still refused");

        let io = fixture.conn_io.get_mut(&id).unwrap();
        io.socket = socket_to(remote);
        io.remote = remote;
        fixture.tick(&mut gate, now + 2_000).await.unwrap();
        assert!(fixture.reg.is_awaiting_reg3(id));
        let request = fixture.reg.current_group_reg2();
        let mut buf = [0u8; 1500];
        loop {
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&mut buf))
                    .await
                    .expect("the retried REG2 must reach the receiver")
                    .unwrap();
            if buf[..n] == request {
                break;
            }
        }
    }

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

    #[tokio::test]
    async fn probation_retry_resumes_when_the_only_proven_link_stalls() {
        use srtla_core::config_snapshot::ConfigSnapshot;
        use srtla_core::selection::select_connection_idx;

        let mut fixture = RehomeFixture::new(SocketAddr::from(([127, 0, 0, 1], 5000))).await;
        let mut gate = RehomeGate::new(false);
        let config = ConfigSnapshot::default();
        let now = 50_000;
        fixture.keep_all_uplinks_live(now);

        let backup = &mut fixture.connections[1];
        backup.mark_for_recovery();
        backup.connected = true;
        backup.queue_probe_packet(&[0; 16], 1, now - 5_000);
        assert!(!backup.defer_no_data_timeout(now - 4_000, true));
        backup.mark_for_recovery();
        backup.connected = true;
        backup.last_received = Some(now - config.conn_timeout_ms);
        backup.queue_probe_packet(&[0; 16], 2, now - 1_000);
        assert!(backup.is_timed_out(now));

        fixture.tick(&mut gate, now).await.unwrap();
        assert_eq!(
            fixture.connections[1]
                .reconnection
                .last_reconnect_attempt_ms,
            0
        );

        let carrier = &mut fixture.connections[0];
        carrier.in_flight_packets = config.stall_min_in_flight;
        carrier.note_uplink_delivery(now - config.stall_ack_stale_ms);
        carrier.last_received = Some(now + 1_000);
        select_connection_idx(&mut fixture.connections, None, now + 1_000, &config);
        assert!(fixture.connections[0].stall_latched());
        assert!(!fixture.connections[0].is_stall_gated());

        fixture.tick(&mut gate, now + 1_000).await.unwrap();
        assert_eq!(
            fixture.connections[1]
                .reconnection
                .last_reconnect_attempt_ms,
            now + 1_000,
            "the stalled link must not hold the backup in retry backoff"
        );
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

    /// Every retry gives a link that never registered a new grace period. That is
    /// no sign of life: a bond that started on a dead address, for example one
    /// from an old NAT64 prefix, must still follow DNS to the right one. A grace
    /// period ends close to a tick, so a few milliseconds either way must not matter.
    #[tokio::test]
    async fn a_bond_that_never_registered_follows_dns() {
        for late in [0, 1, 2, 5] {
            let new = remote(9);
            let mut fixture = RehomeFixture::new(remote(1)).await;
            fixture.reg.has_connected = false;
            let t0 = now_ms();
            for conn in fixture.connections.iter_mut() {
                conn.connected = false;
                conn.last_received = None;
                conn.reconnection.connection_established_ms = 0;
                conn.reconnection.last_reconnect_attempt_ms = 0;
                conn.reset_startup_grace(t0);
            }
            let resolver = StubResolver::new(vec![Some(vec![new])]);
            let mut gate = RehomeGate::with_resolver(true, resolver);

            let mut ticks = 0;
            while gate.rehome_count() == 0 && ticks < 90 {
                ticks += 1;
                let now = t0 + ticks * 1_000 + (ticks % 2) * late;
                // Between the window and the move each tick reports the failure.
                let _ = fixture.tick_for(&mut gate, now, Some("127.0.0.1")).await;
            }
            for reader in fixture.reader_handles.values() {
                reader.handle.abort();
            }
            assert!(ticks <= 17, "{late} ms late: moved after {ticks} s");
            assert_eq!(fixture.remotes(), vec![new]);
        }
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
