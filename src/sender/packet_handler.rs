use std::io::ErrorKind;
use std::net::SocketAddr;

use anyhow::Result;
use smallvec::SmallVec;
use srtla_core::connection::{SrtlaConnection, SrtlaIncoming};
use srtla_core::registration::SrtlaRegistrationManager;
use srtla_core::selection::{select_connection_idx, select_original_connection_idx};
use srtla_core::seq::srt_ack_last_acked;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tracing::{debug, info, trace, warn};

use super::client_dedup::ClientDedup;
use super::client_pin::{ClientPin, ClientVerdict};
use super::connections::recover_connection;
use super::housekeeping::broadcast_reg2;
use super::no_link_log::{NoLinkLog, log_event};
use super::sequence::SequenceTracker;
use super::uplink::{ConnIo, ConnIoMap, UplinkPacket};
use crate::config::{ConfigSnapshot, DynamicConfig};

/// Type alias for instant ACK forwarding: (client_addr, packet_data)
pub type InstantForwarder = UnboundedSender<(SocketAddr, SmallVec<u8, 64>)>;

/// Attribute a NAK to the uplink that sent the packet and hand it to that link.
///
/// Classic mode charges the NAK to the link's window at once. Enhanced mode
/// parks a first send until that link's own SRTLA ACKs show whether the packet
/// was lost or only reordered, and a NAK for a resend only clears the entry
/// because it repeats a loss already reported (see
/// [`SrtlaConnection::handle_nak`]).
///
/// Prefers the O(1) sequence-tracker mapping (the link that actually sent
/// `nak`). Once that link is found we never fall through, so a duplicate NAK
/// for an already-cleared sequence can't be attributed to a different link.
/// Only when the tracker has no record do we fall back to the first link that
/// still recognizes the sequence in its own packet log. Returns the index of
/// the link that took the NAK, or `None` if none did. Production ignores the
/// return. It exists so the attribution path is unit-testable directly instead
/// of mirrored.
pub(crate) fn attribute_nak(
    connections: &mut [SrtlaConnection],
    seq_tracker: &SequenceTracker,
    nak: u32,
    classic: bool,
    current_time_ms: u64,
) -> Option<usize> {
    if let Some(conn_id) = seq_tracker.get(nak, current_time_ms)
        && let Some(pos) = connections.iter().position(|c| c.conn_id == conn_id)
    {
        let conn = &mut connections[pos];
        let logged = conn.logged_send(nak as i32);
        let held = conn.handle_nak(nak as i32, classic, current_time_ms);
        if held {
            log_attributed_nak(conn, nak, logged, current_time_ms, true);
        }
        return held.then_some(pos);
    }

    for (i, conn) in connections.iter_mut().enumerate() {
        let logged = conn.logged_send(nak as i32);
        if conn.handle_nak(nak as i32, classic, current_time_ms) {
            log_attributed_nak(conn, nak, logged, current_time_ms, false);
            return Some(i);
        }
    }
    None
}

/// A NAK for a packet younger than the link's RTT cannot be a loss the
/// receiver had time to detect and report, so `age_ms` next to `rtt_ms`
/// separates reorder NAKs from real loss.
fn log_attributed_nak(
    conn: &SrtlaConnection,
    nak: u32,
    logged: Option<Option<u64>>,
    current_time_ms: u64,
    from_tracker: bool,
) {
    debug!(
        link = %conn.label,
        seq = nak,
        age_ms = ?logged.flatten().map(|sent| current_time_ms.saturating_sub(sent)),
        rtt_ms = conn.telemetry(current_time_ms).rtt_ms as u64,
        resend = logged == Some(None),
        via = if from_tracker { "tracker" } else { "scan" },
        "nak attributed"
    );
}

/// Apply the SRT ACKs, SRTLA ACKs and NAKs that arrived on link `idx` at
/// `current_time_ms`.
///
/// Pure state transition, split from [`process_connection_events`] so tests
/// can drive the real dispatch on their own clock.
pub(crate) fn apply_link_feedback(
    idx: usize,
    connections: &mut [SrtlaConnection],
    seq_tracker: &SequenceTracker,
    classic: bool,
    incoming: &SrtlaIncoming,
    current_time_ms: u64,
) {
    if idx >= connections.len() {
        return;
    }

    for ack in incoming.ack_numbers.iter() {
        let last_acked = srt_ack_last_acked(*ack);
        // Every link prunes on a cumulative ACK — the receiver has the data,
        // whichever link carried it — but only the link that carried the
        // unique copy may take an RTT sample from it. The tracker never
        // records duplicate probes, so a probing link resolves to `None` here
        // and keeps its estimator free of round trips earned by the link that
        // actually delivered. The receiver sends each SRT ACK down every
        // uplink, and only the first copy advances the cumulative state. A
        // copy timed off another link's downlink measures that downlink, not
        // the owner's, so the owner samples only from a copy on its own link.
        let owner = seq_tracker.get(last_acked as u32, current_time_ms);
        for (i, c) in connections.iter_mut().enumerate() {
            let owns = owner == Some(c.conn_id) && i == idx;
            c.handle_srt_ack(last_acked, current_time_ms, owns);
        }
    }

    // The receiver lists a sequence in an SRTLA ACK only on the link the packet
    // arrived on, so these entries are arrival reports and delivery proof for
    // the arrival link, whatever the sender's packet logs still hold.
    connections[idx].note_srtla_ack_arrival(incoming.srtla_ack_numbers.len(), current_time_ms);
    connections[idx].note_original_arrivals(&incoming.srtla_ack_numbers, current_time_ms);

    for srtla_ack in incoming.srtla_ack_numbers.iter() {
        // Match the arrival link's packet log FIRST. The receiver sends an
        // SRTLA ACK back on the link that delivered the packet, and with
        // duplicate probing the same sequence can sit in two links' logs (the
        // unique copy and a probe). A first-log-wins scan would let the healthy
        // link's ACK stamp delivery proof on the gated link — falsely warming
        // its rejoin dwell. The fallback scan is kept for ACKs whose owner
        // can't be resolved from the arrival link (e.g. after a reconnect
        // cleared its log), but it is bookkeeping only: an ACK that arrived on
        // another link proves that link, so the owner gets no delivery proof,
        // RTT sample or window growth from it (`handle_srtla_ack_foreign`).
        let found_on_arrival =
            connections[idx].handle_srtla_ack_specific(*srtla_ack as i32, classic, current_time_ms);
        // Probation ends on an ACK for something this socket sent. A faster
        // sibling can prune this link's packet with a cumulative SRT ACK before
        // its own SRTLA ACK arrives; the sequence tracker still names the
        // owner. An ACK that matches neither admits nothing.
        if found_on_arrival
            || seq_tracker.get(*srtla_ack, current_time_ms) == Some(connections[idx].conn_id)
        {
            connections[idx].note_uplink_delivery(current_time_ms);
        }
        if !found_on_arrival {
            for (i, c) in connections.iter_mut().enumerate() {
                if i == idx {
                    continue;
                }
                if c.handle_srtla_ack_foreign(*srtla_ack as i32) {
                    break;
                }
            }
        }
        for c in connections.iter_mut() {
            c.handle_srtla_ack_global();
        }
    }

    for nak in incoming.nak_numbers.iter() {
        attribute_nak(connections, seq_tracker, *nak, classic, current_time_ms);
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn process_connection_events(
    idx: usize,
    connections: &mut [SrtlaConnection],
    last_client_addr: Option<SocketAddr>,
    local_listener: &UdpSocket,
    seq_tracker: &SequenceTracker,
    classic: bool,
    incoming: SrtlaIncoming,
) -> Result<()> {
    process_connection_events_at(
        idx,
        connections,
        last_client_addr,
        local_listener,
        seq_tracker,
        classic,
        incoming,
        srtla_core::utils::now_ms(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn process_connection_events_at(
    idx: usize,
    connections: &mut [SrtlaConnection],
    last_client_addr: Option<SocketAddr>,
    local_listener: &UdpSocket,
    seq_tracker: &SequenceTracker,
    classic: bool,
    incoming: SrtlaIncoming,
    current_time_ms: u64,
) -> Result<()> {
    if idx >= connections.len() {
        return Ok(());
    }

    if !incoming.read_any
        && incoming.ack_numbers.is_empty()
        && incoming.nak_numbers.is_empty()
        && incoming.srtla_ack_numbers.is_empty()
        && incoming.forward_to_client.is_empty()
    {
        return Ok(());
    }

    apply_link_feedback(
        idx,
        connections,
        seq_tracker,
        classic,
        &incoming,
        current_time_ms,
    );

    if let Some(client) = last_client_addr {
        for pkt in incoming.forward_to_client.iter() {
            let _ = local_listener.send_to(pkt, client).await;
        }
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn handle_uplink_packet(
    packet: UplinkPacket,
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    instant_tx: &InstantForwarder,
    client_dedup: &mut ClientDedup,
    last_client_addr: Option<SocketAddr>,
    local_listener: &UdpSocket,
    seq_tracker: &mut SequenceTracker,
    config_snap: &ConfigSnapshot,
    config: &DynamicConfig,
) {
    handle_uplink_packet_at(
        packet,
        connections,
        conn_io,
        reg,
        instant_tx,
        client_dedup,
        last_client_addr,
        local_listener,
        seq_tracker,
        config_snap,
        config,
        srtla_core::utils::now_ms(),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_uplink_packet_at(
    packet: UplinkPacket,
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    instant_tx: &InstantForwarder,
    client_dedup: &mut ClientDedup,
    last_client_addr: Option<SocketAddr>,
    local_listener: &UdpSocket,
    seq_tracker: &mut SequenceTracker,
    config_snap: &ConfigSnapshot,
    config: &DynamicConfig,
    now_ms: u64,
) {
    if packet.bytes.is_empty() {
        return;
    }
    // A datagram the link's previous socket queued before a rebuild belongs to
    // a peer the link no longer talks to. Counting it (a late REG3, say) would
    // credit the new socket's address with a registration it never made. The
    // same goes for a socket a re-home could not rebuild yet.
    if let Some(io) = conn_io.get(&packet.conn_id)
        && (io.socket.generation() != packet.generation || !io.reaches_receiver())
    {
        debug!(
            "dropping a datagram from a retired socket of uplink {}",
            packet.conn_id
        );
        return;
    }
    if let Some(idx) = connections.iter().position(|c| c.conn_id == packet.conn_id) {
        match super::uplink_recv::process_uplink_packet_at(
            &mut connections[idx],
            reg,
            local_listener,
            instant_tx,
            last_client_addr,
            client_dedup,
            &packet.bytes,
            now_ms,
        )
        .await
        {
            Ok(mut incoming) => {
                // The receiver repeats the last ACK of a session the encoder
                // has given up until that session's idle timeout. Its number
                // says nothing about the packets of the current session.
                if seq_tracker.srt_socket.is_some()
                    && srtla_protocol::ControlPacket::destination_socket(&packet.bytes)
                        != seq_tracker.srt_socket
                {
                    incoming.ack_numbers.clear();
                }
                // Flush the deferred immediate-REG1 effect on this link's socket.
                if let Some(pkt) = incoming.reg1_send.take()
                    && let Some(io) = conn_io.get(&connections[idx].conn_id)
                    && let Err(e) = io.try_send_reg1(&*pkt, packet.conn_id, reg, now_ms)
                    && e.kind() != ErrorKind::WouldBlock
                {
                    warn!(
                        "{}: failed to send immediate REG1: {e}",
                        connections[idx].label
                    );
                }
                if let Some(ka) = incoming.keepalive_send.take()
                    && let Some(io) = conn_io.get(&connections[idx].conn_id)
                    && let Err(e) = io.try_send_control_padded(&ka)
                {
                    debug!(
                        "{}: failed to send the wake keepalive: {e}",
                        connections[idx].label
                    );
                }
                // The receiver no longer knows the group, so no uplink is
                // registered any more. Each one starts over as it does after
                // its connection timeout, and joins the group the REG1 above
                // opens.
                if incoming.group_lost {
                    for conn in connections.iter_mut().filter(|conn| conn.connected) {
                        recover_connection(conn, seq_tracker);
                    }
                }
                // The receiver named the group: every uplink asks to join now,
                // not at the next housekeeping tick.
                if incoming.reg2_accepted {
                    reg.update_active_connections(connections);
                    if let Some(broadcast) = reg.take_reg2_broadcast(connections) {
                        broadcast_reg2(connections, conn_io, reg, &broadcast);
                    }
                }
                // The SRT peer told us how deep its receive buffer is. That is
                // the deadline every link is judged against, so it belongs on
                // the shared config where the next `ConfigSnapshot` picks it up
                // — not on the link that happened to carry the handshake.
                if let Some(latency_ms) = incoming.negotiated_latency_ms
                    && config.set_negotiated_latency_ms(latency_ms as u32)
                {
                    info!("SRT delivery budget is now {latency_ms}ms (from the peer's handshake)");
                }
                if let Err(err) = process_connection_events_at(
                    idx,
                    connections,
                    last_client_addr,
                    local_listener,
                    seq_tracker,
                    config_snap.mode.is_classic(),
                    incoming,
                    now_ms,
                )
                .await
                {
                    warn!("failed to apply uplink {} packet: {err}", packet.conn_id);
                }
            }
            Err(err) => warn!(
                "failed to process packet for uplink {}: {}",
                packet.conn_id, err
            ),
        }
    }
}

/// Maximum number of packets to process per drain call.
/// This prevents CPU spikes from processing large accumulated queues in one burst.
/// At ~1000 packets/sec typical rate, 64 packets = ~64ms worth of traffic.
const MAX_DRAIN_PACKETS: usize = 64;

#[allow(clippy::too_many_arguments)]
pub async fn drain_packet_queue(
    packet_rx: &mut UnboundedReceiver<UplinkPacket>,
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    reg: &mut SrtlaRegistrationManager,
    instant_tx: &InstantForwarder,
    client_dedup: &mut ClientDedup,
    last_client_addr: Option<SocketAddr>,
    local_listener: &UdpSocket,
    seq_tracker: &mut SequenceTracker,
    config_snap: &ConfigSnapshot,
    config: &DynamicConfig,
) {
    // Process up to MAX_DRAIN_PACKETS to prevent CPU spikes from large queue bursts.
    // Remaining packets will be processed on the next event loop iteration.
    let mut processed = 0;
    while processed < MAX_DRAIN_PACKETS {
        match packet_rx.try_recv() {
            Ok(packet) => {
                let now_ms = srtla_core::utils::now_ms();
                handle_uplink_packet_at(
                    packet,
                    connections,
                    conn_io,
                    reg,
                    instant_tx,
                    client_dedup,
                    last_client_addr,
                    local_listener,
                    seq_tracker,
                    config_snap,
                    config,
                    now_ms,
                )
                .await;
                processed += 1;
            }
            Err(_) => break, // No more packets available
        }
    }
}

/// Selects a connection to use during the pre-registration phase.
///
/// Selection priority:
/// 1. Last selected connection (if still connected and not timed out)
/// 2. Any non-timed-out connection
/// 3. None (if all connections are timed out)
fn select_pre_registration_connection(
    connections: &[SrtlaConnection],
    last_selected_idx: Option<usize>,
    now_ms: u64,
) -> Option<usize> {
    // Try to reuse the last selected connection if it's still valid
    if let Some(idx) = last_selected_idx
        && let Some(conn) = connections.get(idx)
        && conn.connected
        && !conn.is_timed_out(now_ms)
    {
        return Some(idx);
    }

    // Otherwise, find any non-timed-out connection
    connections
        .iter()
        .enumerate()
        .find(|(_, c)| !c.is_timed_out(now_ms))
        .map(|(i, _)| i)
}

/// Reset every link's cumulative ACK state when the encoder opens a new SRT
/// session. Returns `true` when `isn` differs from the last session seen,
/// which is when the caller logs. The encoder resends its induction about
/// every 250 ms until answered, so the same ISN arrives several times.
pub(crate) fn note_srt_session_start(
    isn: u32,
    connections: &mut [SrtlaConnection],
    last_session_isn: &mut Option<u32>,
    seq_tracker: &mut SequenceTracker,
) -> bool {
    if *last_session_isn == Some(isn) {
        return false;
    }
    for conn in connections.iter_mut() {
        conn.reset_srt_session();
    }
    // ACK and sequence numbers belong to the same SRT session as queued and cached DATA.
    *seq_tracker = SequenceTracker::new();
    *last_session_isn = Some(isn);
    info!(
        "encoder started a new SRT session (isn {isn}), resetting ACK state on {} links",
        connections.len()
    );
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketPriority {
    Normal,
    Keyframe,
    Retransmit,
}

pub(crate) struct PacketPath {
    pub(crate) index: usize,
    pub(crate) preferred_index: usize,
}

/// Pick a link for a packet from the local SRT client. Priority traffic can
/// prefer a higher-quality path, and repairs also require recent delivery
/// proof when another eligible path has it.
pub(crate) fn choose_link(
    connections: &mut [SrtlaConnection],
    last_selected_idx: Option<usize>,
    now_ms: u64,
    config_snap: &ConfigSnapshot,
    priority: PacketPriority,
) -> Option<PacketPath> {
    let mut sel_idx = select_connection_idx(connections, last_selected_idx, now_ms, config_snap);

    // Best-path override for must-land traffic. Two triggers share it:
    //
    // - Keyframe priority: the critical time window is opened over the
    //   priority sidecar by the encoder front-end, which parses NAL
    //   units and knows exactly when a keyframe / parameter set is in
    //   flight (see srtla_core::priority). srtla_send sees only opaque
    //   SRT payloads, so it never guesses at keyframes itself.
    // - SRT retransmits (R bit in the data header): a retransmit fills
    //   an existing hole in the receiver buffer, so it must not ride a
    //   score-crushed link — recovery traffic that arrives late is the
    //   steady-state glitch a degraded leg keeps causing even after
    //   routing has mostly moved off it.
    //
    // Only data packets have seq != None (control packets have MSB set).
    //
    // The override runs only while quality scoring is active. Only
    // enhanced selection with quality scoring on refreshes the quality
    // cache, so in classic mode and in enhanced mode with quality off
    // the multipliers are defaults or frozen leftovers. With scoring
    // active, `select_best_quality_idx` still declines (None) when
    // every eligible link is equally good, so the override only fires
    // when one path is actually better. Otherwise these packets are
    // scheduled like any other (window / in-flight, times the link
    // weight).
    if priority != PacketPriority::Normal
        && let Some(best_idx) = srtla_core::priority::select_best_path_override_idx(
            connections,
            now_ms,
            config_snap.effective_quality_enabled(),
        )
        && sel_idx != Some(best_idx)
    {
        trace!(
            "critical override (window/retransmit): link {} -> {}",
            sel_idx.map_or(-1, |i| i as i64),
            best_idx as i64
        );
        sel_idx = Some(best_idx);
    }
    sel_idx.map(|preferred_index| {
        let index = if priority == PacketPriority::Retransmit {
            srtla_core::priority::prefer_recent_retransmit_path(
                connections,
                preferred_index,
                now_ms,
            )
        } else {
            preferred_index
        };
        PacketPath {
            index,
            preferred_index,
        }
    })
}

/// Handle one incoming local SRT datagram using the caller's batch timestamp
/// and config snapshot.
#[allow(clippy::too_many_arguments)]
pub async fn handle_srt_datagram(
    pkt: &[u8],
    src: SocketAddr,
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    last_selected_idx: &mut Option<usize>,
    seq_tracker: &mut SequenceTracker,
    client_pin: &mut ClientPin,
    no_link_log: &mut NoLinkLog,
    last_session_isn: &mut Option<u32>,
    registration_complete: bool,
    config_snap: &ConfigSnapshot,
    critical_window: &srtla_core::priority::CriticalWindow,
    packet_time_ms: u64,
) {
    if pkt.is_empty() {
        return;
    }

    let session_isn = srtla_protocol::ControlPacket::parse_session_start(pkt);
    let previous = client_pin.addr();
    match client_pin.admit(src, session_isn.is_some(), packet_time_ms) {
        ClientVerdict::Drop => {
            if let Some(dropped) = client_pin.should_log_drop(packet_time_ms) {
                warn!(
                    pinned = ?previous,
                    %src,
                    dropped,
                    "dropping SRT packets from a source other than the pinned client"
                );
            }
            return;
        }
        ClientVerdict::Accept { repinned: true } => {
            *last_session_isn = None;
            info!(
                previous = ?previous,
                new = %src,
                "SRT client opened a new session from a new source; following it"
            );
        }
        ClientVerdict::Accept { repinned: false } => {}
    }
    if let Some(isn) = session_isn
        && note_srt_session_start(isn, connections, last_session_isn, seq_tracker)
    {
        seq_tracker.srt_socket = srtla_protocol::ControlPacket::handshake_socket(pkt);
    }
    let seq = srtla_protocol::SrtData::sequence_number(pkt);
    if !registration_complete {
        let sel_idx =
            select_pre_registration_connection(connections, *last_selected_idx, packet_time_ms);
        if let Some(sel_idx) = sel_idx {
            forward_via_connection(
                sel_idx,
                pkt,
                seq,
                connections,
                conn_io,
                last_selected_idx,
                seq_tracker,
                packet_time_ms,
            )
            .await;
        }
        return;
    }

    let priority = match seq {
        Some(_) if srtla_protocol::SrtData::is_retransmit(pkt) => PacketPriority::Retransmit,
        Some(_) if critical_window.is_critical_now(packet_time_ms) => PacketPriority::Keyframe,
        _ => PacketPriority::Normal,
    };
    let path = if seq.is_some() && priority == PacketPriority::Normal {
        select_original_connection_idx(connections, *last_selected_idx, packet_time_ms, config_snap)
            .map(|index| PacketPath {
                index,
                preferred_index: index,
            })
    } else {
        choose_link(
            connections,
            *last_selected_idx,
            packet_time_ms,
            config_snap,
            priority,
        )
    };

    if let Some(PacketPath {
        index: sel_idx,
        preferred_index,
    }) = path
    {
        if let Some(event) = no_link_log.on_forwarded(packet_time_ms) {
            log_event(event, src);
        }
        forward_via_connection(
            sel_idx,
            pkt,
            seq,
            connections,
            conn_io,
            last_selected_idx,
            seq_tracker,
            packet_time_ms,
        )
        .await;
        // A freshness redirect is local to this repair. Carrying its choice
        // into enhanced hysteresis would also steer the following originals.
        *last_selected_idx = Some(preferred_index);
        if let Some(probe_seq) = seq {
            send_stall_probes(
                sel_idx,
                pkt,
                probe_seq,
                connections,
                conn_io,
                seq_tracker,
                packet_time_ms,
            )
            .await;
        }
    } else if let Some(event) = no_link_log.on_dropped(packet_time_ms) {
        log_event(event, src);
    }
}

/// The forwarding path of the send loop for one local SRT client, for tests
/// that must route through the shell itself rather than a mirrored copy.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct ForwardingPath {
    client_pin: ClientPin,
    no_link_log: NoLinkLog,
    last_session_isn: Option<u32>,
    critical_window: srtla_core::priority::CriticalWindow,
}

#[cfg(test)]
impl ForwardingPath {
    /// Forward `pkt` as the send loop does once registration is complete.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn forward(
        &mut self,
        pkt: &[u8],
        src: SocketAddr,
        connections: &mut [SrtlaConnection],
        conn_io: &mut ConnIoMap,
        last_selected_idx: &mut Option<usize>,
        seq_tracker: &mut SequenceTracker,
        config_snap: &ConfigSnapshot,
        packet_time_ms: u64,
    ) {
        handle_srt_datagram(
            pkt,
            src,
            connections,
            conn_io,
            last_selected_idx,
            seq_tracker,
            &mut self.client_pin,
            &mut self.no_link_log,
            &mut self.last_session_isn,
            true,
            config_snap,
            &self.critical_window,
            packet_time_ms,
        )
        .await;
    }

    /// Flush one link's batch as the send loop's periodic flush does, at the
    /// caller's clock.
    pub(crate) async fn flush(
        &mut self,
        conn: &mut SrtlaConnection,
        io: &mut ConnIo,
        seq_tracker: &mut SequenceTracker,
        now: u64,
    ) {
        flush_connection(conn, io, seq_tracker, "periodic batch flush", now).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_via_connection(
    sel_idx: usize,
    pkt: &[u8],
    seq: Option<u32>,
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    last_selected_idx: &mut Option<usize>,
    seq_tracker: &mut SequenceTracker,
    packet_time_ms: u64,
) {
    if sel_idx >= connections.len() {
        return;
    }
    if *last_selected_idx != Some(sel_idx) {
        if let Some(prev_idx) = *last_selected_idx {
            if prev_idx < connections.len() {
                // Deliberately does not flush the previous link's batch. Each
                // connection owns its BatchSender and drains it with a single
                // `sendmmsg` on its own size threshold, on the 15ms timer, or
                // when another link fills its batch (the ordering flush below).
                // Interleaved routing therefore fills several per-link batches
                // concurrently instead of one serially, and no syscall is lost.
                //
                // Flushing here emitted a one-packet batch on every switch,
                // which made per-packet scheduling expensive and is what the
                // `MIN_SWITCH_INTERVAL_MS` cooldown existed to suppress. That
                // cooldown freezes the selector for ~15ms, and since
                // `get_score()` counts queued packets as in-flight precisely so
                // routing a packet immediately de-prioritises its link, freezing
                // it opens that feedback loop and lets in-flight run away on one
                // link.
                debug!(
                    "Connection switch: {} → {} (seq: {:?})",
                    connections[prev_idx].label, connections[sel_idx].label, seq
                );
            }
        } else {
            debug!(
                "Initial connection selected: {} (seq: {:?})",
                connections[sel_idx].label, seq
            );
        }
        *last_selected_idx = Some(sel_idx);
    }

    // Get conn_id before mutable borrow for seq_tracker
    let conn_id = connections[sel_idx].conn_id;

    // Queue the packet for batched sending
    let needs_flush = connections[sel_idx].queue_data_packet(pkt, seq, packet_time_ms);

    // O(1) insert into ring buffer - no allocation
    // Track immediately when queued (not when flushed) for accurate NAK attribution
    if let Some(s) = seq {
        seq_tracker.insert(s, conn_id, packet_time_ms);
        #[cfg(unix)]
        seq_tracker.keep_payload(s, pkt);
    }

    if needs_flush {
        // Every packet queued on another link was routed before the one that
        // filled this batch, so it carries an earlier sequence. Left waiting for
        // the 15ms timer, it reaches the receiver behind this batch, which
        // reports it lost and charges that link for a reorder. Draining those
        // queues first keeps the encoder's order on the wire. This runs only on
        // the size threshold, so it does not bring back the one-packet batches
        // a flush on every link switch would emit.
        for (i, conn) in connections.iter_mut().enumerate() {
            if i == sel_idx || !conn.has_batch_work(packet_time_ms) {
                continue;
            }
            if let Some(io) = conn_io.get_mut(&conn.conn_id) {
                flush_connection(conn, io, seq_tracker, "ordering flush", packet_time_ms).await;
            }
        }

        if let Some(io) = conn_io.get_mut(&conn_id) {
            let conn = &mut connections[sel_idx];
            flush_connection(conn, io, seq_tracker, "batch flush", packet_time_ms).await;
        }
    }
}

/// Most packets one reload may send again; more than that is left to the
/// receiver's own loss reports.
#[cfg(unix)]
pub(super) const RESEND_MAX_PACKETS: usize = 1024;

/// How old a packet may be and still be sent again when the receiver's latency
/// is not known (no handshake seen). Short on purpose: without the real
/// deadline, older copies are more likely to arrive too late than to help.
#[cfg(unix)]
const RESEND_MAX_AGE_UNKNOWN_LATENCY_MS: u64 = 500;

/// Send again, on the links that stay, what the links in `leaving` sent and
/// the receiver has not reported as arrived.
///
/// A link is removed because its path is gone, so those packets are most
/// likely lost. The receiver reports them and the encoder retransmits them,
/// but only within its retransmission budget, and after a dead path took a
/// share of the stream for a few hundred milliseconds that queue can outlast
/// the receiver's latency. By the time the reload is signalled most of them
/// have been reported lost already, which takes them out of the link's packet
/// log, so the choice is made from sequence ownership and
/// [`SrtlaConnection::has_no_arrival_report`], not from the log.
///
/// A copy carries the retransmit flag, like the encoder's own retransmission:
/// the receiver fills the gap from it, drops whatever arrives twice, and does
/// not read it as reordering. It is not charged to the link that carries it
/// (see [`SrtlaConnection::queue_resend_copy`]).
///
/// Nothing is sent or flushed on a leaving link here. What it still has queued
/// is among the candidates and goes out as a copy with the rest.
///
/// Skipped: a sequence the encoder has already sent again on another link (the
/// tracker names that link then), a packet older than the negotiated latency
/// (it would arrive too late to be played), and anything the payload ring no
/// longer holds. Returns how many packets were queued.
#[cfg(unix)]
pub(crate) async fn resend_unacknowledged(
    scope: (&[u64], usize),
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    last_selected_idx: Option<usize>,
    seq_tracker: &mut SequenceTracker,
    config_snap: &ConfigSnapshot,
    now_ms: u64,
) -> usize {
    let due = reload_repair_sequences(
        scope,
        connections,
        seq_tracker,
        config_snap.negotiated_latency_ms,
        now_ms,
    );
    let mut resent = 0;
    let mut pkt = [0u8; srtla_protocol::MTU];
    for seq in due {
        // A flush earlier in the burst can put the last staying path into
        // recovery. The normal scheduler would then release the removal fence.
        if !connections
            .iter()
            .any(|conn| conn.can_carry_payload(now_ms))
        {
            break;
        }
        let Some(kept) = seq_tracker.payload(seq) else {
            continue;
        };
        let len = kept.len();
        pkt[..len].copy_from_slice(kept);
        srtla_protocol::SrtData::set_retransmit(&mut pkt[..len]);
        let Some(PacketPath { index: idx, .. }) = choose_link(
            connections,
            last_selected_idx,
            now_ms,
            config_snap,
            PacketPriority::Retransmit,
        ) else {
            break;
        };
        let conn = &mut connections[idx];
        let needs_flush = conn.queue_resend_copy(&pkt[..len], now_ms);
        resent += 1;
        if needs_flush && let Some(io) = conn_io.get_mut(&conn.conn_id) {
            flush_connection(conn, io, seq_tracker, "resend flush", now_ms).await;
        }
    }
    resent
}

#[cfg(unix)]
fn reload_repair_sequences(
    (leaving, limit): (&[u64], usize),
    connections: &[SrtlaConnection],
    seq_tracker: &SequenceTracker,
    latency_ms: u32,
    now_ms: u64,
) -> impl Iterator<Item = u32> + use<> {
    let max_age_ms = match latency_ms {
        0 => RESEND_MAX_AGE_UNKNOWN_LATENCY_MS,
        latency => u64::from(latency),
    };
    let mut due: Vec<(u64, u32)> = seq_tracker
        .kept_sequences()
        .filter_map(|seq| {
            let (owner, sent_ms) = seq_tracker.sent_by(seq, now_ms)?;
            let conn = connections
                .iter()
                .find(|conn| conn.conn_id == owner && leaving.contains(&owner))?;
            (now_ms.saturating_sub(sent_ms) < max_age_ms && conn.has_no_arrival_report(seq as i32))
                .then_some((sent_ms, seq))
        })
        .collect();
    due.sort_unstable();
    let skip = due.len().saturating_sub(limit);
    // Send the newest bounded set oldest first, closest to its deadline.
    due.into_iter().skip(skip).map(|(_, seq)| seq)
}

/// A confirmed replacement may be the only successor. Send eligible repairs
/// on it before removing the old sockets so a failed send can still abort.
#[cfg(unix)]
pub(super) async fn repair_on_staged_successor(
    scope: (&[u64], usize),
    connections: &[SrtlaConnection],
    staged: &mut (SrtlaConnection, ConnIo),
    seq_tracker: &mut SequenceTracker,
    latency_ms: u32,
    now_ms: u64,
) -> usize {
    let (conn, io) = staged;
    let mut resent = 0;
    let mut pkt = [0u8; srtla_protocol::MTU];
    for seq in reload_repair_sequences(scope, connections, seq_tracker, latency_ms, now_ms) {
        let Some(payload) = seq_tracker.payload(seq) else {
            continue;
        };
        let len = payload.len();
        pkt[..len].copy_from_slice(payload);
        srtla_protocol::SrtData::set_retransmit(&mut pkt[..len]);
        let flush = conn.queue_resend_copy(&pkt[..len], now_ms);
        resent += 1;
        if flush {
            flush_connection(conn, io, seq_tracker, "mapped reload repair flush", now_ms).await;
            if !conn.connected {
                return resent;
            }
        }
    }
    flush_connection(conn, io, seq_tracker, "mapped reload repair flush", now_ms).await;
    resent
}

/// Drain queued repairs while the departing sockets can still be retained if
/// the survivor's send fails. Leave the departing links' batches untouched.
#[cfg(unix)]
pub(super) async fn flush_mapped_reload_repairs(
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    seq_tracker: &mut SequenceTracker,
    now_ms: u64,
) {
    for conn in connections.iter_mut().filter(|conn| !conn.is_leaving()) {
        if let Some(io) = conn_io.get_mut(&conn.conn_id) {
            flush_connection(conn, io, seq_tracker, "mapped reload repair flush", now_ms).await;
        }
    }
}

/// Duplicate-packet probing on links held out of the rotation (librist-style
/// warm restore).
///
/// A held-out link carries no unique payload, so its only delivery proof would
/// be the 1 s keepalive echo — which proves the path echoes 38-byte control
/// frames, not that it can deliver data-sized packets. Instead, one in
/// [`srtla_core::config_snapshot::STALL_PROBE_ONE_IN_N`] routed data packets is
/// *also* queued on each held-out link. The copy reuses the original SRT
/// sequence number: the SRT receiver dedups it, so a lost or late probe can
/// never stall the receiver buffer, while a delivered one earns the link an
/// SRTLA ACK on its own socket — both the sustained delivery proof the rejoin
/// dwell requires and (since the ACK carries a round trip) the RTT sample the
/// recovery decision reads.
///
/// Covers both reasons a link is held out: the stall gate, and the quality
/// exclusion for a link that is *late* rather than merely under-used. The
/// distinction matters — a late link must not be given unique payload at all,
/// because a sequence number committed to a path running a second behind is
/// precisely the hole the receiver's reorder buffer stalls on, so the trickle
/// that keeps it measurable has to be redundant.
///
/// Deliberately NOT inserted into `seq_tracker`: the tracker must keep mapping
/// the sequence to the link that carried the unique copy, so a NAK still
/// penalizes the link that actually lost stream data. The SRTLA ACK for the
/// probe attributes correctly because `process_connection_events` matches the
/// arrival link first, and the probe is recorded in that link's own
/// sweep-proof probe log (see `SrtlaConnection::queue_probe_packet`) rather
/// than the packet log a cumulative ACK would prune it from.
async fn send_stall_probes(
    sel_idx: usize,
    pkt: &[u8],
    probe_seq: u32,
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    seq_tracker: &mut SequenceTracker,
    packet_time_ms: u64,
) {
    for (i, conn) in connections.iter_mut().enumerate() {
        if i == sel_idx {
            continue;
        }
        let Some(needs_flush) = conn.maybe_queue_probe_packet(pkt, probe_seq, packet_time_ms)
        else {
            continue;
        };
        trace!(
            "{}: sending duplicate probe (seq {})",
            conn.label, probe_seq
        );
        if needs_flush && let Some(io) = conn_io.get_mut(&conn.conn_id) {
            flush_connection(conn, io, seq_tracker, "probe batch flush", packet_time_ms).await;
        }
    }
}

/// Drain a connection's batch queue and transmit it on the link's socket.
///
/// The pure `take_batch` half (queue drain + in-flight registration) lives on
/// `SrtlaConnection`; this is the I/O half. `BatchUdpSocket` stamps its own
/// `last_sent_ms` once the kernel accepts datagrams.
///
/// Errors are not handled here — every caller goes through [`flush_connection`],
/// which owns the recovery arm.
async fn send_connection_batch(
    conn: &mut SrtlaConnection,
    socket: &crate::net::BatchUdpSocket,
    now: u64,
) -> Result<(), crate::net::BatchSendError> {
    let batch = conn.take_batch(now);
    if batch.is_empty() {
        return Ok(());
    }
    let result = {
        let bufs = batch.datagrams();
        crate::net::send_all_datagrams(socket, &bufs).await
    };
    conn.recycle_batch(batch);
    result?;
    Ok(())
}

/// Flush one link's batch and, if the socket refuses it, put the link into
/// recovery.
///
/// The single place a batch flush may fail. `take_batch` registers the whole
/// drained batch as in-flight *before* the I/O is attempted, and only
/// `mark_for_recovery` clears those registrations again — so a flush path that
/// merely logs its error leaves phantom in-flight packets that quietly crush the
/// link's score for as long as it stays up. All three flush paths (threshold,
/// probe, and the periodic timer) funnel through here so none can forget.
///
/// The unconfirmed remainder of a partial send is dropped deliberately, not
/// re-queued: recovery resets the link to `Registering` with a cold window and
/// an empty queue, so bytes pushed back onto it would be aimed at a path that is
/// being torn down. SRT's own NAK/retransmit refills the hole over whichever
/// links are healthy, which is exactly what should carry it.
async fn flush_connection(
    conn: &mut SrtlaConnection,
    io: &mut ConnIo,
    seq_tracker: &mut SequenceTracker,
    what: &str,
    now: u64,
) {
    if io.source_lost {
        recover_connection(conn, seq_tracker);
        return;
    }
    if let Err(e) = send_connection_batch(conn, &io.socket, now).await {
        // ADR-003: on a device-bound socket, `ENODEV`/`ENETUNREACH` says the
        // *binding* is dead, not that this particular send was unlucky —
        // `SO_BINDTODEVICE` froze an ifindex that has stopped describing the
        // device, and no retry on this socket can ever heal it. Recording it
        // here lets the data path reach the verdict the housekeeping
        // re-resolution would reach up to a full tick later. Inert for an
        // unmapped link, whose socket is not device-bound at all.
        if let Some(fault) = io.egress.note_send_error(&e.source) {
            warn!(
                "{}: egress fault {} on {}; the socket's interface binding is dead and will not \
                 be reused",
                conn.label,
                fault.as_str(),
                io.egress.iface().map_or("-", |iface| iface.as_str())
            );
        }
        warn!("{}: {what} failed, marking for recovery: {}", conn.label, e);
        recover_connection(conn, seq_tracker);
    }
}

/// Flush all connection batches (called on timer or when needed)
///
/// Optimized with early exit: first check if any connection has queued packets
/// before iterating.
#[cfg(test)]
pub async fn flush_all_batches(
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    seq_tracker: &mut SequenceTracker,
) {
    flush_all_batches_at(
        connections,
        conn_io,
        seq_tracker,
        srtla_core::utils::now_ms(),
    )
    .await;
}

pub(crate) async fn flush_all_batches_at(
    connections: &mut [SrtlaConnection],
    conn_io: &mut ConnIoMap,
    seq_tracker: &mut SequenceTracker,
    now: u64,
) {
    // Quick scan to check if any connection has work to do
    let has_work = connections.iter().any(|c| c.has_batch_work(now));

    if !has_work {
        return;
    }

    // Now do the actual flush for connections that need it
    for conn in connections.iter_mut() {
        let conn_now = srtla_core::utils::now_ms();
        if conn.has_batch_work(conn_now)
            && let Some(io) = conn_io.get_mut(&conn.conn_id)
        {
            flush_connection(conn, io, seq_tracker, "periodic batch flush", conn_now).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;
    use crate::net::{BatchUdpSocket, SourceIpBinder};
    use crate::test_helpers::create_test_connection;

    #[tokio::test]
    async fn reg3_retires_group_wait_before_the_next_housekeeping_rebind() {
        use srtla_protocol::{SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG3};

        let mut connections = [create_test_connection().await];
        let id = connections[0].conn_id;
        let now = 10_000;
        connections[0].reset_for_reconnect(now);
        let mut reg = SrtlaRegistrationManager::new();
        let _ = reg.build_reg1_for(id, now);
        reg.process_registration_packet(id, &reg.current_group_reg2(), now + 5);
        let _ = reg.reg_driver_pending_sends(&connections, now + 1_000);

        let config = DynamicConfig::new();
        let (instant_tx, _instant_rx) = tokio::sync::mpsc::unbounded_channel();
        handle_uplink_packet_at(
            UplinkPacket {
                conn_id: id,
                generation: 0,
                bytes: SmallVec::from_slice_copy(&SRTLA_TYPE_REG3.to_be_bytes()),
            },
            &mut connections,
            &ConnIoMap::default(),
            &mut reg,
            &instant_tx,
            &mut ClientDedup::new(),
            None,
            &UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &mut SequenceTracker::new(),
            &config.snapshot(),
            &config,
            now + 1_005,
        )
        .await;
        assert!(connections[0].connected);

        let ngp = SRTLA_TYPE_REG_NGP.to_be_bytes();
        reg.process_registration_packet(id, &ngp, now + 1_010);
        assert!(reg.reg1_if_ngp_immediate(id, now + 1_010).is_none());

        connections[0].reset_for_reconnect(now + 2_000);
        let _ = reg.build_reg2(id);
        reg.update_active_connections(&connections);
        reg.process_registration_packet(id, &ngp, now + 2_005);
        assert!(reg.reg1_if_ngp_immediate(id, now + 2_005).is_some());
    }

    /// An uplink whose socket can never send: an IPv4 socket pinned to an IPv6
    /// peer, so `sendmmsg`/`sendto` fails immediately (EAFNOSUPPORT / EINVAL)
    /// rather than blocking or succeeding. That is the whole fake-socket seam
    /// this test needs — a real socket that reliably rejects the batch — so no
    /// mock socket layer has to exist for it.
    fn unsendable_conn_io() -> ConnIo {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        socket.set_nonblocking(true).unwrap();
        let remote = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9);
        ConnIo::unmapped(
            Arc::new(BatchUdpSocket::new(socket, remote).unwrap()),
            Arc::new(SourceIpBinder),
            remote,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
    }

    /// `SO_BINDTODEVICE` — and therefore the whole ADR-003 device-binding
    /// lifecycle — exists only on Linux: `DeviceBinder` is `#[cfg(target_os =
    /// "linux")]`, and `classify_egress_fault` is a no-op stub off Unix. These
    /// two tests assert a *Linux errno contract* (`ENODEV`/`ENETUNREACH` on a
    /// device-bound socket means the binding is dead), so they can only be run
    /// where that contract holds. macOS answers the same unreachable send with a
    /// different errno and Windows has no such classification at all, so off
    /// Linux they were asserting behavior the production code never promises.
    ///
    /// The experiment and its falsifiability control are gated together on
    /// purpose: a control that runs without its experiment proves nothing.
    #[cfg(target_os = "linux")]
    mod device_binding {
        use std::net::{IpAddr, Ipv6Addr, SocketAddr};
        use std::sync::Arc;

        use socket2::{Domain, Protocol, Socket, Type};

        use super::super::*;
        use crate::bind_map::IfaceName;
        use crate::net::{
            BatchUdpSocket, EgressLifecycle, RouteHealth, SourceIpBinder, UplinkSpec,
        };
        use crate::test_helpers::create_test_connection;

        /// An uplink whose peer can never be reached: an IPv6-only socket refuses
        /// an IPv4-mapped destination before it looks up a route. `sendmmsg`
        /// therefore answers `ENETUNREACH` whether or not the host has an IPv6
        /// default route, and without needing a privileged interface to be torn
        /// down under the test.
        ///
        /// `iface` is what makes the link *mapped*: the same failing socket with
        /// `None` is the legacy link, which is the control the ADR-003 assertion
        /// needs.
        fn unreachable_egress_conn_io(iface: Option<&str>) -> ConnIo {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_only_v6(true).unwrap();
            socket
                .bind(&"[::1]:0".parse::<SocketAddr>().unwrap().into())
                .unwrap();
            socket.set_nonblocking(true).unwrap();
            let remote: SocketAddr = "[::ffff:192.0.2.1]:9".parse().unwrap();
            let iface = iface.map(|name| IfaceName::parse(name).expect("fixture interface name"));
            ConnIo {
                socket: Arc::new(BatchUdpSocket::new(socket, remote).unwrap()),
                binder: Arc::new(SourceIpBinder),
                remote,
                spec: UplinkSpec {
                    ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    iface: iface.clone(),
                    link_id: None,
                    weight: 1,
                },
                egress: EgressLifecycle::for_spec(iface.as_ref()),
                route_health: RouteHealth::Unknown,
                source_lost: false,
            }
        }

        /// ADR-003: the data path must reach the same verdict the housekeeping
        /// re-resolution would. `SO_BINDTODEVICE` freezes an ifindex at bind time,
        /// so `ENETUNREACH`/`ENODEV` on a device-bound socket means the *binding* is
        /// dead — retrying on it can never heal. Without this arm the flush error
        /// was merely logged and the stale binding survived until the next tick.
        #[tokio::test]
        async fn a_failed_flush_on_a_mapped_link_invalidates_its_device_binding() {
            let mut connections = vec![create_test_connection().await];
            let conn_id = connections[0].conn_id;
            let mut conn_io = ConnIoMap::new();
            conn_io.insert(conn_id, unreachable_egress_conn_io(Some("wwan0")));

            let now = srtla_core::utils::now_ms();
            let mut seq_tracker = SequenceTracker::new();
            connections[0].queue_data_packet(&[0u8; 1316], Some(4242), now);

            flush_all_batches(&mut connections, &mut conn_io, &mut seq_tracker).await;

            assert!(
                !connections[0].connected,
                "precondition: the socket must really have refused the batch"
            );
            assert!(
                conn_io[&conn_id].egress.needs_rebind(),
                "an unreachable device binding must be invalidated by the send that saw it"
            );
        }

        /// The falsifiability control: the *same* failing socket on an unmapped
        /// link. Those errno values carry no ifindex meaning for a socket that was
        /// never device-bound, so the legacy recovery path must be left exactly as
        /// it was.
        #[tokio::test]
        async fn a_failed_flush_on_an_unmapped_link_never_touches_the_binding() {
            let mut connections = vec![create_test_connection().await];
            let conn_id = connections[0].conn_id;
            let mut conn_io = ConnIoMap::new();
            conn_io.insert(conn_id, unreachable_egress_conn_io(None));

            let now = srtla_core::utils::now_ms();
            let mut seq_tracker = SequenceTracker::new();
            connections[0].queue_data_packet(&[0u8; 1316], Some(4242), now);

            flush_all_batches(&mut connections, &mut conn_io, &mut seq_tracker).await;

            assert!(
                !connections[0].connected,
                "precondition: the socket must really have refused the batch"
            );
            assert!(!conn_io[&conn_id].egress.needs_rebind());
            assert!(!conn_io[&conn_id].egress.is_removed());
        }
    }

    /// The periodic 15ms flush used to only `warn!` when the socket refused the
    /// batch, while `take_batch` had already registered every packet in it as
    /// in-flight. That left phantom in-flight packets crushing the link's score
    /// (`window / (in_flight + 1)`) for as long as the link stayed up. The timer
    /// path must take the same recovery arm as the send-loop paths.
    #[tokio::test]
    async fn periodic_flush_failure_recovers_the_link() {
        let mut connections = vec![create_test_connection().await];
        let conn_id = connections[0].conn_id;
        let mut conn_io = ConnIoMap::new();
        conn_io.insert(conn_id, unsendable_conn_io());

        let now = srtla_core::utils::now_ms();
        let mut seq_tracker = SequenceTracker::new();
        connections[0].queue_data_packet(&[0u8; 1316], Some(4242), now);
        seq_tracker.insert(4242, conn_id, now);
        assert!(connections[0].has_queued_packets());
        assert!(connections[0].connected);

        flush_all_batches(&mut connections, &mut conn_io, &mut seq_tracker).await;

        assert_eq!(
            connections[0].in_flight_packets, 0,
            "a failed flush must not leave the batch registered as in-flight"
        );
        assert!(
            !connections[0].connected,
            "a failed flush must put the link into recovery"
        );
        assert!(
            conn_io[&conn_id].socket.last_sent_ms().is_none(),
            "nothing reached the socket, so the link must not claim a send"
        );
        assert!(
            seq_tracker.get(4242, now).is_none(),
            "recovery must drop the sequence ownership of the recovered link"
        );
    }

    /// Two registered links; the second sent `seqs` at `sent_ms` and has no
    /// reply for them.
    #[cfg(unix)]
    async fn bond_with_unacknowledged(
        seqs: &[u32],
        sent_ms: u64,
    ) -> (Vec<SrtlaConnection>, ConnIoMap, SequenceTracker) {
        let mut connections = crate::test_helpers::create_test_connections(2)
            .await
            .into_vec();
        let conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        let mut seq_tracker = SequenceTracker::new();
        let leaving = connections[1].conn_id;
        for &seq in seqs {
            connections[1].register_packet(seq as i32, sent_ms);
            seq_tracker.insert(seq, leaving, sent_ms);
            seq_tracker.keep_payload(seq, &data_packet(seq));
        }
        connections[1].set_leaving(true);
        (connections, conn_io, seq_tracker)
    }

    /// Run the resend for the second link and return the sequences queued on
    /// the first, in queue order.
    #[cfg(unix)]
    async fn resend_for_the_second_link(
        connections: &mut [SrtlaConnection],
        conn_io: &mut ConnIoMap,
        seq_tracker: &mut SequenceTracker,
        latency_ms: u32,
        now: u64,
    ) -> Vec<u32> {
        let config = ConfigSnapshot {
            negotiated_latency_ms: latency_ms,
            ..ConfigSnapshot::default()
        };
        let leaving = [connections[1].conn_id];
        let resent = resend_unacknowledged(
            (&leaving, RESEND_MAX_PACKETS),
            connections,
            conn_io,
            None,
            seq_tracker,
            &config,
            now,
        )
        .await;
        let batch = connections[0].batch_sender.drain(now);
        let copies: Vec<u32> = batch
            .datagrams()
            .iter()
            .map(|pkt| {
                assert!(
                    srtla_protocol::SrtData::is_retransmit(pkt),
                    "a copy goes out marked as a retransmission"
                );
                srtla_protocol::SrtData::sequence_number(pkt).expect("a data packet")
            })
            .collect();
        assert_eq!(resent, copies.len());
        copies
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn what_a_leaving_link_sent_without_a_reply_is_sent_again_on_the_other() {
        let now = srtla_core::utils::now_ms();
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40, 41, 42], now - 100).await;
        let leaving = connections[1].conn_id;
        let queued_before = connections[0].telemetry(now).data_packets_queued_total;

        let copies = resend_for_the_second_link(
            &mut connections,
            &mut conn_io,
            &mut seq_tracker,
            2_000,
            now,
        )
        .await;

        assert_eq!(copies, [40, 41, 42]);
        assert_eq!(
            connections[0].telemetry(now).data_packets_queued_total,
            queued_before + 3,
            "the carrier counts each copy as a queued data packet"
        );
        assert_eq!(
            connections[0].in_flight_packets, 0,
            "a copy is not charged to the link that carries it"
        );
        for seq in [40, 41, 42] {
            assert_eq!(
                seq_tracker.get(seq, now),
                Some(leaving),
                "a loss report for {seq} stays with the link that lost it"
            );
        }
        assert!(
            !srtla_protocol::SrtData::is_retransmit(seq_tracker.payload(40).unwrap()),
            "the kept copy itself stays as the encoder sent it"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_resend_flush_does_not_send_copies_on_the_leaving_uplink() {
        let now = srtla_core::utils::now_ms();
        let seqs: Vec<_> = (40..104).collect();
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&seqs, now - 100).await;
        conn_io.insert(connections[0].conn_id, unsendable_conn_io());
        let leaving = [connections[1].conn_id];
        let resent = resend_unacknowledged(
            (&leaving, RESEND_MAX_PACKETS),
            &mut connections,
            &mut conn_io,
            None,
            &mut seq_tracker,
            &ConfigSnapshot::default(),
            now,
        )
        .await;

        assert!(!connections[0].connected, "the carrier's batch must fail");
        assert_eq!(connections[1].telemetry(now).data_packets_queued_total, 0);
        assert_eq!(
            resent as u64,
            connections[0].telemetry(now).data_packets_queued_total
        );
        assert!((1..seqs.len()).contains(&resent));
    }

    /// By the time a dead link is removed the receiver has usually reported
    /// its packets lost, which takes them out of the link's packet log. Those
    /// are the packets the resend is for.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_packet_already_reported_lost_is_sent_again() {
        for classic in [false, true] {
            let now = srtla_core::utils::now_ms();
            let (mut connections, mut conn_io, mut seq_tracker) =
                bond_with_unacknowledged(&[40, 41, 42], now - 100).await;
            assert_eq!(
                attribute_nak(&mut connections, &seq_tracker, 40, classic, now - 50),
                Some(1)
            );
            assert_eq!(
                attribute_nak(&mut connections, &seq_tracker, 41, classic, now - 50),
                Some(1)
            );
            // Long enough for a parked loss report to be charged and dropped.
            connections[1].expire_pending_naks(now + 5_000);
            assert_eq!(connections[1].logged_send(40), None);

            let copies = resend_for_the_second_link(
                &mut connections,
                &mut conn_io,
                &mut seq_tracker,
                2_000,
                now,
            )
            .await;
            assert_eq!(copies, [40, 41, 42], "classic={classic}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_packet_the_receiver_has_is_not_sent_again() {
        let now = srtla_core::utils::now_ms();

        // The receiver reported 42 as arrived on the leaving link itself. 40
        // and 41 are older and were reported lost while the link still
        // delivered, so the encoder is repairing them; 43 came after.
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40, 41, 42, 43], now - 100).await;
        attribute_nak(&mut connections, &seq_tracker, 40, true, now - 60);
        attribute_nak(&mut connections, &seq_tracker, 41, true, now - 60);
        assert!(connections[1].handle_srtla_ack_specific(42, true, now - 50));
        let copies = resend_for_the_second_link(
            &mut connections,
            &mut conn_io,
            &mut seq_tracker,
            2_000,
            now,
        )
        .await;
        assert_eq!(copies, [43]);

        // The cumulative SRT ACK has passed 41: the receiver has those,
        // whichever link carried them.
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40, 41, 42], now - 100).await;
        connections[1].handle_srt_ack(41, now - 50, false);
        let copies = resend_for_the_second_link(
            &mut connections,
            &mut conn_io,
            &mut seq_tracker,
            2_000,
            now,
        )
        .await;
        assert_eq!(copies, [42]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_resend_skips_what_is_repaired_too_old_or_no_longer_kept() {
        let now = srtla_core::utils::now_ms();
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40, 41, 42, 43], now - 100).await;
        let leaving = connections[1].conn_id;

        // 40: the encoder has already sent it again on the staying link.
        seq_tracker.insert(40, connections[0].conn_id, now - 10);
        // 41: sent longer ago than the receiver waits.
        seq_tracker.insert(41, leaving, now - 3_000);
        // 42: its slot in the payload ring has been reused.
        seq_tracker.keep_payload(
            42 + crate::sender::sequence::PAYLOAD_RING_SIZE as u32,
            &data_packet(0),
        );

        let copies = resend_for_the_second_link(
            &mut connections,
            &mut conn_io,
            &mut seq_tracker,
            2_000,
            now,
        )
        .await;
        assert_eq!(copies, [43], "only 43 is still worth a copy");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unknown_latency_still_bounds_how_old_a_copy_may_be() {
        let now = srtla_core::utils::now_ms();
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40, 41], now - 100).await;
        seq_tracker.insert(
            40,
            connections[1].conn_id,
            now - RESEND_MAX_AGE_UNKNOWN_LATENCY_MS,
        );

        // No SRT handshake was seen, so the receiver's latency is 0 here.
        let copies =
            resend_for_the_second_link(&mut connections, &mut conn_io, &mut seq_tracker, 0, now)
                .await;
        assert_eq!(copies, [41]);
    }

    /// What the leaving link still has queued must not be pushed out on its
    /// socket first: if that socket refuses the batch, the recovery clears
    /// the link's log and ownership, and nothing would be left to send again.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_leaving_links_own_queue_is_copied_not_flushed() {
        let now = srtla_core::utils::now_ms();
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40], now - 100).await;
        // 41 was selected for the leaving link just before the reload and is
        // still in its batch.
        let leaving = connections[1].conn_id;
        connections[1].queue_data_packet(&data_packet(41), Some(41), now - 5);
        seq_tracker.insert(41, leaving, now - 5);
        seq_tracker.keep_payload(41, &data_packet(41));

        let copies = resend_for_the_second_link(
            &mut connections,
            &mut conn_io,
            &mut seq_tracker,
            2_000,
            now,
        )
        .await;

        assert_eq!(copies, [40, 41]);
        assert_eq!(
            connections[1].batch_sender.queued_count(),
            1,
            "the resend sends nothing on the leaving link"
        );
        assert_eq!(seq_tracker.get(40, now), Some(leaving));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_resend_leaves_other_links_packets_alone() {
        let now = srtla_core::utils::now_ms();
        let (mut connections, mut conn_io, mut seq_tracker) =
            bond_with_unacknowledged(&[40, 41], now - 100).await;

        // The link is not among the ones being removed.
        let resent = resend_unacknowledged(
            (&[], RESEND_MAX_PACKETS),
            &mut connections,
            &mut conn_io,
            None,
            &mut seq_tracker,
            &ConfigSnapshot::default(),
            now,
        )
        .await;

        assert_eq!(resent, 0);
        assert_eq!(connections[0].batch_sender.queued_count(), 0);
    }

    /// The success side of the same seam: a confirmed flush registers the batch
    /// as in-flight, stamps `last_sent`, and leaves the link alone.
    #[tokio::test]
    async fn successful_flush_registers_the_batch_and_stamps_last_sent() {
        let mut connections = vec![create_test_connection().await];
        let conn_id = connections[0].conn_id;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);

        let now = srtla_core::utils::now_ms();
        let mut seq_tracker = SequenceTracker::new();
        connections[0].queue_data_packet(&[0u8; 1316], Some(7), now);
        seq_tracker.insert(7, conn_id, now);

        flush_all_batches(&mut connections, &mut conn_io, &mut seq_tracker).await;

        assert_eq!(connections[0].in_flight_packets, 1);
        assert!(connections[0].connected);
        assert!(conn_io[&conn_id].socket.last_sent_ms().is_some());
        assert_eq!(seq_tracker.get(7, now), Some(conn_id));
    }

    /// Whichever link carries a retransmit takes over the sequence in the
    /// tracker, so later NAKs for it resolve to that link. The retransmit's
    /// own packet log entry only appears at batch flush, which leaves a gap in
    /// which a NAK resolves to the new link but finds nothing to charge. This
    /// does not exercise the best-path override that picks the link.
    #[tokio::test]
    async fn retransmit_link_switch_moves_tracker_ownership() {
        let mut connections = crate::test_helpers::create_test_connections(2).await;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        let mut seq_tracker = SequenceTracker::new();
        let mut last_selected_idx = None;
        let base = srtla_core::utils::now_ms();
        let seq: u32 = 901;

        let mut original = [0u8; 24];
        original[..4].copy_from_slice(&seq.to_be_bytes());
        original[16..].copy_from_slice(b"payload!");
        let mut retransmit = original;
        retransmit[4] |= 0x04;
        assert!(!srtla_protocol::SrtData::is_retransmit(&original));
        assert!(srtla_protocol::SrtData::is_retransmit(&retransmit));

        forward_via_connection(
            0,
            &original,
            Some(seq),
            &mut connections,
            &mut conn_io,
            &mut last_selected_idx,
            &mut seq_tracker,
            base,
        )
        .await;
        assert_eq!(seq_tracker.get(seq, base), Some(connections[0].conn_id));

        forward_via_connection(
            1,
            &retransmit,
            Some(seq),
            &mut connections,
            &mut conn_io,
            &mut last_selected_idx,
            &mut seq_tracker,
            base + 40,
        )
        .await;
        assert_eq!(
            seq_tracker.get(seq, base + 60),
            Some(connections[1].conn_id),
            "the retransmit carrier overwrites the original owner"
        );
        assert_eq!(
            connections[1].in_flight_packets, 0,
            "the retransmit is only queued, not yet in link 1's packet log"
        );

        flush_all_batches(&mut connections, &mut conn_io, &mut seq_tracker).await;
        assert_eq!(
            connections[1].in_flight_packets, 1,
            "the flush registers the retransmit on link 1"
        );
        assert_eq!(
            seq_tracker.get(seq, base + 60),
            Some(connections[1].conn_id)
        );
    }

    fn data_packet(seq: u32) -> [u8; 24] {
        let mut pkt = [0u8; 24];
        pkt[..4].copy_from_slice(&seq.to_be_bytes());
        pkt[16..].copy_from_slice(b"payload!");
        pkt
    }

    #[tokio::test]
    async fn retransmits_prefer_recent_delivery_over_a_larger_window() {
        use srtla_core::mode::SchedulingMode;

        let now = srtla_core::utils::now_ms();
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let mut connections = crate::test_helpers::create_test_connections(2).await;
            for conn in &mut connections {
                conn.last_received = Some(now);
            }
            // Both links still hear the receiver, but only link 1 has recent
            // proof that its own outbound traffic is getting through.
            connections[0].window = 60_000;
            connections[0].note_srtla_ack_arrival(10, now - 800);
            connections[1].note_srtla_ack_arrival(10, now - 50);
            connections[1].cc_target_bps = 200_000;
            connections[1].in_flight_packets = 6;
            assert!(srtla_core::selection::enhanced::in_flight_cap_exceeded(
                &connections[1]
            ));
            let config = ConfigSnapshot {
                mode,
                ..ConfigSnapshot::default()
            };

            assert_eq!(
                choose_link(&mut connections, None, now, &config, PacketPriority::Normal)
                    .map(|path| path.index),
                Some(0)
            );
            assert_eq!(
                choose_link(
                    &mut connections,
                    None,
                    now,
                    &config,
                    PacketPriority::Retransmit
                )
                .map(|path| (path.index, path.preferred_index)),
                Some((1, 0)),
                "{mode:?}: a retransmit should use the delivering link even when it is capped"
            );

            assert_eq!(
                choose_link(
                    &mut connections,
                    None,
                    now + 400,
                    &config,
                    PacketPriority::Retransmit
                )
                .map(|path| path.index),
                Some(1),
                "{mode:?}: when both links are stale, use the freshest proof"
            );

            connections[0].note_srtla_ack_arrival(10, now + 150);
            connections[1].note_srtla_ack_arrival(10, now + 400);
            for (at, expected) in [(now + 500, 0), (now + 501, 1)] {
                assert_eq!(
                    choose_link(
                        &mut connections,
                        None,
                        at,
                        &config,
                        PacketPriority::Retransmit
                    )
                    .map(|path| path.index),
                    Some(expected),
                    "{mode:?}: keep the preferred path through the 350 ms limit"
                );
            }

            connections[1].connected = false;
            assert_eq!(
                choose_link(
                    &mut connections,
                    None,
                    now + 501,
                    &config,
                    PacketPriority::Retransmit
                )
                .map(|path| path.index),
                Some(0),
                "{mode:?}: keep using the remaining link even when its proof is old"
            );
        }
    }

    #[tokio::test]
    async fn retransmit_redirect_preserves_the_next_packets_preference() {
        let mut connections = crate::test_helpers::create_test_connections(2).await;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        let mut tracker = SequenceTracker::new();
        let mut path = ForwardingPath::default();
        let mut last_selected = Some(0);
        let now = srtla_core::utils::now_ms();
        let config = ConfigSnapshot::default();

        connections[0].window = 60_000;
        connections[0].note_srtla_ack_arrival(10, now - 800);
        connections[1].note_srtla_ack_arrival(10, now - 50);
        let ack = SrtlaIncoming {
            ack_numbers: smallvec::smallvec![12],
            read_any: true,
            ..Default::default()
        };
        for idx in 0..connections.len() {
            connections[idx].last_received = Some(now);
            apply_link_feedback(idx, &mut connections, &tracker, false, &ack, now);
        }

        let seq = 12;
        let mut repair = data_packet(seq);
        srtla_protocol::SrtData::set_retransmit(&mut repair);
        path.forward(
            &repair,
            "127.0.0.1:9".parse().unwrap(),
            &mut connections,
            &mut conn_io,
            &mut last_selected,
            &mut tracker,
            &config,
            now,
        )
        .await;

        assert_eq!(tracker.get(seq, now), Some(connections[1].conn_id));
        assert_eq!(last_selected, Some(0));
    }

    /// A packet waiting on a quieter link was routed before the packets that
    /// fill a busy link's batch. It must reach the wire when that batch does,
    /// not on the 15ms timer, or the receiver sees a reorder hole.
    #[tokio::test]
    async fn full_batch_flushes_older_packets_on_other_links_first() {
        let mut connections = crate::test_helpers::create_test_connections(2).await;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        let mut seq_tracker = SequenceTracker::new();
        let mut last_selected_idx = None;
        let base = srtla_core::utils::now_ms();

        forward_via_connection(
            1,
            &data_packet(100),
            Some(100),
            &mut connections,
            &mut conn_io,
            &mut last_selected_idx,
            &mut seq_tracker,
            base,
        )
        .await;
        assert!(connections[1].has_queued_packets());

        let mut seq: u32 = 101;
        loop {
            assert!(
                seq < 101 + 64,
                "link 0 never filled a batch within 64 packets"
            );
            forward_via_connection(
                0,
                &data_packet(seq),
                Some(seq),
                &mut connections,
                &mut conn_io,
                &mut last_selected_idx,
                &mut seq_tracker,
                base + u64::from(seq - 100),
            )
            .await;
            seq += 1;
            if !connections[0].has_queued_packets() {
                break;
            }
        }

        assert!(
            !connections[1].has_queued_packets(),
            "the older packet on link 1 must go out with link 0's full batch"
        );
        assert!(
            connections[1].connected,
            "the ordering flush must not have failed on link 1's socket"
        );
        assert_eq!(
            connections[1].in_flight_packets, 1,
            "the flush registers the older packet on link 1"
        );
    }

    /// Routing that alternates between links below the size threshold leaves
    /// every batch queued for the timer. Flushing on the switch would emit one
    /// packet batches again.
    #[tokio::test]
    async fn a_link_switch_below_the_threshold_does_not_flush() {
        let mut connections = crate::test_helpers::create_test_connections(2).await;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        let mut seq_tracker = SequenceTracker::new();
        let mut last_selected_idx = None;
        let base = srtla_core::utils::now_ms();

        for (offset, (idx, seq)) in [(1, 200u32), (0, 201)].into_iter().enumerate() {
            forward_via_connection(
                idx,
                &data_packet(seq),
                Some(seq),
                &mut connections,
                &mut conn_io,
                &mut last_selected_idx,
                &mut seq_tracker,
                base + offset as u64,
            )
            .await;
        }

        for conn in &connections {
            assert!(
                conn.has_queued_packets(),
                "{} flushed below its threshold",
                conn.label
            );
            assert_eq!(conn.in_flight_packets, 0);
        }
    }
}
