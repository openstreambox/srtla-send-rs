mod probing;

use probing::{ProbeResult, ProbingState, default_probing_state, new_probe_id, new_probe_results};
use rand::RngCore;
use smallvec::SmallVec;
use srtla_protocol::*;
use tracing::{debug, info, warn};

use crate::connection::SrtlaConnection;

#[derive(Debug)]
pub enum RegistrationEvent {
    RegNgp,
    Reg2,
    Reg3,
    RegErr,
    /// REG3 answered a group check: the receiver still knows the group.
    /// Nothing changes for the uplink.
    GroupKept,
    /// REG_NGP answered a group check: the receiver no longer knows the
    /// group. Every uplink has to register again.
    GroupLost,
}

/// How long every registered uplink must have heard nothing from the receiver
/// before the sender asks it whether it still knows the group.
pub const GROUP_CHECK_SILENCE_MS: u64 = 2_000;

/// One check per housekeeping tick. The gap is the one-second tick less the
/// slack a late tick gets, as for the keepalive.
const GROUP_CHECK_MIN_GAP_MS: u64 = 500;

/// How long a REG1 has for its answer before the uplinks are asked for another
/// one to send it on: about one housekeeping tick, with the same slack.
const REG1_ANSWER_MS: u64 = 500;

/// A group check for the shell to transmit: `request` on each of `links`.
pub struct GroupCheck {
    pub request: [u8; SRTLA_TYPE_REG2_LEN],
    pub links: SmallVec<u64, 4>,
}

/// Registration control frames carry no authentication, and the uplink sockets
/// are deliberately unconnected (accept-any-source, for C-reference and NAT
/// interop), so anything that can reach an uplink's source port can forge one.
/// The manager therefore accepts a REG3 or a REG_ERR only while the addressed
/// uplink genuinely has that phase of the handshake in flight; anything else is
/// counted here and reported to the shell as "not a registration packet"
/// (`None`), which is a no-op for connection state.
#[derive(Debug, Default, Clone, Copy)]
struct OutOfPhaseCounters {
    /// REG2 frames whose id does not echo our half. These still return
    /// `Some(Reg2)`, which the shell ignores.
    reg2: u64,
    reg3: u64,
    reg_err: u64,
}

/// Packets the registration driver decided to send this tick, for the shell to
/// transmit. Keeps the manager sans-IO: `reg_driver_pending_sends` mutates the
/// handshake state machine and returns *what* to send; the caller owns the
/// sockets and does the sending.
#[derive(Default)]
pub struct RegDriverSends {
    /// REG1 to a single target uplink: `(conn_id, packet)`.
    pub reg1: Option<(u64, [u8; SRTLA_TYPE_REG1_LEN])>,
    /// REG2 to broadcast to every uplink.
    pub broadcast_reg2: Option<Reg2Broadcast>,
}

/// A REG2 for every uplink, with the REG3 grants that taking it created.
#[derive(Debug)]
pub struct Reg2Broadcast {
    pub packet: [u8; SRTLA_TYPE_REG2_LEN],
    /// Excludes a grant that an earlier REG2 is still using.
    new_reg3_grants: SmallVec<u64, 4>,
}

/// The exchange started by a checked group loss. A retry of REG1 must
/// not extend the wait for that exchange indefinitely.
struct GroupRecovery {
    conn_id: u64,
    deadline_ms: u64,
    awaiting_reg2: bool,
}

pub struct SrtlaRegistrationManager {
    pub srtla_id: [u8; SRTLA_ID_LEN],
    pending_reg2_conn: Option<u64>,
    pub(crate) pending_timeout_at_ms: u64,
    pub(crate) active_connections: usize,
    pub has_connected: bool,
    broadcast_reg2_pending: bool,
    pub(crate) reg1_target_conn: Option<u64>,
    pub(crate) reg1_next_send_at_ms: u64,
    /// Set from a REG1 until the receiver answers one: how often every uplink
    /// has been asked with REG2 since the last REG1.
    reg1_unanswered: Option<u32>,
    probing_state: ProbingState,
    probe_id: [u8; SRTLA_ID_LEN],
    probe_results: SmallVec<ProbeResult, 4>,
    /// Uplinks we have queued a REG2 for. A REG3 is honored only for a
    /// member, and the grant is ONE-SHOT: `handle_reg3` consumes it, so a
    /// duplicate or replayed REG3 cannot re-fire the "just registered" effects
    /// (`clear_pre_registration_state`, which wipes a live link's packet log,
    /// in-flight count, congestion state and batch queue). A legitimate
    /// reconnect re-arms the gate through [`Self::build_reg2`].
    ///
    /// Keyed by `SrtlaConnection::conn_id`, like `pending_reg2_conn` and
    /// `reg1_target_conn`. The id survives any reordering of the shell's
    /// connection vector, so a reload that removes an uplink cannot move a
    /// grant onto the link that slides into its position.
    awaiting_reg3: SmallVec<u64, 4>,
    /// Uplinks whose REG2 for the current group did not leave the host. Each
    /// housekeeping tick tries them again, whatever the reply deadline or the
    /// other uplinks do. See [`Self::take_unsent_joins`].
    unsent_joins: SmallVec<u64, 4>,
    /// Ids of the uplinks [`Self::update_active_connections`] saw as
    /// connected, keyed by `SrtlaConnection::conn_id` for the same reason.
    /// Used only to keep a REG2 broadcast from re-arming the one-shot gate on
    /// an already-established, forwarding uplink.
    connected_snapshot: SmallVec<u64, 4>,
    /// Uplinks whose group check has no answer yet. See [`Self::group_check`].
    group_checks: SmallVec<u64, 4>,
    group_check_sent_at_ms: u64,
    /// This round of checks already ended the group. The other uplinks'
    /// answers to the same round change nothing.
    group_check_lost: bool,
    group_loss_epoch: u64,
    group_recovery: Option<GroupRecovery>,
    /// An admitted REG3 can precede the next active-connection snapshot.
    reg3_since_snapshot: bool,
    out_of_phase: OutOfPhaseCounters,
    /// The receiver has answered REG3 to the current `srtla_id`, so a REG2
    /// with it joins an existing group. Cleared when a re-home discards the
    /// receiver-issued half, when a group check finds the group gone, and when
    /// an accepted REG2 replaces the full id.
    group_admitted: bool,
}

impl Default for SrtlaRegistrationManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SrtlaRegistrationManager {
    pub fn new() -> Self {
        let mut id = [0u8; SRTLA_ID_LEN];
        rand::rng().fill_bytes(&mut id);
        Self {
            srtla_id: id,
            pending_reg2_conn: None,
            pending_timeout_at_ms: 0,
            active_connections: 0,
            has_connected: false,
            broadcast_reg2_pending: false,
            reg1_target_conn: None,
            reg1_next_send_at_ms: 0,
            reg1_unanswered: None,
            probing_state: default_probing_state(),
            probe_id: new_probe_id(),
            probe_results: new_probe_results(),
            awaiting_reg3: SmallVec::new(),
            unsent_joins: SmallVec::new(),
            connected_snapshot: SmallVec::new(),
            group_checks: SmallVec::new(),
            group_check_sent_at_ms: 0,
            group_check_lost: false,
            group_loss_epoch: 0,
            group_recovery: None,
            reg3_since_snapshot: false,
            out_of_phase: OutOfPhaseCounters::default(),
            group_admitted: false,
        }
    }

    /// Wind the handshake all the way back to its pre-REG1 state so the bond can
    /// register from scratch — used when the shell has repointed every uplink at
    /// a different receiver instance (whole-bond re-home).
    ///
    /// The receiver-issued half of `srtla_id` is discarded (it only ever meant
    /// something to the instance that minted it) but the sender's own half — the
    /// first half, the only part any receiver reads out of a REG1 — is **kept
    /// deliberately**. Receivers that derive their half deterministically from
    /// ours (HKDF over the client bytes) then reissue the identical `full_id`,
    /// so a load balancer tracking the bond by that id sees one continuous group
    /// across the move instead of a brand-new stream. A receiver that mints its
    /// half randomly is unaffected: it overwrites those bytes in its REG2
    /// exactly as it does for a first-time sender.
    ///
    /// The discarded half is re-randomized rather than zeroed, so the REG1 that
    /// follows is byte-for-byte the same *shape* a freshly started sender emits
    /// — the move must be indistinguishable on the wire from a new sender.
    ///
    /// Everything else — pending REG1/REG2 slots, the one-shot REG3 grants, the
    /// broadcast flag, the connected snapshot and the RTT probing state machine
    /// — is cleared, so the next housekeeping tick re-probes and re-registers
    /// over the plain REG1/REG2/REG3 flow. `has_connected` survives. It records
    /// that this *process* has registered before, and it selects the shell's
    /// forwarding path: `handle_srt_packet` uses the pre-registration link
    /// selection while it is false and the normal scheduler once it is true.
    /// Housekeeping also reads it to pick its log and error wording. Keeping it
    /// true across a re-home keeps the normal scheduler in use during the new
    /// handshake.
    pub fn reset_for_rehome(&mut self) {
        rand::rng().fill_bytes(&mut self.srtla_id[SRTLA_ID_LEN / 2..]);
        self.pending_reg2_conn = None;
        self.pending_timeout_at_ms = 0;
        self.active_connections = 0;
        self.broadcast_reg2_pending = false;
        self.reg1_target_conn = None;
        self.reg1_next_send_at_ms = 0;
        self.reg1_unanswered = None;
        self.forget_joins();
        self.connected_snapshot.clear();
        self.group_checks.clear();
        self.group_check_lost = false;
        self.group_recovery = None;
        self.group_admitted = false;
        self.reg3_since_snapshot = false;
        // A fresh probe id: the probe REG2 is deliberately an id the receiver
        // cannot know, and the old one was minted against the old instance.
        self.probing_state = default_probing_state();
        self.probe_id = new_probe_id();
        self.probe_results = new_probe_results();
    }

    /// Arm the one-shot REG3 grant for `conn_id`.
    ///
    /// The manager builds packets and the shell transmits them. A broadcast
    /// arms its grants when it is taken, and the shell reports each uplink it
    /// could not send on through [`Self::broadcast_reg2_not_sent`]. Every other
    /// REG2 arms its grant through [`Self::note_reg2_sent`], after the send.
    fn arm_reg3_grant(&mut self, conn_id: u64) -> bool {
        if self.awaiting_reg3.contains(&conn_id) {
            return false;
        }
        self.awaiting_reg3.push(conn_id);
        true
    }

    /// Cancel an outstanding REG3 grant, including when its socket is retired.
    pub fn revoke_reg3_grant(&mut self, conn_id: u64) {
        self.awaiting_reg3.retain(|&id| id != conn_id);
    }

    /// The group changed, so no REG2 sent or still owed for the old one counts.
    fn forget_joins(&mut self) {
        self.awaiting_reg3.clear();
        self.unsent_joins.clear();
    }

    fn is_connected_snapshot(&self, conn_id: u64) -> bool {
        self.connected_snapshot.contains(&conn_id)
    }

    /// Build a REG1 packet for `conn_id` and advance into the "awaiting REG2"
    /// state. Pure: the caller transmits the returned bytes on the uplink and
    /// stamps [`SrtlaConnection::note_sent`].
    pub fn build_reg1_for(&mut self, conn_id: u64, now: u64) -> [u8; SRTLA_TYPE_REG1_LEN] {
        let pkt = RegPacket::reg1(&self.srtla_id);
        debug!("queueing REG1 for uplink {:x}", conn_id);
        info!("REG1 → uplink {:x} ({} bytes)", conn_id, pkt.len());

        self.pending_reg2_conn = Some(conn_id);
        self.reg1_target_conn = Some(conn_id);
        self.pending_timeout_at_ms = now + REG2_TIMEOUT * 1000;
        // Allow the driver to retry at a 1s cadence while waiting on REG2
        self.reg1_next_send_at_ms = now + 1000;
        self.reg1_unanswered = Some(0);
        pkt
    }

    /// A blocked REG1 starts no reply wait. Keep its target for the next tick.
    pub fn reg1_not_sent(&mut self, conn_id: u64, now: u64) {
        if self.pending_reg2_conn == Some(conn_id) {
            self.pending_reg2_conn = None;
            self.pending_timeout_at_ms = 0;
            // A reconnect send and the driver can run in the same tick.
            self.reg1_next_send_at_ms = now.saturating_add(1);
        }
    }

    /// Build a REG2 packet from the current SRTLA id and arm this uplink's
    /// one-shot REG3 grant. The caller transmits it on the uplink.
    ///
    /// This is the per-uplink *reconnect* resend, so it arms unconditionally:
    /// a link that reached this path has been reset (`connected == false`) and
    /// must be able to complete a fresh handshake. Only the broadcast in
    /// [`Self::reg_driver_pending_sends`] skips established links.
    pub fn build_reg2(&mut self, conn_id: u64) -> [u8; SRTLA_TYPE_REG2_LEN] {
        self.note_reg2_sent(conn_id);
        self.current_group_reg2()
    }

    /// Arm the grant for a REG2 that left on this uplink. One that did not
    /// gets no REG3, so it goes to [`Self::join_not_sent`] instead.
    pub fn note_reg2_sent(&mut self, conn_id: u64) {
        debug!("queueing REG2 for uplink {:x}", conn_id);
        self.unsent_joins.retain(|id| *id != conn_id);
        info!(
            "REG2 → uplink {:x} ({} bytes)",
            conn_id, SRTLA_TYPE_REG2_LEN
        );
        self.arm_reg3_grant(conn_id);
    }

    /// The REG2 for the current group did not leave on this uplink, whether
    /// its socket was full or the send failed. Try it again on the next tick.
    pub fn join_not_sent(&mut self, conn_id: u64) {
        if !self.unsent_joins.contains(&conn_id) {
            self.unsent_joins.push(conn_id);
        }
    }

    /// Take the uplinks that still owe the current group a REG2. The caller
    /// sends it on each and reports the result through
    /// [`Self::note_reg2_sent`] or [`Self::join_not_sent`]. Empty while a
    /// group start owns the registration sends: its broadcast reaches them.
    pub fn take_unsent_joins(&mut self) -> SmallVec<u64, 4> {
        if self.group_registration_in_progress() || self.is_probing() {
            return SmallVec::new();
        }
        std::mem::take(&mut self.unsent_joins)
    }

    /// Build a join request without mutating the live registration grants.
    pub fn current_group_reg2(&self) -> [u8; SRTLA_TYPE_REG2_LEN] {
        RegPacket::reg2(&self.srtla_id)
    }

    /// Decide whether to ask the receiver if it still knows the group.
    ///
    /// A receiver that restarted, or dropped the group, answers nothing the
    /// sender acts on: keepalives and data to a group it does not know are
    /// discarded, so the uplinks only notice at the connection timeout. Once
    /// every registered uplink has been silent for
    /// [`GROUP_CHECK_SILENCE_MS`], a REG2 for the current group on each of
    /// them settles it within a round trip: REG3 says the group is known,
    /// REG_NGP that it is gone. The checks end when an uplink hears the
    /// receiver again or times out, so one silence costs at most one REG2 per
    /// uplink per second between those two limits.
    ///
    /// The request arms no REG3 grant. A REG3 answer therefore cannot re-run
    /// the registration effects on an uplink that is registered and may be
    /// carrying data.
    pub fn group_check(&mut self, connections: &[SrtlaConnection], now: u64) -> Option<GroupCheck> {
        if now.saturating_sub(self.group_check_sent_at_ms) < GROUP_CHECK_MIN_GAP_MS {
            return None;
        }
        // An answer counts for the round that asked.
        self.group_checks.clear();
        self.group_check_lost = false;
        if self.group_registration_in_progress() || self.is_probing() {
            return None;
        }
        let mut links = SmallVec::new();
        for conn in connections {
            if !conn.connected || conn.is_timed_out(now) {
                continue;
            }
            if conn
                .last_received
                .is_some_and(|at| now.saturating_sub(at) < GROUP_CHECK_SILENCE_MS)
            {
                return None;
            }
            links.push(conn.conn_id);
        }
        if links.is_empty() {
            return None;
        }
        // Loud once per silence, then quiet: the check repeats every second.
        if now.saturating_sub(self.group_check_sent_at_ms) > GROUP_CHECK_SILENCE_MS {
            info!(
                "no uplink has heard the receiver for {}ms; checking the group on {} uplinks",
                GROUP_CHECK_SILENCE_MS,
                links.len()
            );
        } else {
            debug!("checking the group on {} uplinks", links.len());
        }
        self.group_check_sent_at_ms = now;
        self.group_checks.clone_from(&links);
        Some(GroupCheck {
            request: self.current_group_reg2(),
            links,
        })
    }

    /// The receiver sent what only a known group gets (anything but
    /// registration traffic, or a REG3 that completes a registration), so it
    /// knows the group and the round that asked is over. A
    /// REG_NGP after this answers nothing of ours and cannot end the group.
    /// Once the round has found the group gone, the other uplinks' REG_NGP
    /// still belong to it and keep their place.
    pub fn receiver_heard(&mut self) {
        if !self.group_check_lost {
            self.group_checks.clear();
        }
    }

    /// The group check's REG2 did not leave on this uplink, so a REG_NGP on
    /// it answers nothing that was asked.
    pub fn group_check_not_sent(&mut self, conn_id: u64) {
        self.group_checks.retain(|id| *id != conn_id);
    }

    fn take_group_check(&mut self, conn_id: u64) -> bool {
        let Some(pos) = self.group_checks.iter().position(|&id| id == conn_id) else {
            return false;
        };
        self.group_checks.swap_remove(pos);
        true
    }

    /// Finish a newly staged socket's join. The I/O owner has verified the
    /// exact socket, endpoint, deadline and successful send before calling.
    pub fn complete_staged_join(
        &mut self,
        conn: &mut SrtlaConnection,
        request: &[u8; SRTLA_TYPE_REG2_LEN],
        response: &[u8],
        now: u64,
    ) -> bool {
        if conn.connected || *request != self.current_group_reg2() || !RegPacket::is_reg3(response)
        {
            return false;
        }
        self.arm_reg3_grant(conn.conn_id);
        if !matches!(
            self.process_registration_packet(conn.conn_id, response, now),
            Some(RegistrationEvent::Reg3)
        ) {
            return false;
        }
        conn.on_registered(now);
        true
    }

    pub fn process_registration_packet(
        &mut self,
        conn_id: u64,
        buf: &[u8],
        now_ms: u64,
    ) -> Option<RegistrationEvent> {
        match ControlPacket::packet_type(buf) {
            Some(SRTLA_TYPE_REG_NGP) => {
                debug!("REG_NGP from uplink {:x}", conn_id);
                if self.handle_reg_ngp(conn_id, now_ms) {
                    Some(RegistrationEvent::GroupLost)
                } else {
                    Some(RegistrationEvent::RegNgp)
                }
            }
            Some(SRTLA_TYPE_REG2) => {
                debug!("REG2 from uplink {:x} (len={})", conn_id, buf.len());
                self.handle_reg2(conn_id, buf, now_ms);
                Some(RegistrationEvent::Reg2)
            }
            // An out-of-phase REG3/REG_ERR reports `None`: the shell's
            // registration effects are keyed on the returned event, and "no
            // event" is the only way to say "consumed, change nothing" without
            // widening `RegistrationEvent` (its match in the sender shell is
            // exhaustive). The shell then treats the frame as an unrecognized
            // datagram, which is exactly what it already does for any other
            // spoofable junk that reaches an uplink's source port.
            Some(SRTLA_TYPE_REG3) => {
                debug!("REG3 from uplink {:x}", conn_id);
                // A registration in flight on this uplink owns the REG3.
                if !self.awaiting_reg3.contains(&conn_id) && self.take_group_check(conn_id) {
                    debug!("uplink {:x}: the receiver still knows the group", conn_id);
                    // One answer settles the round for every uplink.
                    self.receiver_heard();
                    return Some(RegistrationEvent::GroupKept);
                }
                if !self.handle_reg3(conn_id) {
                    return None;
                }
                // A registration accepted in this group is an answer too.
                self.receiver_heard();
                Some(RegistrationEvent::Reg3)
            }
            Some(SRTLA_TYPE_REG_ERR) => {
                debug!("REG_ERR from uplink {:x}", conn_id);
                self.handle_reg_err(conn_id, now_ms)
                    .then_some(RegistrationEvent::RegErr)
            }
            _ => None,
        }
    }

    /// Decide the registration driver's sends for this tick and advance the
    /// handshake state machine. Pure. It returns the packets, and the caller
    /// (which owns the sockets) transmits REG1 to the uplink whose id is
    /// `reg1.0` and broadcasts REG2 to every uplink in `connections`. Each of
    /// those uplinks that is not already connected gets its REG3 grant here.
    pub fn reg_driver_pending_sends(
        &mut self,
        connections: &[SrtlaConnection],
        now: u64,
    ) -> RegDriverSends {
        let mut sends = RegDriverSends::default();

        // A lost REG1, a lost answer or an uplink that does not work must not
        // hold the group start for the whole reply wait. Ask on every uplink
        // each tick: a REG_NGP shows one that can take the next REG1.
        if self.active_connections == 0
            && now + REG2_TIMEOUT * 1000 >= self.pending_timeout_at_ms + REG1_ANSWER_MS
            && let Some(asked) = &mut self.reg1_unanswered
        {
            *asked += 1;
            self.broadcast_reg2_pending = true;
        }

        // If nothing connected yet, send REG1. Prefer target from REG_NGP; otherwise,
        // pick the first uplink.
        if self.active_connections == 0 {
            if let Some(conn_id) = self.reg1_target_conn {
                if self.pending_reg2_conn.is_none() && now >= self.reg1_next_send_at_ms {
                    let pkt = RegPacket::reg1(&self.srtla_id);
                    info!("REG1 → uplink {:x} ({} bytes)", conn_id, pkt.len());
                    self.pending_reg2_conn = Some(conn_id);
                    self.pending_timeout_at_ms = now + REG2_TIMEOUT * 1000;
                    // throttle retries until next REG_NGP/timeout
                    self.reg1_next_send_at_ms = now + REG2_TIMEOUT * 1000;
                    self.reg1_unanswered = Some(0);
                    sends.reg1 = Some((conn_id, pkt));
                } else if self.pending_reg2_conn.is_some() {
                    debug!(
                        "REG1 pending for uplink {:x} (timeout at {}), skipping send",
                        conn_id, self.pending_timeout_at_ms
                    );
                }
            } else {
                debug!("No REG1 target selected; awaiting REG_NGP");
            }
        }

        // After the REG3 wait, try the existing group once more on the
        // current sockets. Reconnect backoff can otherwise leave no REG2
        // in flight to elicit a fresh REG_NGP once it can be acted on.
        if self.active_connections == 0
            && !self.group_registration_in_progress()
            && !self.is_probing()
            && self.pending_timeout_at_ms != 0
            && now >= self.pending_timeout_at_ms
        {
            self.pending_timeout_at_ms = 0;
            self.broadcast_reg2_pending = true;
        }

        // The shell sends this when the receiver's REG2 arrives. A broadcast
        // still pending here was not taken then, and goes out with this tick.
        // So does the join retry above.
        sends.broadcast_reg2 = self.take_reg2_broadcast(connections);

        sends
    }

    /// Whether an accepted REG2 from the receiver is waiting to be broadcast.
    pub fn reg2_broadcast_pending(&self) -> bool {
        self.broadcast_reg2_pending
    }

    /// Take the REG2 broadcast an accepted REG2 from the receiver asked for.
    /// Pure. The caller transmits the returned packet on every uplink in
    /// `connections`; each of those that is not already connected gets its
    /// REG3 grant here. The connected set is the one
    /// [`Self::update_active_connections`] last saw.
    pub fn take_reg2_broadcast(
        &mut self,
        connections: &[SrtlaConnection],
    ) -> Option<Reg2Broadcast> {
        if !self.broadcast_reg2_pending {
            return None;
        }
        let pkt = self.current_group_reg2();
        self.unsent_joins.clear();
        let mut new_reg3_grants = SmallVec::new();
        info!(
            "broadcast REG2 to {} uplinks ({} bytes)",
            connections.len(),
            pkt.len()
        );
        for conn in connections {
            // Arming an already-established uplink would re-open the
            // one-shot gate `handle_reg3` consumed, so the REG3 this
            // broadcast provokes would wipe a live, forwarding link's
            // state. The link is already registered; it needs no grant.
            // The shell still transmits to it so the receiver can
            // re-admit the address. The local registration state stays put.
            if self.is_connected_snapshot(conn.conn_id) {
                debug!(
                    "REG2 → uplink {:x} not re-armed (already connected)",
                    conn.conn_id
                );
                continue;
            }
            if self.arm_reg3_grant(conn.conn_id) {
                new_reg3_grants.push(conn.conn_id);
            }
        }
        self.broadcast_reg2_pending = false;
        Some(Reg2Broadcast {
            packet: pkt,
            new_reg3_grants,
        })
    }

    /// Undo this broadcast's grant for a datagram that was not sent, while
    /// preserving any grant that an earlier REG2 is still using, and have the
    /// next tick send it again.
    pub fn broadcast_reg2_not_sent(&mut self, broadcast: &Reg2Broadcast, conn_id: u64) {
        if broadcast.new_reg3_grants.contains(&conn_id) {
            self.revoke_reg3_grant(conn_id);
        }
        if !self.is_connected_snapshot(conn_id) {
            self.join_not_sent(conn_id);
        }
    }

    /// Returns `true` when this REG_NGP answers a group check and ends the
    /// group: the receiver was asked about this group on this uplink and
    /// does not know it. A REG_NGP no check asked for cannot do that. While
    /// uplinks are registered it is ignored as before, since anything that
    /// reaches an uplink's source port can forge one.
    fn handle_reg_ngp(&mut self, conn_id: u64, now_ms: u64) -> bool {
        if self.probing_state == ProbingState::WaitingForProbes {
            self.handle_probe_response(conn_id, now_ms);
            return false;
        }

        if self.take_group_check(conn_id) {
            if self.group_check_lost || self.pending_reg2_conn.is_some() {
                // Every checked uplink gets the same answer. The first one
                // started the new registration; the rest must not restart it.
                debug!(
                    "REG_NGP from uplink {:x} repeats the group check's answer",
                    conn_id
                );
                return false;
            }
            info!(
                "the receiver no longer knows the group (REG_NGP on uplink {:x}); registering \
                 again",
                conn_id
            );
            self.group_check_lost = true;
            self.group_loss_epoch += 1;
            // The receiver has dropped the group, so its id no longer joins.
            self.group_admitted = false;
            // A REG2 still in flight was sent with the dropped id. Its late
            // REG3 would admit the group again before the new REG1, so the
            // grants go with the group.
            self.forget_joins();
            self.group_recovery = Some(GroupRecovery {
                conn_id,
                deadline_ms: now_ms + REG2_TIMEOUT * 1000,
                awaiting_reg2: true,
            });
            // Every uplink was registered in the group that is gone.
            self.active_connections = 0;
            self.connected_snapshot.clear();
            self.reg1_target_conn = Some(conn_id);
            self.reg1_next_send_at_ms = now_ms;
            return true;
        }

        // The REG1 has no answer, but this uplink got one to a question asked
        // after it, so the next REG1 leaves here. The uplink that still waits
        // gets its turn at the second question: its REG1 may have arrived, and
        // the receiver refuses another one from the same address.
        if self.active_connections == 0
            && !self.reg3_since_snapshot
            && let Some(waiting) = self.pending_reg2_conn
            && self
                .reg1_unanswered
                .is_some_and(|asked| asked > u32::from(waiting == conn_id))
        {
            self.pending_reg2_conn = None;
            self.pending_timeout_at_ms = 0;
            if let Some(recovery) = &mut self.group_recovery
                && recovery.conn_id == waiting
            {
                recovery.conn_id = conn_id;
            }
        }

        // Accepting REG2 clears pending_reg2_conn before the uplinks can
        // join. A later reply to the old group's REG2 must not start another
        // group while the broadcast is queued or the REG3 wait is still open.
        if self.active_connections == 0
            && !self.reg3_since_snapshot
            && !self.group_registration_in_progress()
            && now_ms >= self.pending_timeout_at_ms
        {
            debug!("REG_NGP from uplink {:x} accepted as REG1 target", conn_id);
            self.reg1_target_conn = Some(conn_id);
            self.reg1_next_send_at_ms = now_ms;
        } else {
            debug!(
                "REG_NGP from uplink {:x} ignored (active connections or registration in progress)",
                conn_id
            );
        }
        false
    }

    fn handle_reg2(&mut self, conn_id: u64, buf: &[u8], now_ms: u64) {
        if buf.len() < 2 + SRTLA_ID_LEN {
            return;
        }
        if self.pending_reg2_conn == Some(conn_id) {
            // The first half is the nonce we sent in REG1, and every known
            // receiver echoes it. The uplink sockets accept any source, so a
            // REG2 without it is a forgery or a reply meant for another sender.
            let half = SRTLA_ID_LEN / 2;
            if buf[2..2 + half] != self.srtla_id[..half] {
                self.out_of_phase.reg2 = self.out_of_phase.reg2.saturating_add(1);
                self.log_out_of_phase(
                    "REG2",
                    "id does not echo our half",
                    conn_id,
                    self.out_of_phase.reg2,
                );
                return;
            }
            // server returns full id starting at byte 2
            let id = &buf[2..2 + SRTLA_ID_LEN];
            if self.srtla_id[..] != *id {
                // A new group: the receiver has not answered REG3 to this id yet.
                self.group_admitted = false;
                // A REG3 to the old id must not register an uplink in this one.
                self.forget_joins();
            }
            self.srtla_id.copy_from_slice(id);
            debug!(
                "REG2 from uplink {:x} accepted; broadcasting to peers",
                conn_id
            );
            self.pending_reg2_conn = None;
            self.pending_timeout_at_ms = now_ms + REG3_TIMEOUT * 1000;
            if let Some(recovery) = &mut self.group_recovery
                && recovery.conn_id == conn_id
                && recovery.awaiting_reg2
                && now_ms < recovery.deadline_ms
            {
                recovery.deadline_ms = self.pending_timeout_at_ms;
                recovery.awaiting_reg2 = false;
            }
            self.broadcast_reg2_pending = true;
            // stop sending REG1 until next REG_NGP
            self.reg1_target_conn = None;
            self.reg1_next_send_at_ms = 0;
            self.reg1_unanswered = None;
        }
    }

    /// Returns `true` only when this REG3 answers a REG2 this uplink actually
    /// has in flight. The grant is consumed on the way through, so a duplicate
    /// or replayed REG3 is rejected: without that, every later REG3 on an
    /// already-connected uplink re-fires the "just registered" effects and
    /// wipes a live, forwarding link's packet log, in-flight count, congestion
    /// state and batch queue.
    ///
    /// A legitimate receiver only ever emits REG3 in reply to a REG2 from that
    /// exact source address, so the gate cannot reject a real one — including
    /// from a NAT-remapped receiver, since the grant is keyed on our uplink,
    /// not on the receiver's address.
    fn handle_reg3(&mut self, conn_id: u64) -> bool {
        if !self.awaiting_reg3.contains(&conn_id) {
            self.out_of_phase.reg3 = self.out_of_phase.reg3.saturating_add(1);
            self.log_out_of_phase(
                "REG3",
                "no matching registration in flight",
                conn_id,
                self.out_of_phase.reg3,
            );
            return false;
        }
        self.revoke_reg3_grant(conn_id);
        self.unsent_joins.retain(|id| *id != conn_id);
        if self
            .group_recovery
            .as_ref()
            .is_some_and(|recovery| !recovery.awaiting_reg2)
        {
            self.group_recovery = None;
        }
        self.has_connected = true;
        self.group_admitted = true;
        self.reg3_since_snapshot = true;
        self.reg1_unanswered = None;
        if !self.group_registration_in_progress() && !self.is_probing() {
            self.pending_timeout_at_ms = 0;
        }
        true
    }

    /// Returns `true` only when this REG_ERR answers a handshake this uplink
    /// actually has in flight (awaiting REG2, or awaiting REG3).
    ///
    /// A forged 2-byte REG_ERR is the cheapest remote DoS against the sender:
    /// ungated, it force-disconnects an established, forwarding uplink and
    /// collaterally clears the single-slot global REG1/REG2 fields, aborting an
    /// *unrelated* uplink's concurrent handshake. Phase-gating is a strictly
    /// better mitigation than rate-limiting: a real receiver only emits REG_ERR
    /// as a direct reply to a REG1/REG2 it just received from that address, so
    /// nothing legitimate is ever discarded, and a flood of forged ones is
    /// bounded at zero effect rather than "one teardown per rate-limit window".
    fn handle_reg_err(&mut self, conn_id: u64, now_ms: u64) -> bool {
        let awaiting_reg2 = self.pending_reg2_conn == Some(conn_id);
        let awaiting_reg3 = self.awaiting_reg3.contains(&conn_id);

        if !awaiting_reg2 && !awaiting_reg3 {
            self.out_of_phase.reg_err = self.out_of_phase.reg_err.saturating_add(1);
            self.log_out_of_phase(
                "REG_ERR",
                "no matching registration in flight",
                conn_id,
                self.out_of_phase.reg_err,
            );
            return false;
        }

        if awaiting_reg2 {
            debug!("REG_ERR for uplink {:x} while awaiting REG2", conn_id);
            // Scoped to the uplink that owns the single in-flight REG1/REG2
            // slot: clearing these for any other uplink is what let one forged
            // frame abort a different uplink's handshake.
            self.pending_reg2_conn = None;
            self.pending_timeout_at_ms = 0;
            self.reg1_target_conn = None;
            // Wait for a fresh REG_NGP to select the next REG1 target
            self.reg1_next_send_at_ms = now_ms + REG2_TIMEOUT * 1000;
            self.reg1_unanswered = None;
        } else {
            debug!("REG_ERR for uplink {:x} while awaiting REG3", conn_id);
        }
        // An awaiting-REG3 REG_ERR revokes only its own grant.
        self.revoke_reg3_grant(conn_id);

        warn!("registration failed for connection {:x}", conn_id);
        true
    }

    /// Log the first rejection of each kind loudly, then drop to `debug!`: a
    /// spoofed flood must not turn into a log-amplification DoS of its own.
    fn log_out_of_phase(&self, kind: &str, reason: &str, conn_id: u64, count: u64) {
        if count == 1 {
            warn!(
                "{} for uplink {:x} ignored: {} (further out-of-phase frames logged at debug)",
                kind, conn_id, reason
            );
        } else {
            debug!(
                "{} for uplink {:x} ignored: {} ({} so far)",
                kind, conn_id, reason, count
            );
        }
    }

    /// If a REG_NGP just arrived and we should immediately answer this uplink
    /// with REG1, build it (advancing state) and return it for the shell to
    /// send. Pure; returns `None` when no immediate REG1 is due.
    pub fn reg1_if_ngp_immediate(
        &mut self,
        conn_id: u64,
        now: u64,
    ) -> Option<[u8; SRTLA_TYPE_REG1_LEN]> {
        if self.active_connections == 0
            && self.pending_reg2_conn.is_none()
            && self.reg1_target_conn == Some(conn_id)
            && now >= self.reg1_next_send_at_ms
        {
            debug!("REG_NGP immediate send for uplink {:x}", conn_id);
            Some(self.build_reg1_for(conn_id, now))
        } else {
            None
        }
    }

    pub fn update_active_connections(&mut self, connections: &[SrtlaConnection]) {
        // Match C implementation: recalculate from scratch each housekeeping cycle
        // We count connections that are actually connected (received REG3), not just within grace period
        let new_count = connections.iter().filter(|c| c.connected).count();

        // Log any changes in connection count
        if new_count != self.active_connections {
            if new_count > self.active_connections {
                info!("connection established (active={})", new_count);
            } else {
                info!("connection(s) lost - active connections: {}", new_count);
            }
        }

        // Reset and recalculate - this is the authoritative count
        self.active_connections = new_count;
        self.reg3_since_snapshot = false;
        // The group has a registered link. Its REG3 wait must not carry over
        // into a later recovery, even if the group is lost before the deadline.
        if new_count > 0 && !self.group_registration_in_progress() && !self.is_probing() {
            self.pending_timeout_at_ms = 0;
        }

        // Snapshot the ids of the connected uplinks for the REG2 broadcast's
        // re-arm decision. Refreshed from the live slice every housekeeping
        // tick, immediately before `reg_driver_pending_sends` consumes it.
        self.connected_snapshot.clear();
        for conn in connections.iter().filter(|c| c.connected) {
            self.connected_snapshot.push(conn.conn_id);
        }
    }

    pub fn pending_reg2_conn(&self) -> Option<u64> {
        self.pending_reg2_conn
    }

    /// A group start or its broadcast still owns the registration sends.
    pub fn group_registration_in_progress(&self) -> bool {
        self.pending_reg2_conn.is_some() || self.broadcast_reg2_pending
    }

    /// Advances when a group check confirms loss, before its ID can change.
    pub fn group_loss_epoch(&self) -> u64 {
        self.group_loss_epoch
    }

    /// The uplink that initiated an unexpired recovery after a group check.
    /// The first accepted REG2 advances to the normal REG3 deadline, and the
    /// first accepted REG3 ends the wait.
    pub fn group_recovery_uplink(&self, now: u64) -> Option<u64> {
        self.group_recovery
            .as_ref()
            .filter(|recovery| now < recovery.deadline_ms)
            .map(|recovery| recovery.conn_id)
    }

    /// A REG2 with the current id would join a group the receiver has already
    /// admitted, and no group start owns the registration sends.
    pub fn group_joinable(&self) -> bool {
        self.group_admitted && !self.group_registration_in_progress()
    }

    pub fn clear_pending_if_timed_out(&mut self, now_ms_value: u64) -> Option<u64> {
        if let Some(conn_id) = self.pending_reg2_conn
            && self.pending_timeout_at_ms != 0
            && now_ms_value >= self.pending_timeout_at_ms
        {
            warn!(
                "REG2 wait exceeded {}ms for uplink {:x}; clearing pending handshake",
                REG2_TIMEOUT * 1000,
                conn_id
            );
            self.pending_reg2_conn = None;
            self.pending_timeout_at_ms = 0;
            self.reg1_target_conn = None;
            self.reg1_next_send_at_ms = now_ms_value;
            return Some(conn_id);
        }
        None
    }

    pub fn selected_conn_id(&self) -> Option<u64> {
        self.reg1_target_conn
    }

    /// Drop every handshake slot that names an uplink the shell removed, so a
    /// pending REG1 or REG2 on a removed link does not stall the handshake until
    /// its timeout and a grant cannot outlive its link.
    pub fn forget_connections(&mut self, removed: &[u64], now: u64) {
        if self
            .pending_reg2_conn
            .is_some_and(|id| removed.contains(&id))
        {
            // The same reset `clear_pending_if_timed_out` applies when the
            // REG2 wait expires, without waiting out the 4 s timeout.
            self.pending_reg2_conn = None;
            self.pending_timeout_at_ms = 0;
            self.reg1_target_conn = None;
            self.reg1_next_send_at_ms = now;
        } else if self
            .reg1_target_conn
            .is_some_and(|id| removed.contains(&id))
        {
            // `pending_timeout_at_ms` stays. It is shared with the REG3
            // deadline and the probe timeout, which this removal does not end.
            self.reg1_target_conn = None;
        }
        self.awaiting_reg3.retain(|id| !removed.contains(id));
        self.unsent_joins.retain(|id| !removed.contains(id));
        self.connected_snapshot.retain(|id| !removed.contains(id));
        self.group_checks.retain(|id| !removed.contains(id));
        if self
            .group_recovery
            .as_ref()
            .is_some_and(|recovery| removed.contains(&recovery.conn_id))
        {
            self.group_recovery = None;
        }
        self.probe_results.retain(|r| !removed.contains(&r.conn_id));
    }
}

// Test-only accessor methods for controlled field access. Gated on
// `test-internals` (not just `test`) so the parent srtla_send crate can reach
// them from its own cross-crate registration tests.
#[cfg(any(test, feature = "test-internals"))]
#[allow(dead_code)]
impl SrtlaRegistrationManager {
    pub fn srtla_id(&self) -> &[u8; SRTLA_ID_LEN] {
        &self.srtla_id
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections
    }

    pub fn has_connected(&self) -> bool {
        self.has_connected
    }

    pub fn broadcast_reg2_pending(&self) -> bool {
        self.broadcast_reg2_pending
    }

    pub fn has_group_check(&self, conn_id: u64) -> bool {
        self.group_checks.contains(&conn_id)
    }

    pub fn reg1_target_conn(&self) -> Option<u64> {
        self.reg1_target_conn
    }

    pub fn set_reg1_target_conn(&mut self, value: Option<u64>) {
        self.reg1_target_conn = value;
    }

    pub fn reg1_next_send_at_ms(&self) -> u64 {
        self.reg1_next_send_at_ms
    }

    pub fn pending_timeout_at_ms(&self) -> u64 {
        self.pending_timeout_at_ms
    }

    // Mutable accessors for tests that need to modify state
    pub fn set_pending_reg2_conn(&mut self, value: Option<u64>) {
        self.pending_reg2_conn = value;
    }

    pub fn set_pending_timeout_at_ms(&mut self, value: u64) {
        self.pending_timeout_at_ms = value;
    }

    pub fn set_reg1_next_send_at_ms(&mut self, value: u64) {
        self.reg1_next_send_at_ms = value;
    }

    pub fn set_broadcast_reg2_pending(&mut self, value: bool) {
        self.broadcast_reg2_pending = value;
    }

    /// REG2 frames rejected because their id does not echo our half.
    pub fn out_of_phase_reg2(&self) -> u64 {
        self.out_of_phase.reg2
    }

    /// REG3 frames rejected by the phase gate.
    pub fn out_of_phase_reg3(&self) -> u64 {
        self.out_of_phase.reg3
    }

    /// REG_ERR frames rejected by the phase gate.
    pub fn out_of_phase_reg_err(&self) -> u64 {
        self.out_of_phase.reg_err
    }

    pub fn is_awaiting_reg3(&self, conn_id: u64) -> bool {
        self.awaiting_reg3.contains(&conn_id)
    }

    /// Arm the one-shot REG3 grant without building a REG2, for tests that
    /// want to start from "a REG2 is in flight on this uplink".
    pub fn arm_reg3_gate(&mut self, conn_id: u64) {
        self.arm_reg3_grant(conn_id);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn unsent_reg1_keeps_the_target_without_waiting_for_a_reply() {
        let mut reg = SrtlaRegistrationManager::new();
        let now = 1_000;
        let _ = reg.build_reg1_for(7, now);
        reg.reg1_not_sent(7, now);

        assert_eq!(reg.pending_reg2_conn(), None);
        assert!(reg.reg_driver_pending_sends(&[], now).reg1.is_none());
        let sends = reg.reg_driver_pending_sends(&[], now + 1_000);
        assert_eq!(sends.reg1.map(|(id, _)| id), Some(7));
    }

    #[test]
    fn unsent_reg2_rolls_back_only_the_grant_created_by_this_broadcast() {
        let mut reg = SrtlaRegistrationManager::new();
        let now = 1_000;
        let links = [7, 8, 9].map(|id| {
            SrtlaConnection::new_registering(
                id,
                id.to_string(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
        });
        reg.arm_reg3_grant(8);
        reg.broadcast_reg2_pending = true;
        let sends = reg.reg_driver_pending_sends(&links, now);
        let broadcast = sends.broadcast_reg2.expect("a REG2 broadcast");
        assert!([7, 8, 9].iter().all(|id| reg.awaiting_reg3.contains(id)));

        reg.broadcast_reg2_not_sent(&broadcast, 7);
        reg.broadcast_reg2_not_sent(&broadcast, 8);
        assert_eq!(reg.awaiting_reg3.as_slice(), &[8, 9]);
    }

    #[test]
    fn an_unsent_join_stays_owed_after_a_sibling_registers() {
        let mut reg = SrtlaRegistrationManager::new();
        let links = [7, 8].map(|id| {
            SrtlaConnection::new_registering(
                id,
                id.to_string(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                1_000,
            )
        });
        reg.broadcast_reg2_pending = true;
        let broadcast = reg.take_reg2_broadcast(&links).expect("a REG2 broadcast");
        reg.broadcast_reg2_not_sent(&broadcast, 7);

        let reg3 = SRTLA_TYPE_REG3.to_be_bytes();
        assert!(reg.process_registration_packet(8, &reg3, 1_010).is_some());
        assert_eq!(reg.take_unsent_joins().as_slice(), &[7]);
        assert!(reg.take_unsent_joins().is_empty(), "taken once");

        reg.join_not_sent(7);
        let _ = reg.build_reg1_for(8, 1_020);
        assert!(reg.take_unsent_joins().is_empty(), "a group start owns it");
        reg.reg1_not_sent(8, 1_020);
        reg.note_reg2_sent(7);
        assert!(reg.take_unsent_joins().is_empty(), "the retry left");
        assert!(reg.is_awaiting_reg3(7));
    }

    #[test]
    fn a_new_group_drops_the_old_groups_grants_and_the_same_group_keeps_them() {
        let reg2_with = |reg: &SrtlaRegistrationManager, tail: u8| {
            let mut id = *reg.srtla_id();
            id[SRTLA_ID_LEN / 2..].fill(tail);
            RegPacket::reg2(&id)
        };
        let mut reg = SrtlaRegistrationManager::new();
        let _ = reg.build_reg1_for(7, 1_000);
        let first = reg2_with(&reg, 0xa5);
        reg.process_registration_packet(7, &first, 1_010);
        let _ = reg.take_reg2_broadcast(&[]);
        reg.note_reg2_sent(8);
        reg.join_not_sent(9);

        let _ = reg.build_reg1_for(7, 2_000);
        reg.process_registration_packet(7, &first, 2_010);
        assert!(reg.is_awaiting_reg3(8), "the receiver kept the group");

        let _ = reg.build_reg1_for(7, 3_000);
        let second = reg2_with(&reg, 0x5a);
        reg.process_registration_packet(7, &second, 3_010);
        let reg3 = SRTLA_TYPE_REG3.to_be_bytes();
        assert!(reg.process_registration_packet(8, &reg3, 3_020).is_none());
        assert!(
            !reg.group_joinable(),
            "the old group's reply admits nothing"
        );
        assert!(reg.reg2_broadcast_pending());
        assert!(reg.unsent_joins.is_empty());
    }

    #[test]
    fn unsent_probe_cannot_supply_an_rtt_or_hold_the_probe_round() {
        let mut reg = SrtlaRegistrationManager::new();
        let now = 1_000;
        let mut links = [7, 8].map(|id| {
            SrtlaConnection::new_registering(
                id,
                id.to_string(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
        });
        assert_eq!(reg.start_probing(&mut links, now).len(), 2);
        reg.probe_not_sent(7);
        reg.handle_probe_response(7, now + 5);
        assert!(!reg.check_probing_complete(now + 5));

        reg.handle_probe_response(8, now + 10);
        assert!(reg.check_probing_complete(now + 10));
        assert_eq!(reg.selected_conn_id(), Some(8));
    }

    const NGP: [u8; 2] = SRTLA_TYPE_REG_NGP.to_be_bytes();

    fn new_links<const N: usize>(ids: [u64; N], now: u64) -> [SrtlaConnection; N] {
        ids.map(|id| {
            SrtlaConnection::new_registering(
                id,
                id.to_string(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
        })
    }

    /// A REG_NGP arrives on `conn_id`. Returns whether REG1 leaves there at once.
    fn hears_ngp(reg: &mut SrtlaRegistrationManager, conn_id: u64, now: u64) -> bool {
        reg.process_registration_packet(conn_id, &NGP, now);
        reg.reg1_if_ngp_immediate(conn_id, now).is_some()
    }

    #[test]
    fn a_dead_first_uplink_does_not_hold_the_group_start_for_the_whole_reply_wait() {
        let mut reg = SrtlaRegistrationManager::new();
        let start = 10_000;
        let mut links = new_links([7, 8], start);
        assert_eq!(reg.start_probing(&mut links, start).len(), 2);

        // No uplink answered the probes, so REG1 goes to the first one.
        let silent = start + 2_000;
        assert!(reg.check_probing_complete(silent));
        let sends = reg.reg_driver_pending_sends(&links, silent);
        assert_eq!(sends.reg1.map(|(id, _)| id), Some(7));
        assert!(sends.broadcast_reg2.is_none());
        assert!(!hears_ngp(&mut reg, 8, silent + 100), "REG1 is fresh");

        // Still no answer at the next tick: every uplink is asked.
        let ask = silent + 1_000;
        let sends = reg.reg_driver_pending_sends(&links, ask);
        assert!(sends.reg1.is_none());
        assert_eq!(
            sends.broadcast_reg2.map(|b| b.packet),
            Some(reg.current_group_reg2())
        );

        // The second one works by now, so it registers the group.
        assert!(hears_ngp(&mut reg, 8, ask + 40));
        assert_eq!(reg.pending_reg2_conn(), Some(8));
        assert!(!hears_ngp(&mut reg, 7, ask + 60), "one REG1 at a time");

        let mut id = *reg.srtla_id();
        id[SRTLA_ID_LEN / 2..].fill(0xa5);
        let group = RegPacket::reg2(&id);
        reg.process_registration_packet(8, &group, ask + 80);
        assert_eq!(
            reg.take_reg2_broadcast(&links).map(|b| b.packet),
            Some(group)
        );
        // The group has its id. Nothing asks during the REG3 wait.
        let sends = reg.reg_driver_pending_sends(&links, ask + 1_000);
        assert!(sends.reg1.is_none() && sends.broadcast_reg2.is_none());
    }

    #[test]
    fn the_uplink_with_the_waiting_reg1_repeats_it_after_a_second_question() {
        let mut reg = SrtlaRegistrationManager::new();
        let links = new_links([7], 10_000);
        let start = 20_000;
        assert!(hears_ngp(&mut reg, 7, start));

        // The REG1 may have arrived and only its answer be lost. The receiver
        // refuses a second one from the same address, so another uplink gets
        // the first chance.
        assert!(
            reg.reg_driver_pending_sends(&links, start + 1_000)
                .broadcast_reg2
                .is_some()
        );
        assert!(!hears_ngp(&mut reg, 7, start + 1_040));
        assert!(
            reg.reg_driver_pending_sends(&links, start + 2_000)
                .broadcast_reg2
                .is_some()
        );
        assert!(hears_ngp(&mut reg, 7, start + 2_040));
        assert_eq!(reg.pending_reg2_conn(), Some(7));
    }

    #[test]
    fn the_questions_go_on_after_the_reply_wait_until_the_receiver_answers() {
        let mut reg = SrtlaRegistrationManager::new();
        let links = new_links([7, 8], 10_000);
        let start = 20_000;
        assert!(hears_ngp(&mut reg, 7, start));
        for second in 1..8 {
            let now = start + second * 1_000;
            reg.clear_pending_if_timed_out(now);
            assert!(
                reg.reg_driver_pending_sends(&links, now)
                    .broadcast_reg2
                    .is_some(),
                "no question {second} s after the REG1"
            );
        }
        assert!(hears_ngp(&mut reg, 8, start + 7_040));

        // A refusal is an answer: wait for the uplinks' own retries.
        let reg_err = SRTLA_TYPE_REG_ERR.to_be_bytes();
        reg.process_registration_packet(8, &reg_err, start + 7_080);
        for second in 8..14 {
            let sends = reg.reg_driver_pending_sends(&links, start + second * 1_000);
            assert!(sends.reg1.is_none() && sends.broadcast_reg2.is_none());
        }
    }

    #[test]
    fn a_slow_answer_to_reg1_beats_the_answers_to_the_question_after_it() {
        let mut reg = SrtlaRegistrationManager::new();
        let links = new_links([7, 8], 10_000);
        let start = 20_000;
        assert!(hears_ngp(&mut reg, 7, start));
        let _ = reg.reg_driver_pending_sends(&links, start + 1_000);

        let mut id = *reg.srtla_id();
        id[SRTLA_ID_LEN / 2..].fill(0xa5);
        reg.process_registration_packet(7, &RegPacket::reg2(&id), start + 1_400);
        assert_eq!(*reg.srtla_id(), id);
        let _ = reg.take_reg2_broadcast(&links);
        for conn_id in [8, 7] {
            assert!(
                !hears_ngp(&mut reg, conn_id, start + 2_400),
                "a second group"
            );
        }
    }

    #[test]
    fn forget_connections_drops_only_removed_ids() {
        let mut reg = SrtlaRegistrationManager::new();
        let _ = reg.build_reg1_for(7, 1_000);
        reg.arm_reg3_grant(7);
        reg.arm_reg3_grant(8);

        reg.forget_connections(&[7], 2_000);

        assert_eq!(reg.pending_reg2_conn(), None);
        assert_eq!(reg.reg1_target_conn, None);
        assert_eq!(reg.reg1_next_send_at_ms, 2_000);
        assert_eq!(reg.pending_timeout_at_ms, 0);
        assert!(!reg.awaiting_reg3.contains(&7));
        assert!(reg.awaiting_reg3.contains(&8));
    }

    #[test]
    fn a_new_group_id_is_not_joinable_before_its_reg3() {
        let reg3 = SRTLA_TYPE_REG3.to_be_bytes();
        let reg2_with = |reg: &SrtlaRegistrationManager, tail: u8| {
            let mut id = *reg.srtla_id();
            id[SRTLA_ID_LEN / 2..].fill(tail);
            RegPacket::reg2(&id)
        };
        let mut reg = SrtlaRegistrationManager::new();
        let _ = reg.build_reg1_for(7, 1_000);
        let first = reg2_with(&reg, 0xa5);
        reg.process_registration_packet(7, &first, 1_100);
        let _ = reg.reg_driver_pending_sends(&[], 1_200);
        assert!(!reg.group_joinable(), "no REG3 for the first group yet");
        reg.arm_reg3_grant(7);
        assert!(reg.process_registration_packet(7, &reg3, 1_300).is_some());
        assert!(reg.group_joinable());

        // Every link lost, then a fresh REG1 exchange on the same receiver.
        let _ = reg.build_reg1_for(7, 9_000);
        assert!(!reg.group_joinable(), "a group start is in progress");
        let same = reg2_with(&reg, 0xa5);
        reg.process_registration_packet(7, &same, 9_100);
        let _ = reg.reg_driver_pending_sends(&[], 9_200);
        assert!(reg.group_joinable(), "the receiver kept the same group");

        let _ = reg.build_reg1_for(7, 19_000);
        let second = reg2_with(&reg, 0x5a);
        reg.process_registration_packet(7, &second, 19_100);
        // The broadcast clears the in-progress flag before any REG3 comes back.
        let _ = reg.reg_driver_pending_sends(&[], 19_200);
        assert!(!reg.group_registration_in_progress());
        assert!(
            !reg.group_joinable(),
            "admission must not carry over to a new id"
        );
        reg.arm_reg3_grant(7);
        assert!(reg.process_registration_packet(7, &reg3, 19_300).is_some());
        assert!(reg.group_joinable());
    }
}
