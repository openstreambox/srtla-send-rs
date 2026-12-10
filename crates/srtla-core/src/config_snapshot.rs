//! Pure, hot-path configuration snapshot (core).
//!
//! Split out of `config` so the scheduler core can consume a config view without
//! the shell coupling that `DynamicConfig` carries (the control dispatcher and
//! `SharedStats`). The live `DynamicConfig::snapshot()` builds one of these once
//! per select iteration; this type depends only on `SchedulingMode`.

use crate::mode::SchedulingMode;

/// In-flight packet backlog at or above which a link is a stall candidate
/// under the `stall_deselect` guard (default on).
pub const STALL_MIN_IN_FLIGHT_PACKETS: i32 = 32;

/// How many data packets the receiver takes in on one link before it answers
/// with an SRTLA ACK (`RECV_ACK_INT` in `srtla_rec`). Any ten consecutive
/// packets a link delivers produce at least one ACK on that link.
pub const RECEIVER_ACK_INTERVAL_PACKETS: u32 = 10;

/// Payload packets a link may be handed after its last delivery proof before
/// it is a stall candidate, whatever its in-flight backlog.
///
/// The backlog alone cannot see a dead path at moderate rates: NAKs and
/// cumulative SRT ACKs, both of which reach the sender over the healthy links,
/// prune the dead link's packet log within a round trip, so its in-flight
/// count stays far below [`STALL_MIN_IN_FLIGHT_PACKETS`] while every packet it
/// carries is lost. This counter only resets on proof the link itself earned.
///
/// Five receiver ACK intervals. A live link earns an SRTLA ACK for every ten
/// packets it delivers and a keepalive echo once a second, so reaching this
/// count with [`STALL_UNPROVEN_STALE_FLOOR_MS`] elapsed takes a keepalive echo
/// and several SRTLA ACKs in a row going missing. With fewer, a link carrying
/// 15 to 30 packets/s with a few percent loss on both links could be held out
/// on one lost echo and two lost ACKs, because at that rate the count and the
/// floor are reached at about the same time. A dead link is not caught later
/// at higher rates: the retransmits routed to it fill the count quickly.
pub const STALL_MIN_UNPROVEN_SENDS: u32 = 5 * RECEIVER_ACK_INTERVAL_PACKETS;

/// Floor (ms) on the staleness window for the unproven-send arm of the stall
/// signal: one keepalive period plus half of one.
///
/// A link that carries little payload may have the keepalive echo as its only
/// steady proof, and echoes arrive a keepalive period apart plus round-trip
/// and timer jitter. A window equal to that period gated such links on jitter
/// alone. The margin matches [`STALL_REJOIN_PROOF_FLOOR_MS`], which judges a
/// held-out link on the same echoes. It costs about half a second of detection
/// against the 1 s RTT-scaled floor: a dead link is held out about 1.5 s after
/// its last proof. The backlog arm keeps the RTT-scaled window.
pub const STALL_UNPROVEN_STALE_FLOOR_MS: u64 = srtla_protocol::IDLE_TIME * 1000 + 500;

/// Time a burst of unproven sends must have had to draw feedback before it
/// counts: this multiple of the smoothed RTT, measured from the oldest
/// unproven send, and at least [`STALL_UNPROVEN_FEEDBACK_FLOOR_MS`]. One
/// round trip plus the same again for the receiver's ACK batching and jitter.
pub const STALL_UNPROVEN_FEEDBACK_RTT_MULT: u64 = 2;

/// Floor (ms) on that feedback time, for links with a very short or not yet
/// measured round trip.
pub const STALL_UNPROVEN_FEEDBACK_FLOOR_MS: u64 = 100;

/// Unproven payload packets that, with total inbound silence, make a link a
/// silence-pull candidate: one receiver ACK interval, the oldest of them past
/// its feedback time (see [`STALL_UNPROVEN_FEEDBACK_RTT_MULT`]).
///
/// A healthy link is never silent while the bond streams: the receiver sends
/// every SRT ACK down every registered link, ten or more a second, besides the
/// keepalive echo. So a link that heard nothing for the silence window while it
/// owed an ACK for a full batch has lost its path both ways, and the pull that
/// follows clears on its next inbound byte. With the stall threshold
/// ([`STALL_MIN_UNPROVEN_SENDS`]) here instead, a link carrying 50 packets/s
/// took a second to pull after a silent cut, and a quiet one longer.
pub const SILENCE_PULL_MIN_UNPROVEN_SENDS: u32 = RECEIVER_ACK_INTERVAL_PACKETS;

/// SRT ACKs the other links must have received since a link last heard
/// anything before its silence counts as a lost path on its own (see
/// `SrtlaConnection::acks_missed`). The receiver sends every SRT ACK down every
/// link, so a working link gets its copy within the difference in path delay,
/// a few ACK intervals at most; an encoder pause, or a receiver holding its
/// cumulative ACK for a lost packet, sends no SRT ACK to anyone and counts for
/// nothing.
pub const MISSED_ACKS_MIN: u64 = 5;

/// SRT ACKs a link must have heard within [`ACK_STREAM_WINDOW_MS`] to count
/// as hearing the receiver's ACK stream (see
/// `SrtlaConnection::hears_ack_stream`). The receivers in use (BELABOX
/// `srtla_rec`, irlserver/srtla, OpenIRL/srtla, CeraLive's srtla) send every
/// SRT ACK down every link of the group, and an SRT receiver acknowledges
/// every 10 ms while media flows, so a working link hears dozens a second.
pub const ACK_STREAM_MIN_ACKS: usize = 5;

/// Window (ms) the last [`ACK_STREAM_MIN_ACKS`] SRT ACKs must fall within.
pub const ACK_STREAM_WINDOW_MS: u64 = 1_000;

/// Largest gap (ms) between a link's last SRT ACK and its last inbound packet
/// for the ACK-stream evidence to describe the time just before its silence:
/// a keepalive echo shortly after the last ACK does not hide it, while a link
/// that has lived on echoes for longer than this (it no longer gets the
/// receiver's ACKs) does not qualify.
pub const ACK_STREAM_MAX_GAP_MS: u64 = 500;

/// Spacing (ms) of the extra keepalives a latched link sends on inbound
/// traffic while it still hears the receiver (see
/// `SrtlaConnection::wants_wake_keepalive`): four 38-byte frames a second on a
/// link that carries no payload.
pub const LATCHED_KEEPALIVE_SPACING_MS: u64 = 250;

/// Unproven payload packets that make a link a proof-pull candidate while it
/// still hears traffic: the latch's own count ([`STALL_MIN_UNPROVEN_SENDS`],
/// five receiver ACK intervals) past its feedback time, with no SRTLA ACK and
/// no keepalive echo, but without the latch's time floor.
///
/// This is the one-way case the silence pull cannot see: the uplink is dead,
/// but the receiver still sends SRT ACKs down the link until its own timeout.
/// At field rates the count fills in a few hundred ms, where the latch waits
/// out [`STALL_UNPROVEN_STALE_FLOOR_MS`]; at low rates it takes as long as the
/// floor anyway. The pull is transient and lifts on the link's next delivery
/// proof, so a path that only queued for a moment is back as soon as its ACKs
/// arrive. A live link needs five ACKs in a row lost to trip it: three, tried
/// first, held a link with 5 to 10 % loss each way out every few seconds at
/// 400 packets/s in the dead-link simulation.
pub const PROOF_PULL_MIN_UNPROVEN_SENDS: u32 = STALL_MIN_UNPROVEN_SENDS;

/// Ceiling (ms) on the delivery-proof staleness window under
/// `stall_deselect`. The effective window is RTT-adaptive —
/// `clamp(STALL_STALE_RTT_MULT x smoothed RTT, STALL_STALE_FLOOR_MS, this)` —
/// so a fast link is pulled within hundreds of ms of going dark instead of
/// always waiting the full ceiling; the reaction window is exactly the run of
/// packets that will arrive late (reorder holes) at the receiver. A link with
/// no RTT baseline yet falls back to the ceiling. Kept well below
/// `CONN_TIMEOUT` (5 s): deselect is a selection penalty ONLY, never a
/// liveness/timeout shortcut.
pub const STALL_ACK_STALE_MS: u64 = 3000;

/// Multiplier on smoothed RTT for the adaptive staleness window. Delivery
/// proof on a loaded link normally arrives every RTT (earned SRTLA ACKs), so
/// four missed round-trips is a strong stall signal without tripping on a
/// single lost ACK.
pub const STALL_STALE_RTT_MULT: u64 = 4;

/// Floor (ms) on the adaptive staleness window. Sits above the 400-800 ms
/// HARQ stalls that are routine on bonded cellular, so a normal
/// retransmission pause never gates a link.
pub const STALL_STALE_FLOOR_MS: u64 = 1000;

/// Floor (ms) on the freshness window a stall-latched link's delivery proof is
/// judged against while it serves its rejoin dwell. A latched link carries no
/// payload, so the only proof guaranteed to keep arriving is the keepalive
/// echo, once per `IDLE_TIME`. The bare staleness floor
/// ([`STALL_STALE_FLOOR_MS`]) equals that period, so judged on it each echo
/// lands just after the previous one went stale and a low-RTT link can never
/// finish its dwell. Half a housekeeping tick of headroom absorbs tick jitter
/// and RTT variation between consecutive echoes. Engaging the latch still uses
/// the bare staleness window.
pub const STALL_REJOIN_PROOF_FLOOR_MS: u64 = srtla_protocol::IDLE_TIME * 1000 + 500;

/// Rejoin dwell as a multiple of the effective staleness window. A gated link
/// must hold continuous fresh delivery proof this long before it rejoins the
/// rotation: quick to drop, conservative to rejoin, so a still-marginal link
/// cannot flap back in and re-glitch the stream.
pub const STALL_REJOIN_DWELL_MULT: u64 = 2;

/// Rejoin dwell, as a multiple of the staleness window judged on the path RTT
/// (`SrtlaConnection::path_stale_ms`), for a latch that grew out of a silence
/// or proof pull: the path delivered nothing at all (silent, or hearing the
/// receiver without any delivery proof) rather than too little. Such a link
/// comes back proving delivery at once: its wake keepalive echoes one round
/// trip after the cut heals, and later keepalives keep the proof fresh, which
/// must be renewed during the dwell. One window of sustained proof is enough
/// to tell a healed cut from a flicker, and a failed rejoin still doubles the
/// next wait (see [`crate::connection::stall_rejoin_backoff_next`]). The
/// marginal links the full dwell exists for go stale under load, not silent,
/// and keep [`STALL_REJOIN_DWELL_MULT`].
pub const STALL_REJOIN_MUTE_DWELL_MULT: u64 = 1;

/// Ceiling on the rejoin-dwell backoff multiplier (see
/// [`crate::connection::stall_rejoin_backoff_next`]). At the floor staleness
/// window this caps the wait between retries at ~32s: long enough that a
/// chronically failing link stops costing the stream a transition every few
/// seconds, short enough that a link recovering after a long outage is still
/// picked back up within a shot.
pub const STALL_REJOIN_BACKOFF_MAX: u32 = 16;

/// How long a rejoin must last, as a multiple of the effective staleness
/// window, to count as having held. Matches the base rejoin dwell
/// ([`STALL_REJOIN_DWELL_MULT`]) plus the drop dwell: anything shorter and the
/// link re-stalled inside the time it took to rejoin, which is the oscillation
/// the backoff exists to damp. Deliberately measured against the *base* dwell,
/// not the backed-off one, so the bar to clear does not rise with the penalty.
pub const STALL_REJOIN_PROBATION_MULT: u64 = STALL_REJOIN_DWELL_MULT + 1;

/// Minimum interval between duplicates sent to a freshly registered link.
pub(crate) const PROBATION_PROBE_INTERVAL_MS: u64 = 20;

/// Start sweeping only after the log can hold the full age window at the
/// probation probe rate, including both endpoints of the retained interval.
pub const PROBE_LOG_SOFT_CAP: usize =
    (PROBE_LOG_MAX_AGE_MS / PROBATION_PROBE_INTERVAL_MS) as usize + 2;

/// Age at which an unanswered probe is dropped from that log. Matches the
/// longest round trip the RTT estimator will accept: past it, no arriving ACK
/// could produce a usable measurement anyway.
pub const PROBE_LOG_MAX_AGE_MS: u64 = 10_000;

/// Share a link starts the post-rejoin ramp at, as a fraction of its natural
/// selection score. Non-zero so a rejoining link is always ranked (it must
/// carry *something* to reveal how it behaves under load), and comfortably
/// above the quality-gate penalty so a healthy rejoiner still outranks a link
/// that is actively failing.
pub const STALL_REJOIN_RAMP_FLOOR: f64 = 0.05;

/// Duplicate-probe rate on a stall-gated link: one copy of every Nth routed
/// data packet is also sent on each gated link. The copies are redundant (the
/// SRT receiver dedups by sequence number), so a late or lost probe cannot
/// stall the receiver buffer, but a delivered one earns the link an SRTLA ACK
/// — real data-sized delivery proof, where keepalives alone only prove the
/// path echoes 38-byte control frames. ~1% overhead at the default.
pub const STALL_PROBE_ONE_IN_N: u32 = 100;

/// Floor (ms) for the fast silence-pull window. A *loaded* link receives
/// SRTLA ACKs continuously, so total inbound silence this long with a full
/// backlog is abnormal on any sane path; an idle link is never pulled (its
/// only inbound is the 1 s keepalive echo, so gaps are normal there). The
/// pull is transient — it clears on the very next inbound byte — which is
/// why it may react an order of magnitude faster than the sticky latch.
pub const SILENCE_PULL_FLOOR_MS: u64 = 250;

/// Multiplier on smoothed RTT for the silence-pull window, so a satellite
/// path is not pulled for a silence that is shorter than its own round trip.
/// Capped at the effective staleness window — beyond that the latch owns
/// the decision.
pub const SILENCE_PULL_RTT_MULT: u64 = 2;

/// Default per-link liveness timeout (ms): silence past this tears the link
/// down for re-registration. Matches the classic `CONN_TIMEOUT` behavior;
/// runtime-tunable so an operator (or belacoder, which knows the SRT latency
/// budget) can scale it to `max(default, 2 x latency)` — tearing down a link
/// the receiver buffer could have ridden out trades a warm resume for a cold
/// re-handshake.
pub const CONN_TIMEOUT_MS: u64 = srtla_protocol::CONN_TIMEOUT * 1000;

/// Clamp bounds for the runtime-configurable liveness timeout. The floor
/// keeps a misconfigured client from turning every RTT spike into a
/// teardown; the ceiling keeps a dead link from squatting its slot.
pub const CONN_TIMEOUT_MS_MIN: u64 = 1_000;
pub const CONN_TIMEOUT_MS_MAX: u64 = 60_000;

/// Snapshot of configuration for efficient hot-path access.
/// Call `DynamicConfig::snapshot()` once per select iteration to avoid
/// multiple atomic loads per packet in the hot path.
#[derive(Clone, Copy, Debug)]
pub struct ConfigSnapshot {
    pub mode: SchedulingMode,
    pub quality_enabled: bool,
    /// Stalled-link deselect (default ON). On, the selection layer excludes a
    /// link whose in-flight backlog is high while its last delivery proof has
    /// gone stale, provided at least one healthier link can carry the traffic.
    /// Off (`--no-stall-deselect`), selection is byte-for-byte unchanged.
    pub stall_deselect: bool,
    /// In-flight threshold for `stall_deselect` (default [`STALL_MIN_IN_FLIGHT_PACKETS`]).
    pub stall_min_in_flight: i32,
    /// Ceiling in ms on the RTT-adaptive delivery-proof staleness window for
    /// `stall_deselect` (default [`STALL_ACK_STALE_MS`]; see
    /// [`SrtlaConnection::effective_stall_stale_ms`](crate::connection::SrtlaConnection::effective_stall_stale_ms)).
    pub stall_ack_stale_ms: u64,
    /// Per-link liveness timeout in ms (default [`CONN_TIMEOUT_MS`]). Silence
    /// past this tears the link down and re-registers it.
    pub conn_timeout_ms: u64,
    /// One-way delivery budget in ms: the TSBPD receive delay the far-end SRT
    /// listener declared in its handshake response, so the deadline a packet on
    /// any link has to beat. Zero until the handshake crosses (and on a peer
    /// that runs without TSBPD), in which case consumers fall back to
    /// estimating a budget from their own RTT samples.
    pub negotiated_latency_ms: u32,
}

impl Default for ConfigSnapshot {
    fn default() -> Self {
        Self {
            mode: SchedulingMode::Enhanced,
            quality_enabled: true,
            stall_deselect: true,
            stall_min_in_flight: STALL_MIN_IN_FLIGHT_PACKETS,
            stall_ack_stale_ms: STALL_ACK_STALE_MS,
            conn_timeout_ms: CONN_TIMEOUT_MS,
            negotiated_latency_ms: 0,
        }
    }
}

impl ConfigSnapshot {
    /// Check if quality scoring is effective for the current mode.
    /// Quality scoring only applies to enhanced mode.
    #[inline]
    pub fn effective_quality_enabled(&self) -> bool {
        self.quality_enabled && !self.mode.is_classic()
    }
}
