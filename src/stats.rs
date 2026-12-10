//! Shared statistics for external telemetry consumers.
//!
//! Exports per-link metrics via the Unix socket `stats` command for external
//! consumers like gst-app's bitrate controller.
//!
//! ## Design Principles
//!
//! 1. **Raw metrics only**: Export values directly from `SrtlaConnection` without
//!    transformation or speculation. Let consumers decide how to interpret them.
//!
//! 2. **Match established formats**: Per-link metrics align with `ConnectionInfo`
//!    (the extended keepalive format sent to srtla_rec).
//!
//! 3. **Include quality_multiplier**: This is the exact value used by enhanced/
//!    rtt-threshold selection algorithms, useful for understanding sender behavior.
//!
//! 4. **Simple aggregates**: Only sums and counts, no derived calculations like
//!    "capacity estimation" that would require assumptions about packet sizes.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde::Serialize;
use srtla_core::connection::SrtlaConnection;
use srtla_core::selection::calculate_quality_multiplier;
use srtla_core::selection::classifier::{ClassificationResult, WeakReason};
use srtla_core::selection::enhanced::in_flight_cap_packets;
use srtla_core::selection::link_cc::{CcState, LinkCcSnapshot};
use srtla_core::utils::now_ms;

use crate::bind_map::{BindMapReport, MappedPool};
use crate::config::ConfigSnapshot;

/// Per-link statistics.
///
/// Fields match `ConnectionInfo` (extended keepalive format) where applicable,
/// plus additional context useful for external monitoring.
#[derive(Clone, Debug, Serialize)]
pub struct LinkStats {
    /// This link's position in IP-list order — the same `conn_id` the ADR-001
    /// telemetry document publishes, and therefore **transient**: a SIGHUP that
    /// reorders the file hands the same modem a different one. Correlates a
    /// record across the two surfaces within one snapshot; anything that must
    /// survive a reload keys on `link_id` instead.
    pub conn_id: usize,
    /// Local IP address used for this link
    pub ip: IpAddr,
    /// Egress interface this link's socket is bound to (ADR-003). Absent — not
    /// empty — for an unmapped link, so "no bind-map row" stays distinguishable
    /// from "an interface named the empty string".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    /// The bind-map sidecar's writer-assigned identity, echoed verbatim
    /// (ADR-003). The sender never invents one, so an unmapped link has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_id: Option<String>,
    /// The adapter this socket bound to, re-checked for `get_stats` (see
    /// `docs/CONTROL_PROTOCOL.md`). Only the control snapshots fill it; absent
    /// whenever the sender cannot prove the bind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_observation: Option<BindObservation>,
    /// Human-readable label (e.g., "host:port via ip")
    pub label: String,
    /// True if SRTLA registration completed (REG3 received)
    pub connected: bool,
    /// True if no packets received within timeout period
    pub timed_out: bool,

    // --- Core metrics (same as ConnectionInfo in extended keepalives) ---
    /// Congestion window size (packet count). Higher = more capacity.
    /// This is the primary capacity signal used by all selection modes.
    pub window: i32,
    /// Packets sent but not yet ACKed. Higher = more load on this link.
    pub in_flight: i32,
    /// Smoothed RTT in milliseconds. From Kalman filter.
    pub rtt_ms: u32,
    /// Total NAK count since connection established. Indicates packet loss.
    pub nak_count: i32,
    /// Measured send rate in **bytes** per second (not estimated).
    ///
    /// Named for its unit on purpose. This was `bitrate_bps` while
    /// carrying bytes/sec, sitting next to genuinely bit-denominated
    /// fields like `cc_target_bps`, and feeding a Prometheus gauge whose
    /// name also claimed bits. Anything that compared the two, or
    /// graphed the gauge, was silently out by a factor of 8.
    pub bitrate_bytes_per_sec: u32,
    /// Wire bytes this link has sent for the whole process lifetime (ADR-002).
    /// Survives a socket replacement; restarts only when the process does.
    pub bytes_sent_total: u64,

    // --- RTT baseline tracking ---
    /// Dual-window minimum RTT baseline in milliseconds.
    pub rtt_min_ms: f64,
    /// Kalman RTT velocity in ms/sample (positive = rising, negative = falling).
    pub rtt_velocity: f64,

    // --- Selection algorithm context ---
    /// Base score: window / (in_flight + 1). Used by classic mode.
    /// Higher score = more available capacity on this link.
    pub base_score: i32,
    /// Quality multiplier (0.35 to 1.1) used by enhanced mode.
    /// - 1.1 = perfect (no NAKs ever)
    /// - 1.0 = normal
    /// - <1.0 = degraded due to recent NAKs
    /// - ~0.35 = heavily penalized (NAK burst)
    ///
    /// This is the EXACT multiplier used in `select_connection_idx()`.
    /// In classic mode, this is always 1.0 (quality scoring disabled).
    pub quality_multiplier: f64,

    // --- Weak-link classifier ---
    //
    // Output of `WeakLinkFilter::classify`. Currently informational only —
    // not consumed by selection. Once we soak the classifier behaviour
    // against real-world IRL traffic, the `weak` flag becomes an admission
    // gate in Enhanced selection.
    /// Whether the classifier flagged this link as weak this tick.
    pub weak: bool,
    /// Why the link was (or was not) flagged. One of: `healthy`, `high_rtt`,
    /// `no_traffic`, `low_share`, `bypassed`.
    pub weak_reason: String,
    /// This link's share of total throughput in permille (0..=1000).
    pub weak_share_permille: u32,
    /// Threshold the share was checked against (permille). Reflects
    /// entering vs leaving for hysteresis.
    pub weak_threshold_permille: u32,

    // --- Per-link CC soft cap ---
    //
    // Output of `LinkCcController::tick_all`. `cc_state`/`cc_backing_off`
    // are reported for telemetry and drive the CC controller's own
    // bitrate backoff; the routing-admission gate uses the sustained
    // `loss_degraded` latch, not the raw per-window backoff. `cc_target_bps`
    // scales the score multiplicatively via `enhanced::cc_soft_cap_multiplier`
    // so the scheduler steers traffic away from a link before it hits its
    // CC-predicted ceiling.
    /// Current state: `bootstrap` / `climbing` / `holding` /
    /// `backing_off` / `drain`.
    pub cc_state: String,
    /// Active climb sub-mode when `cc_state == climbing`. One of
    /// `normal` / `hai` / `fast_recovery`. `normal` for any other
    /// state (informational only).
    pub cc_climb_mode: String,
    /// Target sendable rate this link's CC believes is sustainable (bps).
    pub cc_target_bps: u64,
    /// Age-bucketed RTT EWMA (ms) — input to the CC state machine.
    pub cc_rtt_ewma_ms: f64,
    /// 1:3 weighted moving deviation around `cc_rtt_ewma_ms` (ms).
    pub cc_rtt_var_ms: f64,
    /// Lowest RTT ever observed on this link (ms).
    pub cc_rtt_min_ms: f64,
    /// Loss permille over the 1s rolling window.
    pub cc_loss_permille: u32,
    /// Time-decayed loss fraction (0..1) driving continuous phase
    /// demotion. Latches `cc_loss_degraded` once sustained high.
    pub cc_loss_ewma: f64,
    /// Whether the sustained-loss verdict has latched. A degraded link
    /// is demoted in score but kept schedulable, never removed.
    pub cc_loss_degraded: bool,

    // --- Adaptive batch-send regime ---
    /// Current per-connection batch-send regime. One of
    /// `low_activity` / `normal` / `high_load`. Driven from observed
    /// bitrate in housekeeping; dashboards can use it to explain why
    /// one link is batching more aggressively than another.
    pub batch_regime: String,

    // --- Stalled-link deselect (`stall_deselect`, default on) ---
    //
    // Mirrors librist's `rtt_muted` / `rtt_mute_events`: the live flag says
    // whether this link is pulled out of rotation right now, the counter says
    // how often it has happened over the link's life — the pair is what lets a
    // field run distinguish one clean failover from a flapping link.
    /// Whether this link's stall LATCH is engaged (out of the payload
    /// rotation until its rejoin dwell completes; carries keepalives plus a
    /// 1-in-N duplicate-packet probe trickle). Deliberately sourced from the
    /// sticky latch, not the routing flag: the sub-second transient silence
    /// pull is invisible here, so a capacity-tracking consumer (belacoder)
    /// is not whipsawed by routine HARQ pauses sampled at the 1 s stats
    /// cadence.
    pub stall_gated: bool,
    /// Cumulative stall-latch engagements since the link was created.
    pub stall_gate_events: u64,
    /// Normalised operator link weight from the IPs file (1 = unweighted).
    /// Applies in classic mode only.
    pub weight: u8,
    /// Cumulative fast silence-pull engagements (a loaded link heard nothing
    /// for ~2 RTTs and was transiently skipped). Ticks on routine cellular
    /// HARQ stalls — rate telemetry, not an alarm; compare against
    /// `stall_gate_events` to tell micro-stalls from real black holes.
    pub silence_pulls: u64,
    /// Whether this link is the elected sole carrier: every schedulable link
    /// is quality-gated, and this is the one still carrying the payload.
    pub sole_carrier: bool,
    /// Whether a sibling holds that role and this link is being held out of
    /// the rotation because of it.
    pub sole_carrier_excluded: bool,
    /// Cumulative sole-carrier handovers *from another link* to this one.
    /// Taking a vacant role is not counted, so this is a pure churn signal —
    /// climbing every second or two is the ping-pong this election exists to
    /// prevent, and says the margin or the minimum hold is wrong for these
    /// links. Use the `sole_carrier` flag to see whether it engaged at all.
    pub sole_carrier_elections: u64,

    // --- In-flight cap soft admission gate ---
    //
    // Derived from `cc_target_bps`: cap = (pps / 40) packets ≈ 25 ms of
    // sustainable in-flight. When `in_flight > in_flight_cap_packets`
    // the link is excluded from Enhanced selection while at least one
    // un-gated alternative is schedulable, bounding per-link queueing
    // delay before the CC controller has to back off on loss.
    /// In-flight cap in packets. `0` means "no signal" — the per-link
    /// CC hasn't published a `cc_target_bps` yet, so the cap is
    /// inactive.
    pub in_flight_cap_packets: u32,
    /// Whether the cap was active this tick (i.e. `in_flight` exceeded
    /// `in_flight_cap_packets`). When true and at least one other link
    /// is un-gated, this link is being skipped by Enhanced selection.
    pub in_flight_cap_active: bool,

    // --- Arrival reports (SRTLA ACK entries) ---
    // The receiver lists a sequence in an SRTLA ACK only on the link the
    // packet arrived on, so these say which path the receiver heard from.
    // They are observations, not goodput: the receiver ACKs in batches (10 in
    // the reference receivers), a lost ACK loses its whole batch, duplicate
    // ACKs and duplicate arrivals count again, a partial batch on a link that
    // goes quiet may never be reported, and arrival at the receiver says
    // nothing about delivery further downstream.
    /// SRT DATA datagrams queued on this link (first sends, retransmits and
    /// duplicate probes; forwarded SRT control is not counted). Monotonic for
    /// the life of this connection object.
    pub data_packets_queued_total: u64,
    /// Sequence entries in SRTLA ACKs that arrived on this link while it was
    /// registered, each entry counted. Monotonic for the life of this
    /// connection object.
    pub srtla_ack_entries_total: u64,
    /// Milliseconds since an SRTLA ACK last arrived on this link in the
    /// current epoch. Absent before the first one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_srtla_ack_age_ms: Option<u64>,
    /// Changes when the link's connection is created or its socket replaced,
    /// and never repeats within the process. Compare the totals and the age
    /// only between two snapshots with the same epoch.
    pub srtla_ack_epoch: u64,

    // --- Delivery report (`delivery_report` 1) ---
    // A receipt a consumer can difference between two snapshots of the same
    // `sender_session_id` and the same `incarnation`: over a window, a link's
    // share of originals is d(originals_sent_total) over the sum across links,
    // and its delivery is d(originals_acked_total) / d(originals_settled_total).
    // Counters restart with every incarnation; never compare across one.
    /// The link's current incarnation: a new value whenever its connection is
    /// created, its socket replaced or it registers again. Never repeats
    /// within one `sender_session_id`.
    pub incarnation: u64,
    /// SRT DATA first sends routed to this link as their unique copy (no
    /// retransmits, no duplicate probes) in this incarnation.
    pub originals_sent_total: u64,
    /// Of those, the ones an SRTLA ACK that arrived on this link reported,
    /// each counted once.
    pub originals_acked_total: u64,
    /// Of those, the ones whose fate is known: acknowledged, or passed over
    /// (an original sent ten or more places later on this link was
    /// acknowledged first), or given up after 8192 unsettled. The receiver's
    /// open batch and packets still in flight are not settled.
    pub originals_settled_total: u64,
    /// Milliseconds from the last SRTLA ACK naming one of this link's
    /// originals to the snapshot. Absent before the first in this incarnation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_original_ack_age_ms: Option<u64>,
    /// The stall guard's hold on unique payload as routed this pass: `open`,
    /// `pulled` (transient: lifts when the link speaks or proves delivery) or
    /// `latched` (lifts after the rejoin dwell). Unlike `stall_gated` this is
    /// the routing view: a held link with no healthy sibling reads `open`
    /// because it carries the stream. Quality exclusions are not included.
    pub payload_gate: String,
    /// Why the link is held: `silence`, `unproven sends`, or the latch arm
    /// (`in-flight backlog`, `unproven sends`, `silence pull`, `proof pull`).
    /// Absent when open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_gate_reason: Option<String>,
    /// Milliseconds the link has been in its current `payload_gate` state at
    /// the snapshot; for a link never held, since its connection was created.
    pub payload_gate_age_ms: u64,
    /// Cumulative proof-pull engagements: the link kept hearing the receiver
    /// but proved no delivery for five ACK intervals of payload.
    pub proof_pulls: u64,
}

impl Default for LinkStats {
    /// A neutral, fully-inactive link.
    ///
    /// Exists so a caller that cares about three of these ~35 fields can say so
    /// with `..Default::default()` instead of restating the rest; the telemetry
    /// projection tests are the current consumers. `IpAddr` has no `Default`, so
    /// the whole impl has to be written out rather than derived.
    fn default() -> Self {
        Self {
            conn_id: 0,
            ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            iface: None,
            bind_observation: None,
            link_id: None,
            label: String::new(),
            connected: false,
            timed_out: false,
            window: 0,
            in_flight: 0,
            rtt_ms: 0,
            nak_count: 0,
            bitrate_bytes_per_sec: 0,
            bytes_sent_total: 0,
            rtt_min_ms: 0.0,
            rtt_velocity: 0.0,
            base_score: 0,
            quality_multiplier: 1.0,
            weak: false,
            weak_reason: weak_reason_str(WeakReason::Healthy).to_string(),
            weak_share_permille: 0,
            weak_threshold_permille: 0,
            cc_state: "unknown".to_string(),
            cc_climb_mode: "normal".to_string(),
            cc_target_bps: 0,
            cc_rtt_ewma_ms: 0.0,
            cc_rtt_var_ms: 0.0,
            cc_rtt_min_ms: 0.0,
            cc_loss_permille: 0,
            cc_loss_ewma: 0.0,
            cc_loss_degraded: false,
            batch_regime: "normal".to_string(),
            stall_gated: false,
            stall_gate_events: 0,
            weight: srtla_core::connection::LINK_WEIGHT_MIN,
            silence_pulls: 0,
            sole_carrier: false,
            sole_carrier_excluded: false,
            sole_carrier_elections: 0,
            in_flight_cap_packets: 0,
            in_flight_cap_active: false,
            data_packets_queued_total: 0,
            srtla_ack_entries_total: 0,
            last_srtla_ack_age_ms: None,
            srtla_ack_epoch: 0,
            incarnation: 0,
            originals_sent_total: 0,
            originals_acked_total: 0,
            originals_settled_total: 0,
            last_original_ack_age_ms: None,
            payload_gate: "open".to_string(),
            payload_gate_reason: None,
            payload_gate_age_ms: 0,
            proof_pulls: 0,
        }
    }
}

/// Version of the delivery report in [`StatsSnapshot::delivery_report`].
pub const DELIVERY_REPORT_VERSION: u32 = 1;

/// [`StatsSnapshot::sender_session_id`]: drawn once per process.
pub fn sender_session_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| format!("{:032x}", rand::random::<u128>()))
}

/// The host's `CLOCK_MONOTONIC` in ms, for [`StatsSnapshot::snapshot_mono_ms`].
///
/// Not [`now_ms`]: that is anchored per process, so a reader on the same host
/// could not compare it with its own clock. Falls back to [`now_ms`] where the
/// clock is unavailable (non-unix builds), which keeps differences valid; the
/// second value names the clock for [`StatsSnapshot::snapshot_clock`].
pub fn host_monotonic_ms() -> (u64, &'static str) {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, writable timespec for the duration of the
        // call, and CLOCK_MONOTONIC is always supported on Linux.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
            let ms = (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add(ts.tv_nsec as u64 / 1_000_000);
            return (ms, SNAPSHOT_CLOCK_MONOTONIC);
        }
    }
    (now_ms(), SNAPSHOT_CLOCK_PROCESS)
}

/// [`StatsSnapshot::snapshot_clock`] when `snapshot_mono_ms` is the host's
/// `CLOCK_MONOTONIC`.
pub const SNAPSHOT_CLOCK_MONOTONIC: &str = "monotonic";
/// [`StatsSnapshot::snapshot_clock`] when it is only this process's clock:
/// good for differences between two snapshots, not for an age.
pub const SNAPSHOT_CLOCK_PROCESS: &str = "process";

/// Aggregate statistics snapshot.
#[derive(Clone, Debug, Serialize)]
pub struct StatsSnapshot {
    /// Current scheduling mode: "classic" or "enhanced"
    pub mode: String,
    /// The process answering `get_stats`, because the control socket path is
    /// reused across launches. Never set on pushes or the stats file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_pid: Option<u32>,
    /// Whether quality scoring is enabled (always false for classic mode)
    pub quality_enabled: bool,

    /// Number of links that are connected AND not timed out
    pub active_links: usize,
    /// Total configured links
    pub total_links: usize,

    /// Sum of window across active links
    pub total_window: i32,
    /// Sum of in_flight across active links
    pub total_in_flight: i32,

    /// Wire bytes the whole bond has sent this session (ADR-002), in **bytes**
    /// — not bits, and not a rate. Monotonic for the process lifetime: it does
    /// not regress when a link reconnects or is dropped by a SIGHUP reload.
    ///
    /// Deliberately NOT `links.map(bytes_sent_total).sum()`: a link torn down by
    /// a reload would take its bytes out of that sum and the operator's "total
    /// transferred" would go backwards.
    pub session_bytes_sent: u64,

    // --- Weak-link classifier output ---
    /// Estimated max delay budget the classifier derived this tick (ms).
    /// Zero when classification was bypassed (e.g. under the throughput floor).
    pub weak_link_estimated_max_delay_ms: u32,
    /// Delay tier the cascade chose this tick (ms).
    pub weak_link_selected_delay_ms: u32,

    /// One-way delivery budget in ms read off the SRT peer's handshake — the
    /// TSBPD delay it will hold packets for. Zero until the handshake crosses,
    /// or if the peer runs without TSBPD; the classifier estimates a budget
    /// from its own RTT samples in that case.
    pub negotiated_latency_ms: u32,

    /// Contract version of the per-link delivery report (`incarnation`,
    /// `originals_*`, `last_original_ack_age_ms`, `payload_gate*`). Absent
    /// means none of those fields can be trusted.
    pub delivery_report: u32,
    /// This sender process: 128 random bits in hex, drawn once at start, so a
    /// restarted sender (whose counters start over) is never mistaken for the
    /// same one.
    pub sender_session_id: String,
    /// The host's `CLOCK_MONOTONIC` (ms) when this snapshot was sampled. Two
    /// snapshots are differenced on it, and a reader on the same host gets the
    /// sample's age as its own `CLOCK_MONOTONIC` minus this.
    pub snapshot_mono_ms: u64,
    /// Which clock `snapshot_mono_ms` is: `monotonic` (the host's
    /// `CLOCK_MONOTONIC`, comparable with a same-host reader's own) or
    /// `process` (this process's clock, good for differences only).
    pub snapshot_clock: &'static str,

    /// Per-link details
    pub links: Vec<LinkStats>,

    /// The ADR-003 operating-mode pair: is the bind-map in force
    /// (`bind_map_status`), and what is the sender actually running
    /// (`disposition`). Flattened so both appear at the top level of `get_stats`
    /// and of the telemetry document under their own names.
    ///
    /// Sampled with the rows it describes, not from a pending reload.
    #[serde(flatten)]
    pub bind_map: BindMapReport,

    /// The committed map when these link rows were sampled. Null means the
    /// sender has no fully applied map. This field is control-socket only.
    pub applied_bind_map: Option<AppliedBindMap>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppliedBindMap {
    pub generation: u64,
    pub ips_file_sha256: String,
}

impl From<&MappedPool> for AppliedBindMap {
    fn from(map: &MappedPool) -> Self {
        Self {
            generation: map.generation,
            ips_file_sha256: map.ips_file_sha256.clone(),
        }
    }
}

impl Default for StatsSnapshot {
    fn default() -> Self {
        Self {
            mode: "enhanced".to_string(),
            sender_pid: None,
            quality_enabled: true,
            active_links: 0,
            total_links: 0,
            total_window: 0,
            total_in_flight: 0,
            session_bytes_sent: 0,
            weak_link_estimated_max_delay_ms: 0,
            weak_link_selected_delay_ms: 0,
            negotiated_latency_ms: 0,
            delivery_report: DELIVERY_REPORT_VERSION,
            sender_session_id: sender_session_id().to_string(),
            snapshot_mono_ms: 0,
            snapshot_clock: SNAPSHOT_CLOCK_PROCESS,
            links: Vec::new(),
            bind_map: BindMapReport::default(),
            applied_bind_map: None,
        }
    }
}

/// The ADR-003 identity echo for one uplink.
///
/// Both halves are `None` for an unmapped link, which is what makes a legacy
/// run's telemetry document byte-identical to the pre-ADR-003 producer's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkIdentity {
    pub iface: Option<String>,
    pub link_id: Option<String>,
}

/// Monotonic bond-level byte accumulator behind [`StatsSnapshot::session_bytes_sent`].
///
/// Each link's own counter is monotonic but *local* — it disappears when the
/// link is torn down by a SIGHUP reload, and a re-added IP comes back as a fresh
/// connection starting at 0. Summing the live links would therefore make the
/// bond total jump backwards on every reload. Instead this banks each link's
/// **delta** since the last observation, keyed by the connection's stable
/// `conn_id`, so bytes are only ever added.
#[derive(Default)]
struct SessionBytes {
    total: u64,
    last_seen: HashMap<u64, u64>,
}

impl SessionBytes {
    fn observe(&mut self, connections: &[SrtlaConnection]) -> u64 {
        self.observe_totals(
            connections
                .iter()
                .map(|c| (c.conn_id, c.session_bytes_sent())),
        )
    }

    /// Bank each live connection's delta since the last observation, then drop
    /// bookkeeping for connections that are gone — their bytes are already in
    /// `total`, so forgetting them is what keeps the accumulator monotonic
    /// instead of subtracting a departed link back out.
    fn observe_totals(&mut self, totals: impl IntoIterator<Item = (u64, u64)>) -> u64 {
        let mut live = HashSet::with_capacity(self.last_seen.len());
        for (conn_id, link_total) in totals {
            let previous = self.last_seen.insert(conn_id, link_total);
            self.total = self
                .total
                .saturating_add(link_total.saturating_sub(previous.unwrap_or(0)));
            live.insert(conn_id);
        }
        self.last_seen.retain(|conn_id, _| live.contains(conn_id));
        self.total
    }
}

/// Thread-safe container for stats export.
///
/// Updated by sender during housekeeping (~1s interval).
/// Read by config handler when `stats` command is received.
#[derive(Clone, Default)]
pub struct SharedStats {
    inner: Arc<RwLock<SampledStats>>,
    session_bytes: Arc<Mutex<SessionBytes>>,
    reload_resends: Arc<AtomicU64>,
}

#[derive(Clone, Default)]
struct SampledStats {
    snapshot: StatsSnapshot,
    #[cfg(target_os = "linux")]
    observations: Vec<Option<crate::net::egress::ObservationSample>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BindObservation {
    generation: String,
    dev: String,
    inode: String,
    ifindex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    birth_map: Option<String>,
}

#[cfg(target_os = "linux")]
pub(crate) fn observation_fields(
    generation: u64,
    (dev, inode): (u64, u64),
    ifindex: u32,
    birth_map: Option<u64>,
) -> BindObservation {
    BindObservation {
        generation: generation.to_string(),
        dev: dev.to_string(),
        inode: inode.to_string(),
        ifindex: ifindex.to_string(),
        birth_map: birth_map.map(|map| map.to_string()),
    }
}

impl SharedStats {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(unix)]
    pub(crate) fn record_reload_resends(&self, packets: usize) {
        self.reload_resends
            .fetch_add(packets as u64, Ordering::Relaxed);
    }

    pub(crate) fn reload_resends(&self) -> u64 {
        self.reload_resends.load(Ordering::Relaxed)
    }

    /// Record the sender's current ADR-003 operating mode.
    ///
    /// The running sender publishes the mode with its link rows instead.
    pub fn set_bind_map(&self, report: BindMapReport) {
        self.seed_bind_map(report, None);
    }

    pub(crate) fn seed_bind_map(&self, report: BindMapReport, applied: Option<&MappedPool>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.snapshot.bind_map = report;
            guard.snapshot.applied_bind_map = applied.map(AppliedBindMap::from);
        }
    }

    /// Bank byte deltas for the entire live pool without updating the snapshot.
    pub(crate) fn observe_session_bytes(&self, connections: &[SrtlaConnection]) -> u64 {
        self.session_bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(connections)
    }

    /// Update stats from current connection state.
    ///
    /// `classification` carries the weak-link classifier's per-tick output.
    /// Pass `None` when the classifier is disabled or unavailable; the weak
    /// fields are populated with neutral defaults in that case.
    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &self,
        connections: &[SrtlaConnection],
        config: &ConfigSnapshot,
        classification: Option<&ClassificationResult>,
        link_cc: Option<&HashMap<u64, LinkCcSnapshot>>,
        identities: Option<&HashMap<u64, LinkIdentity>>,
    ) {
        self.update_with_map(
            connections,
            config,
            classification,
            link_cc,
            identities,
            None,
            #[cfg(target_os = "linux")]
            HashMap::new(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn update_with_map(
        &self,
        connections: &[SrtlaConnection],
        config: &ConfigSnapshot,
        classification: Option<&ClassificationResult>,
        link_cc: Option<&HashMap<u64, LinkCcSnapshot>>,
        identities: Option<&HashMap<u64, LinkIdentity>>,
        bind_map: Option<(&BindMapReport, Option<&MappedPool>)>,
        #[cfg(target_os = "linux")] mut observations: HashMap<
            u64,
            crate::net::egress::ObservationSample,
        >,
    ) {
        let current_time_ms = now_ms();
        let quality_enabled = config.quality_enabled && !config.mode.is_classic();

        let session_bytes_sent = self.observe_session_bytes(connections);

        let (snapshot_mono_ms, snapshot_clock) = host_monotonic_ms();
        let mut snapshot = StatsSnapshot {
            mode: format!("{}", config.mode),
            quality_enabled,
            total_links: connections.len(),
            session_bytes_sent,
            weak_link_estimated_max_delay_ms: classification
                .map(|c| c.estimated_max_delay_ms)
                .unwrap_or(0),
            weak_link_selected_delay_ms: classification.map(|c| c.selected_delay_ms).unwrap_or(0),
            negotiated_latency_ms: config.negotiated_latency_ms,
            snapshot_mono_ms,
            snapshot_clock,
            ..Default::default()
        };

        for (idx, conn) in connections.iter().enumerate() {
            let timed_out = conn.is_timed_out(current_time_ms);
            let is_active = conn.connected && !timed_out;

            // Quality multiplier: use actual selection algorithm calculation,
            // or 1.0 if quality scoring is disabled (classic mode)
            let quality_multiplier = if quality_enabled {
                calculate_quality_multiplier(conn, current_time_ms)
            } else {
                1.0
            };

            let weak_entry =
                classification.and_then(|c| c.per_link.iter().find(|e| e.conn_id == conn.conn_id));
            let (weak, weak_reason, weak_share, weak_threshold) = match weak_entry {
                Some(e) => (
                    e.weak,
                    weak_reason_str(e.reason).to_string(),
                    e.share_permille,
                    e.threshold_permille,
                ),
                None => (false, "unknown".to_string(), 0, 0),
            };

            let cc_entry = link_cc.and_then(|m| m.get(&conn.conn_id).copied());
            let (
                cc_state,
                cc_climb_mode,
                cc_target_bps,
                cc_rtt_ewma,
                cc_rtt_var,
                cc_rtt_min,
                cc_loss_pm,
                cc_loss_ewma,
                cc_loss_degraded,
            ) = match cc_entry {
                Some(s) => (
                    cc_state_str(s.state).to_string(),
                    s.climb_mode.as_str().to_string(),
                    s.target_bps,
                    s.rtt_ewma_ms,
                    s.rtt_var_ms,
                    s.rtt_min_ms,
                    s.loss_permille,
                    s.loss_ewma,
                    s.loss_degraded,
                ),
                None => (
                    "unknown".to_string(),
                    "normal".to_string(),
                    0,
                    0.0,
                    0.0,
                    0.0,
                    0,
                    0.0,
                    false,
                ),
            };

            let t = conn.telemetry(current_time_ms);
            let cap = in_flight_cap_packets(cc_target_bps, t.rtt_min_ms);
            let in_flight_cap_pkts = cap.unwrap_or(0).max(0) as u32;
            let in_flight_cap_active = cap.map(|c| conn.in_flight_packets > c).unwrap_or(false);

            let identity = identities.and_then(|m| m.get(&conn.conn_id));
            let delivery = conn.delivery_counts();
            let (gate, gate_since_ms) = conn.payload_gate();
            let link = LinkStats {
                conn_id: idx,
                ip: conn.local_ip,
                iface: identity.and_then(|i| i.iface.clone()),
                link_id: identity.and_then(|i| i.link_id.clone()),
                bind_observation: None,
                label: conn.label.clone(),
                connected: conn.connected,
                timed_out,
                window: conn.window,
                in_flight: conn.in_flight_packets,
                rtt_ms: t.rtt_ms as u32,
                nak_count: t.nak_count,
                bitrate_bytes_per_sec: (t.bitrate_mbps * 1_000_000.0 / 8.0) as u32,
                bytes_sent_total: conn.session_bytes_sent(),
                rtt_min_ms: t.rtt_min_ms,
                rtt_velocity: t.rtt_velocity,
                base_score: t.base_score,
                quality_multiplier,
                weak,
                weak_reason,
                weak_share_permille: weak_share,
                weak_threshold_permille: weak_threshold,
                cc_state,
                cc_climb_mode,
                cc_target_bps,
                cc_rtt_ewma_ms: cc_rtt_ewma,
                cc_rtt_var_ms: cc_rtt_var,
                cc_rtt_min_ms: cc_rtt_min,
                cc_loss_permille: cc_loss_pm,
                cc_loss_ewma,
                cc_loss_degraded,
                batch_regime: t.batch_regime.to_string(),
                stall_gated: t.stall_latched,
                stall_gate_events: t.stall_gate_events,
                silence_pulls: t.silence_pulls,
                weight: conn.link_weight,
                sole_carrier: t.sole_carrier,
                sole_carrier_excluded: t.sole_carrier_excluded,
                sole_carrier_elections: t.sole_carrier_elections,
                in_flight_cap_packets: in_flight_cap_pkts,
                in_flight_cap_active,
                data_packets_queued_total: t.data_packets_queued_total,
                srtla_ack_entries_total: t.srtla_ack_entries_total,
                last_srtla_ack_age_ms: t.last_srtla_ack_age_ms,
                srtla_ack_epoch: t.srtla_ack_epoch,
                incarnation: delivery.incarnation,
                originals_sent_total: delivery.originals_sent,
                originals_acked_total: delivery.originals_acked,
                originals_settled_total: delivery.originals_settled,
                last_original_ack_age_ms: (delivery.last_original_ack_ms != 0)
                    .then(|| current_time_ms.saturating_sub(delivery.last_original_ack_ms)),
                payload_gate: gate.as_str().to_string(),
                payload_gate_reason: gate.reason().map(str::to_string),
                payload_gate_age_ms: current_time_ms.saturating_sub(gate_since_ms),
                proof_pulls: conn.proof_pulls(),
            };

            if is_active {
                snapshot.active_links += 1;
                snapshot.total_window += conn.window;
                snapshot.total_in_flight += conn.in_flight_packets;
            }

            snapshot.links.push(link);
        }

        if let Ok(mut guard) = self.inner.write() {
            if let Some((report, applied)) = bind_map {
                snapshot.bind_map = report.clone();
                snapshot.applied_bind_map = applied.map(AppliedBindMap::from);
            } else {
                snapshot.bind_map = guard.snapshot.bind_map.clone();
            }
            *guard = SampledStats {
                snapshot,
                #[cfg(target_os = "linux")]
                observations: connections
                    .iter()
                    .map(|conn| observations.remove(&conn.conn_id))
                    .collect(),
            };
        }
    }

    /// Get current stats snapshot.
    pub fn get(&self) -> StatsSnapshot {
        self.inner
            .read()
            .map(|guard| guard.snapshot.clone())
            .unwrap_or_default()
    }

    /// `get_stats`: each proof is re-checked against the live proc entry.
    pub(crate) fn control_snapshot(&self) -> StatsSnapshot {
        let mut snapshot = self.observed_snapshot(true);
        snapshot.sender_pid = Some(std::process::id());
        snapshot
    }

    /// `stats` pushes carry the sampled proof without a fresh check.
    pub(crate) fn push_snapshot(&self) -> StatsSnapshot {
        self.observed_snapshot(false)
    }

    fn observed_snapshot(&self, verify_current: bool) -> StatsSnapshot {
        let sampled = self
            .inner
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let _ = verify_current;
        #[cfg(target_os = "linux")]
        let sampled = {
            let mut sampled = sampled;
            for (link, observation) in sampled.snapshot.links.iter_mut().zip(&sampled.observations)
            {
                link.bind_observation = observation.as_ref().and_then(|sample| {
                    let fields = |generation, key, index| {
                        observation_fields(generation, key, index, sample.1)
                    };
                    if verify_current {
                        sample.with_current(fields)
                    } else {
                        sample.with_hint(fields)
                    }
                });
            }
            sampled
        };
        sampled.snapshot
    }

    pub fn build_telemetry_file(&self) -> String {
        let sampled = self
            .inner
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        #[cfg(target_os = "linux")]
        let hints: Vec<_> = sampled
            .observations
            .iter()
            .map(|sample| {
                let sample = sample.as_ref()?;
                sample.with_hint(|generation, key, index| {
                    observation_fields(generation, key, index, sample.1)
                })
            })
            .collect();
        #[cfg(not(target_os = "linux"))]
        let hints = [];
        crate::telemetry_doc::build_file_with_hints(&sampled.snapshot, &hints)
    }

    /// Serialize to JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.get()).unwrap_or_else(|_| "{}".to_string())
    }
}

fn weak_reason_str(reason: WeakReason) -> &'static str {
    match reason {
        WeakReason::Healthy => "healthy",
        WeakReason::HighRtt => "high_rtt",
        WeakReason::QueueBuilding => "queue_building",
        WeakReason::NoTraffic => "no_traffic",
        WeakReason::LowShare => "low_share",
        WeakReason::Bypassed => "bypassed",
    }
}

fn cc_state_str(state: CcState) -> &'static str {
    state.as_str()
}

#[cfg(test)]
mod tests {
    use srtla_core::mode::SchedulingMode;

    use super::*;

    #[test]
    fn test_shared_stats_new() {
        let stats = SharedStats::new();
        let snapshot = stats.get();
        assert_eq!(snapshot.active_links, 0);
        assert_eq!(snapshot.total_links, 0);
    }

    #[test]
    fn test_shared_stats_empty_update() {
        let stats = SharedStats::new();
        let config = ConfigSnapshot {
            mode: SchedulingMode::Enhanced,
            quality_enabled: true,
            ..ConfigSnapshot::default()
        };
        stats.update(&[], &config, None, None, None);
        let snapshot = stats.get();
        assert_eq!(snapshot.mode, "enhanced");
        assert!(snapshot.quality_enabled);
    }

    #[test]
    fn test_to_json_contains_expected_fields() {
        let stats = SharedStats::new();
        let json = stats.to_json();
        assert!(json.contains("\"mode\""));
        assert!(json.contains("\"active_links\""));
        assert!(json.contains("\"total_window\""));
        assert!(json.contains("\"links\""));
        assert!(json.contains("\"session_bytes_sent\""));
    }

    // ---- ADR-002 session-bytes accumulator --------------------------------

    #[test]
    fn session_bytes_sums_live_links() {
        let mut acc = SessionBytes::default();
        assert_eq!(acc.observe_totals([(7, 1_000), (9, 500)]), 1_500);
    }

    #[test]
    fn session_bytes_banks_only_the_delta_between_observations() {
        let mut acc = SessionBytes::default();
        acc.observe_totals([(7, 1_000)]);
        assert_eq!(
            acc.observe_totals([(7, 1_600)]),
            1_600,
            "a link's own counter is cumulative, so re-observing it must add 600, not 1600"
        );
    }

    #[test]
    fn session_bytes_survives_a_link_teardown() {
        // A SIGHUP reload that drops an uplink must not take its bytes with it —
        // this is the regression a naive `links.map(total).sum()` would ship.
        let mut acc = SessionBytes::default();
        acc.observe_totals([(7, 1_000), (9, 500)]);

        assert_eq!(acc.observe_totals([(7, 1_000)]), 1_500);
    }

    #[test]
    fn session_bytes_banks_final_deltas_before_removal_without_recounting_survivor() {
        let stats = SharedStats::new();
        let config = ConfigSnapshot::default();
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let mut connections = [
            SrtlaConnection::new_registering(7, "survivor".into(), ip, 0),
            SrtlaConnection::new_registering(9, "departing".into(), ip, 0),
        ];
        connections[0].queue_data_packet(&[0; 100], None, 0);
        connections[1].queue_data_packet(&[0; 200], None, 0);
        stats.update(&connections, &config, None, None, None);

        connections[0].queue_data_packet(&[0; 30], None, 1);
        connections[1].queue_data_packet(&[0; 70], None, 1);
        stats.observe_session_bytes(&connections);

        connections[0].queue_data_packet(&[0; 20], None, 2);
        stats.update(&connections[..1], &config, None, None, None);
        assert_eq!(stats.get().session_bytes_sent, 420);
    }

    #[test]
    fn session_bytes_counts_a_readded_link_from_zero() {
        // A re-added IP comes back as a NEW connection (fresh conn_id, counter at
        // 0). Its bytes must accrue on top of the banked total, never replace it.
        let mut acc = SessionBytes::default();
        acc.observe_totals([(7, 1_000)]);
        acc.observe_totals([]);

        assert_eq!(acc.observe_totals([(11, 300)]), 1_300);
    }

    #[test]
    fn session_bytes_never_regresses_on_a_backwards_link_counter() {
        // Per-link counters are monotonic by construction; if one ever went
        // backwards the bond total must still refuse to shrink.
        let mut acc = SessionBytes::default();
        acc.observe_totals([(7, 1_000)]);

        assert_eq!(acc.observe_totals([(7, 400)]), 1_000);
    }

    #[test]
    fn session_bytes_forgets_departed_links() {
        // Bookkeeping for a link that is gone must not accumulate across a long
        // session of SIGHUP churn.
        let mut acc = SessionBytes::default();
        acc.observe_totals([(1, 10), (2, 10), (3, 10)]);
        acc.observe_totals([(3, 10)]);

        assert_eq!(acc.last_seen.len(), 1);
        assert_eq!(acc.total, 30);
    }

    #[test]
    fn empty_update_reports_zero_session_bytes() {
        let stats = SharedStats::new();
        let config = ConfigSnapshot {
            mode: SchedulingMode::Enhanced,
            quality_enabled: true,
            ..ConfigSnapshot::default()
        };
        stats.update(&[], &config, None, None, None);
        assert_eq!(stats.get().session_bytes_sent, 0);
    }
}

#[cfg(test)]
mod bind_observation_tests {
    use super::SharedStats;

    #[test]
    fn only_get_stats_names_the_answering_process() {
        let stats = SharedStats::new();
        let control = serde_json::to_value(stats.control_snapshot()).unwrap();
        assert_eq!(control["sender_pid"], u64::from(std::process::id()));
        assert!(
            serde_json::to_value(stats.push_snapshot())
                .unwrap()
                .get("sender_pid")
                .is_none()
        );
        assert!(
            serde_json::to_value(stats.get())
                .unwrap()
                .get("sender_pid")
                .is_none()
        );
    }
}
