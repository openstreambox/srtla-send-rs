#![cfg(any(test, feature = "test-internals"))]
#![allow(dead_code)] // Allow unused helpers - they're used by library tests but not binary tests

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use srtla_protocol::{PKT_LOG_SIZE, WINDOW_DEF, WINDOW_MULT};
use tokio::time::Duration;

use crate::connection::{
    BatchSender, BitrateTracker, CachedQuality, CongestionControl, LinkPhase, ReconnectionState,
    RttTracker, SrtlaConnection,
};
use crate::seq::NO_ACK_YET;
use crate::utils::now_ms;

/// Shared test connection ID counter for all helper functions
static NEXT_TEST_CONN_ID: AtomicU64 = AtomicU64::new(1000);

/// Build a socket-free test connection in the connected/`Live` state.
///
/// The socket lifted out of `SrtlaConnection` in the sans-IO refactor, so tests
/// that only exercise protocol logic (selection, congestion, NAK handling, …)
/// no longer need a real UDP socket. Tests that need to drive I/O construct a
/// `ConnIo` separately (that half lives in the parent srtla_send crate).
fn build_connection(local_ip: IpAddr, label: String) -> SrtlaConnection {
    let mut probation = crate::connection::DeliveryProbation::default();
    probation.note_attempt();
    probation.note_delivery();
    SrtlaConnection {
        probation,
        conn_id: NEXT_TEST_CONN_ID.fetch_add(1, Ordering::Relaxed),
        local_ip,
        label,
        connected: true,
        window: WINDOW_DEF * WINDOW_MULT,
        in_flight_packets: 0,
        packet_log: FxHashMap::with_capacity_and_hasher(PKT_LOG_SIZE, Default::default()),
        probe_log: FxHashMap::default(),
        pending_naks: FxHashMap::default(),
        highest_acked_seq: NO_ACK_YET,
        newest_arrival_seq: NO_ACK_YET,
        last_received: Some(now_ms()),
        last_keepalive_sent: None,
        last_ack_or_rtt_sample_ms: 0,
        echoed_keepalive_sent_ms: 0,
        observed_keepalive_sent_ms: 0,
        unproven_sends: 0,
        first_unproven_send_ms: 0,
        stall_gated: false,
        leaving: false,
        stall_latched_since_ms: 0,
        stall_recovery_rx_ms: 0,
        stall_previous_wake_ms: 0,
        stall_recovery_since_ms: 0,
        stall_gate_events: 0,
        stall_probe_counter: 0,
        stall_released_at_ms: 0,
        stall_rejoin_backoff: 0,
        stall_rejoin_ramp_start_ms: 0,
        stall_rejoin_ramp_ms: 0,
        stall_rejoin_ramp_from_stall_gate: false,
        sole_carrier: false,
        sole_carrier_since_ms: 0,
        sole_carrier_excluded: false,
        sole_carrier_elections: 0,
        silence_pulled: false,
        silence_pull_on_backlog: false,
        silence_pulls: 0,
        stall_gate_closings: 0,
        proof_pulled: false,
        proof_pulls: 0,
        stall_latch_on_pull: false,
        silence_pull_quiet: false,
        last_srt_ack_rx_ms: 0,
        srt_ack_rx_ring: [0; crate::config_snapshot::ACK_STREAM_MIN_ACKS],
        srt_ack_rx_next: 0,
        srt_acks_rx_total: 0,
        bond_acks_at_rx: 0,
        bond_acks_rx_mark: None,
        acks_missed: 0,
        acks_missed_since_ms: 0,
        stall_latch_reason: "",
        payload_gate: crate::connection::PayloadGate::Open,
        payload_gate_since_ms: now_ms(),
        delivery: crate::connection::delivery::DeliveryLedger::new(),
        data_packets_queued_total: 0,
        srtla_ack_entries_total: 0,
        last_srtla_ack_ms: 0,
        srtla_ack_epoch: crate::connection::next_srtla_ack_epoch(),
        conn_timeout_ms: crate::config_snapshot::CONN_TIMEOUT_MS,
        delay_budget_ms: 0,
        rtt: RttTracker::default(),
        congestion: CongestionControl::default(),
        bitrate: BitrateTracker::new(now_ms()),
        reconnection: ReconnectionState {
            connection_established_ms: now_ms(),
            startup_grace_deadline_ms: now_ms(),
            ..Default::default()
        },
        quality_cache: CachedQuality::default(),
        batch_sender: BatchSender::new(),
        phase: LinkPhase::Live,
        weak: false,
        weak_for_delay: false,
        quality_excluded: false,
        cc_backing_off: false,
        cc_target_bps: 0,
        loss_degraded: false,
        link_weight: 1,
    }
}

pub async fn create_test_connection() -> SrtlaConnection {
    build_connection(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        "test-connection".to_string(),
    )
}

pub async fn create_test_connections(count: usize) -> SmallVec<SrtlaConnection, 4> {
    let mut connections = SmallVec::new();

    for i in 0..count {
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10 + i as u8));
        connections.push(build_connection(local_ip, format!("test-connection-{}", i)));
    }

    connections
}

/// Advance the paused Tokio virtual clock by `by`.
///
/// Only meaningful inside `#[tokio::test(start_paused = true)]`. Connection
/// liveness timing (`last_received`, `last_keepalive_sent`, the `all_failed_at`
/// timer, `is_timed_out`) runs on the `now_ms()` monotonic clock, which is NOT
/// tokio-controlled: those tests stamp explicit past timestamps instead of
/// advancing this clock. The send-coalescing layer no longer uses
/// `tokio::time::Instant` either (`BatchSender` now runs on the injected
/// monotonic clock), so this seam only remains for tests that gate on tokio
/// timers directly.
pub async fn advance_test_clock(by: Duration) {
    tokio::time::advance(by).await;
}
