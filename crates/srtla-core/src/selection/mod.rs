//! Connection selection strategies for SRTLA bonding
//!
//! This module provides two connection selection strategies:
//!
//! ## Classic Mode
//! Matches the original C implementation exactly:
//! - Simple capacity-based selection
//! - No quality awareness
//! - Pure "pick highest window/(in_flight+1)" algorithm
//!
//! ## Enhanced Mode
//! Improved selection with quality awareness:
//! - Exponential NAK decay (smooth ~8s recovery)
//! - NAK burst detection and penalties
//! - RTT-aware scoring (small bonus for low latency)
//! - Hysteresis (10%) to prevent flip-flopping

mod classic;
pub mod classifier;
pub mod enhanced;
pub mod link_cc;
mod quality;

// Re-export for backward compatibility
pub use quality::calculate_quality_multiplier;

use crate::config_snapshot::ConfigSnapshot;
use crate::connection::SrtlaConnection;
use crate::mode::SchedulingMode;

/// Select the best connection index based on mode and configuration
///
/// # Arguments
/// * `conns` - Mutable slice of connections (for quality cache updates in enhanced mode)
/// * `last_idx` - Previously selected connection (for hysteresis)
/// * `current_time_ms` - Current timestamp in milliseconds
/// * `config` - Configuration snapshot with mode and settings
///
/// # Returns
/// The index of the selected connection, or None if no valid connections
#[inline(always)]
pub fn select_connection_idx(
    conns: &mut [SrtlaConnection],
    last_idx: Option<usize>,
    current_time_ms: u64,
    config: &ConfigSnapshot,
) -> Option<usize> {
    select_for_packet(conns, last_idx, current_time_ms, config, false)
}

/// Select a path for ordinary original DATA, allowing a proven stall rejoiner
/// to rebuild its measured share during its existing score ramp.
#[inline]
pub fn select_original_connection_idx(
    conns: &mut [SrtlaConnection],
    last_idx: Option<usize>,
    current_time_ms: u64,
    config: &ConfigSnapshot,
) -> Option<usize> {
    select_for_packet(conns, last_idx, current_time_ms, config, true)
}

#[inline(always)]
fn select_for_packet(
    conns: &mut [SrtlaConnection],
    last_idx: Option<usize>,
    current_time_ms: u64,
    config: &ConfigSnapshot,
    allow_stall_rejoin: bool,
) -> Option<usize> {
    // A link a queued reload removes is held out of selection only while a
    // link that stays can carry. Checked per packet, not on the tick: if the
    // staying link stalls or times out before the reload lands, the held link
    // is the stream's only way out.
    release_leaving_without_carrier(conns, current_time_ms);

    // Stalled-link deselect (default on). A link is gated only when its stall
    // latch is engaged AND at least one healthier link can carry the traffic,
    // so the last usable link is never gated — the mode selectors then skip
    // `stall_gated` links exactly as they skip timed-out ones. Gating is a pure
    // selection penalty: a gated link keeps sending keepalives plus a 1-in-N
    // duplicate-packet trickle (shell-side, see `handle_srt_packet`), and the
    // latch releases after a sustained run of fresh delivery proof (asymmetric
    // hysteresis — no blind reprobe, no single-sample flap). Recomputed for
    // every link on every call so the flag can never go stale; collapses to
    // clearing flag and latch when the guard is off.
    for conn in conns.iter_mut() {
        conn.probation.held = false;
    }
    apply_stall_gate(conns, current_time_ms, config);
    let has_delivering_path = conns
        .iter()
        .any(|conn| conn.can_carry_proven_data(current_time_ms));
    if has_delivering_path {
        for conn in conns.iter_mut() {
            conn.probation.held = !conn.has_delivered_data();
        }
    }

    match config.mode {
        SchedulingMode::Classic => {
            // The quality gates are Enhanced-only, and the mode is switchable
            // at runtime, so their transient flags have to be cleared here or
            // they freeze at whatever they held the instant the mode changed.
            // A stuck `quality_excluded` would keep the shell sending duplicate
            // probes to a link Classic is also routing unique payload to, and a
            // stuck `sole_carrier` would sit in stats and Prometheus forever.
            for c in conns.iter_mut() {
                c.clear_quality_gate_state();
            }
            // Classic mode: simple capacity-based selection (no dampening, matches original C)
            classic::select_connection(conns, current_time_ms)
        }
        SchedulingMode::Enhanced => {
            // Enhanced mode: quality-aware selection with score hysteresis.
            enhanced::select_for_packet(
                conns,
                last_idx,
                current_time_ms,
                config.effective_quality_enabled(),
                allow_stall_rejoin,
            )
        }
    }
}

/// Drive every link's stall latch and fast silence pull, and recompute its
/// `stall_gated` flag.
///
/// Two tiers share the flag. The sticky latch
/// ([`SrtlaConnection::update_stall_latch`]) engages the instant
/// [`SrtlaConnection::is_stalled`] fires and releases only after a sustained
/// run of fresh delivery proof. The fast silence pull
/// ([`SrtlaConnection::is_briefly_silent`]) is transient: a loaded link that
/// has heard nothing for ~2 RTTs is skipped right now and readmitted the
/// moment any byte arrives — it reacts an order of magnitude sooner than the
/// latch, so a sub-second stall (a HARQ pause, a handover) stops receiving
/// payload almost immediately instead of for the whole staleness window.
///
/// A link is gated only when at least one un-latched, un-pulled schedulable
/// link exists to carry the traffic. That "any healthy" guard guarantees we
/// never gate the last usable link, so the mode selectors can treat a gated
/// link as unschedulable without a fallback pass. When the guard is off,
/// flag, latch, and pull are all cleared, restoring byte-for-byte baseline
/// selection.
///
/// Also refreshes each link's `conn_timeout_ms` and `delay_budget_ms` from the
/// snapshot, so the runtime-tunable liveness window and the peer's declared
/// receive buffer reach `is_timed_out` and `update_stall_latch` callers that do
/// not carry a config.
#[inline]
fn apply_stall_gate(conns: &mut [SrtlaConnection], current_time_ms: u64, config: &ConfigSnapshot) {
    // SRT ACKs every registered link has received: how many each link missed
    // since it last heard anything (see `missed_the_ack_stream`). During an
    // encoder pause nothing is acknowledged, and nothing counts.
    let bond_acks: u64 = conns
        .iter()
        .filter(|c| c.connected)
        .map(|c| c.srt_acks_rx_total())
        .sum();
    for c in conns.iter_mut() {
        let own = if c.connected {
            c.srt_acks_rx_total()
        } else {
            0
        };
        c.note_bond_acks(bond_acks.saturating_sub(own), current_time_ms);
    }
    let mut any_healthy = false;
    let mut any_pulled = false;
    let mut any_recovering = false;
    for c in conns.iter_mut() {
        if c.refresh_stall_state(current_time_ms, config) {
            any_healthy = true;
        } else if c.is_pulled_carrier(current_time_ms) {
            any_pulled = true;
        } else if c.is_recovering_latch() && !c.is_timed_out(current_time_ms) && c.is_schedulable()
        {
            any_recovering = true;
        }
    }
    for c in conns.iter_mut() {
        if config.stall_deselect {
            c.apply_stall_gate_decision(any_healthy, any_pulled, any_recovering);
        }
        c.note_payload_gate(current_time_ms);
    }
}

/// Clear every reload hold when no link that stays can carry the stream.
fn release_leaving_without_carrier(conns: &mut [SrtlaConnection], now_ms: u64) {
    if !conns.iter().any(|c| c.leaving)
        || conns
            .iter()
            .any(|c| !c.leaving && c.can_carry_payload(now_ms))
    {
        return;
    }
    tracing::info!("no staying uplink can carry: uplinks held for a reload are schedulable again");
    for c in conns.iter_mut() {
        c.leaving = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::create_test_connections;
    use crate::utils::now_ms;

    #[test]
    fn a_fresh_link_stays_out_of_rotation_while_a_sibling_delivers() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let mut connections = rt.block_on(create_test_connections(2));
            connections[0].probation.reset_socket();
            connections[0].window = 60_000;
            let config = ConfigSnapshot {
                mode,
                ..ConfigSnapshot::default()
            };
            let now = now_ms();
            assert_eq!(
                select_connection_idx(&mut connections, None, now, &config),
                Some(1)
            );
            assert!(connections[0].probation.held);
            assert!(connections[0].probation.probe_due(now));
            assert!(!connections[0].probation.probe_due(now + 19));
            assert!(connections[0].probation.probe_due(now + 20));

            connections[1].connected = false;
            assert_eq!(
                select_connection_idx(&mut connections, None, now, &config),
                Some(0)
            );
            assert!(!connections[0].probation.held);

            connections[1].connected = true;
            connections[0].note_uplink_delivery(now);
            assert!(!connections[0].has_delivered_data());
            connections[0].probation.note_attempt();
            connections[0].note_uplink_delivery(now);
            assert_eq!(
                select_connection_idx(&mut connections, None, now, &config),
                Some(0)
            );
        }
    }

    #[test]
    fn a_fresh_link_carries_when_the_delivering_link_is_pulled_for_proof() {
        // The only link that has delivered owes proof for its last sends, so
        // the stall guard takes it out because the fresh link looks healthy.
        // The fresh link must then carry: holding it for a carrier that is
        // itself held would leave no link at all.
        use crate::config_snapshot::PROOF_PULL_MIN_UNPROVEN_SENDS;

        let rt = tokio::runtime::Runtime::new().unwrap();
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let mut connections = rt.block_on(create_test_connections(2));
            connections[0].probation.reset_socket();
            connections[0].window = 60_000;
            let config = ConfigSnapshot {
                mode,
                ..ConfigSnapshot::default()
            };
            let now = now_ms();
            assert_eq!(
                select_connection_idx(&mut connections, None, now, &config),
                Some(1),
                "{mode:?}: the delivering link carries while it proves delivery"
            );
            assert!(connections[0].probation.held);

            connections[1].last_ack_or_rtt_sample_ms = now - 300;
            connections[1].first_unproven_send_ms = now - 300;
            connections[1].unproven_sends = PROOF_PULL_MIN_UNPROVEN_SENDS;
            assert_eq!(
                select_connection_idx(&mut connections, Some(1), now, &config),
                Some(0),
                "{mode:?}: the fresh link carries once the delivering link is pulled"
            );
            assert!(connections[1].is_stall_gated());
            assert!(!connections[1].stall_latched());
            assert!(!connections[0].probation.held);

            // Its next delivery proof lifts the pull, and the fresh link is
            // held again.
            connections[1].unproven_sends = 0;
            assert_eq!(
                select_connection_idx(&mut connections, Some(0), now, &config),
                Some(1),
                "{mode:?}: the delivering link carries again once it proved delivery"
            );
            assert!(connections[0].probation.held);
        }
    }

    #[test]
    fn a_timed_out_link_keeps_the_stall_guards_probes_but_gets_no_probation_probes() {
        use crate::config_snapshot::STALL_PROBE_ONE_IN_N;

        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut connections = rt.block_on(create_test_connections(2));
        let now = now_ms();
        let pkt = [0u8; 16];
        for conn in connections.iter_mut() {
            conn.last_received = Some(now - 60_000);
            assert!(conn.is_timed_out(now));
        }

        connections[0].stall_gated = true;
        let probes = (0..STALL_PROBE_ONE_IN_N)
            .filter(|&n| {
                connections[0]
                    .maybe_queue_probe_packet(&pkt, n, now)
                    .is_some()
            })
            .count();
        assert_eq!(probes, 1, "one stall probe per cadence, timed out or not");

        connections[1].probation.reset_socket();
        connections[1].probation.held = true;
        assert!(
            connections[1]
                .maybe_queue_probe_packet(&pkt, 0, now)
                .is_none()
        );
        connections[1].last_received = Some(now);
        assert!(
            connections[1]
                .maybe_queue_probe_packet(&pkt, 0, now)
                .is_some()
        );
    }

    #[test]
    fn test_select_connection_idx_classic() {
        // Test that classic mode always picks highest score
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut connections = rt.block_on(create_test_connections(3));

        connections[0].in_flight_packets = 5; // Lower score
        connections[1].in_flight_packets = 0; // Highest score
        connections[2].in_flight_packets = 10; // Lowest score

        let config = ConfigSnapshot {
            mode: SchedulingMode::Classic,
            quality_enabled: false,
            ..ConfigSnapshot::default()
        };

        let result = select_connection_idx(&mut connections, Some(0), now_ms(), &config);
        assert_eq!(
            result,
            Some(1),
            "Classic mode should pick highest score connection"
        );
    }

    #[test]
    fn a_leaving_link_takes_no_payload_in_either_mode() {
        // A link a queued reload removes scores best here, and is still
        // connected and fresh. Selection must not hand it another packet.
        let rt = tokio::runtime::Runtime::new().unwrap();
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let mut connections = rt.block_on(create_test_connections(3));
            connections[0].in_flight_packets = 5;
            connections[1].in_flight_packets = 0;
            connections[2].in_flight_packets = 10;
            let config = ConfigSnapshot {
                mode,
                quality_enabled: mode == SchedulingMode::Enhanced,
                ..ConfigSnapshot::default()
            };
            assert_eq!(
                select_connection_idx(&mut connections, Some(1), now_ms(), &config),
                Some(1),
                "{mode:?}: the best link carries while nothing removes it"
            );

            assert!(connections[1].set_leaving(true));
            assert!(!connections[1].is_schedulable());
            assert_eq!(
                select_connection_idx(&mut connections, Some(1), now_ms(), &config),
                Some(0),
                "{mode:?}: a leaving link must not be selected"
            );
            assert!(
                !connections[0].is_stall_gated() && !connections[2].is_stall_gated(),
                "{mode:?}: a leaving link is not a healthier link to gate others for"
            );

            assert!(connections[1].set_leaving(false));
            assert_eq!(
                select_connection_idx(&mut connections, Some(0), now_ms(), &config),
                Some(1),
                "{mode:?}: a released link carries again"
            );
        }
    }

    /// The hold exists because the staying link carries. If it stops being
    /// able to before the reload lands, the next packet must go to the held
    /// link, not wait for the housekeeping tick.
    #[test]
    fn a_held_link_carries_again_as_soon_as_no_staying_link_can() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let config = ConfigSnapshot {
                mode,
                quality_enabled: mode == SchedulingMode::Enhanced,
                ..ConfigSnapshot::default()
            };
            let now = now_ms();
            let mut connections = rt.block_on(create_test_connections(2));
            connections[1].set_leaving(true);
            assert_eq!(
                select_connection_idx(&mut connections, None, now, &config),
                Some(0),
                "{mode:?}: the staying link carries, the other stays held"
            );
            assert!(connections[1].is_leaving());

            // The staying link stops answering.
            connections[0].last_received = Some(now.saturating_sub(60_000));
            assert!(connections[0].is_timed_out(now));
            assert_eq!(
                select_connection_idx(&mut connections, Some(0), now, &config),
                Some(1),
                "{mode:?}: the held link is the only way out and must carry"
            );
            assert!(!connections[1].is_leaving());
        }
    }

    #[test]
    fn a_link_can_carry_only_while_it_is_healthy_and_staying() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let now = now_ms();
        let fresh = || rt.block_on(create_test_connections(1)).remove(0);

        assert!(fresh().can_carry_payload(now));

        let mut stalled = fresh();
        stalled.stall_latched_since_ms = now;
        assert!(!stalled.can_carry_payload(now));

        let mut silent = fresh();
        silent.silence_pulled = true;
        assert!(!silent.can_carry_payload(now));

        let mut leaving = fresh();
        leaving.set_leaving(true);
        assert!(!leaving.can_carry_payload(now));

        let mut timed_out = fresh();
        timed_out.last_received = Some(now.saturating_sub(60_000));
        assert!(timed_out.is_timed_out(now));
        assert!(!timed_out.can_carry_payload(now));
    }

    /// Every path was cut at once, so every link is latched. One path comes
    /// back and echoes keepalives; the stream goes there, not into the links
    /// that are still silent, however much better those score.
    #[test]
    fn a_latched_link_that_proves_again_carries_before_its_silent_latched_siblings() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let config = ConfigSnapshot {
                mode,
                ..ConfigSnapshot::default()
            };
            let now = now_ms();
            let mut connections = rt.block_on(create_test_connections(3));
            for conn in connections.iter_mut() {
                conn.stall_latched_since_ms = now - 2_000;
                conn.last_received = Some(now - 4_000);
                conn.last_ack_or_rtt_sample_ms = now - 4_000;
            }
            connections[0].window = 60_000;

            // Nothing proves delivery yet: the gate fails open.
            assert_eq!(
                select_connection_idx(&mut connections, None, now, &config),
                Some(0),
                "{mode:?}: with every link silent the best score carries"
            );
            assert!(!connections.iter().any(|c| c.is_stall_gated()));

            // The path of link 2 answers a keepalive again.
            connections[2].last_received = Some(now);
            connections[2].last_ack_or_rtt_sample_ms = now;
            assert_eq!(
                select_connection_idx(&mut connections, Some(0), now, &config),
                Some(2),
                "{mode:?}: the link that proves delivery carries"
            );
            assert!(connections[2].stall_latched(), "still serving its dwell");
            assert!(connections[0].is_stall_gated() && connections[1].is_stall_gated());

            // It proves nothing more: the gate opens again.
            let later = now + config.stall_ack_stale_ms;
            for conn in connections.iter_mut() {
                conn.last_received = Some(now);
            }
            assert_eq!(
                select_connection_idx(&mut connections, Some(2), later, &config),
                Some(0),
                "{mode:?}: a proof that was not renewed holds no sibling"
            );
        }
    }

    #[test]
    fn test_enhanced_switches_immediately_when_clearly_better() {
        // Regression guard for the removed switch cooldown. Selection must be
        // free to re-decide on every packet: `get_score()` counts queued packets
        // as in-flight, so routing a packet de-prioritises its own link, and that
        // feedback loop is what bounds per-link queue depth. A time-based lock
        // would defer the switch below and let in-flight run away on link 0.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut connections = rt.block_on(create_test_connections(3));

        connections[0].in_flight_packets = 5; // Currently selected, lower score
        connections[1].in_flight_packets = 0; // Far better score
        connections[2].in_flight_packets = 10; // Lowest score

        let config = ConfigSnapshot {
            mode: SchedulingMode::Enhanced,
            quality_enabled: true,
            ..ConfigSnapshot::default()
        };

        // Immediately after having selected link 0, with no elapsed time at all.
        let result = select_connection_idx(&mut connections, Some(0), now_ms(), &config);
        assert_eq!(
            result,
            Some(1),
            "Enhanced mode must switch to a clearly better link with no time-based delay"
        );
    }

    #[test]
    fn test_enhanced_hysteresis_holds_when_gain_is_marginal() {
        // Switching is damped in score space, not time: a link that is better by
        // less than SWITCH_THRESHOLD (10%) does not win the packet.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut connections = rt.block_on(create_test_connections(3));

        // score = window / (in_flight + 1), so 20 vs 19 in flight is only a ~5%
        // improvement -- inside the hysteresis band.
        connections[0].in_flight_packets = 20; // currently selected
        connections[1].in_flight_packets = 19; // marginally better
        connections[2].in_flight_packets = 40; // clearly worse

        let config = ConfigSnapshot {
            mode: SchedulingMode::Enhanced,
            quality_enabled: true,
            ..ConfigSnapshot::default()
        };

        let result = select_connection_idx(&mut connections, Some(0), now_ms(), &config);
        assert_eq!(
            result,
            Some(0),
            "Enhanced mode should hold the current link when the alternative is <10% better"
        );
    }

    #[test]
    fn test_select_connection_idx_empty() {
        let mut conns: Vec<SrtlaConnection> = vec![];
        let config = ConfigSnapshot {
            mode: SchedulingMode::Enhanced,
            quality_enabled: false,
            ..ConfigSnapshot::default()
        };
        let result = select_connection_idx(&mut conns, None, 0, &config);
        assert_eq!(result, None);
    }
}
