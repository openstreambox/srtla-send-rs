//! A path that goes dead while its link stays associated, at field rates:
//! the wake keepalive that proves a healed link at once, the routing view of
//! the stall guard (`payload_gate`) and the per-incarnation delivery report a
//! consumer uses as a receipt that a link carries the stream.

#[cfg(test)]
mod tests {
    use srtla_core::config_snapshot::{SILENCE_PULL_FLOOR_MS, STALL_MIN_IN_FLIGHT_PACKETS};
    use srtla_core::connection::{PayloadGate, SrtlaConnection, SrtlaIncoming};
    use srtla_core::mode::SchedulingMode;
    use srtla_core::registration::SrtlaRegistrationManager;
    use srtla_core::utils::now_ms;
    use srtla_protocol::*;

    use crate::config::ConfigSnapshot;
    use crate::sender::{
        ClientDedup, SequenceTracker, apply_link_feedback, process_uplink_packet_at,
    };
    use crate::stats::SharedStats;
    use crate::test_helpers::create_test_connections;

    fn enhanced() -> ConfigSnapshot {
        ConfigSnapshot {
            mode: SchedulingMode::Enhanced,
            quality_enabled: true,
            ..ConfigSnapshot::default()
        }
    }

    /// A busy sibling that keeps hearing the receiver's SRT ACK stream: six
    /// more ACKs, the last at `now`.
    fn make_healthy_busy(conn: &mut SrtlaConnection, now: u64) {
        conn.in_flight_packets = STALL_MIN_IN_FLIGHT_PACKETS * 2;
        conn.last_ack_or_rtt_sample_ms = now;
        hear_ack_stream(conn, now);
    }

    /// Six SRT ACKs 20 ms apart on `conn`, the last at `until`: the stream the
    /// receiver sends down every link while media flows.
    fn hear_ack_stream(conn: &mut SrtlaConnection, until: u64) {
        for i in (0..6u64).rev() {
            conn.note_srt_ack_rx(until - i * 20);
        }
        conn.last_received = Some(until);
    }

    /// Route `n` first sends (`seq` up from `first`) onto `conn` at `at`.
    fn send_originals(conn: &mut SrtlaConnection, first: u32, n: u32, at: u64) {
        for seq in first..first + n {
            let mut pkt = [0u8; 16];
            pkt[..4].copy_from_slice(&seq.to_be_bytes());
            conn.queue_data_packet(&pkt, Some(seq), at);
        }
        let _ = conn.take_batch(at);
    }

    fn srt_ack() -> Vec<u8> {
        let mut pkt = SRT_TYPE_ACK.to_be_bytes().to_vec();
        pkt.resize(44, 0);
        pkt
    }

    async fn deliver_at(conn: &mut SrtlaConnection, data: &[u8], now: u64) -> SrtlaIncoming {
        let mut reg = SrtlaRegistrationManager::new();
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (instant_tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        process_uplink_packet_at(
            conn,
            &mut reg,
            &listener,
            &instant_tx,
            None,
            &mut ClientDedup::new(),
            data,
            now,
        )
        .await
        .unwrap()
    }

    /// Two registered links: 0 silent since `t - silent_for`, 1 busy and
    /// healthy at `t`. One selection pass at `t`.
    async fn silent_pair(silent_for: u64, t: u64) -> smallvec::SmallVec<SrtlaConnection, 4> {
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(20, t - 5_000);
        conns[0].last_ack_or_rtt_sample_ms = t - silent_for;
        conns[0].last_received = Some(t - silent_for);
        send_originals(&mut conns[0], 100, 12, t - silent_for);
        make_healthy_busy(&mut conns[1], t);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, t, &enhanced());
        conns
    }

    #[tokio::test]
    async fn a_held_out_link_that_hears_the_receiver_again_sends_a_keepalive_at_once() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
        conns[0].last_keepalive_sent = Some(t - 900);

        let incoming = deliver_at(&mut conns[0], &srt_ack(), t + 10).await;
        let ka = incoming
            .keepalive_send
            .expect("the first packet after the silence asks for a keepalive");
        assert_eq!(Keepalive::timestamp(&ka), Some(t + 10));

        // The next packet is not after a silence any more.
        let again = deliver_at(&mut conns[0], &srt_ack(), t + 20).await;
        assert!(again.keepalive_send.is_none());
    }

    #[tokio::test]
    async fn no_wake_keepalive_for_an_open_link_or_a_short_pause() {
        let t = now_ms();
        // Open: a link the guard does not hold keeps its housekeeping cadence.
        let mut conns = create_test_connections(1).await;
        conns[0].last_received = Some(t - 2_000);
        assert!(
            deliver_at(&mut conns[0], &srt_ack(), t)
                .await
                .keepalive_send
                .is_none()
        );

        // Held, but the gap was shorter than the silence floor.
        let mut conns = silent_pair(400, t).await;
        conns[0].last_received = Some(t + 10 - (SILENCE_PULL_FLOOR_MS - 1));
        conns[0].last_keepalive_sent = Some(t - 900);
        assert!(
            deliver_at(&mut conns[0], &srt_ack(), t + 10)
                .await
                .keepalive_send
                .is_none()
        );

        // Held and silent, and a keepalive went out a moment ago, during the
        // silence: its echo was lost with the rest, so the wake one still goes.
        let mut conns = silent_pair(400, t).await;
        conns[0].last_keepalive_sent = Some(t + 5);
        assert!(
            deliver_at(&mut conns[0], &srt_ack(), t + 10)
                .await
                .keepalive_send
                .is_some()
        );
    }

    #[tokio::test]
    async fn the_payload_gate_reports_pull_latch_and_release_with_their_start() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        let (gate, since) = conns[0].payload_gate();
        assert_eq!(gate, PayloadGate::Pulled("silence"));
        assert_eq!(since, t);
        assert_eq!(gate.as_str(), "pulled");
        assert_eq!(conns[1].payload_gate().0, PayloadGate::Open);
        assert!(conns[1].payload_gate().1 <= t, "open since it was created");

        // Still silent past the unproven-send floor: the pull escalates.
        let later = t + 1_200;
        make_healthy_busy(&mut conns[1], later);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, later, &enhanced());
        assert_eq!(
            conns[0].payload_gate(),
            (PayloadGate::Latched("silence pull"), later)
        );
        assert_eq!(conns[0].payload_gate().0.reason(), Some("silence pull"));

        // No healthy sibling (it timed out): the latched link carries, so it
        // reads open.
        let alone = later + 50;
        conns[1].last_received = Some(alone - 20_000);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, alone, &enhanced());
        assert!(conns[0].stall_latched());
        assert_eq!(conns[0].payload_gate(), (PayloadGate::Open, alone));
    }

    #[tokio::test]
    async fn a_silent_latch_rejoins_after_one_staleness_window_of_proof() {
        // A link latched while silent lost its path both ways: once its
        // keepalives echo again, one window of fresh proof readmits it.
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        let select_at = |conns: &mut smallvec::SmallVec<SrtlaConnection, 4>, at: u64| {
            make_healthy_busy(&mut conns[1], at);
            let _ = srtla_core::selection::select_connection_idx(conns, None, at, &enhanced());
        };
        select_at(&mut conns, t + 1_200);
        assert!(conns[0].stall_latched());

        let healed = t + 5_000;
        let window = conns[0].effective_stall_stale_ms(enhanced().stall_ack_stale_ms);
        let mut at = healed;
        while at <= healed + window + 50 {
            let ka = conns[0].keepalive_packet(at);
            conns[0].handle_keepalive_echo(&ka, at + 20);
            conns[0].last_received = Some(at + 20);
            select_at(&mut conns, at + 20);
            if at + 20 < healed + 20 + window {
                assert!(
                    conns[0].stall_latched(),
                    "released early at {}",
                    at - healed
                );
            }
            at += 250;
        }
        assert!(!conns[0].stall_latched(), "one window of proof readmits it");
    }

    #[tokio::test]
    async fn stale_echoes_after_silence_leave_the_rtt_sample_for_the_wake_echo() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        tick(&mut conns, t + 1_200);
        assert!(conns[0].stall_latched());
        conns[0].in_flight_packets = 0;

        let healed = t + 9_000;
        let old = conns[0].keepalive_packet(healed - 2_031);
        let newer = conns[0].keepalive_packet(healed - 1_030);
        let proof_before_heal = conns[0].last_ack_or_rtt_sample_ms;
        let wake = deliver_at(&mut conns[0], &old, healed)
            .await
            .keepalive_send
            .expect("the old echo wakes a new keepalive");
        deliver_at(&mut conns[0], &newer, healed + 1).await;
        assert_eq!(conns[0].rtt.prev_rtt_ms, 20.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, proof_before_heal);
        assert_eq!(conns[0].echoed_keepalive_sent_ms, 0);

        deliver_at(&mut conns[0], &wake, healed + 3).await;
        assert_eq!(conns[0].rtt.prev_rtt_ms, 3.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed + 3);
        assert_eq!(conns[0].echoed_keepalive_sent_ms, healed);
        tick(&mut conns, healed + 3);
        deliver_at(&mut conns[0], &wake, healed + 500).await;
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed + 3);
        tick(&mut conns, healed + 1_003);
        assert!(
            conns[0].stall_latched(),
            "one timely echo cannot release the latch"
        );

        let fresh = conns[0].keepalive_packet(healed + 1_003);
        deliver_at(&mut conns[0], &fresh, healed + 1_006).await;
        tick(&mut conns, healed + 1_006);
        assert!(!conns[0].stall_latched());
    }

    #[tokio::test]
    async fn an_over_budget_pre_wake_echo_leaves_the_rtt_sample_armed() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        let at = t + 1_200;
        make_healthy_busy(&mut conns[1], at);
        let config = ConfigSnapshot {
            negotiated_latency_ms: 80,
            ..enhanced()
        };
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, at, &config);
        assert!(conns[0].stall_latched());

        let healed = t + 9_000;
        let queued = conns[0].keepalive_packet(healed - 240);
        let old_proof = conns[0].last_ack_or_rtt_sample_ms;
        let wake = deliver_at(&mut conns[0], &queued, healed)
            .await
            .keepalive_send
            .unwrap();
        assert_eq!(conns[0].rtt.prev_rtt_ms, 20.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, old_proof);

        deliver_at(&mut conns[0], &wake, healed + 3).await;
        assert_eq!(conns[0].rtt.prev_rtt_ms, 3.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed + 3);
    }

    #[tokio::test]
    async fn a_second_silence_rejects_queued_echoes_and_accepts_a_slow_wake_echo() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        tick(&mut conns, t + 1_200);
        assert!(conns[0].stall_latched());

        let healed = t + 9_000;
        let zero_ms = conns[0].keepalive_packet(healed);
        deliver_at(&mut conns[0], &zero_ms, healed).await;
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed);
        assert_eq!(conns[0].rtt.prev_rtt_ms, 20.0);

        let out_of_order = Keepalive::encode(healed - 1);
        deliver_at(&mut conns[0], &out_of_order, healed + 1).await;
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed);

        let woke_again = healed + 4_000;
        let queued = conns[0].keepalive_packet(woke_again - 1_000);
        let wake = deliver_at(&mut conns[0], &queued, woke_again)
            .await
            .keepalive_send
            .unwrap();
        assert_eq!(conns[0].rtt.prev_rtt_ms, 20.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed);

        // An ACK and a queued reply arrive before the answer to the wake.
        // Neither supersedes the wake as a measurement.
        let queued_later = conns[0].keepalive_packet(woke_again + 200);
        let slow_reply = woke_again + 1_601;
        deliver_at(&mut conns[0], &srt_ack(), slow_reply - 1).await;
        deliver_at(&mut conns[0], &queued_later, slow_reply).await;
        deliver_at(&mut conns[0], &wake, slow_reply).await;
        assert_eq!(conns[0].rtt.prev_rtt_ms, 1_601.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, slow_reply);
    }

    #[tokio::test]
    async fn missed_acks_refresh_the_wake_after_a_shorter_second_gap() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        tick(&mut conns, t + 1_200);
        assert!(conns[0].stall_latched());

        let healed = t + 9_000;
        hear_ack_stream(&mut conns[0], healed);
        let first = conns[0].keepalive_packet(healed);
        deliver_at(&mut conns[0], &first, healed).await;
        tick(&mut conns, healed);
        tick(&mut conns, healed + 400);

        let woke_again = healed + 1_200;
        assert!(conns[0].missed_the_ack_stream(woke_again));
        let queued = conns[0].keepalive_packet(woke_again - 1_000);
        let wake = deliver_at(&mut conns[0], &queued, woke_again)
            .await
            .keepalive_send
            .unwrap();
        assert_eq!(conns[0].rtt.prev_rtt_ms, 20.0);
        assert_eq!(conns[0].last_ack_or_rtt_sample_ms, healed);
        tick(&mut conns, woke_again);
        assert!(!conns[0].is_recovering_latch());

        deliver_at(&mut conns[0], &wake, woke_again + 3).await;
        assert_eq!(conns[0].rtt.prev_rtt_ms, 3.0);
        tick(&mut conns, woke_again + 3);
        assert!(conns[0].is_recovering_latch());
    }

    #[tokio::test]
    async fn a_proven_rejoiner_can_carry_an_original_before_its_share_recovers() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        tick(&mut conns, t + 1_200);
        assert!(conns[0].stall_latched());

        conns[0].weak = true;
        conns[0].window = 24_000;
        conns[1].window = 8_000;
        let healed = t + 5_000;
        for offset in (0..=1_000).step_by(250) {
            let sent = healed + offset;
            let echo = sent + 20;
            let ka = conns[0].keepalive_packet(sent);
            conns[0].handle_keepalive_echo(&ka, echo);
            conns[0].last_received = Some(echo);
            tick(&mut conns, echo);
        }
        assert_eq!(conns[0].payload_gate(), (PayloadGate::Open, healed + 1_020));
        conns[0].in_flight_packets = 0;
        conns[1].in_flight_packets = 2;

        let mut path = crate::sender::ForwardingPath::default();
        let mut io = crate::test_helpers::create_test_conn_io_map(&conns);
        let mut last = Some(1);
        let mut tracker = SequenceTracker::new();
        let client = "127.0.0.1:12345".parse().unwrap();
        let at = healed + 1_441;
        conns[1].last_received = Some(at);
        conns[1].note_srtla_ack_arrival(10, at);
        let mut repair = [0u8; 16];
        repair[4] = 4;
        let returning_packets = conns[0].data_packets_queued_total();
        path.forward(
            &repair,
            client,
            &mut conns,
            &mut io,
            &mut last,
            &mut tracker,
            &enhanced(),
            at,
        )
        .await;
        assert_eq!(conns[0].data_packets_queued_total(), returning_packets);

        let mut original = [0u8; 16];
        original[3] = 1;
        path.forward(
            &original,
            client,
            &mut conns,
            &mut io,
            &mut last,
            &mut tracker,
            &enhanced(),
            at,
        )
        .await;
        assert_eq!(conns[0].delivery_counts().originals_sent, 13);
    }

    #[tokio::test]
    async fn the_delivery_report_counts_originals_this_links_acks_settle() {
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        let tracker = SequenceTracker::new();
        send_originals(&mut conns[0], 1_000, 30, t);
        // A retransmit and a probe are not originals.
        let mut rexmit = [0u8; 16];
        rexmit[..4].copy_from_slice(&1_000u32.to_be_bytes());
        rexmit[4..8].copy_from_slice(&0x0400_0000u32.to_be_bytes());
        conns[0].queue_data_packet(&rexmit, Some(1_000), t);
        conns[0].queue_probe_packet(&[0u8; 16], 5_000, t);
        let _ = conns[0].take_batch(t);

        // The receiver acks 1000..1020 except 1004 on link 0, and one of link
        // 0's sequences on link 1 (an ACK that arrived elsewhere).
        let mut on_0 = SrtlaIncoming::default();
        on_0.srtla_ack_numbers
            .extend((1_000..1_020).filter(|&s| s != 1_004));
        apply_link_feedback(0, &mut conns, &tracker, false, &on_0, t + 30);
        let mut on_1 = SrtlaIncoming::default();
        on_1.srtla_ack_numbers.push(1_025);
        apply_link_feedback(1, &mut conns, &tracker, false, &on_1, t + 31);

        let d = conns[0].delivery_counts();
        assert_eq!(d.originals_sent, 30);
        assert_eq!(d.originals_acked, 19);
        // 1004 is passed over (1015 and later were acked); 1020..1030 are open.
        assert_eq!(d.originals_settled, 20);
        assert_eq!(d.last_original_ack_ms, t + 30);
        assert_eq!(conns[1].delivery_counts().originals_acked, 0);

        let stats = SharedStats::new();
        stats.update(&conns, &enhanced(), None, None, None);
        let json = serde_json::to_value(stats.control_snapshot()).unwrap();
        assert_eq!(json["delivery_report"], 1);
        assert_eq!(json["sender_session_id"].as_str().unwrap().len(), 32);
        let (mono, clock) = crate::stats::host_monotonic_ms();
        let sampled = json["snapshot_mono_ms"].as_u64().unwrap();
        assert_eq!(json["snapshot_clock"], clock);
        if cfg!(unix) {
            // The host's CLOCK_MONOTONIC, which a same-host reader compares
            // with its own; elsewhere only this process's clock.
            assert_eq!(clock, "monotonic");
            assert!(
                sampled <= mono && mono - sampled < 5_000,
                "host CLOCK_MONOTONIC"
            );
        } else {
            assert_eq!(clock, "process");
            assert!(sampled <= mono, "process clock, non-decreasing");
        }
        // A link never held reports how long it has been open, from its
        // creation, not from the clock's anchor.
        let open_for = json["links"][1]["payload_gate_age_ms"].as_u64().unwrap();
        assert!(open_for < 60_000, "age since creation, got {open_for} ms");
        let link = &json["links"][0];
        assert_eq!(link["incarnation"], d.incarnation);
        assert_eq!(link["originals_sent_total"], 30);
        assert_eq!(link["originals_acked_total"], 19);
        assert_eq!(link["originals_settled_total"], 20);
        assert!(link["last_original_ack_age_ms"].is_u64());
        assert_eq!(link["payload_gate"], "open");
        assert!(link.get("payload_gate_reason").is_none());
        assert!(json["links"][1].get("last_original_ack_age_ms").is_none());
    }

    #[tokio::test]
    async fn re_registration_starts_a_new_incarnation() {
        let t = now_ms();
        let mut conns = create_test_connections(1).await;
        send_originals(&mut conns[0], 1, 5, t);
        let first = conns[0].delivery_counts().incarnation;

        // A repeated REG3 on a registered link changes nothing.
        conns[0].on_registered(t);
        assert_eq!(conns[0].delivery_counts().incarnation, first);
        assert_eq!(conns[0].delivery_counts().originals_sent, 5);

        conns[0].mark_for_recovery();
        conns[0].on_registered(t + 100);
        let second = conns[0].delivery_counts();
        assert_ne!(second.incarnation, first);
        assert_eq!(second.originals_sent, 0);

        conns[0].reset_for_reconnect(t + 200);
        assert_ne!(conns[0].delivery_counts().incarnation, second.incarnation);
    }

    #[tokio::test]
    async fn a_latched_link_that_proves_again_does_not_yield_to_a_pulled_sibling() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        let at = t + 1_200;
        make_healthy_busy(&mut conns[1], at);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, at, &enhanced());
        assert!(conns[0].stall_latched());

        // Link 0 heals and proves delivery again; then link 1 goes dark.
        let healed = at + 2_000;
        let ka = conns[0].keepalive_packet(healed);
        conns[0].handle_keepalive_echo(&ka, healed + 20);
        conns[0].last_received = Some(healed + 20);
        make_healthy_busy(&mut conns[1], healed + 20);
        let _ = srtla_core::selection::select_connection_idx(
            &mut conns,
            None,
            healed + 20,
            &enhanced(),
        );
        assert!(conns[0].stall_latched(), "still serving its dwell");

        let dark = healed + 400;
        conns[0].last_received = Some(dark - 10);
        conns[1].in_flight_packets = 0;
        conns[1].last_received = Some(dark - 300);
        conns[1].last_ack_or_rtt_sample_ms = dark - 300;
        send_originals(&mut conns[1], 5_000, 12, dark - 300);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, dark, &enhanced());
        assert_eq!(conns[1].silence_pulls(), 1, "link 1 is pulled");
        assert!(
            !conns[0].stall_gated,
            "the link that proves delivery again is usable, not held behind a pulled one"
        );
    }

    #[tokio::test]
    async fn a_latched_link_stays_out_while_its_sibling_is_only_pulled() {
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        let at = t + 1_200;
        make_healthy_busy(&mut conns[1], at);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, at, &enhanced());
        assert!(conns[0].stall_latched());

        // Link 1 now owes an ACK batch and has been silent for 300 ms.
        let later = at + 400;
        conns[1].in_flight_packets = 0;
        conns[1].last_received = Some(later - 300);
        conns[1].last_ack_or_rtt_sample_ms = later - 300;
        send_originals(&mut conns[1], 5_000, 12, later - 300);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, later, &enhanced());
        assert_eq!(
            conns[1].payload_gate().0,
            PayloadGate::Open,
            "the pulled link carries"
        );
        assert!(
            conns[0].stall_gated,
            "and the stream does not go back into the latched one"
        );
        assert_eq!(
            conns[0].payload_gate().0,
            PayloadGate::Latched("silence pull")
        );

        // Once every usable link is latched the gate fails open (link 1 has
        // no RTT baseline, so its pull escalates on the 3 s ceiling).
        let much_later = later + 3_500;
        let _ =
            srtla_core::selection::select_connection_idx(&mut conns, None, much_later, &enhanced());
        assert!(conns[1].stall_latched());
        assert!(!conns[0].stall_gated && !conns[1].stall_gated);
    }

    #[tokio::test]
    async fn ack_batching_does_not_stretch_the_silence_window() {
        // A link at 25 packets/s: the receiver's ten-packet SRTLA ACK batches
        // inflate the smoothed RTT to about 400 ms, while the path's recent
        // floor stays at 50 ms. Silence is judged on the path.
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        for i in 0..20u64 {
            conns[0].rtt.update_estimate(50, t - 3_000 + i * 10);
        }
        for i in 0..40u64 {
            conns[0].rtt.update_estimate(400, t - 2_000 + i * 20);
        }
        assert!(conns[0].get_smooth_rtt_ms() > 300.0);
        assert!(conns[0].silence_pull_window_ms(3_000) <= 250);
        conns[0].last_ack_or_rtt_sample_ms = t - 300;
        conns[0].last_received = Some(t - 300);
        send_originals(&mut conns[0], 100, 12, t - 600);
        make_healthy_busy(&mut conns[1], t);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, t, &enhanced());
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
    }

    #[tokio::test]
    async fn the_wake_keepalive_goes_out_on_the_links_socket() {
        use std::net::SocketAddr;
        use std::sync::Arc;

        use socket2::{Domain, Protocol, Socket, Type};

        use crate::config::DynamicConfig;
        use crate::net::{BatchUdpSocket, SourceIpBinder};
        use crate::sender::{ConnIo, ConnIoMap, UplinkPacket, handle_uplink_packet};

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = receiver.local_addr().unwrap();
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        socket.set_nonblocking(true).unwrap();
        let io = ConnIo::unmapped(
            Arc::new(BatchUdpSocket::new(socket, remote).unwrap()),
            Arc::new(SourceIpBinder),
            remote,
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        );
        let generation = io.socket.generation();

        let t = now_ms();
        let mut conns = silent_pair(400, now_ms()).await;
        assert!(conns[0].stall_gated);
        let mut conn_io = ConnIoMap::new();
        conn_io.insert(conns[0].conn_id, io);
        let config = DynamicConfig::new();
        let (instant_tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        handle_uplink_packet(
            UplinkPacket {
                conn_id: conns[0].conn_id,
                generation,
                bytes: smallvec::SmallVec::from_slice_copy(&srt_ack()),
            },
            &mut conns,
            &conn_io,
            &mut SrtlaRegistrationManager::new(),
            &instant_tx,
            &mut ClientDedup::new(),
            None,
            &listener,
            &mut SequenceTracker::new(),
            &enhanced(),
            &config,
        )
        .await;

        let mut buf = [0u8; 1500];
        let n = tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a keepalive reaches the receiver")
            .unwrap();
        let stamp = Keepalive::timestamp(&buf[..n]).expect("it is a keepalive");
        assert!(stamp >= t, "sent now, not the housekeeping one");
    }

    #[tokio::test]
    async fn a_new_srt_session_starts_a_new_incarnation() {
        // An encoder that reconnects numbers its packets from a new start that
        // can land behind the ledger's open tail; the report starts over.
        let t = now_ms();
        let mut conns = create_test_connections(1).await;
        send_originals(&mut conns[0], 1_000_000, 20, t);
        let before = conns[0].delivery_counts();
        conns[0].reset_srt_session();
        let after = conns[0].delivery_counts();
        assert_ne!(after.incarnation, before.incarnation);
        assert_eq!(after.originals_sent, 0);
        send_originals(&mut conns[0], 50, 20, t + 10);
        let mut ack = SrtlaIncoming::default();
        ack.srtla_ack_numbers.extend(50..60);
        apply_link_feedback(0, &mut conns, &SequenceTracker::new(), false, &ack, t + 40);
        assert_eq!(conns[0].delivery_counts().originals_acked, 10);
    }

    #[tokio::test]
    async fn a_short_return_pause_after_stale_proof_does_not_latch() {
        // Proof went 725 ms stale, then the return path pauses for 300 ms with
        // a full backlog: the pull takes the link out, the sibling's
        // cumulative ACK drains the backlog, and when the link speaks again
        // the pull lifts. Nothing latches, because the silence never reached
        // the escalation window, however old the proof was.
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(50, t - 2_000);
        conns[0].last_ack_or_rtt_sample_ms = t - 725;
        conns[0].last_received = Some(t);
        send_originals(&mut conns[0], 100, STALL_MIN_IN_FLIGHT_PACKETS as u32, t);
        let select_at = |conns: &mut smallvec::SmallVec<SrtlaConnection, 4>, at: u64| {
            make_healthy_busy(&mut conns[1], at);
            let _ = srtla_core::selection::select_connection_idx(conns, None, at, &enhanced());
        };
        select_at(&mut conns, t + 250);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
        conns[0].handle_srt_ack(100 + STALL_MIN_IN_FLIGHT_PACKETS - 1, t + 260, false);
        select_at(&mut conns, t + 275);
        assert!(
            !conns[0].stall_latched(),
            "proof 1 s old, silence only 275 ms"
        );
        conns[0].last_received = Some(t + 300);
        select_at(&mut conns, t + 300);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Open);
        assert_eq!(conns[0].stall_gate_events(), 0);
    }

    #[tokio::test]
    async fn the_stream_goes_to_the_latched_link_that_proves_again_not_to_a_pulled_one() {
        for mode in [SchedulingMode::Classic, SchedulingMode::Enhanced] {
            let config = ConfigSnapshot { mode, ..enhanced() };
            let t = now_ms();
            let mut conns = silent_pair(400, t).await;
            make_healthy_busy(&mut conns[1], t + 1_200);
            let _ =
                srtla_core::selection::select_connection_idx(&mut conns, None, t + 1_200, &config);
            assert!(conns[0].stall_latched());

            // Link 0 heals and proves; link 1 goes dark with a drained backlog.
            let healed = t + 3_200;
            let ka = conns[0].keepalive_packet(healed);
            conns[0].handle_keepalive_echo(&ka, healed + 20);
            conns[0].last_received = Some(healed + 20);
            make_healthy_busy(&mut conns[1], healed + 20);
            let _ = srtla_core::selection::select_connection_idx(
                &mut conns,
                None,
                healed + 20,
                &config,
            );
            let dark = healed + 400;
            conns[0].last_received = Some(dark - 10);
            conns[1].in_flight_packets = 0;
            conns[1].last_received = Some(dark - 300);
            conns[1].last_ack_or_rtt_sample_ms = dark - 300;
            send_originals(&mut conns[1], 5_000, 12, dark - 300);
            let chosen =
                srtla_core::selection::select_connection_idx(&mut conns, None, dark, &config);
            assert_eq!(chosen, Some(0), "{mode:?}: the proving link carries");
            assert!(conns[1].stall_gated, "{mode:?}: the pulled link waits");
        }
    }

    #[tokio::test]
    async fn a_latched_link_that_still_hears_the_receiver_keeps_probing_with_keepalives() {
        use srtla_core::config_snapshot::LATCHED_KEEPALIVE_SPACING_MS as SPACING;
        // A one-way cut: latched, but SRT ACKs keep arriving. Every
        // `SPACING` ms of them earns one keepalive, so the first proof after
        // the uplink heals is not a housekeeping tick away.
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        make_healthy_busy(&mut conns[1], t + 1_200);
        let _ =
            srtla_core::selection::select_connection_idx(&mut conns, None, t + 1_200, &enhanced());
        assert!(conns[0].stall_latched());
        conns[0].last_received = Some(t + 1_250);
        conns[0].last_keepalive_sent = Some(t + 1_250);
        let at = t + 1_260;
        assert!(
            deliver_at(&mut conns[0], &srt_ack(), at)
                .await
                .keepalive_send
                .is_none()
        );
        let at = t + 1_250 + SPACING;
        assert!(
            deliver_at(&mut conns[0], &srt_ack(), at)
                .await
                .keepalive_send
                .is_some()
        );
        assert!(
            deliver_at(&mut conns[0], &srt_ack(), at + 10)
                .await
                .keepalive_send
                .is_none()
        );
    }

    #[tokio::test]
    async fn proof_from_before_the_latch_does_not_start_its_recovery() {
        // A latched on a silent cut; its downlink alone comes back. Its last
        // proof is from before the cut and still inside the freshness window,
        // but it says nothing about the uplink: no recovery, and a pulled
        // sibling is not held for it.
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(20, t - 5_000);
        conns[0].last_ack_or_rtt_sample_ms = t;
        conns[0].last_received = Some(t);
        send_originals(&mut conns[0], 100, STALL_MIN_IN_FLIGHT_PACKETS as u32, t);
        let select_at = |conns: &mut smallvec::SmallVec<SrtlaConnection, 4>, at: u64| {
            make_healthy_busy(&mut conns[1], at);
            let _ = srtla_core::selection::select_connection_idx(conns, None, at, &enhanced());
        };
        select_at(&mut conns, t + 300);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
        select_at(&mut conns, t + 1_000);
        assert!(
            conns[0].stall_latched(),
            "a backlog pull latches on the 1 s window"
        );
        // Only the downlink returns; the last proof is 1.05 s old, inside the
        // 1.5 s freshness window, but older than the latch.
        // Its cumulative SRT ACK drains the backlog the sibling delivered.
        conns[0].last_received = Some(t + 1_050);
        conns[0].handle_srt_ack(100 + STALL_MIN_IN_FLIGHT_PACKETS - 1, t + 1_050, false);
        select_at(&mut conns, t + 1_050);
        assert!(conns[0].stall_latched());
        assert!(!conns[0].is_recovering_latch());
    }

    #[tokio::test]
    async fn a_newly_registered_link_reports_its_gate_age_from_creation() {
        let t = now_ms();
        let conn = SrtlaConnection::new_registering(
            9_999,
            "new".to_string(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            t,
        );
        let stats = SharedStats::new();
        stats.update(&[conn], &enhanced(), None, None, None);
        let json = serde_json::to_value(stats.control_snapshot()).unwrap();
        let age = json["links"][0]["payload_gate_age_ms"].as_u64().unwrap();
        assert!(age < 5_000, "age since creation, got {age} ms");
    }

    #[test]
    fn path_dwell_uses_measured_fast_floor_when_smoothing_overshoots() {
        let mut conn = SrtlaConnection::new_registering(
            1,
            "returning".to_owned(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            1,
        );
        assert_eq!(conn.path_stale_ms(3_000), 3_000, "no RTT samples yet");
        assert_eq!(conn.rtt.record_round_trip(10, 130), Some(120));
        for sent in [200, 450, 700] {
            assert_eq!(conn.rtt.record_round_trip(sent, sent + 2), Some(2));
        }
        assert_eq!(conn.get_smooth_rtt_ms(), 0.0);
        assert_eq!(conn.path_stale_ms(3_000), 1_000);
        assert_eq!(conn.path_stale_ms(800), 800);
    }

    #[tokio::test]
    async fn a_pull_grown_latch_rejoins_on_the_path_rtt_not_the_batch_inflated_one() {
        // At 30 packets/s the receiver's ten-packet ACK batches inflate the
        // smoothed RTT to ~750 ms while the path is 40 ms. A latch that grew
        // out of a silence pull rejoins after one staleness window judged on
        // the path (the 1 s floor), not four inflated round trips.
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        for i in 0..20u64 {
            conns[0].rtt.update_estimate(40, t - 2_000 + i * 10);
        }
        for i in 0..40u64 {
            conns[0].rtt.update_estimate(750, t - 1_500 + i * 20);
        }
        assert!(conns[0].effective_stall_stale_ms(3_000) >= 2_500);
        assert_eq!(conns[0].path_stale_ms(3_000), 1_000);
        // The pull escalates on the (inflated) staleness window, at most 3 s.
        make_healthy_busy(&mut conns[1], t + 3_500);
        let _ =
            srtla_core::selection::select_connection_idx(&mut conns, None, t + 3_500, &enhanced());
        assert!(conns[0].stall_latched());

        let healed = t + 5_000;
        let mut at = healed;
        while at <= healed + 1_300 {
            let ka = conns[0].keepalive_packet(at);
            conns[0].handle_keepalive_echo(&ka, at + 20);
            conns[0].last_received = Some(at + 20);
            make_healthy_busy(&mut conns[1], at + 20);
            let _ = srtla_core::selection::select_connection_idx(
                &mut conns,
                None,
                at + 20,
                &enhanced(),
            );
            at += 250;
        }
        assert!(
            !conns[0].stall_latched(),
            "released within about one 1 s window"
        );
    }

    /// Link 0 last heard something at `t0` (the end of an ACK stream when
    /// `hears`, a keepalive echo otherwise); link 1 is busy and keeps hearing
    /// the receiver. One selection pass at `t0` records what link 1 had heard.
    async fn quiet_pair(t0: u64, hears: bool) -> smallvec::SmallVec<SrtlaConnection, 4> {
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(20, t0 - 5_000);
        conns[0].last_ack_or_rtt_sample_ms = t0;
        if hears {
            hear_ack_stream(&mut conns[0], t0);
        } else {
            conns[0].last_received = Some(t0);
        }
        make_healthy_busy(&mut conns[1], t0);
        let _ = srtla_core::selection::select_connection_idx(&mut conns, None, t0, &enhanced());
        conns
    }

    /// Link 1 hears more of the ACK stream and a selection pass runs.
    fn tick(conns: &mut smallvec::SmallVec<SrtlaConnection, 4>, at: u64) {
        make_healthy_busy(&mut conns[1], at);
        select_at(conns, at);
    }

    fn select_at(conns: &mut smallvec::SmallVec<SrtlaConnection, 4>, at: u64) {
        let _ = srtla_core::selection::select_connection_idx(conns, None, at, &enhanced());
    }

    #[tokio::test]
    async fn a_quiet_link_that_misses_the_ack_stream_is_held_before_any_burst() {
        // Link 0 carries nothing. Once it has been silent for the silence
        // window while link 1 heard the receiver's SRT ACKs, its path is gone:
        // it is pulled until it speaks, without escalating.
        let t = now_ms();
        let mut conns = quiet_pair(t, true).await;
        tick(&mut conns, t + 100);
        tick(&mut conns, t + 300);
        assert!(conns[0].acks_missed() >= 6);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));

        make_healthy_busy(&mut conns[1], t + 3_000);
        select_at(&mut conns, t + 3_000);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
        assert!(!conns[0].stall_latched(), "a quiet pull never latches");

        conns[0].last_received = Some(t + 3_010);
        make_healthy_busy(&mut conns[1], t + 3_010);
        select_at(&mut conns, t + 3_010);
        assert_eq!(
            conns[0].payload_gate().0,
            PayloadGate::Open,
            "it lifts when the link speaks"
        );

        // Missed the stream long enough, but not yet silent for the window.
        let mut conns = quiet_pair(t, true).await;
        tick(&mut conns, t + 100);
        tick(&mut conns, t + 200);
        assert!(conns[0].acks_missed() >= 5);
        assert!(!conns[0].stall_gated, "silent 200 ms, window 250 ms");

        // A link that lives on keepalive echoes is never judged quiet.
        let mut conns = quiet_pair(t, false).await;
        make_healthy_busy(&mut conns[1], t + 2_000);
        select_at(&mut conns, t + 2_000);
        assert!(!conns[0].stall_gated, "no ACK stream evidence");

        // One stray SRT ACK is not the stream.
        let mut conns = quiet_pair(t, false).await;
        conns[0].note_srt_ack_rx(t);
        make_healthy_busy(&mut conns[1], t + 2_000);
        select_at(&mut conns, t + 2_000);
        assert!(!conns[0].stall_gated, "a single SRT ACK is not the stream");

        // A keepalive echo 10 ms after the stream does not hide it.
        let mut conns = quiet_pair(t, true).await;
        conns[0].last_received = Some(t + 10);
        select_at(&mut conns, t + 10);
        tick(&mut conns, t + 100);
        tick(&mut conns, t + 300);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
    }

    #[tokio::test]
    async fn silence_that_every_link_shares_pulls_nothing() {
        // An encoder pause, or the receiver holding its cumulative ACK for a
        // lost packet: no SRT ACK reaches any link. However long link 0 is
        // silent, and even with one packet of its own unanswered from before
        // the pause, nothing was missed.
        let t = now_ms();
        let mut conns = quiet_pair(t, true).await;
        send_originals(&mut conns[0], 100, 1, t - 5);
        conns[1].last_received = Some(t + 280);
        conns[1].last_ack_or_rtt_sample_ms = t + 280;
        select_at(&mut conns, t + 300);
        assert_eq!(conns[0].acks_missed(), 0);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Open);
        assert_eq!(conns[0].silence_pulls(), 0);

        // Media resumes: link 1 gets the first broadcast ACK 40 ms before link
        // 0's copy arrives. One ACK is within the path skew, not a lost path.
        conns[1].note_srt_ack_rx(t + 310);
        conns[1].last_received = Some(t + 310);
        select_at(&mut conns, t + 320);
        assert_eq!(conns[0].acks_missed(), 1);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Open);
        conns[0].note_srt_ack_rx(t + 350);
        conns[0].last_received = Some(t + 350);
        select_at(&mut conns, t + 360);
        assert_eq!(conns[0].acks_missed(), 0);
        assert_eq!(conns[0].silence_pulls(), 0);
    }

    #[tokio::test]
    async fn a_trickle_onto_a_link_that_missed_the_ack_stream_is_pulled_after_one_packet() {
        // The reviewer's timelines, 20 ms path: a link that heard the stream
        // is cut; a 15 packets/s spill starts at +150 ms or +350 ms. Its first
        // packet counts once its feedback time is up; the quiet rule already
        // holds it once it has missed the stream for the silence window.
        let t = now_ms();
        for spill_at in [150u64, 350] {
            let mut conns = quiet_pair(t, true).await;
            make_healthy_busy(&mut conns[1], t + spill_at - 10);
            select_at(&mut conns, t + spill_at - 10);
            send_originals(&mut conns[0], 100, 1, t + spill_at);
            let by = (t + spill_at + 110).max(t + 260);
            make_healthy_busy(&mut conns[1], by);
            select_at(&mut conns, by);
            assert!(
                conns[0].stall_gated,
                "spill at +{spill_at} ms, by +{} ms",
                by - t
            );
        }

        // A stream, a 210 ms gap, one more ACK, then the cut: one late ACK
        // does not erase the evidence.
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(20, t - 5_000);
        hear_ack_stream(&mut conns[0], t - 210);
        conns[0].note_srt_ack_rx(t);
        conns[0].last_received = Some(t);
        conns[0].last_ack_or_rtt_sample_ms = t;
        make_healthy_busy(&mut conns[1], t);
        select_at(&mut conns, t);
        send_originals(&mut conns[0], 100, 1, t + 150);
        tick(&mut conns, t + 100);
        tick(&mut conns, t + 260);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));

        // Five ACKs spread over more than the window are not a stream, and an
        // echo 250 ms after the stream still counts as hearing it.
        let mut conns = quiet_pair(t, false).await;
        for i in 0..5u64 {
            conns[0].note_srt_ack_rx(t - (4 - i) * 300);
        }
        make_healthy_busy(&mut conns[1], t + 600);
        select_at(&mut conns, t + 600);
        assert!(
            !conns[0].stall_gated,
            "five ACKs over 1.2 s are not the stream"
        );
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(20, t - 5_000);
        hear_ack_stream(&mut conns[0], t - 250);
        conns[0].last_received = Some(t);
        make_healthy_busy(&mut conns[1], t);
        select_at(&mut conns, t);
        tick(&mut conns, t + 100);
        tick(&mut conns, t + 300);
        assert_eq!(
            conns[0].payload_gate().0,
            PayloadGate::Pulled("silence"),
            "an echo within 500 ms of the stream keeps the evidence"
        );
    }

    #[tokio::test]
    async fn one_echo_after_a_cut_does_not_readmit_a_path_that_went_dark_again() {
        // A pull-grown latch: one echo starts its recovery, then the path is
        // dark again. When the one-window dwell has run, that echo is still
        // inside the freshness window, but it was never renewed.
        let t = now_ms();
        let mut conns = silent_pair(400, t).await;
        make_healthy_busy(&mut conns[1], t + 1_200);
        select_at(&mut conns, t + 1_200);
        assert!(conns[0].stall_latched());
        let blip = t + 3_000;
        let ka = conns[0].keepalive_packet(blip);
        conns[0].handle_keepalive_echo(&ka, blip + 20);
        conns[0].last_received = Some(blip + 20);
        make_healthy_busy(&mut conns[1], blip + 20);
        select_at(&mut conns, blip + 20);
        assert!(conns[0].is_recovering_latch());
        for at in [blip + 600, blip + 1_100, blip + 1_400] {
            make_healthy_busy(&mut conns[1], at);
            select_at(&mut conns, at);
            assert!(
                conns[0].stall_latched(),
                "released at +{} ms on one echo",
                at - blip
            );
        }
    }

    #[tokio::test]
    async fn copies_still_in_transit_on_a_longer_path_are_not_missed() {
        // Link 0 is on a 240 ms path, link 1 on a short one. After a shared
        // pause link 1 hears five ACKs; link 0's copies are still on their
        // way. They count as missed only once the first is more than link 0's
        // path RTT and 50 ms old.
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(240, t - 5_000);
        hear_ack_stream(&mut conns[0], t);
        conns[0].last_ack_or_rtt_sample_ms = t;
        hear_ack_stream(&mut conns[1], t);
        select_at(&mut conns, t);
        for (i, at) in [600u64, 620, 640, 660, 680].into_iter().enumerate() {
            conns[1].note_srt_ack_rx(t + at);
            conns[1].last_received = Some(t + at);
            select_at(&mut conns, t + at);
            assert_eq!(conns[0].acks_missed(), i as u64 + 1);
        }
        select_at(&mut conns, t + 690);
        assert!(
            !conns[0].stall_gated,
            "five copies in transit on a 240 ms path are not missed yet"
        );
        // Its copies never arrive: past its path RTT and 50 ms after the
        // first (+600 + 290 ms), the link has missed the stream.
        tick(&mut conns, t + 880);
        assert!(!conns[0].stall_gated, "allowance not yet over at +880 ms");
        tick(&mut conns, t + 895);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
    }

    #[tokio::test]
    async fn withdrawing_a_sibling_does_not_hide_what_the_others_hear() {
        let t = now_ms();
        let mut conns = create_test_connections(3).await;
        conns[0].rtt.update_estimate(20, t - 5_000);
        hear_ack_stream(&mut conns[0], t);
        conns[0].last_ack_or_rtt_sample_ms = t;
        for i in 0..200u64 {
            conns[1].note_srt_ack_rx(t - 10_000 + i * 10);
        }
        hear_ack_stream(&mut conns[1], t);
        hear_ack_stream(&mut conns[2], t);
        select_at(&mut conns, t);
        // Link 1 is withdrawn, taking its lifetime count with it.
        conns.remove(1);
        for at in [50u64, 100, 150, 200, 260] {
            make_healthy_busy(&mut conns[1], t + at);
            select_at(&mut conns, t + at);
        }
        assert!(conns[0].acks_missed() >= 5, "counted from the re-baseline");
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
    }

    #[tokio::test]
    async fn a_trickle_pull_is_a_loaded_pull_that_can_latch() {
        // The one-packet arm makes the pull a loaded one: a link cut while it
        // carried a trickle latches on the 1.5 s floor, unlike a quiet pull.
        let t = now_ms();
        let mut conns = quiet_pair(t, true).await;
        send_originals(&mut conns[0], 100, 1, t + 50);
        tick(&mut conns, t + 100);
        tick(&mut conns, t + 260);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
        tick(&mut conns, t + 1_600);
        assert!(conns[0].stall_latched(), "a loaded pull escalates");
        assert_eq!(
            conns[0].payload_gate().0,
            PayloadGate::Latched("silence pull")
        );
    }

    #[tokio::test]
    async fn a_long_path_cut_while_the_stream_flows_is_judged_from_the_cut() {
        // Link 0 on a 240 ms path is cut at +0 ms while link 1 keeps
        // streaming: link 1's ACKs from +40 ms on are missed. Link 0 is out of
        // the rotation once its silence window (2 x 240 ms) has run from the
        // cut, so no original can reach it after +480 ms.
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(240, t - 5_000);
        hear_ack_stream(&mut conns[0], t);
        conns[0].last_ack_or_rtt_sample_ms = t;
        hear_ack_stream(&mut conns[1], t);
        select_at(&mut conns, t);
        let mut at = 40;
        while at < 480 {
            tick(&mut conns, t + at);
            assert!(!conns[0].stall_gated, "silent {at} ms, window 480 ms");
            at += 40;
        }
        tick(&mut conns, t + 485);
        assert_eq!(conns[0].payload_gate().0, PayloadGate::Pulled("silence"));
    }

    #[tokio::test]
    async fn a_short_shared_pause_on_a_long_path_pulls_nothing() {
        // Link 0 on a 240 ms path last heard an ACK at +0 ms; media pauses on
        // every link and resumes at +385 ms. Link 1 (20 ms) hears five ACKs
        // from +385 to +465 ms; link 0's copies are due about 110 ms later.
        // Nothing is pulled while they are in transit, and once they land the
        // count starts over.
        let t = now_ms();
        let mut conns = create_test_connections(2).await;
        conns[0].rtt.update_estimate(240, t - 5_000);
        hear_ack_stream(&mut conns[0], t);
        conns[0].last_ack_or_rtt_sample_ms = t;
        hear_ack_stream(&mut conns[1], t);
        select_at(&mut conns, t);
        for at in [385u64, 405, 425, 445, 465] {
            conns[1].note_srt_ack_rx(t + at);
            conns[1].last_received = Some(t + at);
            select_at(&mut conns, t + at);
        }
        for at in [480u64, 490] {
            select_at(&mut conns, t + at);
            assert!(!conns[0].stall_gated, "+{at} ms: copies still in transit");
        }
        hear_ack_stream(&mut conns[0], t + 495);
        select_at(&mut conns, t + 500);
        assert_eq!(conns[0].acks_missed(), 0);
        assert_eq!(conns[0].silence_pulls(), 0);
    }
}
