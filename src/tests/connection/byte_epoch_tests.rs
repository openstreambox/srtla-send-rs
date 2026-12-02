//! Byte-counter epochs and the capture clock: what a consumer needs to turn two
//! snapshots' `bytes_sent_total` into the bytes sent between two known times.

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use srtla_core::connection::SrtlaConnection;
    use srtla_core::utils::now_ms;

    use crate::config::{ConfigSnapshot, DynamicConfig};
    use crate::control::dispatch;
    use crate::stats::{
        SNAPSHOT_CLOCK_MONOTONIC, SNAPSHOT_CLOCK_PROCESS, SharedStats, StatsSnapshot,
        sender_session_id,
    };
    use crate::telemetry_doc::build_telemetry_json_from_stats;
    use crate::test_helpers::create_test_connections;

    /// `CLOCK_MONOTONIC` read independently of the code under test.
    fn host_monotonic_ms() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) },
            0
        );
        ts.tv_sec as u64 * 1_000 + ts.tv_nsec as u64 / 1_000_000
    }

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("valid JSON")
    }

    #[tokio::test]
    async fn a_socket_replacement_keeps_the_byte_epoch_and_the_count() {
        let mut conns = create_test_connections(1).await;
        let now = now_ms();
        conns[0].queue_data_packet(&[0u8; 1316], Some(1), now);
        let epoch = conns[0].bytes_sent_epoch();
        let ack_epoch = conns[0].srtla_ack_epoch();

        conns[0].reset_for_reconnect(now + 1);

        assert_ne!(conns[0].srtla_ack_epoch(), ack_epoch, "a new socket");
        assert_eq!(
            conns[0].bytes_sent_epoch(),
            epoch,
            "the count carries on across the new socket, so its run does too"
        );
        assert_eq!(conns[0].session_bytes_sent(), 1316);
    }

    #[test]
    fn a_link_created_again_starts_a_new_byte_epoch() {
        // The constructor the sender's link setup uses.
        let ip = std::net::IpAddr::from([127, 0, 0, 1]);
        let link = |id| SrtlaConnection::new_registering(id, "wwan0".into(), ip, 0);
        let (a, b, again) = (link(0), link(1), link(0));
        let epochs = [
            a.bytes_sent_epoch(),
            b.bytes_sent_epoch(),
            again.bytes_sent_epoch(),
        ];
        assert!(epochs.iter().all(|&e| e != 0), "never zero: {epochs:?}");
        assert_ne!(epochs[0], epochs[1]);
        assert_ne!(epochs[0], epochs[2], "a recreated link never repeats one");
        assert_ne!(epochs[1], epochs[2]);
        assert_eq!(again.session_bytes_sent(), 0, "its count starts again");
    }

    #[tokio::test]
    async fn stats_pushes_and_the_document_carry_each_link_byte_epoch() {
        let conns = create_test_connections(2).await;
        let stats = SharedStats::new();
        stats.update(&conns, &ConfigSnapshot::default(), None, None, None);

        let pushed = json(&serde_json::to_string(&stats.push_snapshot()).unwrap());
        let file = json(&stats.build_telemetry_file());
        for (i, conn) in conns.iter().enumerate() {
            assert_eq!(
                pushed["links"][i]["bytes_sent_epoch"],
                conn.bytes_sent_epoch()
            );
            assert_eq!(
                file["connections"][i]["bytes_sent_epoch"],
                conn.bytes_sent_epoch()
            );
        }
    }

    #[tokio::test]
    async fn the_capture_time_is_the_host_monotonic_clock_at_the_sample() {
        let conns = create_test_connections(1).await;
        let stats = SharedStats::new();
        let before = host_monotonic_ms();
        stats.update(&conns, &ConfigSnapshot::default(), None, None, None);
        let after = host_monotonic_ms();

        let snapshot = stats.get();
        assert_eq!(snapshot.snapshot_clock, "monotonic");
        let sampled = snapshot.snapshot_mono_ms;
        assert!(
            (before..=after).contains(&sampled),
            "{before} <= {sampled} <= {after}"
        );
    }

    #[tokio::test]
    async fn the_capture_time_stays_put_across_publishes_until_the_next_sample() {
        let conns = create_test_connections(1).await;
        let stats = SharedStats::new();
        stats.update(&conns, &ConfigSnapshot::default(), None, None, None);
        let sampled = stats.get().snapshot_mono_ms;

        // Housekeeping stalls: the sink keeps publishing the same sample.
        let first = json(&build_telemetry_json_from_stats(1_000, &stats.get()));
        let second = json(&build_telemetry_json_from_stats(2_000, &stats.get()));
        let file = json(&stats.build_telemetry_file());
        let pushed = json(&serde_json::to_string(&stats.push_snapshot()).unwrap());

        assert_eq!(first["last_updated_ms"], 1_000);
        assert_eq!(
            second["last_updated_ms"], 2_000,
            "each publish is stamped anew"
        );
        for doc in [&first, &second, &file, &pushed] {
            assert_eq!(doc["snapshot_mono_ms"], sampled, "{doc}");
        }

        std::thread::sleep(Duration::from_millis(20));
        stats.update(&conns, &ConfigSnapshot::default(), None, None, None);
        let next = stats.get().snapshot_mono_ms;
        assert!(next >= sampled + 20, "a new sample, a new time: {next}");
    }

    #[test]
    fn a_process_clock_time_stays_out_of_the_document_even_when_nonzero() {
        let snapshot = StatsSnapshot {
            snapshot_mono_ms: 5_000,
            snapshot_clock: SNAPSHOT_CLOCK_PROCESS,
            ..StatsSnapshot::default()
        };
        let doc = build_telemetry_json_from_stats(1_000, &snapshot);
        assert!(!doc.contains("snapshot_mono_ms"), "{doc}");

        let host = StatsSnapshot {
            snapshot_clock: SNAPSHOT_CLOCK_MONOTONIC,
            ..snapshot
        };
        let doc = json(&build_telemetry_json_from_stats(1_000, &host));
        assert_eq!(doc["snapshot_mono_ms"], 5_000);
    }

    #[tokio::test]
    async fn get_stats_pushes_and_the_document_name_the_session_and_the_sample() {
        let conns = create_test_connections(2).await;
        let stats = SharedStats::new();
        stats.update(&conns, &ConfigSnapshot::default(), None, None, None);
        let sampled = stats.get().snapshot_mono_ms;

        let req = r#"{"jsonrpc":"2.0","id":1,"method":"get_stats"}"#;
        let response = dispatch(&DynamicConfig::new(), Some(&stats), None, req).unwrap();
        let live = json(&response.to_json())["result"].clone();
        let pushed = json(&serde_json::to_string(&stats.push_snapshot()).unwrap());
        let file = json(&stats.build_telemetry_file());

        let session = sender_session_id();
        assert_eq!(session.len(), 32, "{session}");
        assert!(session.bytes().all(|b| b.is_ascii_hexdigit()), "{session}");
        for doc in [&live, &pushed, &file] {
            assert_eq!(doc["sender_session_id"], session, "{doc}");
            assert_eq!(doc["snapshot_mono_ms"], sampled, "{doc}");
        }
        for doc in [&live, &pushed] {
            assert_eq!(doc["snapshot_clock"], "monotonic", "{doc}");
            for (i, conn) in conns.iter().enumerate() {
                assert_eq!(doc["links"][i]["bytes_sent_epoch"], conn.bytes_sent_epoch());
                assert_eq!(doc["links"][i]["bytes_accepted_total"], 0, "{doc}");
            }
        }
        for (i, conn) in conns.iter().enumerate() {
            assert_eq!(
                file["connections"][i]["bytes_sent_epoch"],
                conn.bytes_sent_epoch()
            );
            assert_eq!(file["connections"][i]["bytes_accepted_total"], 0, "{file}");
        }
    }

    #[tokio::test]
    async fn the_accepted_count_is_sampled_with_the_queued_one() {
        let mut conns = create_test_connections(1).await;
        conns[0].queue_data_packet(&[0u8; 1316], Some(1), now_ms());
        conns[0].note_bytes_accepted(1_000);
        let stats = SharedStats::new();
        stats.update(&conns, &ConfigSnapshot::default(), None, None, None);

        let link = &stats.get().links[0];
        assert_eq!(link.bytes_sent_total, 1_316);
        assert_eq!(link.bytes_accepted_total, 1_000);
        let file = json(&stats.build_telemetry_file());
        assert_eq!(file["connections"][0]["bytes_accepted_total"], 1_000);
    }

    #[test]
    fn one_process_has_one_session_id() {
        assert_eq!(
            SharedStats::new().get().sender_session_id,
            SharedStats::new().get().sender_session_id
        );
        assert_eq!(
            StatsSnapshot::default().sender_session_id,
            sender_session_id()
        );
    }

    #[test]
    fn nothing_sampled_yet_leaves_the_capture_time_out_of_the_document() {
        let stats = SharedStats::new();
        let pushed = json(&stats.to_json());
        assert_eq!(pushed["snapshot_clock"], "process", "no host sample yet");
        assert!(
            !stats.build_telemetry_file().contains("snapshot_mono_ms"),
            "another process could not compare it"
        );
    }
}
