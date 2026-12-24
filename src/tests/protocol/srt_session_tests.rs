//! The encoder opening a new SRT session resets every link's cumulative ACK
//! state, so a new ISN behind the old session's highest ACK cannot freeze
//! ACK processing.

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use smallvec::SmallVec;
    use srtla_core::registration::SrtlaRegistrationManager;
    use srtla_core::seq::NO_ACK_YET;

    use crate::config::DynamicConfig;
    use crate::sender::{
        ClientDedup, ForwardingPath, SequenceTracker, UplinkPacket, handle_uplink_packet,
        note_srt_session_start,
    };
    use crate::test_helpers::{create_test_conn_io_map, create_test_connections};

    /// A caller induction as libsrt sends it, built by hand because the
    /// protocol crate's handshake builder is private to its tests.
    fn caller_induction(isn: u32) -> Vec<u8> {
        let mut pkt = vec![0u8; 64];
        pkt[0..2].copy_from_slice(&srtla_protocol::SRT_TYPE_HANDSHAKE.to_be_bytes());
        pkt[16..20].copy_from_slice(&4u32.to_be_bytes());
        pkt[24..28].copy_from_slice(&isn.to_be_bytes());
        pkt[36..40].copy_from_slice(&1u32.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn new_srt_session_resets_every_link() {
        let mut connections = create_test_connections(3).await;
        for conn in connections.iter_mut() {
            conn.register_packet(10, 1_000);
            conn.handle_srt_ack(10, 1_040, false);
            assert_eq!(conn.highest_acked_seq, 10);
            conn.register_packet(11, 1_050);
            assert_eq!(conn.in_flight_packets, 1);
            #[cfg(unix)]
            conn.queue_resend_copy(&[0; 64], 1_055);
            #[cfg(not(unix))]
            conn.queue_data_packet(&[0; 64], Some(11), 1_055);
            assert!(conn.has_queued_packets());
        }

        let pkt = caller_induction(0x0abc_def0);
        assert_eq!(
            srtla_protocol::ControlPacket::parse_session_start(&pkt),
            Some(0x0abc_def0)
        );

        let mut last = Some(0x0123_4567);
        let mut seq_tracker = SequenceTracker::new();
        seq_tracker.insert(10, connections[0].conn_id, 1_000);
        #[cfg(unix)]
        seq_tracker.keep_payload(10, &[3; 64]);
        assert!(note_srt_session_start(
            0x0abc_def0,
            &mut connections,
            &mut last,
            &mut seq_tracker,
        ));
        for conn in &connections {
            assert_eq!(conn.highest_acked_seq, NO_ACK_YET);
            assert!(conn.packet_log.is_empty());
            assert_eq!(conn.in_flight_packets, 0);
            assert!(!conn.has_queued_packets());
        }
        assert_eq!(last, Some(0x0abc_def0));
        assert_eq!(seq_tracker.get(10, 1_060), None);
        #[cfg(unix)]
        assert!(seq_tracker.payload(10).is_none());

        // The encoder resends its induction until answered. A repeat of the
        // same ISN is the same session.
        seq_tracker.insert(12, connections[0].conn_id, 1_070);
        connections[0].queue_data_packet(&[0; 64], Some(12), 1_070);
        assert!(!note_srt_session_start(
            0x0abc_def0,
            &mut connections,
            &mut last,
            &mut seq_tracker,
        ));
        assert_eq!(seq_tracker.get(12, 1_080), Some(connections[0].conn_id));
        assert!(connections[0].has_queued_packets());
    }

    /// An SRT ACK for the caller's socket `socket`: all before `seq` arrived.
    fn srt_ack(socket: u32, seq: u32) -> Vec<u8> {
        let mut pkt = vec![0u8; 44];
        pkt[0..2].copy_from_slice(&srtla_protocol::SRT_TYPE_ACK.to_be_bytes());
        pkt[12..16].copy_from_slice(&socket.to_be_bytes());
        pkt[16..20].copy_from_slice(&seq.to_be_bytes());
        pkt
    }

    /// The receiver keeps a session the encoder has given up until its idle
    /// timeout, and repeats the last ACK for as long. After a cut of a few
    /// seconds that ACK reaches the sender behind the next session's start.
    #[tokio::test]
    async fn a_late_ack_of_the_previous_session_leaves_the_new_one_alone() {
        const OLD_SOCKET: u32 = 0x0101;
        const NEW_SOCKET: u32 = 0x0202;
        const ISN: u32 = 1_000;

        let mut connections = create_test_connections(2).await;
        let mut conn_io = create_test_conn_io_map(&connections);
        let mut seq_tracker = SequenceTracker::new();
        let mut path = ForwardingPath::default();
        let mut last_selected = None;
        let config = DynamicConfig::new();
        let mut reg = SrtlaRegistrationManager::new();
        let mut dedup = ClientDedup::new();
        let (instant_tx, _instant_rx) = tokio::sync::mpsc::unbounded_channel();
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let now = srtla_core::utils::now_ms();

        let mut at = now;
        for (port, isn, socket) in [(4_001, 900_000, OLD_SOCKET), (4_002, ISN, NEW_SOCKET)] {
            let mut induction = caller_induction(isn);
            induction[40..44].copy_from_slice(&socket.to_be_bytes());
            path.forward(
                &induction,
                SocketAddr::from(([127, 0, 0, 1], port)),
                &mut connections,
                &mut conn_io,
                &mut last_selected,
                &mut seq_tracker,
                &config.snapshot(),
                at,
            )
            .await;
            at += 2_000;
        }

        let mut in_flight = Vec::new();
        for ack in [srt_ack(OLD_SOCKET, 900_500), srt_ack(NEW_SOCKET, ISN + 10)] {
            handle_uplink_packet(
                UplinkPacket {
                    conn_id: connections[0].conn_id,
                    generation: conn_io[&connections[0].conn_id].socket.generation(),
                    bytes: SmallVec::from_slice_copy(&ack),
                },
                &mut connections,
                &conn_io,
                &mut reg,
                &instant_tx,
                &mut dedup,
                None,
                &listener,
                &mut seq_tracker,
                &config.snapshot(),
                &config,
            )
            .await;
            if in_flight.is_empty() {
                for seq in ISN..ISN + 10 {
                    connections[1].queue_data_packet(&[0; 64], Some(seq), at);
                }
                let _ = connections[1].take_batch(at);
            }
            in_flight.push(connections[1].in_flight_packets);
        }
        assert_eq!(in_flight, [10, 0], "sent in the new session, then ACKed");
    }
}
