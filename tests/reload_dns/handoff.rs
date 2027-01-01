use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use srtla_protocol::{
    Keepalive, MIN_CONTROL_PKT_LEN, REG2_TIMEOUT, SRTLA_TYPE_REG_ERR, SRTLA_TYPE_REG_NGP,
    SRTLA_TYPE_REG2, SRTLA_TYPE_REG3,
};

use super::fixture::{Fixture, IPV4, PAYLOAD, eventually};

const REPLACEMENT: &str = "127.0.0.2\n";
const NEW_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const STANDBY_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

fn check_kept(s: &Value, weight: u64) {
    assert_eq!(s["total_links"], 1);
    assert_eq!(s["active_links"], 1);
    assert_eq!(s["links"][0]["link_id"], "incumbent");
    assert_eq!(s["links"][0]["weight"], weight);
}

#[test]
fn mapped_handoff_times_out_without_losing_data_and_same_rows_can_retry() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.data(801, old);
    f.wait_stats(|s| s["session_bytes_sent"] == PAYLOAD);

    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);
    f.data(802, old);
    let held = f.wait_stats(|s| s["session_bytes_sent"] == 2 * PAYLOAD);
    check_kept(&held, 1);
    assert_eq!(held["bind_map_status"], json!({"state":"active"}));
    let file = f.file_stats(|s| s["bytes_sent_total"] == 2 * PAYLOAD);
    assert_eq!(file["connections"][0]["link_id"], "incumbent");
    assert_eq!(file["bind_map_status"]["state"], "active");
    f.expect_no_data();

    let refused = f.wait_stats(|s| s["bind_map_status"]["state"] == "degraded");
    check_kept(&refused, 1);
    assert_eq!(refused["bind_map_status"], json!({"state":"degraded"}));
    assert_eq!(refused["disposition"]["state"], "retained_last_valid");
    f.confirm(staged);
    f.data(803, old);
    f.expect_no_data();
    let refusal_file = f.file_stats(|s| s["bytes_sent_total"] == 3 * PAYLOAD);
    assert_eq!(refusal_file["disposition"]["state"], "retained_last_valid");
    assert_eq!(refusal_file["connections"][0]["link_id"], "incumbent");
    let failed_log = f.log();
    assert!(failed_log.contains("handoff registration timed out"));
    assert!(!failed_log.contains("connection changes applied successfully"));

    // Reusing the incumbent's generation and digest with different rows is
    // still a conflict: the timed-out replacement did not become the baseline.
    f.write_map(IPV4, 1, &["not-incumbent"]);
    f.hup();
    let still_generation_one = f.wait_stats(|s| s["bind_map_status"]["reason"] == "malformed");
    check_kept(&still_generation_one, 1);

    // Restore the byte-identical requested pair, then signal once more.
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let fresh = f.replacement_reg2(&group, NEW_IP);
    f.confirm(fresh);
    f.keepalive_peer(fresh);
    let applied = f.wait_stats(|s| s["links"][0]["link_id"] == "replacement");
    assert_eq!(applied["bind_map_status"]["state"], "active");
    assert_eq!(applied["active_links"], 1);
    f.data(804, fresh);
    assert_eq!(
        f.wait_stats(|s| s["session_bytes_sent"] == 4 * PAYLOAD)["total_links"],
        1
    );
    assert_eq!(f.log().matches("REG1 → uplink").count(), 1);
}

#[test]
fn a_join_request_that_gets_no_answer_is_sent_again() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (_, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();

    // The first packet from a new address is the one a network loses most often.
    let lost = f.replacement_reg2(&group, NEW_IP);
    let again = f.replacement_reg2(&group, NEW_IP);
    assert_eq!(again, lost, "the staged socket itself asks again");

    f.confirm(again);
    f.keepalive_peer(again);
    let applied = f.wait_stats(|s| s["links"][0]["link_id"] == "replacement");
    assert_eq!(applied["active_links"], 1);
    assert_eq!(applied["bind_map_status"]["state"], "active");
    f.data(861, again);
}

#[test]
fn a_newer_adopted_refusal_fences_staged_registration() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    other
        .send_to(&SRTLA_TYPE_REG3.to_be_bytes(), staged)
        .unwrap();
    f.data(811, old);
    check_kept(&f.wait_stats(|s| s["session_bytes_sent"] == PAYLOAD), 1);

    fs::remove_file(f.path("map")).unwrap();
    f.hup();
    let refused = f.wait_stats(|s| s["bind_map_status"]["reason"] == "missing_file");
    check_kept(&refused, 1);
    f.confirm(staged);
    f.data(812, old);
    let after = f.wait_stats(|s| s["session_bytes_sent"] == 2 * PAYLOAD);
    check_kept(&after, 1);
    assert_eq!(after["bind_map_status"]["reason"], "missing_file");
    f.expect_no_data();
    assert!(!f.log().contains("connection changes applied successfully"));
}

#[test]
fn shutdown_drops_a_pending_mapped_handoff() {
    let mut f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    f.replacement_reg2(&group, NEW_IP);
    f.data(821, old);
    f.shutdown();
    assert!(!f.path("stats").exists());
    assert!(!f.log().contains("connection changes applied successfully"));
}

#[test]
fn padded_relay_refusal_retains_the_old_link_without_waiting_for_timeout() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);

    f.padded_reply(staged, SRTLA_TYPE_REG_ERR);
    let refused = f.wait_stats(|s| s["disposition"]["state"] == "retained_last_valid");
    check_kept(&refused, 1);
    f.data(841, old);
    assert!(
        f.log().contains("refused staged REG2"),
        "the relay explicitly refused; sender reported a timeout instead: {}",
        f.log()
    );
}

#[test]
fn only_a_reply_to_a_keepalive_sent_after_the_reload_drops_a_link() {
    for answers_after in [false, true] {
        let f = Fixture::spawn(true, "127.0.0.1\n127.0.0.3\n", &["incumbent", "standby"]);
        let (_, group) = f.register_group();
        let standby = f.replacement_reg2(&group, STANDBY_IP);
        f.confirm(standby);
        let (earlier, _) = f.recv_from(Duration::from_secs(3), |packet, peer| {
            peer == standby && Keepalive::is_keepalive(packet)
        });

        f.write_map("127.0.0.3\n", 2, &["standby"]);
        f.hup();
        f.wait_log("waiting for a replacement to deliver");
        // Its path may have died after this one left.
        f.send_to_peer(&earlier, standby);
        assert_eq!(f.wait_next_stats(|_| true)["total_links"], 2);
        if answers_after {
            f.keepalive_peer(standby);
            let applied = f.wait_stats(|s| s["total_links"] == 1);
            assert_eq!(applied["links"][0]["link_id"], "standby");
            assert_eq!(applied["bind_map_status"]["state"], "active");
        } else {
            let refused = f.wait_stats(|s| s["disposition"]["state"] == "retained_last_valid");
            assert_eq!(refused["total_links"], 2);
        }
    }
}

#[test]
fn a_kept_link_that_is_still_joining_is_waited_for() {
    let f = Fixture::spawn(true, "127.0.0.1\n127.0.0.3\n", &["incumbent", "standby"]);
    let (_, group) = f.register_group();
    let standby = f.replacement_reg2(&group, STANDBY_IP);

    f.write_map("127.0.0.3\n", 2, &["standby"]);
    f.hup();
    f.wait_log("waiting for a replacement to deliver");
    f.confirm(standby);
    f.keepalive_peer(standby);
    let applied = f.wait_stats(|s| s["total_links"] == 1);
    assert_eq!(applied["links"][0]["link_id"], "standby");
}

#[test]
fn losing_the_old_adapter_does_not_discard_a_join_in_flight() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (_, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);
    f.unplug_ipv4_loopback();
    // The failing DATA send is how the sender learns the adapter is gone.
    f.send_data(870);
    f.wait_log("egress fault interface_gone");
    f.wait_stats(|s| s["active_links"] == 0);

    f.confirm(staged);
    f.keepalive_peer(staged);
    let applied = f.wait_stats(|s| s["active_links"] == 1);
    assert_eq!(applied["links"][0]["link_id"], "replacement");
    // The socket that asked is the one that carries: no rebuild, no second join.
    f.data(871, staged);
}

#[test]
fn replacements_that_lose_the_handoff_race_are_joined_after_commit() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    f.register_group();
    f.write_map("127.0.0.2\n127.0.0.3\n", 2, &["first", "second"]);
    f.hup();
    let reg2_from = |ip: Option<Ipv4Addr>| {
        f.recv_from(Duration::from_secs(2), move |packet, from| {
            packet.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
                && ip.map_or(from.ip() != Ipv4Addr::LOCALHOST, |ip| from.ip() == ip)
        })
        .1
    };
    let winner = reg2_from(None);
    let loser_ip = if winner.ip() == NEW_IP {
        STANDBY_IP
    } else {
        NEW_IP
    };
    let loser = reg2_from(Some(loser_ip));

    f.confirm(winner);
    // The same socket asks again: no rebuild and no wait for a link timeout.
    assert_eq!(reg2_from(Some(loser_ip)), loser);
    f.confirm(loser);
    f.wait_stats(|s| s["active_links"] == 2);
}

#[test]
fn remapped_reply_requires_a_fresh_keepalive_echo_on_the_staged_socket() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    let reply = f.alternate_receiver();
    f.data(831, old);

    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);
    reply
        .send_to(&SRTLA_TYPE_REG3.to_be_bytes(), staged)
        .unwrap();
    let (probe, from) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        peer == staged && Keepalive::is_keepalive(packet)
    });
    assert_eq!(from, staged);
    assert_eq!(probe.len(), MIN_CONTROL_PKT_LEN);
    assert!(probe[10..].iter().all(|&byte| byte == 0));
    eprintln!(
        "wire staged keepalive at dial endpoint from {from}; REG3 and echo use {}",
        reply.local_addr().unwrap()
    );
    f.data(832, old);
    check_kept(&f.wait_stats(|s| s["session_bytes_sent"] == 2 * PAYLOAD), 1);

    let mut mismatch = probe.clone();
    mismatch[9] ^= 1;
    reply.send_to(&mismatch, staged).unwrap();
    f.data(833, old);
    let held = f.wait_stats(|s| s["session_bytes_sent"] == 3 * PAYLOAD);
    check_kept(&held, 1);
    assert_eq!(held["bind_map_status"]["state"], "active");
    // The incumbent socket was opened under map 1 and keeps that birth.
    assert_eq!(held["sender_pid"], f.pid());
    assert_eq!(held["links"][0]["bind_observation"]["birth_map"], "1");
    // Loopback is interface 1 in every network namespace.
    assert_eq!(held["links"][0]["bind_observation"]["ifindex"], "1");
    let file = f.file_stats(|s| s["bytes_sent_total"] == 3 * PAYLOAD);
    assert!(file.get("sender_pid").is_none());
    assert_eq!(file["connections"][0]["bind_observation"]["birth_map"], "1");
    f.expect_no_data();

    reply.send_to(&probe, staged).unwrap();
    f.keepalive_peer(staged);
    let applied = f.wait_stats(|s| s["links"][0]["link_id"] == "replacement");
    assert_eq!(applied["active_links"], 1);
    let born = &applied["links"][0]["bind_observation"];
    assert_eq!(
        born["birth_map"], "2",
        "the staged socket was opened under map 2"
    );
    assert_ne!(
        born["generation"],
        held["links"][0]["bind_observation"]["generation"]
    );
    f.data(834, staged);
    assert_eq!(f.log().matches("REG1 → uplink").count(), 1);
    assert_eq!(
        f.wait_stats(|s| s["session_bytes_sent"] == 4 * PAYLOAD)["total_links"],
        1
    );
}

#[test]
fn a_reg3_to_a_refused_handoff_still_ends_the_group_check_round() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.go_silent();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);

    // The next REG2 is the group check on the silent incumbent. It pauses the
    // clock, so no tick sends another check or re-reads an interface until
    // the REG_NGP below has been handled.
    fs::write(f.path("freeze-clock"), []).unwrap();
    let (check, from) = f.recv_from(Duration::from_secs(4), |p, from| {
        from == old && p.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
    });
    assert_eq!(check, group);
    eprintln!("wire group check REG2 from {from}");

    // The receiver answers the staged REG2 for this group, and the staged
    // socket's interface goes away before the commit.
    fs::write(f.path("iface-gone"), []).unwrap();
    f.confirm(staged);
    f.wait_log("staged socket's interface changed before commit");
    fs::remove_file(f.path("iface-gone")).unwrap();

    f.padded_reply(old, SRTLA_TYPE_REG_NGP);
    f.wait_log("REG_NGP from uplink");
    let log = f.log();
    assert!(log.contains("fixture paused the housekeeping clock on incumbent REG2"));
    assert!(
        !log.contains("the receiver no longer knows the group"),
        "a REG_NGP after the receiver answered the handoff's REG2 ended the group"
    );
    assert_eq!(log.matches("REG1 → uplink").count(), 1);

    fs::remove_file(f.path("freeze-clock")).unwrap();
    f.keepalive_peer(old);
    f.data(851, old);
}

// Pause just after the check leaves so housekeeping cannot rebuild the
// recovering sockets before the receiver replies to REG1.
fn lose_group_during_remove_only_reload(
    reload_before_loss: bool,
) -> (Fixture, (Vec<u8>, SocketAddr), SocketAddr) {
    let f = Fixture::spawn(true, "127.0.0.1\n127.0.0.3\n", &["incumbent", "standby"]);
    let (old, group) = f.register_group();
    assert_eq!(old.ip(), Ipv4Addr::LOCALHOST);
    let standby = f.replacement_reg2(&group, STANDBY_IP);
    f.confirm(standby);
    f.wait_stats(|s| s["active_links"] == 2);
    f.go_silent();

    let queue_reload = || {
        f.write_map("127.0.0.3\n", 2, &["standby"]);
        f.hup();
    };
    if reload_before_loss {
        queue_reload();
        f.wait_log("waiting for a replacement to deliver");
    }

    fs::write(f.path("freeze-clock"), []).unwrap();
    f.recv_from(Duration::from_secs(4), |packet, peer| {
        packet == group && peer == old
    });
    f.padded_reply(old, SRTLA_TYPE_REG_NGP);
    let reg1 = f.reg1();
    assert_eq!(reg1.1, old);
    if !reload_before_loss {
        queue_reload();
        f.wait_log("uplink changes queued for next processing cycle");
    }
    (f, reg1, standby)
}

#[test]
fn a_staged_successor_repairs_the_incumbents_unreported_data() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);
    let original = f.send_data(910);
    f.recv_from(Duration::from_millis(500), |packet, peer| {
        packet == original && peer == old
    });

    f.confirm(staged);
    let mut repair = original;
    srtla_protocol::SrtData::set_retransmit(&mut repair);
    f.recv_from(Duration::from_millis(500), |packet, peer| {
        packet == repair && peer == staged
    });
    f.wait_stats(|s| s["links"][0]["link_id"] == "replacement");
}

#[test]
fn a_failed_staged_repair_keeps_the_live_incumbent() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);
    let original = f.send_data(911);
    f.recv_from(Duration::from_millis(500), |packet, peer| {
        packet == original && peer == old
    });
    fs::write(f.path("fail-repair"), []).unwrap();

    f.confirm(staged);
    f.wait_log("survivor failed while sending repairs");
    let refused = f.wait_stats(|s| s["disposition"]["state"] == "retained_last_valid");
    assert_eq!(refused["links"][0]["link_id"], "incumbent");
    f.data(912, old);
}

#[test]
fn a_failed_kept_link_repair_does_not_retire_the_live_incumbent() {
    assert_kept_link_repair_failure_preserves_incumbent(false);
    assert_kept_link_repair_failure_preserves_incumbent(true);
}

fn assert_kept_link_repair_failure_preserves_incumbent(with_unproven: bool) {
    let rows = if with_unproven {
        (
            "127.0.0.1 6\n127.0.0.3 5\n127.0.0.4 1\n",
            "127.0.0.3 5\n127.0.0.4 1\n",
            &["incumbent", "standby", "silent"][..],
        )
    } else {
        (
            "127.0.0.1\n127.0.0.3\n",
            "127.0.0.3\n",
            &["incumbent", "standby"][..],
        )
    };
    let f = Fixture::spawn(true, rows.0, rows.2);
    let (old, group) = f.register_group();
    let standby = f.replacement_reg2(&group, STANDBY_IP);
    f.confirm(standby);
    if with_unproven {
        let silent = f.replacement_reg2(&group, Ipv4Addr::new(127, 0, 0, 4));
        f.confirm(silent);
    }
    f.keepalive_peer(old);
    f.wait_stats(|s| s["active_links"] == rows.2.len());
    f.write_map(rows.1, 2, &rows.2[1..]);
    f.hup();
    f.wait_log("waiting for a replacement to deliver");
    let (proof, _) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        Keepalive::is_keepalive(packet) && peer == standby
    });

    for seq in 920..932 {
        f.send_data(seq);
    }
    f.recv_from(Duration::from_millis(500), |packet, peer| {
        peer == old
            && srtla_protocol::SrtData::sequence_number(packet)
                .is_some_and(|seq| (920..932).contains(&seq))
    });
    fs::write(f.path("fail-repair"), []).unwrap();
    f.send_to_peer(&proof, standby);
    f.wait_log("survivor failed while sending repairs");
    let refused = f.wait_stats(|s| s["disposition"]["state"] == "retained_last_valid");
    assert_eq!(refused["total_links"], rows.2.len());
    assert_eq!(refused["links"][0]["link_id"], "incumbent");
}

#[test]
fn both_mapped_repair_passes_share_the_reload_budget() {
    use srtla_protocol::*;

    let f = Fixture::spawn(true, "127.0.0.1\n127.0.0.3\n", &["incumbent", "standby"]);
    let (old, group) = f.register_group();
    let standby = f.replacement_reg2(&group, STANDBY_IP);
    f.keepalive_peer(old);
    // Keep originals eligible across both passes by negotiating an 8 s receive
    // budget. The fixture withholds their arrival reports on both links.
    let mut handshake = vec![0; SRT_CONTROL_HEADER_LEN + SRT_HANDSHAKE_CIF_LEN];
    handshake[..2].copy_from_slice(&SRT_TYPE_HANDSHAKE.to_be_bytes());
    let body = &mut handshake[SRT_CONTROL_HEADER_LEN..];
    body[..4].copy_from_slice(&SRT_HS_VERSION_5.to_be_bytes());
    body[4..8].copy_from_slice(&SRT_HS_EXT_FLAG_HSREQ.to_be_bytes());
    body[20..24].copy_from_slice(&(SRT_HS_REQTYPE_CONCLUSION as u32).to_be_bytes());
    handshake.extend_from_slice(&SRT_HS_EXT_CMD_HSRSP.to_be_bytes());
    handshake.extend_from_slice(&(SRT_HS_EXT_HSREQ_WORDS as u16).to_be_bytes());
    handshake.extend_from_slice(&0x0001_0500u32.to_be_bytes());
    handshake.extend_from_slice(&(SRT_HS_OPT_TSBPDSND | SRT_HS_OPT_TSBPDRCV).to_be_bytes());
    handshake.extend_from_slice(&(8_000u32 << 16 | 120).to_be_bytes());
    f.send_to_peer(&handshake, old);
    f.wait_log("SRT delivery budget is now 8000ms");

    for batch in (1000..1700).step_by(20) {
        for seq in batch..batch + 20 {
            f.send_data(seq);
        }
        for seq in batch..batch + 20 {
            f.recv_from(Duration::from_millis(500), |packet, peer| {
                peer == old && SrtData::sequence_number(packet) == Some(seq)
            });
        }
    }
    f.confirm(standby);
    f.wait_stats(|s| s["active_links"] == 2);
    f.write_map("127.0.0.3\n", 2, &["standby"]);
    f.hup();
    f.wait_log("waiting for a replacement to deliver");
    let (proof, _) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        peer == standby && Keepalive::is_keepalive(packet)
    });
    f.send_to_peer(&proof, standby);
    f.wait_stats(|s| s["total_links"] == 1);
    let resends: Vec<usize> = f
        .log()
        .lines()
        .filter_map(|line| line.split_once(" unacknowledged packet(s) sent again"))
        .map(|(before, _)| before.split_whitespace().last().unwrap().parse().unwrap())
        .collect();
    assert_eq!(resends, [700, 324]);
}

#[test]
fn a_mapped_removal_repairs_recent_data_before_the_handoff_proof() {
    let f = Fixture::spawn(true, "127.0.0.1\n127.0.0.3\n", &["incumbent", "standby"]);
    let (old, group) = f.register_group();
    let standby = f.replacement_reg2(&group, STANDBY_IP);
    // Put the unreported sequence on the incumbent before standby joins.
    let original = f.send_data(913);
    f.recv_from(Duration::from_millis(500), |packet, peer| {
        packet == original && peer == old
    });
    f.confirm(standby);
    f.keepalive_peer(old);
    f.write_map("127.0.0.3\n", 2, &["standby"]);
    f.hup();

    let mut repair = original;
    srtla_protocol::SrtData::set_retransmit(&mut repair);
    f.recv_from(Duration::from_millis(500), |packet, peer| {
        packet == repair && peer == standby
    });
    assert_eq!(f.stats()["total_links"], 2);
}

#[test]
fn staged_confirmation_from_a_lost_group_keeps_the_recovery_socket() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    f.go_silent();
    f.write_map(REPLACEMENT, 2, &["replacement"]);
    f.hup();
    let staged = f.replacement_reg2(&group, NEW_IP);

    fs::write(f.path("freeze-clock"), []).unwrap();
    f.recv_from(Duration::from_secs(4), |packet, peer| {
        packet == group && peer == old
    });
    f.padded_reply(old, SRTLA_TYPE_REG_NGP);
    let recovery = f.reg1();
    assert_eq!(recovery.1, old);

    f.confirm(staged);
    f.wait_log("mapped handoff refused");
    let new_group = f.reply_reg2(recovery);
    f.recv_from(Duration::from_secs(2), |packet, peer| {
        packet == new_group && peer == old
    });
    f.confirm(old);
    fs::remove_file(f.path("freeze-clock")).unwrap();
    let recovered = f.wait_stats(|s| s["active_links"] == 1);
    assert_eq!(recovered["links"][0]["link_id"], "incumbent");
    f.data(901, old);
}

#[test]
fn remove_only_reload_waits_for_group_recovery_and_fresh_delivery() {
    let (f, reg1, standby) = lose_group_during_remove_only_reload(true);
    let old = reg1.1;
    let new_group = f.reply_reg2(reg1);
    // REG2 has changed the group, but the incumbent must still finish its join.
    let (_, first) = f.recv_from(Duration::from_secs(2), |packet, _| packet == new_group);
    let (_, second) = f.recv_from(Duration::from_secs(2), |packet, _| packet == new_group);
    assert!((first == old && second == standby) || (first == standby && second == old));
    let replies = f.log().matches("REG3 from uplink").count();
    f.confirm(old);
    f.confirm(standby);
    eventually("both recovery confirmations", || {
        (f.log().matches("REG3 from uplink").count() == replies + 2).then_some(())
    });
    fs::remove_file(f.path("freeze-clock")).unwrap();
    // Recovering the group does not replace the required fresh standby echo.
    assert_eq!(
        f.wait_next_stats(|s| s["active_links"] == 2)["total_links"],
        2
    );
    f.keepalive_peer(standby);
    let applied = f.wait_stats(|s| s["total_links"] == 1);
    assert_eq!(applied["links"][0]["link_id"], "standby");
}

#[test]
fn remove_only_reload_applies_when_group_recovery_expires() {
    let (f, _, _) = lose_group_during_remove_only_reload(true);
    let started = Instant::now();
    fs::remove_file(f.path("freeze-clock")).unwrap();
    let applied = f.wait_stats(|s| s["total_links"] == 1);
    assert_eq!(applied["links"][0]["link_id"], "standby");
    assert!(
        started.elapsed() >= Duration::from_secs(REG2_TIMEOUT) - Duration::from_millis(250),
        "reload discarded REG1 before its existing reply deadline"
    );
}

#[test]
fn remove_only_reload_preserves_recovery_socket_across_housekeeping() {
    assert_recovery_socket_survives_housekeeping(true);
    assert_recovery_socket_survives_housekeeping(false);
}

fn assert_recovery_socket_survives_housekeeping(reload_before_loss: bool) {
    let (f, reg1, _) = lose_group_during_remove_only_reload(reload_before_loss);
    let old = reg1.1;
    fs::remove_file(f.path("freeze-clock")).unwrap();

    // Leave the sender ticking while the receiver's REG2 is in transit.
    assert_eq!(
        f.wait_next_stats(|s| s["active_links"] == 0)["total_links"],
        2
    );
    let new_group = f.reply_reg2(reg1);
    let (_, peer) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        packet == new_group && peer.ip() == old.ip()
    });
    assert_eq!(peer, old, "REG2 must come from the original REG1 socket");

    // Let housekeeping run again with REG3 outstanding.
    assert_eq!(
        f.wait_next_stats(|s| s["active_links"] == 0)["total_links"],
        2
    );
    f.confirm(old);
    let recovered = f.wait_next_stats(|s| s["active_links"] == 1);
    assert_eq!(recovered["total_links"], 2);
    assert_eq!(recovered["links"][0]["link_id"], "incumbent");
    assert_eq!(recovered["links"][0]["connected"], true);
}
