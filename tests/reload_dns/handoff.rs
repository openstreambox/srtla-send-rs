use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use serde_json::{Value, json};
use srtla_protocol::{
    Keepalive, MIN_CONTROL_PKT_LEN, SRTLA_TYPE_REG_ERR, SRTLA_TYPE_REG2, SRTLA_TYPE_REG3,
};

use super::fixture::{Fixture, IPV4, PAYLOAD};

const REPLACEMENT: &str = "127.0.0.2\n";
const NEW_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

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

const STANDBY_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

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
