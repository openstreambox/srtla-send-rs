use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use srtla_protocol::{SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG1, SRTLA_TYPE_REG2, SRTLA_TYPE_REG3};

use super::fixture::{Fixture, IPV4, eventually};

fn first_join_preceding_log(f: &Fixture) -> String {
    // UDP may arrive before the sender finishes recording the attempt.
    eventually("registration attempt after map apply", || {
        let log = f.log();
        let (_, applied) = log.split_once("connection changes applied successfully")?;
        let (before_first_request, _) = applied.split_once("REG2 → uplink")?;
        Some(before_first_request.to_owned())
    })
}

#[test]
fn applied_mapped_addition_joins_live_group_before_housekeeping_retry() {
    check_live_addition(true);
}

#[test]
fn applied_plain_addition_joins_live_group_before_housekeeping_retry() {
    check_live_addition(false);
}

fn check_live_addition(mapped: bool) {
    let mut f = Fixture::start(mapped, IPV4, mapped.then_some("incumbent"));
    let (old, group) = f.register_group();
    let incumbent_epoch = f.stats()["links"][0]["srtla_ack_epoch"].clone();
    f.data(1001, old);

    let ips = "127.0.0.1\n127.0.0.2\n";
    if mapped {
        f.write_map(ips, 2, &["incumbent", "added"]);
    } else {
        f.write_ips(ips);
    }
    f.hup();
    let (first, new) = f.recv_from(Duration::from_secs(8), |packet, peer| {
        if peer == old {
            assert!(!packet.starts_with(&SRTLA_TYPE_REG2.to_be_bytes()));
        }
        peer.ip() == Ipv4Addr::new(127, 0, 0, 2)
    });
    assert_eq!(
        first, group,
        "first datagram must be REG2 for the live group"
    );
    let before_first_request = first_join_preceding_log(&f);
    assert!(
        !before_first_request.contains("initial registration timed out; retrying"),
        "first REG2 on the added socket came from housekeeping retry, not the applied reload"
    );
    eprintln!(
        "wire first datagram from {new}: live group REG2 ({} bytes), before retry",
        first.len()
    );

    // Withhold REG3 until we've observed data on the original source tuple.
    f.data(1002, old);
    f.confirm(new);
    let joined = f.wait_stats(|s| s["active_links"] == 2);
    assert_eq!(
        f.log()
            .split_once("connection changes applied successfully")
            .unwrap()
            .1
            .matches("queueing REG2 for uplink ")
            .count(),
        1,
        "reload must not send duplicate join requests"
    );
    assert_eq!(joined["links"][0]["srtla_ack_epoch"], incumbent_epoch);
    assert_eq!(joined["links"][1]["connected"], true);
    if mapped {
        assert_eq!(joined["links"][1]["link_id"], "added");
        assert_eq!(joined["bind_map_status"]["state"], "active");
    } else {
        assert!(joined["links"][1].get("link_id").is_none());
        assert_eq!(joined["bind_map_status"]["state"], "absent");
    }
    eprintln!("RPC active_links=2, added link accepted REG3; incumbent epoch unchanged");
    f.shutdown();
    assert!(!f.path("stats").exists());
}

#[test]
fn mapped_addition_before_a_live_group_waits_for_initial_registration() {
    let mut f = Fixture::start(true, IPV4, Some("incumbent"));
    let reg1 = f.reg1();
    let old = reg1.1;

    f.write_map("127.0.0.1\n::1\n", 2, &["incumbent", "added"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    f.wait_log("connection changes applied successfully");

    // The IPv6 witness reads the first datagram, not the first matching one.
    let group = f.reply_reg2(reg1);
    f.finish_registration(&group, old);
    f.register_ipv6(&group);
    assert_eq!(
        f.wait_stats(|s| s["active_links"] == 2)["links"][1]["link_id"],
        "added"
    );
    f.shutdown();
}

#[test]
fn mapped_addition_retries_normally_after_an_immediate_send_failure() {
    let mut f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    fs::write(f.path("fail-v6-reg2"), []).unwrap();
    f.write_map("127.0.0.1\n::1\n", 2, &["incumbent", "added"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    f.wait_log("Failed to send REG2 to added uplink");
    f.data(1003, old);

    f.register_ipv6(&group);
    let joined = f.wait_stats(|s| s["active_links"] == 2);
    assert_eq!(joined["bind_map_status"]["state"], "active");
    assert_eq!(joined["links"][1]["link_id"], "added");
    let log = f.log();
    let (_, failed) = log
        .split_once("fixture rejected one IPv6 REG2 send")
        .unwrap();
    assert!(failed.contains("initial registration timed out; retrying"));
    f.shutdown();
}

#[test]
fn mapped_addition_joins_between_first_reg3_and_housekeeping_refresh() {
    let mut f = Fixture::start(true, IPV4, Some("incumbent"));
    let reg1 = f.reg1();
    let old = reg1.1;
    f.write_map("127.0.0.1\n::1\n", 2, &["incumbent", "added"]);
    f.hup();
    f.wait_log("uplink changes queued for next processing cycle");
    fs::write(f.path("freeze-clock"), []).unwrap();
    let group = f.reply_reg2(reg1);
    f.finish_registration(&group, old);
    f.wait_log("fixture DNS enter 2");
    f.wait_log("REG3 from uplink");
    f.release_dns();
    f.wait_log("connection changes applied successfully");

    let log = f.log();
    let (before_apply, _) = log
        .split_once("connection changes applied successfully")
        .unwrap();
    assert!(before_apply.contains("fixture paused the housekeeping clock on incumbent REG2"));
    assert!(before_apply.contains("REG3 from uplink"));
    assert!(!before_apply.contains("connection established (active=1)"));
    eprintln!("ordering: incumbent REG3, mapped apply, no housekeeping active=1 refresh");
    fs::remove_file(f.path("freeze-clock")).unwrap();
    f.data(1010, old);
    f.register_ipv6(&group);
    let before_join = first_join_preceding_log(&f);
    assert!(
        !before_join.contains("initial registration timed out; retrying"),
        "apply after incumbent REG3 missed the live join until housekeeping retry"
    );
    assert_eq!(
        f.wait_stats(|s| s["active_links"] == 2)["links"][1]["link_id"],
        "added"
    );
    f.shutdown();
}

#[test]
fn pending_mapped_join_does_not_hold_incumbent_data_or_a_ready_sibling() {
    let mut f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.write_map(
        "127.0.0.1\n::1\n127.0.0.2\n",
        2,
        &["incumbent", "pending", "ready"],
    );
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    // Do not use wait_log() here: its keepalive service drains IPv4 and
    // could consume the ready sibling's first packet.
    eventually("IPv6 REG2 WouldBlock", || {
        f.log()
            .contains("fixture made IPv6 REG2 pending")
            .then_some(())
    });

    let data = f.send_data(1011);
    let v4_sibling = Ipv4Addr::new(127, 0, 0, 2);
    let wait = |data_seen: bool, reg_seen: bool| {
        f.recv_from(Duration::from_secs(2), |p, peer| {
            (!data_seen && p == data) || (!reg_seen && peer.ip() == v4_sibling)
        })
    };
    eprintln!("waiting for incumbent DATA and sibling's first datagram while IPv6 REG2 is pending");
    let first = wait(false, false);
    let second = wait(first.0 == data, first.1.ip() == v4_sibling);
    let (media, sibling) = if first.0 == data {
        (first, second)
    } else {
        (second, first)
    };
    f.ack_data(1011, old, (&media.0, media.1));
    assert_eq!(
        sibling.0, group,
        "ready sibling's first datagram must be live-group REG2"
    );
    assert!(f.path("pending-v6-reg2").exists());
    eprintln!(
        "wire ready sibling REG2 from {} while IPv6 write was pending",
        sibling.1
    );
    f.confirm(sibling.1);
    f.register_ipv6(&group);
    let active = f.wait_stats(|s| s["active_links"] == 3);
    assert_eq!(active["links"][1]["link_id"], "pending");
    assert_eq!(active["links"][2]["link_id"], "ready");
    f.shutdown();
}

#[test]
fn a_newer_plain_list_fences_a_join_that_has_not_sent() {
    let mut f = Fixture::start(false, IPV4, None);
    let (old, _group) = f.register_group();
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.write_ips(
        "127.0.0.1
::1
",
    );
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    eventually("IPv6 REG2 WouldBlock", || {
        f.log()
            .contains("fixture made IPv6 REG2 pending")
            .then_some(())
    });

    // The next plain list drops the uplink whose join is still waiting to send.
    f.write_ips(
        "127.0.0.1
",
    );
    f.hup();
    f.wait_log("newer IP list read cancels the pending reload join");
    fs::remove_file(f.path("pending-v6-reg2")).unwrap();
    f.data(1012, old);
    f.expect_no_ipv6();
    f.shutdown();
}

#[test]
fn group_replacement_rejects_delayed_old_reg3_when_ipv6_broadcast_is_blocked() {
    let mut f = Fixture::pair(
        "127.0.0.1
",
        &["init"],
        "2000",
    );
    let (old, group_a) = f.register_group();
    f.data(1201, old);

    // Silence the initial link until active_links reaches 0.
    f.keepalive_peer(std::net::SocketAddr::from(([127, 0, 0, 99], 9)));
    f.wait_stats(|s| s["active_links"] == 0);

    // Replace with ::1 + 127.0.0.2; wait for both to send REG2(A).
    f.write_map(
        "::1
127.0.0.2
",
        2,
        &["v6", "v4"],
    );
    f.hup();
    let v4_ip = Ipv4Addr::new(127, 0, 0, 2);
    let (v4_pkt, v4_peer) = f.recv_from(Duration::from_secs(10), |packet, peer| {
        peer.ip() == IpAddr::V4(v4_ip) && packet == group_a.as_slice()
    });
    assert_eq!(v4_pkt, group_a);
    let (v6_pkt, v6_peer) = f.recv_ipv6(|packet, _| packet == group_a.as_slice());
    assert_eq!(v6_pkt, group_a);

    // Block only ::1's next REG2 (for group B broadcast), then tell v4 group A is gone.
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.padded_reply(v4_peer, SRTLA_TYPE_REG_NGP);

    let (reg1, reg1_peer) = f.recv_from(Duration::from_secs(5), |packet, peer| {
        peer.ip() == IpAddr::V4(v4_ip) && packet.starts_with(&SRTLA_TYPE_REG1.to_be_bytes())
    });
    let group_b = f.reply_reg2_with_tail((reg1, reg1_peer), 0xbb);

    // Ready IPv4 sibling must send REG2(B) despite blocked IPv6.
    let (b_pkt, b_v4_peer) = f.recv_from(Duration::from_secs(4), |packet, peer| {
        peer.ip() == IpAddr::V4(v4_ip) && packet == group_b.as_slice()
    });
    assert_eq!(b_pkt, group_b);

    // Withhold IPv4's REG3(B) and deliver ::1's delayed REG3 for old group A.
    f.send_ipv6(&SRTLA_TYPE_REG3.to_be_bytes(), v6_peer);
    f.send_data(1211);
    f.expect_no_ipv6();
    let stats = f.stats();
    assert_eq!(
        stats["active_links"], 0,
        "delayed REG3(A) must not activate blocked IPv6 on group B"
    );

    // Unblock IPv6: it retries REG2(B), and both uplinks then register cleanly on group B.
    fs::remove_file(f.path("pending-v6-reg2")).unwrap();
    f.confirm(b_v4_peer);
    f.keepalive_peer(b_v4_peer);
    f.register_ipv6(&group_b);
    let active = f.wait_stats(|s| s["active_links"] == 2);
    assert_eq!(active["links"][0]["connected"], true);
    assert_eq!(active["links"][1]["connected"], true);
    f.shutdown();
}

#[test]
fn late_reg_ngp_right_after_broadcast_does_not_reject_siblings_valid_reg3() {
    let mut f = Fixture::pair(
        "127.0.0.1
127.0.0.2
",
        &["a", "b"],
        "2000",
    );
    let (reg1, first_peer) = f.reg1();
    let group_a = f.reply_reg2_with_tail((reg1, first_peer), 0xaa);
    let mut initial_peers = std::collections::HashMap::new();
    while initial_peers.len() < 2 {
        let (_, peer) = f.recv_from(Duration::from_secs(6), |packet, _| {
            packet == group_a.as_slice()
        });
        f.confirm(peer);
        initial_peers.insert(peer.ip(), peer);
    }
    f.wait_stats(|s| s["active_links"] == 2);

    // Silence both links past timeout so both reconnect and send REG2(A).
    f.keepalive_peer(std::net::SocketAddr::from(([127, 0, 0, 99], 9)));
    let mut reconnect_peers = std::collections::HashMap::new();
    while reconnect_peers.len() < 2 {
        let (_, peer) = f.recv_from(Duration::from_secs(10), |packet, from| {
            packet == group_a.as_slice() && initial_peers.get(&from.ip()) != Some(&from)
        });
        reconnect_peers.insert(peer.ip(), peer);
    }
    let ip1 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    // Link 1 gets REG_NGP -> negotiates group B -> broadcast sends REG2(B) on both.
    f.padded_reply(reconnect_peers[&ip1], SRTLA_TYPE_REG_NGP);
    let (reg1_b, reg1_b_peer) = f.recv_from(Duration::from_secs(5), |packet, _| {
        packet.starts_with(&SRTLA_TYPE_REG1.to_be_bytes())
    });
    let group_b = f.reply_reg2_with_tail((reg1_b, reg1_b_peer), 0xbb);
    let mut b_peers = std::collections::HashMap::new();
    while b_peers.len() < 2 {
        let (_, peer) = f.recv_from(Duration::from_secs(4), |packet, _| {
            packet == group_b.as_slice()
        });
        b_peers.insert(peer.ip(), peer);
    }

    // Immediately deliver link 2's late REG_NGP from old group A: must NOT trigger REG1.
    f.padded_reply(b_peers[&ip2], SRTLA_TYPE_REG_NGP);
    f.expect_none_for(Duration::from_millis(200), |packet, _| {
        packet.starts_with(&SRTLA_TYPE_REG1.to_be_bytes())
    });

    // Link 1's valid REG3(B) must be accepted immediately and carry DATA.
    f.confirm(b_peers[&ip1]);
    f.keepalive_peer(b_peers[&ip1]);
    f.wait_stats(|s| s["active_links"] == 1);
    f.data(1301, b_peers[&ip1]);
    f.shutdown();
}

/// A registered group whose only link has just lost its adapter.
fn dead_registered_group() -> (Fixture, Vec<u8>) {
    let f = Fixture::start(true, IPV4, Some("radio"));
    let (old, group) = f.register_group();
    f.data(1201, old);
    f.unplug_ipv4_loopback();
    f.send_data(1202);
    f.wait_log("egress fault interface_gone");
    f.wait_stats(|s| s["active_links"] == 0);
    (f, group)
}

fn readdress(f: &Fixture, ip: Ipv4Addr, generation: u64) -> (Vec<u8>, SocketAddr, Duration) {
    f.write_map(&format!("{ip}\n"), generation, &["radio"]);
    let listed = Instant::now();
    f.hup();
    let (first, from) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        peer.ip() == IpAddr::V4(ip) && packet.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
    });
    (first, from, listed.elapsed())
}

#[test]
fn addition_to_a_dead_registered_group_joins_without_the_startup_grace() {
    let (mut f, group) = dead_registered_group();
    let (first, new, waited) = readdress(&f, Ipv4Addr::new(127, 0, 0, 2), 2);
    assert_eq!(first, group, "first REG2 must rejoin the registered group");
    let before_first_request = first_join_preceding_log(&f);
    assert!(
        !before_first_request.contains("initial registration timed out; retrying"),
        "first REG2 on the added socket came from housekeeping retry, not the applied reload"
    );
    assert!(before_first_request.contains("added to a registered group with no answering link"));
    eprintln!("wire REG2 from {new} {waited:?} after the listing SIGHUP");

    f.confirm(new);
    f.keepalive_peer(new);
    let joined = f.wait_stats(|s| s["active_links"] == 1);
    assert_eq!(joined["links"][0]["link_id"], "radio");
    assert_eq!(joined["links"][0]["connected"], true);
    f.data(1203, new);
    assert_eq!(
        f.log()
            .split_once("connection changes applied successfully")
            .unwrap()
            .1
            .matches("queueing REG2 for uplink ")
            .count(),
        1,
        "one REG2 for one addition"
    );
    f.shutdown();
}

#[test]
fn add_remove_churn_on_a_dead_group_sends_one_reg2_per_addition() {
    let (mut f, group) = dead_registered_group();
    let (a, b) = (Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3));
    let moves = [a, b, a, b, a];
    for (generation, ip) in (2..).zip(moves) {
        let (first, from, waited) = readdress(&f, ip, generation);
        assert_eq!(first, group);
        eprintln!("generation {generation}: REG2 from {from} after {waited:?}");
    }
    f.expect_none_for(Duration::from_millis(1500), |packet, _| {
        packet.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
    });
    let log = f.log();
    let after_first_apply = log
        .split_once("connection changes applied successfully")
        .unwrap()
        .1;
    assert_eq!(
        after_first_apply
            .matches("queueing REG2 for uplink ")
            .count(),
        moves.len(),
        "one REG2 per addition"
    );
    assert!(!after_first_apply.contains("initial registration timed out; retrying"));
    f.shutdown();
}

#[test]
fn a_pending_dead_group_join_does_not_hold_a_ready_sibling() {
    let (mut f, group) = dead_registered_group();
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.write_map("::1\n127.0.0.2\n", 2, &["pending", "ready"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    eventually("IPv6 REG2 WouldBlock", || {
        f.log()
            .contains("fixture made IPv6 REG2 pending")
            .then_some(())
    });
    let ready = Ipv4Addr::new(127, 0, 0, 2);
    let (first, from) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        peer.ip() == IpAddr::V4(ready) && packet.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
    });
    assert_eq!(
        first, group,
        "ready sibling must rejoin the registered group"
    );
    assert!(f.path("pending-v6-reg2").exists());
    assert_eq!(
        f.log()
            .matches("added to a registered group with no answering link")
            .count(),
        2
    );
    f.confirm(from);
    f.keepalive_peer(from);
    let joined = f.wait_stats(|s| s["active_links"] == 1);
    assert_eq!(joined["links"][1]["link_id"], "ready");
    f.shutdown();
}
