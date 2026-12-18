use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use srtla_protocol::{SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG1, SRTLA_TYPE_REG2, SRTLA_TYPE_REG3};

use super::fixture::{Fixture, IPV4, eventually};

#[test]
fn blocked_group_reg2_does_not_hold_a_ready_sibling_or_forwarding() {
    let mut f = Fixture::spawn(true, "127.0.0.1\n127.0.0.2\n", &["blocked", "ready"]);
    let reg1 = f.reg1();
    let hold = f.path("pending-loopback-reg2");
    fs::write(&hold, []).unwrap();
    let group = f.reply_reg2(reg1);
    eventually("first uplink REG2 WouldBlock", || {
        f.log()
            .contains("fixture made 127.0.0.1 REG2 pending")
            .then_some(())
    });

    let start = Instant::now();
    let ready_ip = Ipv4Addr::new(127, 0, 0, 2);
    eprintln!("waiting up to 2 s for the ready uplink's REG2 with the first uplink still blocked");
    let (_, ready) = f.recv_from(Duration::from_secs(2), |p, from| {
        p == group && from.ip() == ready_ip
    });
    eprintln!("ready uplink REG2 arrived after {:?}", start.elapsed());
    f.confirm(ready);
    f.wait_stats(|s| s["active_links"] == 1 && s["links"][1]["connected"] == true);
    f.data(1026, ready);
    assert!(hold.exists());
    f.shutdown();
}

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
    let mut f = Fixture::start(true, IPV4, Some("incumbent"));
    let (old, group) = f.register_group();
    let incumbent_epoch = f.stats()["links"][0]["srtla_ack_epoch"].clone();
    f.data(1001, old);

    f.write_map("127.0.0.1\n127.0.0.2\n", 2, &["incumbent", "added"]);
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
    assert_eq!(joined["links"][1]["link_id"], "added");
    assert_eq!(joined["links"][1]["connected"], true);
    assert_eq!(joined["bind_map_status"]["state"], "active");
    eprintln!("RPC active_links=2, added link accepted REG3; incumbent epoch unchanged");
    f.shutdown();
    assert!(!f.path("stats").exists());
}

#[test]
fn applied_plain_addition_joins_live_group_before_housekeeping_retry() {
    let mut f = Fixture::start(false, IPV4, None);
    let (old, group) = f.register_group();
    f.data(1001, old);

    f.write_ips("127.0.0.1\n127.0.0.2\n");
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
    assert_eq!(joined["links"][1]["connected"], true);
    assert_eq!(joined["bind_map_status"]["state"], "absent");
    f.shutdown();
}

#[test]
fn a_newer_plain_list_fences_a_join_that_has_not_sent() {
    let mut f = Fixture::start(false, IPV4, None);
    let (old, _group) = f.register_group();
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.write_ips("127.0.0.1\n::1\n");
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    eventually("IPv6 REG2 WouldBlock", || {
        f.log()
            .contains("fixture made IPv6 REG2 pending")
            .then_some(())
    });

    // The next list drops the uplink whose join is still waiting to send.
    f.write_ips("127.0.0.1\n");
    f.hup();
    f.wait_log("newer IP list read cancels the pending reload join");
    fs::remove_file(f.path("pending-v6-reg2")).unwrap();
    f.data(1012, old);
    f.expect_no_ipv6();
    f.shutdown();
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
fn mapped_addition_joins_on_the_next_tick_after_an_immediate_send_failure() {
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
    let (before_join, _) = failed.split_once("REG2 → uplink").unwrap();
    assert!(
        !before_join.contains("initial registration timed out; retrying"),
        "the next tick sends the join again, before the reply deadline"
    );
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
    // A tick takes the queued reload and its lookup is held. The incumbent
    // registers while that lookup is out. Its REG2 answers the receiver's at
    // once and pauses the clock, so no tick refreshes the active count
    // between the REG3 and the apply.
    f.wait_log("fixture DNS enter 2");
    fs::write(f.path("freeze-clock"), []).unwrap();
    let group = f.reply_reg2(reg1);
    f.finish_registration(&group, old);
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

/// A registered group whose only link has just lost its adapter, the way a
/// radio does when it leaves an AP.
fn dead_registered_group() -> (Fixture, Vec<u8>) {
    let f = Fixture::start(true, IPV4, Some("radio"));
    let (old, group) = f.register_group();
    f.data(1201, old);
    f.unplug_ipv4_loopback();
    // The failing DATA send is how the sender learns the adapter is gone.
    f.send_data(1202);
    f.wait_log("egress fault interface_gone");
    f.wait_stats(|s| s["active_links"] == 0);
    (f, group)
}

/// Re-list the radio at `ip` and return its first REG2 and how long it took.
fn readdress(f: &Fixture, ip: Ipv4Addr, generation: u64) -> (Vec<u8>, SocketAddr, Duration) {
    f.write_map(&format!("{ip}\n"), generation, &["radio"]);
    let listed = Instant::now();
    f.hup();
    // Well inside the 5 s startup grace the housekeeping retry waits out.
    let (first, from) = f.recv_from(Duration::from_secs(2), |packet, peer| {
        peer.ip() == IpAddr::V4(ip) && packet.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
    });
    (first, from, listed.elapsed())
}

#[test]
fn addition_to_a_dead_registered_group_joins_without_the_startup_grace() {
    let (f, group) = dead_registered_group();

    // Same link, new address: the radio came back on another subnet.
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
}

#[test]
fn add_remove_churn_on_a_dead_group_sends_one_reg2_per_addition() {
    let (f, group) = dead_registered_group();
    let (a, b) = (Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3));
    let moves = [a, b, a, b, a];
    for (generation, ip) in (2..).zip(moves) {
        let (first, from, waited) = readdress(&f, ip, generation);
        assert_eq!(first, group);
        eprintln!("generation {generation}: REG2 from {from} after {waited:?}");
    }
    // No further REG2 from any address while the last addition is in its grace.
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
}

#[test]
fn a_pending_dead_group_join_does_not_hold_a_ready_sibling() {
    let (mut f, group) = dead_registered_group();
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.write_map("::1\n127.0.0.2\n", 2, &["pending", "ready"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    // Not wait_log(): its keepalive service drains IPv4 and could consume
    // the ready sibling's first packet.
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
    eprintln!("wire ready sibling REG2 from {from} while the IPv6 write was pending");
    f.confirm(from);
    f.keepalive_peer(from);
    let joined = f.wait_stats(|s| s["active_links"] == 1);
    assert_eq!(joined["links"][1]["link_id"], "ready");
    f.shutdown();
}

/// Two uplinks join a dead group and the first one's socket cannot send. A
/// later reload that takes that uplink away must still be applied, also when
/// the receiver has dropped the group and the sender has to register anew.
#[test]
fn a_blocked_dead_group_join_does_not_hold_a_later_removal() {
    let (f, group) = dead_registered_group();
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.write_map("::1\n127.0.0.2\n", 2, &["blocked", "ready"]);
    f.hup();
    eventually("first apply", || {
        f.log()
            .contains("connection changes applied successfully")
            .then_some(())
    });

    // The receiver loop below has to keep answering, so the second reload is
    // asked for from outside, inside the blocked uplink's startup grace.
    let receiver = f.receiver.local_addr().unwrap();
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2500));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(b"reload", receiver).unwrap();
    });
    let (mut reloaded, mut new_group, mut ready) = (false, None, None);
    while !reloaded || ready.is_none() {
        let (packet, from) = f.recv_from(Duration::from_secs(10), |_, _| true);
        if packet == b"reload" {
            f.write_map("127.0.0.2\n", 3, &["ready"]);
            f.hup();
            reloaded = true;
        } else if packet == group {
            f.padded_reply(from, SRTLA_TYPE_REG_NGP);
        } else if packet.starts_with(&SRTLA_TYPE_REG1.to_be_bytes()) {
            new_group = Some(f.reply_reg2((packet, from)));
        } else if Some(&packet) == new_group.as_ref() {
            f.confirm(from);
            f.keepalive_peer(from);
            ready = Some(from);
        }
    }
    trigger.join().unwrap();
    f.wait_stats(|s| s["total_links"] == 1 && s["active_links"] == 1);
    f.data(1203, ready.unwrap());
}

/// Two uplinks ask to join a dead group, the receiver has dropped it, and the
/// request for the new group cannot leave on the first uplink. A late REG3 for
/// the old group must not bring that uplink up: it never asked to join the new
/// group.
#[test]
fn a_late_old_reg3_does_not_admit_an_uplink_whose_new_join_is_blocked() {
    let (f, group) = dead_registered_group();
    f.write_map("::1\n127.0.0.2\n", 2, &["blocked", "ready"]);
    f.hup();
    let (_, ready) = f.recv_from(Duration::from_secs(2), |packet, _| packet == group);
    let (_, blocked) = f.recv_ipv6(|packet, _| packet == group);
    fs::write(f.path("pending-v6-reg2"), []).unwrap();
    f.padded_reply(ready, SRTLA_TYPE_REG_NGP);
    let new_group = f.reply_reg2(f.reg1());
    assert_ne!(new_group, group);
    let (_, from) = f.recv_from(Duration::from_secs(3), |packet, _| packet == new_group);
    assert_eq!(from, ready);
    assert!(f.log().contains("fixture made IPv6 REG2 pending"));

    // The ready uplink's own REG3 is held back, so nothing else is active.
    f.send_ipv6(&SRTLA_TYPE_REG3.to_be_bytes(), blocked);
    let stats = f.wait_next_stats(|s| s["total_links"] == 2);
    assert_eq!(stats["links"][0]["link_id"], "blocked");
    assert_eq!(stats["links"][0]["connected"], false);
    assert_eq!(stats["active_links"], 0);

    // Its own request leaves on the socket that replaces the blocked one.
    f.confirm(ready);
    f.keepalive_peer(ready);
    let (_, retry) = f.recv_ipv6(|packet, _| packet == new_group);
    assert_ne!(retry, blocked);
    f.send_ipv6(&SRTLA_TYPE_REG3.to_be_bytes(), retry);
    f.wait_stats(|s| s["active_links"] == 2);
}
