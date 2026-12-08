//! The actual sender on loopback, with fixture-controlled DNS, time and send faults.
#![cfg(target_os = "linux")]

#[path = "reload_dns/additions.rs"]
mod additions;
#[path = "reload_dns/fixture.rs"]
mod fixture;
#[path = "reload_dns/handoff.rs"]
mod handoff;

use std::fs;
use std::time::Duration;

use fixture::{Fixture, IPV4, IPV6, PAYLOAD, RPC_TIMEOUT, eventually_bounded};
use serde_json::{Value, json};

#[test]
fn registered_idle_link_uses_startup_and_runtime_timeouts() {
    let f = Fixture::start(false, IPV4, None);
    f.register();
    let epoch = f.stats()["links"][0]["srtla_ack_epoch"].clone();

    // The fixture starts with a 15 s timeout. Stay beyond the 5 s default
    // plus one housekeeping tick, without sending DATA or echoing keepalives.
    std::thread::sleep(Duration::from_secs(7));
    let after_default = f.stats();
    let link = &after_default["links"][0];
    assert_eq!(link["srtla_ack_epoch"], epoch, "idle socket was replaced");
    assert_eq!(link["connected"], true, "idle link lost registration");

    let reply = f.rpc_request("set_conn_timeout", json!({"ms": 1000}), RPC_TIMEOUT);
    assert_eq!(reply["ms"], 1000);
    eventually_bounded(
        "silent link reconnected after the runtime update",
        Duration::from_secs(3),
        |remaining| {
            let stats = f.rpc_request("get_stats", Value::Null, RPC_TIMEOUT.min(remaining));
            let link = &stats["links"][0];
            (link["connected"] == false && link["srtla_ack_epoch"] != epoch).then_some(())
        },
    );
}

#[test]
fn held_reload_dns_keeps_data_flowing_and_banks_the_final_retiring_bytes() {
    // Retirement banking is only observable if no 1 s sample lands first. The
    // pushes show whether one did, so a missed window is rerun and never passes.
    assert!(
        (0..5).any(|_| retire_before_a_sample()),
        "a sample banked DATA 101 before retirement in every attempt"
    );
}

/// False when a housekeeping sample fell inside the window, so nothing was measured.
fn retire_before_a_sample() -> bool {
    let f = Fixture::start(false, IPV4, None);
    let from = f.register();
    f.data(100, from);
    let base = f.wait_stats(|stats| stats["session_bytes_sent"] == PAYLOAD);
    let mut feed = f.stats_feed();
    f.write_ips(IPV6);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.data(101, from);
    let held = f.stats();
    assert!(!f.log().contains("fixture DNS return 2"));
    f.release_dns();
    f.wait_log("removed 1 stale connections");
    let retired = f.wait_stats(|stats| stats["links"][0]["ip"] == "::1");
    if feed
        .drain()
        .iter()
        .any(|s| s["links"][0]["ip"] == "127.0.0.1" && s["session_bytes_sent"] == 2 * PAYLOAD)
    {
        return false;
    }
    assert_eq!(held["session_bytes_sent"], base["session_bytes_sent"]);
    assert_eq!(
        retired["session_bytes_sent"],
        2 * PAYLOAD,
        "retirement lost the gated wire DATA delta"
    );
    assert_eq!(
        f.file_stats(|s| s["connections"].as_array().unwrap().len() == 1
            && s["connections"][0]["bytes_sent_total"] == 0)["bytes_sent_total"],
        2 * PAYLOAD
    );
    true
}

#[test]
fn the_first_snapshot_already_reports_the_startup_map() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    // The first probe leaves before the first housekeeping sample.
    f.recv_from(Duration::from_secs(5), |_, _| true);
    assert_eq!(f.stats()["bind_map_status"]["state"], "active");
}

#[test]
fn canonical_aliases_never_join_a_mapped_startup_pool() {
    let f = Fixture::spawn(
        true,
        "127.0.0.1\n127.0.0.2\n::ffff:127.0.0.2\n",
        &["independent", "plain", "alias"],
    );
    let peer = f.register();
    let stats = f.stats();
    assert_eq!(stats["total_links"], 1, "startup pool: {stats}");
    assert_eq!(stats["links"][0]["link_id"], "independent");
    assert_eq!(stats["bind_map_status"]["state"], "degraded");
    assert_eq!(stats["disposition"]["state"], "mapped");
    f.data(919, peer);
}

#[test]
fn canonical_aliases_refuse_the_entire_mapped_reload() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let peer = f.register();
    f.data(920, peer);
    let before = f.stats();

    // All rows can open locally. Stage a disjoint addition before hitting
    // the collision, which includes a row that would otherwise survive.
    f.write_map(
        "127.0.0.2\n127.0.0.1 7\n::ffff:127.0.0.1\n",
        2,
        &["addition", "incumbent", "alias"],
    );
    f.hup();
    let after = f.wait_next_stats(|s| {
        s["bind_map_status"]["state"] == "degraded" || s["links"][0]["link_id"] == "addition"
    });
    assert_eq!(after["total_links"], 1, "reload pool: {after}");
    assert_eq!(after["bind_map_status"]["state"], "degraded");
    assert_eq!(after["disposition"]["state"], "retained_last_valid");
    for key in ["link_id", "weight", "srtla_ack_epoch", "connected"] {
        assert_eq!(after["links"][0][key], before["links"][0][key], "{key}");
    }
    f.data(921, peer);
}

#[test]
fn initial_reg2_keeps_the_accepted_reload_on_the_current_bond() {
    let f = Fixture::start(false, IPV4, None);
    let (reg1, peer) = f.reg1();
    f.write_ips("127.0.0.1 2\n::1\n");
    f.hup();
    f.wait_log("fixture DNS enter 2");
    let group = f.reply_reg2((reg1, peer));
    f.wait_log("accepted; broadcasting to peers");
    assert!(!f.log().contains("fixture DNS return 2"));
    f.release_dns();
    f.finish_registration(&group, peer);
    f.register_ipv6(&group);
    let sample = f.wait_stats(|s| s["active_links"] == 2);
    assert_eq!(
        sample["links"][0]["weight"], 2,
        "initial REG2 discarded accepted IPv4 weight"
    );
    assert_eq!(sample["total_links"], 2);
    let log = f.log();
    assert_eq!(log.matches("received SIGHUP").count(), 1);
    assert_eq!(log.matches("REG1 → uplink").count(), 1);
}

#[test]
fn held_coherent_map_is_not_reported_on_the_old_unmapped_pool() {
    let f = Fixture::start(true, IPV4, None);
    let (peer, group) = f.register_group();
    f.wait_stats(|s| s["bind_map_status"]["state"] == "degraded");
    let before = f.file_stats(|s| s["bind_map_status"]["state"] == "degraded");
    f.write_map("127.0.0.1 2\n::1\n", 2, &["new-v4", "new-v6"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    assert_eq!(before["bytes_sent_total"], 0);
    f.data(201, peer);
    let rpc = f.wait_stats(|s| s["session_bytes_sent"] == PAYLOAD);
    let file = f.file_stats(|s| s["bytes_sent_total"] == PAYLOAD);
    assert!(!f.log().contains("fixture DNS return 2"));
    for snap in [&rpc, &file] {
        assert_eq!(
            snap["bind_map_status"]["state"], "degraded",
            "unapplied map escaped in {snap}"
        );
    }
    assert_eq!(rpc["links"][0]["weight"], 1);
    assert!(rpc["links"][0].get("link_id").is_none());
    assert!(file["connections"][0].get("link_id").is_none());
    f.release_dns();
    f.register_ipv6(&group);
    let applied = f.wait_stats(|s| s["links"][0]["weight"] == 2);
    assert_eq!(applied["links"][0]["link_id"], "new-v4");
    assert_eq!(applied["bind_map_status"]["state"], "active");
}

#[test]
fn newer_mapped_refusals_use_the_applied_rows_and_generation() {
    for remove_ips in [false, true] {
        let f = Fixture::start(true, IPV4, Some("applied-a"));
        let (peer, group) = f.register_group();
        f.wait_stats(|s| s["links"][0]["link_id"] == "applied-a");
        let b_ips = "127.0.0.1 2\n::1\n";
        f.write_map(b_ips, 2, &["applied-a", "pending-b"]);
        f.hup();
        f.wait_log("fixture DNS enter 2");
        fs::remove_file(f.path(if remove_ips { "ips" } else { "map" })).unwrap();
        f.hup();
        f.wait_stats(|s| s["bind_map_status"]["state"] == "degraded");
        f.data(301, peer);
        f.release_dns();
        f.wait_log("fixture DNS return 2 rc=0");
        let after = f.wait_next_stats(|s| s["disposition"]["state"] == "retained_last_valid");
        assert_eq!(
            after["links"][0]["weight"], 1,
            "degradation retained pending B's weight"
        );
        assert_eq!(
            after["total_links"], 1,
            "degradation installed pending B's leg"
        );
        assert_eq!(after["links"][0]["connected"], true);
        assert_eq!(
            after["bind_map_status"]["reason"],
            if remove_ips {
                "unreadable"
            } else {
                "missing_file"
            }
        );
        assert!(!f.log().contains("fixture DNS enter 3"));
        f.expect_no_ipv6();
        f.data(302, peer);
        // Same generation and IP hash as unapplied B, different ID. This is
        // valid versus A and must not be rejected as a conflicting generation.
        f.write_map(b_ips, 2, &["applied-a", "follow-up"]);
        f.hup();
        let followup = f.wait_stats(|stats| {
            stats["links"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["link_id"] == "follow-up")
                || stats["bind_map_status"]["reason"] == "malformed"
        });
        assert_eq!(
            followup["links"][1]["link_id"], "follow-up",
            "unapplied B polluted the generation baseline (missing IP file: {remove_ips})"
        );
        f.data(303, peer);
        f.register_ipv6(&group);
        let followup = f.wait_stats(|s| s["active_links"] == 2);
        assert_eq!(followup["bind_map_status"]["state"], "active");
        assert_eq!(followup["links"][0]["weight"], 2);
        assert_eq!(
            followup["links"][0]["srtla_ack_epoch"], after["links"][0]["srtla_ack_epoch"],
            "reweighting must not replace the retained registration"
        );
        assert!(!f.log().contains("mapped handoff confirmed"));
        assert!(!f.log().contains("Reconnect attempt"));
        assert_eq!(f.log().matches("REG1 → uplink").count(), 1);
        eprintln!(
            "refusal with missing {} retained {peer}; corrected generation 2 registered",
            if remove_ips { "IPs" } else { "map" }
        );
    }
}

#[test]
fn mapped_reload_with_an_unavailable_source_keeps_the_registered_pool() {
    assert_eq!(
        std::net::UdpSocket::bind("192.0.2.1:0").unwrap_err().kind(),
        std::io::ErrorKind::AddrNotAvailable
    );
    let f = Fixture::spawn(
        true,
        "127.0.0.1\n127.0.0.4 2\n",
        &["incumbent", "to-retire"],
    );
    let peer = f.register();
    f.data(601, peer);
    let initial = f.wait_stats(|s| s["total_links"] == 2);
    assert_eq!(initial["links"][0]["weight"], 1);
    f.write_map(
        "127.0.0.1 7\n127.0.0.2\n192.0.2.1\n",
        2,
        &["incumbent", "would-stage", "unavailable"],
    );
    f.hup();
    f.wait_log("failed to add uplink 192.0.2.1");
    let sample = f.wait_next_stats(|_| true);
    eprintln!("bind failure sample: {sample}");
    assert_eq!(sample["links"][1]["link_id"], "to-retire");
    assert_eq!(sample["links"][0]["weight"], 1);
    assert_eq!(sample["total_links"], 2);
    assert_eq!(
        sample["bind_map_status"],
        serde_json::json!({"state":"degraded"})
    );
    assert_eq!(sample["disposition"]["state"], "retained_last_valid");
    assert!(!f.log().contains("connection changes applied successfully"));
    assert_eq!(f.log().matches("bind-map active (mapped)").count(), 1);
    assert_eq!(f.log().matches("added uplink").count(), 2);
    f.data(602, peer);
    f.write_map("127.0.0.1 7\n127.0.0.2\n", 2, &["incumbent", "corrected"]);
    f.hup();
    let corrected = f.wait_stats(|s| s["links"][1]["link_id"] == "corrected");
    assert_eq!(corrected["links"][0]["weight"], 7);
    assert_eq!(corrected["bind_map_status"]["state"], "active");
    f.data(603, peer);
}

#[test]
fn partial_mapped_startup_keeps_data_and_allows_same_hash_generation_correction() {
    let ips = "127.0.0.1 2\n::1\n";
    let f = Fixture::spawn(true, ips, &["working", "startup-v6"]);
    let (peer, group) = f.register_group();
    f.data(401, peer);
    let start = f.wait_stats(|s| s["session_bytes_sent"] == PAYLOAD);
    eprintln!("partial startup sample: {start}");
    assert_eq!(
        start["bind_map_status"],
        serde_json::json!({"state":"degraded"})
    );
    assert_eq!(start["disposition"]["state"], "mapped");
    assert_eq!(start["total_links"], 1);
    assert_eq!(start["links"][0]["link_id"], "working");

    fs::remove_file(f.path("map")).unwrap();
    f.hup();
    let refused = f.wait_stats(|s| s["bind_map_status"]["reason"] == "missing_file");
    assert_eq!(refused["disposition"]["state"], "mapped");
    assert_eq!(refused["links"][0]["link_id"], "working");
    assert_eq!(refused["links"][0]["weight"], 2);
    f.data(402, peer);
    assert!(!f.log().contains("fixture DNS enter 2"));

    f.write_map(ips, 1, &["working", "corrected-v6"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    f.register_ipv6(&group);
    let corrected = f.wait_stats(|s| s["active_links"] == 2);
    assert_eq!(corrected["links"][1]["link_id"], "corrected-v6");
    assert_eq!(corrected["bind_map_status"]["state"], "active");
    assert_eq!(f.log().matches("REG1 → uplink").count(), 1);
}

#[test]
fn mapped_reload_with_a_missing_receiver_family_allows_same_hash_generation_correction() {
    let f = Fixture::start(true, IPV4, Some("incumbent"));
    let (peer, group) = f.register_group();
    let ips = "127.0.0.1 2\n::1\n";
    fs::write(f.path("v4-only"), []).unwrap();
    f.write_map(ips, 2, &["incumbent", "unreachable-v6"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    f.release_dns();
    f.wait_log("receiver has no IPv6 address for source ::1");
    let failed = f.wait_next_stats(|_| true);
    assert_eq!(
        failed["bind_map_status"],
        serde_json::json!({"state":"degraded"})
    );
    assert_eq!(failed["disposition"]["state"], "retained_last_valid");
    assert_eq!(failed["links"][0]["weight"], 1);
    assert_eq!(failed["total_links"], 1);
    f.data(701, peer);

    fs::remove_file(f.path("v4-only")).unwrap();
    f.write_map(ips, 2, &["incumbent", "corrected-v6"]);
    f.hup();
    f.register_ipv6(&group);
    let corrected = f.wait_stats(|s| s["active_links"] == 2);
    assert_eq!(corrected["links"][0]["weight"], 2);
    assert_eq!(corrected["links"][1]["link_id"], "corrected-v6");
    assert_eq!(corrected["bind_map_status"]["state"], "active");
}

#[test]
fn rejected_map_does_not_replay_the_family_shed_by_receiver_rehome() {
    let mut f = Fixture::start(true, IPV4, Some("kept"));
    let (reg1, original) = f.reg1();
    let ips = "127.0.0.1 2\n::1\n";
    f.write_map(ips, 2, &["kept", "shed"]);
    f.hup();
    f.wait_log("fixture DNS enter 2");
    let group = f.reply_reg2((reg1, original));
    f.wait_log("accepted; broadcasting to peers");
    f.release_dns();
    f.finish_registration(&group, original);
    f.register_ipv6(&group);
    f.wait_stats(|s| s["active_links"] == 2);

    let alternate = f.alternate_receiver();
    f.move_receiver(alternate);
    let peer = f.register();
    assert_eq!(f.stats()["total_links"], 1);
    f.drain_ipv6();
    fs::remove_file(f.path("move")).unwrap();
    let lookup_count = f.log().matches("fixture DNS enter ").count();
    fs::remove_file(f.path("map")).unwrap();
    f.hup();
    f.wait_stats(|s| s["bind_map_status"]["reason"] == "missing_file");
    let before_data = f.stats()["session_bytes_sent"].as_u64().unwrap();
    f.data(501, peer);
    let refused = f.wait_next_stats(|s| s["session_bytes_sent"] == before_data + PAYLOAD as u64);
    eprintln!("post-rehome refusal sample: {refused}");
    assert_eq!(refused["total_links"], 1, "replayed shed IPv6 uplink");
    assert_eq!(refused["links"][0]["weight"], 2);
    assert_eq!(refused["disposition"]["state"], "retained_last_valid");
    assert_eq!(f.log().matches("fixture DNS enter ").count(), lookup_count);
    f.expect_no_ipv6();
}
