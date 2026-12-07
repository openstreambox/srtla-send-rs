//! A link that registers is not yet a link that delivers. These tests drive a
//! real sender against a scripted receiver on loopback and check that a fresh
//! uplink gets only duplicate probes until an SRTLA ACK answers something its
//! own socket sent, and that the last remaining link carries payload anyway.
//!
//! Unprivileged: loopback source addresses stand in for the uplinks.
#![cfg(all(unix, target_os = "linux"))]

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use srtla_protocol::{
    SRTLA_ID_LEN, SRTLA_TYPE_ACK, SRTLA_TYPE_KEEPALIVE, SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG1,
    SRTLA_TYPE_REG2, SRTLA_TYPE_REG3, SrtData, SrtlaAck,
};

const BIN: &str = env!("CARGO_BIN_EXE_srtla_send");
const STATS_INTERVAL_MS: u64 = 200;
const REPLACEMENT_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const PAYLOAD_LEN: usize = 1316;
const JOIN_TIMEOUT: Duration = Duration::from_secs(12);

/// Answer the registration handshake and keepalives; ACK data one by one.
fn serve(
    socket: &UdpSocket,
    pkt: &[u8],
    peer: SocketAddr,
    data_packets: &AtomicU64,
    group: &mut Option<[u8; SRTLA_ID_LEN]>,
    delay_reg3: bool,
) -> Option<[u8; SRTLA_ID_LEN]> {
    // SRT data packets carry a clear high bit; everything else is SRTLA control.
    if pkt[0] & 0x80 == 0 {
        data_packets.fetch_add(1, Ordering::Relaxed);
        if pkt.len() >= 4 {
            let seq = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            let mut ack = [0u8; 8];
            ack[0..2].copy_from_slice(&SRTLA_TYPE_ACK.to_be_bytes());
            ack[4..8].copy_from_slice(&seq.to_be_bytes());
            let _ = socket.send_to(&ack, peer);
        }
        return None;
    }

    match u16::from_be_bytes([pkt[0], pkt[1]]) {
        SRTLA_TYPE_REG1 if pkt.len() >= 2 + SRTLA_ID_LEN => {
            // The receiver owns the second half of the group id; the sender's
            // first half rides back verbatim.
            let mut reply = vec![0u8; 2 + SRTLA_ID_LEN];
            reply[0..2].copy_from_slice(&SRTLA_TYPE_REG2.to_be_bytes());
            reply[2..2 + SRTLA_ID_LEN].copy_from_slice(&pkt[2..2 + SRTLA_ID_LEN]);
            reply[2 + SRTLA_ID_LEN / 2..].fill(0xab);
            *group = Some(reply[2..].try_into().unwrap());
            let _ = socket.send_to(&reply, peer);
        }
        SRTLA_TYPE_REG2 if pkt.len() == 2 + SRTLA_ID_LEN => {
            let id = pkt[2..].try_into().unwrap();
            if *group == Some(id) {
                if !delay_reg3 {
                    let _ = socket.send_to(&SRTLA_TYPE_REG3.to_be_bytes(), peer);
                }
                return Some(id);
            }
            let _ = socket.send_to(&SRTLA_TYPE_REG_NGP.to_be_bytes(), peer);
        }
        SRTLA_TYPE_KEEPALIVE => {
            let _ = socket.send_to(pkt, peer);
        }
        _ => {}
    }
    None
}

struct Sender {
    child: Child,
}

impl Drop for Sender {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Sender {
    fn sighup(&self) {
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .expect("run kill -HUP");
        assert!(status.success(), "kill -HUP failed");
    }
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("bind ephemeral udp")
        .local_addr()
        .unwrap()
        .port()
}

fn spawn_sender(
    ips: &std::path::Path,
    stats: &std::path::Path,
    srt_port: u16,
    receiver_port: u16,
    options: &[&str],
) -> Sender {
    let child = Command::new(BIN)
        .args([
            &srt_port.to_string(),
            "127.0.0.1",
            &receiver_port.to_string(),
            ips.to_str().unwrap(),
            "--stats-file",
            stats.to_str().unwrap(),
            "--stats-file-interval",
            &STATS_INTERVAL_MS.to_string(),
        ])
        .args(options)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn srtla_send");
    Sender { child }
}

/// The first ten probes and an ACK batch held back for 450 ms must admit the
/// link before its receive timeout. Probes 20 ms apart need about 0.2 s for
/// that, so a slow runner has 1.3 s to spare. Probes 200 ms apart need 1.8 s
/// for the ten alone and miss the timeout however the runner is paced.
#[test]
fn probation_requires_batched_delivery_after_reload_and_falls_back_to_the_last_link() {
    exercise_probation_after_reload(450, 2000, 0);
}

/// The ACK for the first ten probes is held back for three seconds and until
/// the link has sent 160 different probes, whichever comes later. The count
/// keeps the check independent of the runner's pacing: a probe log that keeps
/// only the newest 128 entries has dropped the first ten by then.
#[test]
fn probation_retains_the_first_ack_batch_across_a_three_second_delay() {
    exercise_probation_after_reload(3000, 8000, 160);
}

fn exercise_probation_after_reload(
    ack_delay_ms: u64,
    timeout_ms: u64,
    min_probes_before_ack: usize,
) {
    use std::collections::{HashMap, HashSet};

    const INITIAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const REMAINDER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
    let socket = UdpSocket::bind((INITIAL, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(3)))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ips = dir.path().join("ips");
    let stats = dir.path().join("stats.json");
    let port = free_udp_port();
    std::fs::write(&ips, "127.0.0.1\n").unwrap();
    let sender = spawn_sender(
        &ips,
        &stats,
        port,
        socket.local_addr().unwrap().port(),
        &[
            "--mode",
            "classic",
            "--conn-timeout-ms",
            &timeout_ms.to_string(),
        ],
    );
    let source = UdpSocket::bind((INITIAL, 0)).unwrap();
    let mut group = None;
    let mut registration = HashMap::<Ipv4Addr, Instant>::new();
    let mut batches = HashMap::<SocketAddr, Vec<u32>>::new();
    let mut unique = HashMap::<Ipv4Addr, usize>::new();
    let mut probes = HashMap::<Ipv4Addr, usize>::new();
    let mut replacement_probe_seqs = HashSet::<u32>::new();
    let mut delayed = None;
    let mut replacement_proved_at = None;
    let mut seq = 0u32;
    let mut next_send = Instant::now();
    let ignored_counter = AtomicU64::new(0);
    let mut buffer = [0u8; 2048];
    let mut tick = |stage| {
        let now = Instant::now();
        if now >= next_send {
            seq += 1;
            let mut packet = [0; PAYLOAD_LEN];
            packet[..4].copy_from_slice(&seq.to_be_bytes());
            source.send_to(&packet, (INITIAL, port)).unwrap();
            next_send = now + Duration::from_millis(2);
        }
        if replacement_probe_seqs.len() >= min_probes_before_ack
            && delayed.as_ref().is_some_and(|(when, _, _)| now >= *when)
        {
            let (_, peer, ack): (_, _, Vec<u32>) = delayed.take().unwrap();
            socket.send_to(&SrtlaAck::encode(&ack), peer).unwrap();
            replacement_proved_at = Some(now);
        }
        if let Ok((n, peer)) = socket.recv_from(&mut buffer) {
            let SocketAddr::V4(peer_v4) = peer else {
                unreachable!()
            };
            let ip = *peer_v4.ip();
            if stage == 3 && ip == INITIAL {
                return false;
            }
            let packet = &buffer[..n];
            if packet.len() >= 16 && packet[0] & 128 == 0 {
                if !registration.contains_key(&ip) {
                    return false;
                }
                if SrtData::is_retransmit(packet) {
                    *probes.entry(ip).or_default() += 1;
                    if ip == REPLACEMENT_IP {
                        replacement_probe_seqs
                            .insert(u32::from_be_bytes(packet[..4].try_into().unwrap()));
                    }
                } else {
                    *unique.entry(ip).or_default() += 1;
                }
                if ip == REMAINDER && stage == 2 {
                    assert!(
                        SrtData::is_retransmit(packet),
                        "unproved link received unique payload while a proven sibling survived"
                    );
                }
                if ip == REPLACEMENT_IP && replacement_proved_at.is_none() {
                    assert!(
                        SrtData::is_retransmit(packet),
                        "replacement received unique payload before its own ACK"
                    );
                    if probes.get(&ip) == Some(&1) {
                        socket
                            .send_to(&SrtlaAck::encode(&[0x7fff_0000]), peer)
                            .unwrap();
                    }
                }
                let batch = batches.entry(peer).or_default();
                batch.push(u32::from_be_bytes(packet[..4].try_into().unwrap()));
                if batch.len() == 10 {
                    if ip == REPLACEMENT_IP && replacement_proved_at.is_none() {
                        if delayed.is_none() {
                            delayed = Some((
                                now + Duration::from_millis(ack_delay_ms),
                                peer,
                                batch.clone(),
                            ));
                        }
                    } else if ip == INITIAL || (ip == REPLACEMENT_IP && stage > 1) {
                        if ip == INITIAL {
                            // Let the cumulative ACK prune the send log before the
                            // per-link ACK arrives. Socket ownership must still prove A.
                            let mut cumulative_ack = [0u8; 20];
                            cumulative_ack[..2]
                                .copy_from_slice(&srtla_protocol::SRT_TYPE_ACK.to_be_bytes());
                            cumulative_ack[16..].copy_from_slice(&(batch[9] + 1).to_be_bytes());
                            socket.send_to(&cumulative_ack, peer).unwrap();
                        }
                        socket.send_to(&SrtlaAck::encode(batch), peer).unwrap();
                    }
                    batch.clear();
                }
            } else if packet.len() >= 2
                && !(ip == REPLACEMENT_IP
                    && packet[..2] == SRTLA_TYPE_KEEPALIVE.to_be_bytes()
                    && replacement_proved_at.is_none())
                && serve(&socket, packet, peer, &ignored_counter, &mut group, false).is_some()
            {
                assert!(
                    registration.insert(ip, now).is_none(),
                    "{ip} unexpectedly re-registered"
                );
            }
        }
        match stage {
            0 => unique.get(&INITIAL).is_some_and(|count| *count >= 20),
            1 => {
                if let Some(grant) = registration.get(&REPLACEMENT_IP) {
                    assert!(
                        now.duration_since(*grant) < Duration::from_millis(timeout_ms - 25),
                        "batched proof and admission must complete inside the receive timeout"
                    );
                }
                let admitted = unique.get(&REPLACEMENT_IP).is_some_and(|count| *count >= 3);
                if admitted {
                    let elapsed = now.duration_since(registration[&REPLACEMENT_IP]);
                    println!("replacement normal share after {} ms", elapsed.as_millis());
                }
                admitted
            }
            2 => probes.get(&REMAINDER).is_some_and(|count| *count >= 3),
            _ => unique.contains_key(&REMAINDER),
        }
    };

    let mut drive = |stage, timeout| {
        let until = Instant::now() + timeout;
        while Instant::now() < until {
            if tick(stage) {
                return;
            }
        }
        panic!("probation regression timed out in stage {stage}");
    };
    drive(0, READY_TIMEOUT);
    std::fs::write(&ips, "127.0.0.1\n127.0.0.3\n").unwrap();
    sender.sighup();
    // A link added through the plain list registers on the ordinary retry,
    // several seconds after the reload. The limits that matter are measured
    // from its registration inside `tick`.
    drive(1, JOIN_TIMEOUT + Duration::from_millis(timeout_ms));
    std::fs::write(&ips, "127.0.0.1\n127.0.0.2\n").unwrap();
    sender.sighup();
    drive(2, JOIN_TIMEOUT);
    // Drop all traffic on the already proven leg and stop acknowledging the
    // other leg's probes. The latter must become a unique carrier anyway.
    drive(3, Duration::from_millis(timeout_ms + 2000));
    assert!(replacement_proved_at.is_some());
}
