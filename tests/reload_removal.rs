//! What happens to a link between the SIGHUP that removes it and the
//! housekeeping tick that applies the new list.
//!
//! A supervisor removes a link when its path is gone. The reload is applied on
//! the tick, up to a second later. Two things must not wait for that: the
//! removed link takes no further payload from the moment the list is queued,
//! and what it sent without an arrival report is sent again on the links that
//! stay.
//!
//! Unprivileged like `session_bytes_integration`: two loopback source
//! addresses stand in for two modems and the receiver is an in-process UDP
//! responder. This one also keeps, per uplink, which sequences arrived, can
//! swallow one uplink's data to play a dead path, and can report sequences as
//! lost the way an SRT receiver does.
#![cfg(all(unix, target_os = "linux"))]

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use srtla_protocol::{
    SRT_TYPE_NAK, SRTLA_ID_LEN, SRTLA_TYPE_ACK, SRTLA_TYPE_KEEPALIVE, SRTLA_TYPE_REG1,
    SRTLA_TYPE_REG2, SRTLA_TYPE_REG3, SrtData,
};

const BIN: &str = env!("CARGO_BIN_EXE_srtla_send");
const STATS_INTERVAL_MS: u64 = 200;
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD_LEN: usize = 1316;
/// Both scheduling modes: they treat a loss report differently.
const MODES: [&str; 2] = ["enhanced", "classic"];
/// The uplink that stays, and the one the reload removes.
const STAYING: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
const REMOVED: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// How long a log line may take from the sender's stdout to the test.
const LOG_LATENCY: Duration = Duration::from_millis(30);

// ---- A receiver that knows which uplink delivered what ----------------------

#[derive(Default)]
struct Arrivals {
    /// Data sequences per uplink, in the order they arrived.
    on_staying: Vec<u32>,
    on_removed: Vec<u32>,
    /// Sequences that arrived on the staying uplink marked as retransmissions.
    retransmits_on_staying: HashSet<u32>,
    /// What the removed uplink's path took while it was dead. Duplicate
    /// probes are left out: their unique copy travels on another link.
    swallowed: HashSet<u32>,
    /// Where the staying uplink's socket is, for loss reports.
    staying_peer: Option<SocketAddr>,
}

struct Receiver {
    port: u16,
    socket: UdpSocket,
    arrivals: Arc<Mutex<Arrivals>>,
    /// While set, data from the removed uplink is neither acknowledged nor
    /// delivered, only remembered.
    removed_path_is_dead: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Receiver {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let port = socket.local_addr().expect("receiver addr").port();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("receiver read timeout");
        let arrivals = Arc::new(Mutex::new(Arrivals::default()));
        let removed_path_is_dead = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let (sock, seen, dead, halt) = (
            socket.try_clone().expect("clone receiver socket"),
            arrivals.clone(),
            removed_path_is_dead.clone(),
            stop.clone(),
        );
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !halt.load(Ordering::Relaxed) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                if n >= 2 {
                    serve(&sock, &buf[..n], peer, &seen, &dead);
                }
            }
        });
        Self {
            port,
            socket,
            arrivals,
            removed_path_is_dead,
            stop,
            handle: Some(handle),
        }
    }

    fn arrivals(&self) -> std::sync::MutexGuard<'_, Arrivals> {
        self.arrivals.lock().unwrap()
    }

    /// Report `lost` to the sender as an SRT receiver would: one NAK, sent
    /// down the uplink that still works.
    fn report_lost(&self, lost: &HashSet<u32>) {
        let peer = self
            .arrivals()
            .staying_peer
            .expect("the staying uplink must have delivered before a loss report");
        let mut nak = vec![0u8; 16];
        nak[0..2].copy_from_slice(&SRT_TYPE_NAK.to_be_bytes());
        for seq in lost {
            nak.extend_from_slice(&seq.to_be_bytes());
        }
        self.socket.send_to(&nak, peer).expect("send loss report");
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve(
    socket: &UdpSocket,
    pkt: &[u8],
    peer: SocketAddr,
    arrivals: &Mutex<Arrivals>,
    removed_path_is_dead: &AtomicBool,
) {
    if let Some(seq) = SrtData::sequence_number(pkt) {
        let mut seen = arrivals.lock().unwrap();
        if peer.ip() == REMOVED {
            if removed_path_is_dead.load(Ordering::Relaxed) {
                if !SrtData::is_retransmit(pkt) {
                    seen.swallowed.insert(seq);
                }
                return;
            }
            seen.on_removed.push(seq);
        } else {
            seen.staying_peer = Some(peer);
            seen.on_staying.push(seq);
            if SrtData::is_retransmit(pkt) {
                seen.retransmits_on_staying.insert(seq);
            }
        }
        drop(seen);
        // An SRTLA receiver acknowledges each packet on the link it arrived on.
        let mut ack = [0u8; 8];
        ack[0..2].copy_from_slice(&SRTLA_TYPE_ACK.to_be_bytes());
        ack[4..8].copy_from_slice(&seq.to_be_bytes());
        let _ = socket.send_to(&ack, peer);
        return;
    }

    match u16::from_be_bytes([pkt[0], pkt[1]]) {
        SRTLA_TYPE_REG1 if pkt.len() >= 2 + SRTLA_ID_LEN => {
            let mut reply = vec![0u8; 2 + SRTLA_ID_LEN];
            reply[0..2].copy_from_slice(&SRTLA_TYPE_REG2.to_be_bytes());
            reply[2..2 + SRTLA_ID_LEN].copy_from_slice(&pkt[2..2 + SRTLA_ID_LEN]);
            reply[2 + SRTLA_ID_LEN / 2..].fill(0xab);
            let _ = socket.send_to(&reply, peer);
        }
        SRTLA_TYPE_REG2 => {
            let _ = socket.send_to(&SRTLA_TYPE_REG3.to_be_bytes(), peer);
        }
        SRTLA_TYPE_KEEPALIVE => {
            let _ = socket.send_to(pkt, peer);
        }
        _ => {}
    }
}

// ---- The sender under test ---------------------------------------------------

/// A running `srtla_send` on two loopback uplinks, with the encoder socket
/// that feeds it and its log.
struct Bond {
    child: Child,
    log: mpsc::Receiver<String>,
    encoder: UdpSocket,
    srt: SocketAddr,
    metrics: SocketAddr,
    ips: PathBuf,
    stats: PathBuf,
    next_seq: u32,
    _dir: tempfile::TempDir,
}

impl Drop for Bond {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Bond {
    /// Start the sender and wait until both uplinks are registered and have
    /// both carried data.
    fn start(receiver: &Receiver, mode: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let ips = dir.path().join("ips.txt");
        let stats = dir.path().join("stats.json");
        std::fs::write(&ips, format!("{STAYING}\n{REMOVED}\n")).expect("write ips file");

        let mut child = Command::new(BIN)
            .args([
                "0",
                "127.0.0.1",
                &receiver.port.to_string(),
                ips.to_str().unwrap(),
                "--mode",
                mode,
                "--stats-file",
                stats.to_str().unwrap(),
                "--stats-file-interval",
                &STATS_INTERVAL_MS.to_string(),
                "--metrics-bind",
                "127.0.0.1:0",
            ])
            .env("RUST_LOG", "info")
            // The fixture reads the structured metrics address from stdout.
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn srtla_send");
        let stdout = child.stdout.take().expect("capture stdout");
        let (tx, log) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let encoder = UdpSocket::bind("127.0.0.1:0").expect("bind encoder");
        encoder
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("encoder read timeout");
        // Owned by the kill-and-reap guard before the first step that can panic.
        let mut bond = Self {
            child,
            log,
            encoder,
            srt: "127.0.0.1:0".parse().unwrap(),
            metrics: "127.0.0.1:0".parse().unwrap(),
            ips,
            stats,
            next_seq: 1_000,
            _dir: dir,
        };

        let deadline = Instant::now() + READY_TIMEOUT;
        while bond.srt.port() == 0 || bond.metrics.port() == 0 {
            let line = bond
                .log
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("sender startup logs");
            if let Some((_, addr)) = line.split_once("listening for SRT on ") {
                // The sender binds a wildcard address; only its port is of use here.
                let listener: SocketAddr = addr.split_whitespace().next().unwrap().parse().unwrap();
                bond.srt.set_port(listener.port());
            } else if line.contains("prometheus /metrics endpoint listening") {
                let addr = line.split_once("local=Some(").unwrap().1;
                bond.metrics = addr.split_once(')').unwrap().0.parse().unwrap();
            }
        }

        let registered = wait_for(READY_TIMEOUT, || {
            let links = read_links(&bond.stats)?;
            (links.len() == 2 && links.iter().all(|&(weight, _)| weight > 0)).then_some(())
        });
        assert!(registered.is_some(), "both loopback uplinks must register");
        let carrying = wait_for(STEP_TIMEOUT, || {
            bond.inject(200);
            let links = read_links(&bond.stats)?;
            (links.len() == 2 && links.iter().all(|&(_, bytes)| bytes > 0)).then_some(())
        });
        assert!(
            carrying.is_some(),
            "both uplinks must carry before the test"
        );
        bond
    }

    fn reload_resend_packets(&self) -> u64 {
        let mut stream = TcpStream::connect_timeout(&self.metrics, STEP_TIMEOUT).unwrap();
        stream.set_read_timeout(Some(STEP_TIMEOUT)).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
            .lines()
            .find_map(|line| line.strip_prefix("srtla_send_reload_resend_packets_total "))
            .expect("reload resend counter in scrape")
            .parse()
            .unwrap()
    }

    /// Send `count` data packets into the sender and return their sequences.
    fn inject(&mut self, count: u32) -> std::ops::Range<u32> {
        let first = self.next_seq;
        let mut pkt = [0u8; PAYLOAD_LEN];
        for seq in first..first + count {
            pkt[0..4].copy_from_slice(&seq.to_be_bytes());
            let _ = self.encoder.send_to(&pkt, self.srt);
            // Paced so the sender's batch flusher and the receiver keep up.
            thread::sleep(Duration::from_micros(300));
        }
        self.next_seq += count;
        first..self.next_seq
    }

    /// Return once a housekeeping tick has just passed, so the next one, which
    /// applies a queued reload, is most of a second away. The published byte
    /// totals only move on a tick.
    fn wait_for_a_tick(&mut self) {
        let total = |stats: &Path| Some(read_links(stats)?.iter().map(|&(_, b)| b).sum::<u64>());
        let before = total(&self.stats).expect("stats document");
        let moved = wait_for(STEP_TIMEOUT, || {
            self.inject(20);
            (total(&self.stats)? != before).then_some(())
        });
        assert!(moved.is_some(), "the published totals must move on a tick");
    }

    /// Rewrite the list to the staying uplink alone and signal the reload.
    /// Returns once the sender has queued it and is holding the removed link.
    fn remove_the_second_uplink(&mut self) {
        std::fs::write(&self.ips, format!("{STAYING}\n")).expect("rewrite ips file");
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .expect("run kill -HUP");
        assert!(status.success(), "kill -HUP failed");
        self.wait_for_log("queued reload removes 1 uplink(s)", STEP_TIMEOUT);
    }

    fn wait_for_log(&self, needle: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let line = self
                .log
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|_| panic!("the sender never logged {needle:?}"));
            if line.contains(needle) {
                return line;
            }
        }
    }

    /// Whether the sender has started applying the queued reload. Waits out
    /// the log's latency first, so `false` means it had not when this was
    /// called.
    fn reload_was_applied(&self) -> bool {
        thread::sleep(LOG_LATENCY);
        self.log
            .try_iter()
            .any(|line| line.contains("applying queued connection changes"))
    }

    /// Drain what the sender forwarded to the encoder until a loss report
    /// shows up: proof that the sender has handled it.
    fn wait_for_forwarded_loss_report(&self) {
        let mut buf = [0u8; 2048];
        let seen = wait_for(STEP_TIMEOUT, || {
            while let Ok((n, _)) = self.encoder.recv_from(&mut buf) {
                if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == SRT_TYPE_NAK {
                    return Some(());
                }
            }
            None
        });
        assert!(seen.is_some(), "the sender must forward the loss report");
    }
}

/// `(weight_percent, bytes_sent_total)` per link from the stats document.
fn read_links(path: &Path) -> Option<Vec<(u64, u64)>> {
    let text = std::fs::read_to_string(path).ok()?;
    let snapshot: serde_json::Value = serde_json::from_str(&text).ok()?;
    snapshot["connections"]
        .as_array()?
        .iter()
        .map(|c| {
            Some((
                c["weight_percent"].as_u64()?,
                c["bytes_sent_total"].as_u64()?,
            ))
        })
        .collect()
}

fn wait_for<T>(timeout: Duration, mut probe: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(value) = probe() {
            return Some(value);
        }
        thread::sleep(Duration::from_millis(5));
    }
    None
}

// ---- The tests ----------------------------------------------------------------

/// A link the queued list removes takes no payload while the reload waits for
/// its tick.
#[test]
fn a_link_removed_by_sighup_takes_no_payload_before_the_reload_is_applied() {
    for mode in MODES {
        println!("scheduling mode: {mode}");
        no_payload_on_the_removed_link(mode);
    }
}

fn no_payload_on_the_removed_link(mode: &str) {
    let receiver = Receiver::start();
    let mut bond = Bond::start(&receiver, mode);

    // Given: a tick has just passed and a reload removing the second uplink
    // is queued.
    bond.wait_for_a_tick();
    bond.remove_the_second_uplink();

    // When: the encoder keeps sending while the reload waits.
    let burst = bond.inject(400);
    let arrived = wait_for(STEP_TIMEOUT, || {
        let seen = receiver.arrivals();
        let count = seen
            .on_staying
            .iter()
            .chain(&seen.on_removed)
            .filter(|seq| burst.contains(seq))
            .count();
        (count >= burst.len() * 9 / 10).then_some(())
    });
    assert!(arrived.is_some(), "the burst must reach the receiver");
    assert!(
        !bond.reload_was_applied(),
        "the burst must be forwarded before the reload is applied, or it proves nothing"
    );

    // Then: none of the burst went to the removed uplink. Checked by
    // sequence, so nothing queued before the reload can be counted here.
    bond.wait_for_log("applying queued connection changes", STEP_TIMEOUT);
    let seen = receiver.arrivals();
    let on_removed: Vec<u32> = seen
        .on_removed
        .iter()
        .copied()
        .filter(|seq| burst.contains(seq))
        .collect();
    assert!(
        on_removed.is_empty(),
        "{} of {} packets sent after the reload was queued went to the removed uplink",
        on_removed.len(),
        burst.len()
    );
}

/// A removed link's path is usually dead already, and by the time the reload
/// is signalled the receiver has reported what it lost. The sender sends those
/// packets again on the staying link at once, marked as retransmissions,
/// without waiting for the encoder or for the tick.
#[test]
fn what_a_dead_link_lost_is_sent_again_before_the_reload_is_applied() {
    // Classic mode charges a loss report at once and forgets the packet;
    // enhanced mode parks it for a while. The repair must not depend on which.
    for mode in MODES {
        println!("scheduling mode: {mode}");
        the_dead_links_losses_are_sent_again(mode);
    }
}

fn the_dead_links_losses_are_sent_again(mode: &str) {
    let receiver = Receiver::start();
    let mut bond = Bond::start(&receiver, mode);
    assert_eq!(bond.reload_resend_packets(), 0);
    bond.wait_for_a_tick();

    // Given: the second uplink's path dies with the stream running, and takes
    // part of it. Only what it took from one short burst counts as lost here,
    // so every lost packet is a few tens of milliseconds old when the reload
    // comes, as it is when a supervisor reacts to a dead path.
    receiver.removed_path_is_dead.store(true, Ordering::Relaxed);
    let (burst, lost) = wait_for(STEP_TIMEOUT, || {
        let burst = bond.inject(100);
        thread::sleep(Duration::from_millis(10));
        let seen = receiver.arrivals();
        let lost: HashSet<u32> = seen
            .swallowed
            .iter()
            .copied()
            .filter(|seq| burst.contains(seq))
            .collect();
        (lost.len() >= 3).then_some((burst, lost))
    })
    .expect("the dead uplink must have taken part of the stream");
    let staying_before: HashSet<u32> = receiver.arrivals().on_staying.iter().copied().collect();
    assert!(
        lost.is_disjoint(&staying_before),
        "nothing the dead path took can have arrived another way yet"
    );

    // And: the receiver has reported those packets lost, and the sender has
    // handled the report. No encoder answers it here, so nothing but the
    // sender itself can repair them.
    receiver.report_lost(&lost);
    bond.wait_for_forwarded_loss_report();

    // When: the supervisor removes the dead uplink.
    bond.remove_the_second_uplink();

    // Then: every packet the dead path took arrives over the staying uplink
    // as a retransmission, before the reload is applied.
    let missing = |seen: &Arrivals, lost: &HashSet<u32>| {
        lost.iter()
            .filter(|seq| !seen.retransmits_on_staying.contains(seq))
            .count()
    };
    let repaired = wait_for(Duration::from_secs(3), || {
        (missing(&receiver.arrivals(), &lost) == 0).then_some(())
    });
    assert!(
        repaired.is_some(),
        "{} of {} packets the dead uplink lost never arrived over the other",
        missing(&receiver.arrivals(), &lost),
        lost.len()
    );
    assert!(
        !bond.reload_was_applied(),
        "the repair must not wait for the tick that applies the reload"
    );

    // And: the same holds for what was still queued for the dead uplink when
    // the reload was signalled, which the path took after the loss report.
    bond.wait_for_log("connection changes applied successfully", STEP_TIMEOUT);
    thread::sleep(Duration::from_millis(100));
    let packets = bond.reload_resend_packets();
    let seen = receiver.arrivals();
    assert_eq!(packets, seen.retransmits_on_staying.len() as u64);
    let taken: HashSet<u32> = seen
        .swallowed
        .iter()
        .copied()
        .filter(|&seq| seq >= burst.start)
        .collect();
    assert_eq!(
        missing(&seen, &taken),
        0,
        "of {} packets the dead uplink took from the last burst on",
        taken.len()
    );
}
