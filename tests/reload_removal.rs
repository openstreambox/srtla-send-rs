//! What happens to a link between the SIGHUP that removes it and the
//! housekeeping tick that applies the new list.
//!
//! A supervisor removes a link when its path is gone. The reload is applied on
//! the tick, up to a second later. The removed link must not take further
//! payload in between: it takes none from the moment the list is queued.
//!
//! Unprivileged like `session_bytes_integration`: two loopback source
//! addresses stand in for two modems and the receiver is an in-process UDP
//! responder. This one also keeps, per uplink, which sequences arrived.
#![cfg(all(unix, target_os = "linux"))]

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use srtla_protocol::{
    SRTLA_ID_LEN, SRTLA_TYPE_ACK, SRTLA_TYPE_KEEPALIVE, SRTLA_TYPE_REG1, SRTLA_TYPE_REG2,
    SRTLA_TYPE_REG3, SrtData,
};

const BIN: &str = env!("CARGO_BIN_EXE_srtla_send");
const STATS_INTERVAL_MS: u64 = 200;
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD_LEN: usize = 1316;
/// Both scheduling modes.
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
}

struct Receiver {
    port: u16,
    arrivals: Arc<Mutex<Arrivals>>,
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
        let stop = Arc::new(AtomicBool::new(false));

        let (sock, seen, halt) = (socket, arrivals.clone(), stop.clone());
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !halt.load(Ordering::Relaxed) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                if n >= 2 {
                    serve(&sock, &buf[..n], peer, &seen);
                }
            }
        });
        Self {
            port,
            arrivals,
            stop,
            handle: Some(handle),
        }
    }

    fn arrivals(&self) -> std::sync::MutexGuard<'_, Arrivals> {
        self.arrivals.lock().unwrap()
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

fn serve(socket: &UdpSocket, pkt: &[u8], peer: SocketAddr, arrivals: &Mutex<Arrivals>) {
    if let Some(seq) = SrtData::sequence_number(pkt) {
        let mut seen = arrivals.lock().unwrap();
        if peer.ip() == REMOVED {
            seen.on_removed.push(seq);
        } else {
            seen.on_staying.push(seq);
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
            ])
            .env("RUST_LOG", "info")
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
            ips,
            stats,
            next_seq: 1_000,
            _dir: dir,
        };

        let line = bond.wait_for_log("listening for SRT on ", READY_TIMEOUT);
        let addr = line.split("listening for SRT on ").nth(1).unwrap();
        // The sender binds a wildcard address; only its port is of use here.
        let listener: SocketAddr = addr
            .split_whitespace()
            .next()
            .and_then(|a| a.parse().ok())
            .unwrap_or_else(|| panic!("listener address in {line:?}"));
        bond.srt.set_port(listener.port());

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
