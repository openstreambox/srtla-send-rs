//! ADR-002 end-to-end: the bond-level `bytes_sent_total` is monotonic across a
//! SIGHUP that removes an uplink.
//!
//! This is the regression a naive `links.map(bytes_sent_total).sum()` ships: the
//! removed link's bytes leave the sum and the operator's "total transferred"
//! runs backwards mid-stream. A unit test on [`SessionBytes`] proves the
//! accumulator's arithmetic; only a live process proves the accumulator is
//! actually the thing feeding the published document, that it is advanced
//! before the reload tears the link down, and that a real reload cannot make it
//! regress.
//!
//! Unprivileged by construction: two loopback source addresses (`127.0.0.1` and
//! `127.0.0.2` — all of `127.0.0.0/8` is local on Linux) stand in for two
//! modems, and the receiver is a ~60-line in-process UDP responder rather than
//! `srtla_rec`, so this needs no namespaces, no `sudo`, and no external
//! binaries. It therefore runs in the ordinary gate, unlike `tests/netns_*`.
#![cfg(all(unix, target_os = "linux"))]

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use srtla_protocol::{
    SRTLA_ID_LEN, SRTLA_TYPE_ACK, SRTLA_TYPE_KEEPALIVE, SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG1,
    SRTLA_TYPE_REG2, SRTLA_TYPE_REG3,
};

const BIN: &str = env!("CARGO_BIN_EXE_srtla_send");
const STATS_INTERVAL_MS: u64 = 200;
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);
/// SRT payload size the injector uses; every forwarded packet is exactly this
/// many wire bytes, which is what makes the byte totals checkable by hand.
const PAYLOAD_LEN: usize = 1316;
/// One injection burst. Re-injected on each poll so the scheduler keeps being
/// asked to pick a link, which is what eventually spreads load onto the second
/// uplink instead of parking on whichever one was selected first.
const INJECT_BATCH: u32 = 200;
const INJECT_SEQ_BASE: u32 = 1_000;
/// The source a reload swaps in. The receiver can withhold its REG3.
const REPLACEMENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
/// From the replacement's REG2 to the reorder seen in the stats: one
/// housekeeping tick and scheduling headroom, leaving 1.5 s of the sender's
/// 5 s startup grace for the delayed REG3 to be read.
const REORDER_WITHIN_GRACE: Duration = Duration::from_millis(3_500);

// ---- A minimal SRTLA receiver ----------------------------------------------

/// Answers the REG1/REG2/REG3 handshake, echoes keepalives, and ACKs data.
///
/// The ACKs are the load-bearing part: without them in-flight counts climb
/// unbounded on whichever link the scheduler picked first, and the bond never
/// spreads traffic over both uplinks — which would leave the SIGHUP removal
/// with no bytes to take away and the monotonicity assertion vacuous.
struct MiniReceiver {
    port: u16,
    data_packets: Arc<AtomicU64>,
    /// Every REG2 that named the current group, answered or not.
    registrations: mpsc::Receiver<(SocketAddr, [u8; SRTLA_ID_LEN])>,
    /// The source of every REG2, whatever it named.
    all_reg2: mpsc::Receiver<SocketAddr>,
    replacement_keepalives: mpsc::Receiver<SocketAddr>,
    socket: UdpSocket,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MiniReceiver {
    /// With `delay_replacement`, a REG2 from [`REPLACEMENT_IP`] gets no REG3
    /// until the test sends one itself.
    fn start(delay_replacement: bool) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind mini receiver");
        let port = socket.local_addr().expect("receiver addr").port();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("receiver read timeout");

        let data_packets = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let (registration_tx, registrations) = mpsc::channel();
        let (reg2_tx, all_reg2) = mpsc::channel();
        let (keepalive_tx, replacement_keepalives) = mpsc::channel();
        let reply_socket = socket.try_clone().expect("clone receiver socket");
        let counter = data_packets.clone();
        let halt = stop.clone();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut group = None;
            while !halt.load(Ordering::Relaxed) {
                let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                if n < 2 {
                    continue;
                }
                if buf[..2] == SRTLA_TYPE_REG2.to_be_bytes() {
                    let _ = reg2_tx.send(peer);
                }
                let is_replacement = peer.ip() == REPLACEMENT_IP;
                if is_replacement && buf[..2] == SRTLA_TYPE_KEEPALIVE.to_be_bytes() {
                    let _ = keepalive_tx.send(peer);
                }
                if let Some(id) = serve(
                    &socket,
                    &buf[..n],
                    peer,
                    &counter,
                    &mut group,
                    delay_replacement && is_replacement,
                ) {
                    let _ = registration_tx.send((peer, id));
                }
            }
        });

        Self {
            port,
            data_packets,
            registrations,
            all_reg2,
            replacement_keepalives,
            socket: reply_socket,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MiniReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Returns the group a REG2 named when it is the current one.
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

// ---- Driving the sender -----------------------------------------------------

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

/// Start the sender on an OS-picked SRT port with two-source telemetry, and
/// return it with that port.
fn spawn_sender(ips: &Path, stats: &Path, receiver_port: u16) -> (Sender, u16) {
    let child = Command::new(BIN)
        .args([
            "0",
            "127.0.0.1",
            &receiver_port.to_string(),
            ips.to_str().unwrap(),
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
    // Owned by the kill-and-reap guard before the first step that can panic.
    let mut sender = Sender { child };
    let srt_port = listening_port(&mut sender.child);
    (sender, srt_port)
}

/// The port the sender reports binding in its listener log. It is started on
/// port 0, so the OS picks a free port at bind time and no other socket can take
/// it first. The reader thread keeps draining stdout afterwards.
fn listening_port(child: &mut Child) -> u16 {
    let stdout = child.stdout.take().expect("capture stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(rest) = line.split("listening for SRT on ").nth(1) {
                let _ = tx.send(
                    rest.split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                );
            }
        }
    });
    let addr = rx
        .recv_timeout(READY_TIMEOUT)
        .expect("the sender never logged its SRT listener");
    addr.parse::<SocketAddr>()
        .unwrap_or_else(|e| panic!("listener address {addr:?}: {e}"))
        .port()
}

/// Read the published telemetry document, tolerating the atomic-publish window
/// in which the file does not yet exist.
fn read_stats(path: &Path) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn bond_total(snapshot: &serde_json::Value) -> u64 {
    snapshot["bytes_sent_total"]
        .as_u64()
        .expect("ADR-002 top-level bytes_sent_total must be present and numeric")
}

fn link_totals(snapshot: &serde_json::Value) -> Vec<u64> {
    snapshot["connections"]
        .as_array()
        .expect("connections array")
        .iter()
        .map(|c| {
            c["bytes_sent_total"]
                .as_u64()
                .expect("ADR-002 per-connection bytes_sent_total must be present")
        })
        .collect()
}

fn live_link_total(snapshot: &serde_json::Value) -> u64 {
    link_totals(snapshot).iter().sum()
}

/// A link is reported inactive as `weight_percent == 0`, so this is the only
/// registration signal the telemetry document exposes. Waiting on it (rather
/// than on the connection COUNT, which is populated the instant the pool is
/// built) is what keeps the bond from being driven while an uplink is still in
/// its `Registering` phase and therefore unschedulable.
fn all_links_active(snapshot: &serde_json::Value) -> bool {
    let conns = match snapshot["connections"].as_array() {
        Some(c) if !c.is_empty() => c,
        _ => return false,
    };
    conns
        .iter()
        .all(|c| c["weight_percent"].as_u64().unwrap_or(0) > 0)
}

fn wait_for<T>(timeout: Duration, mut probe: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(value) = probe() {
            return Some(value);
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

/// Push `count` SRT-shaped data packets at the sender's local listener.
///
/// Every burst goes out from the one `encoder` socket: the sender pins the
/// first source it hears from and drops data from any other source, so a
/// fresh injector socket per burst would look like a second encoder.
fn inject(encoder: &UdpSocket, port: u16, first_seq: u32, count: u32) {
    let target: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut pkt = [0u8; PAYLOAD_LEN];
    for i in 0..count {
        // A clear high bit is what marks this an SRT DATA packet.
        let seq = (first_seq + i) & 0x7fff_ffff;
        pkt[0..4].copy_from_slice(&seq.to_be_bytes());
        let _ = encoder.send_to(&pkt, target);
        // Paced so the sender's batch flusher and the receiver's ACKs keep up;
        // a blind blast just overruns the loopback socket buffer.
        thread::sleep(Duration::from_micros(300));
    }
}

#[test]
fn bond_bytes_sent_total_is_monotonic_across_a_sighup_link_removal() {
    let receiver = MiniReceiver::start(false);
    let dir = tempfile::tempdir().expect("tempdir");
    let ips = dir.path().join("ips.txt");
    let stats = dir.path().join("stats.json");
    std::fs::write(&ips, "127.0.0.1\n127.0.0.2\n").expect("write ips file");

    let encoder = UdpSocket::bind("127.0.0.1:0").expect("bind injector");
    let (sender, srt_port) = spawn_sender(&ips, &stats, receiver.port);

    // Given: BOTH uplinks have finished REG1/REG2/REG3 and are schedulable.
    let ready = wait_for(READY_TIMEOUT, || {
        let snap = read_stats(&stats)?;
        (snap["connections"].as_array()?.len() == 2 && all_links_active(&snap)).then_some(snap)
    });
    assert!(
        ready.is_some(),
        "both loopback uplinks must register against the mini receiver; last: {:?}",
        read_stats(&stats)
    );

    // When: traffic flows until BOTH links have actually carried some of it.
    // Without this the SIGHUP below would remove an empty link and the
    // monotonicity assertion would hold vacuously.
    let first = wait_for(SNAPSHOT_TIMEOUT, || {
        inject(&encoder, srt_port, INJECT_SEQ_BASE, INJECT_BATCH);
        let snap = read_stats(&stats)?;
        let totals = link_totals(&snap);
        (totals.len() == 2 && totals.iter().all(|&b| b > 0)).then_some(snap)
    })
    .expect("both uplinks must carry bytes before the removal is meaningful");
    let first_total = bond_total(&first);
    let departed_bytes = link_totals(&first)[1];

    // And: a SIGHUP removes the second uplink — the one that just carried
    // `departed_bytes` — entirely.
    std::fs::write(&ips, "127.0.0.1\n").expect("rewrite ips file");
    sender.sighup();
    let reloaded = wait_for(SNAPSHOT_TIMEOUT, || {
        let snap = read_stats(&stats)?;
        (snap["connections"].as_array()?.len() == 1).then_some(snap)
    });
    assert!(
        reloaded.is_some(),
        "SIGHUP must drop the removed uplink from the pool"
    );

    // And: the surviving link carries more traffic afterwards. Polled rather
    // than slept on: the snapshot only refreshes on a housekeeping tick, which
    // is coarser than the telemetry publish cadence, so a fixed sleep reads a
    // stale document with a fresh timestamp.
    inject(&encoder, srt_port, INJECT_SEQ_BASE * 2, INJECT_BATCH);
    let second = wait_for(SNAPSHOT_TIMEOUT, || {
        inject(&encoder, srt_port, INJECT_SEQ_BASE * 3, INJECT_BATCH);
        let snap = read_stats(&stats)?;
        (bond_total(&snap) > first_total).then_some(snap)
    })
    .expect("post-reload traffic must keep accruing on the bond total");
    let second_total = bond_total(&second);
    let second_links = live_link_total(&second);

    // Then: the operator-facing total never ran backwards across the teardown.
    assert!(
        second_total >= first_total,
        "bond bytes_sent_total regressed across a SIGHUP link removal: {first_total} -> \
         {second_total}\nfirst: {first}\nsecond: {second}"
    );

    // And: the bond figure is an accumulator, not a sum of the live links. The
    // departed uplink's bytes are still counted, so the total must now EXCEED
    // the live sum by at least what that link carried — this is the assertion a
    // `links.map(total).sum()` implementation fails.
    assert!(
        departed_bytes > 0,
        "the removed uplink must have carried bytes, got {first}"
    );
    assert!(
        second_total >= second_links + departed_bytes,
        "the bond total dropped the departed link's {departed_bytes} bytes: total={second_total} \
         live-sum={second_links}\n{second}"
    );
    assert!(
        receiver.data_packets.load(Ordering::Relaxed) > 0,
        "the mini receiver never saw forwarded data; the bond was not actually carrying"
    );
}

/// A source added by a plain IP list joins the live group at once, and the
/// socket that asked is the one that finishes the handshake.
#[test]
fn reloaded_link_joins_promptly_after_reordering_during_registration() {
    let receiver = MiniReceiver::start(true);
    let dir = tempfile::tempdir().expect("tempdir");
    let ips = dir.path().join("ips.txt");
    let stats = dir.path().join("stats.json");
    std::fs::write(&ips, "127.0.0.1\n127.0.0.2\n").expect("write ips file");
    let (sender, _srt_port) = spawn_sender(&ips, &stats, receiver.port);

    let first = receiver
        .registrations
        .recv_timeout(READY_TIMEOUT)
        .expect("first link REG2");
    let second = receiver
        .registrations
        .recv_timeout(READY_TIMEOUT)
        .expect("second link REG2");
    assert_ne!(first.0.ip(), second.0.ip(), "both sources must register");
    assert_eq!(first.1, second.1, "both sources must join one group");
    wait_for(READY_TIMEOUT, || {
        let snapshot = read_stats(&stats)?;
        (snapshot["connections"].as_array()?.len() == 2 && all_links_active(&snapshot))
            .then_some(())
    })
    .expect("sender must have accepted both REG3 replies");

    assert!(receiver.registrations.try_iter().count() == 0);
    // Discard the initial registration.
    receiver.all_reg2.try_iter().for_each(drop);
    std::fs::write(&ips, "127.0.0.1\n127.0.0.3\n").expect("replace second source");
    sender.sighup();
    // A reload can land on the next one-second housekeeping tick. Three seconds
    // allows scheduling headroom but stays below the five-second startup grace.
    let (replacement, group_id) = receiver
        .registrations
        .recv_timeout(Duration::from_secs(3))
        .expect("replacement must send REG2 before the startup grace expires");
    // The replacement's startup grace began when its socket was made, just
    // before this REG2, and the sender holds no test clock. The reorder and
    // the REG3 below have to fit in it: once it ends, housekeeping replaces
    // the socket and the handshake cannot finish on the one that asked.
    let reorder_by = Instant::now() + REORDER_WITHIN_GRACE;
    assert_eq!(
        replacement.ip(),
        REPLACEMENT_IP,
        "only the replacement should register"
    );
    assert_eq!(
        group_id, first.1,
        "replacement must join the existing group"
    );

    std::fs::write(&ips, "127.0.0.3\n127.0.0.1\n").expect("move replacement to first slot");
    sender.sighup();
    wait_for(reorder_by.saturating_duration_since(Instant::now()), || {
        let snapshot = read_stats(&stats)?;
        let rows = snapshot["connections"].as_array()?;
        // REG3 is still withheld. The inactive row can move to slot 0 only
        // once the reorder has applied and the new order has been published.
        (rows.len() == 2
            && rows[0]["weight_percent"].as_u64()? == 0
            && rows[1]["weight_percent"].as_u64()? > 0)
            .then_some(())
    })
    .unwrap_or_else(|| {
        panic!(
            "reorder must move the unregistered socket to the first slot within \
             {REORDER_WITHIN_GRACE:?} of its REG2, inside its startup grace"
        )
    });
    assert!(receiver.replacement_keepalives.try_recv().is_err());

    receiver
        .socket
        .send_to(&SRTLA_TYPE_REG3.to_be_bytes(), replacement)
        .expect("release delayed REG3");
    assert_eq!(
        receiver
            .replacement_keepalives
            .recv_timeout(Duration::from_secs(2))
            .expect("replacement must send keepalive after accepting delayed REG3"),
        replacement,
        "the same socket must complete its original handshake (a keepalive from another port \
         means the startup grace ran out and housekeeping replaced the socket)",
    );
    assert_eq!(
        receiver.all_reg2.try_iter().collect::<Vec<_>>(),
        [replacement],
        "only the replacement may send REG2 after the first reload",
    );
}
