//! A receiver that forgets the group in the middle of a session, as one does
//! when it restarts: the sender's keepalives go unanswered, and nothing else
//! tells it why.
//!
//! With a long connection timeout the sender used to find out only when that
//! timeout ran out on its uplinks. It now asks after two seconds of silence
//! on every uplink, and registers again as soon as the receiver says it does
//! not know the group.
//!
//! Unprivileged: two loopback source addresses stand in for two modems and
//! the receiver is an in-process UDP responder.
#![cfg(all(unix, target_os = "linux"))]

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use srtla_protocol::{
    SRTLA_ID_LEN, SRTLA_TYPE_ACK, SRTLA_TYPE_KEEPALIVE, SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG1,
    SRTLA_TYPE_REG2, SRTLA_TYPE_REG3,
};

const BIN: &str = env!("CARGO_BIN_EXE_srtla_send");
/// What a host application with a slow uplink in mind passes; the default is
/// 5 s. The longer it is, the longer the sender used to stay on a dead group.
const CONN_TIMEOUT_MS: &str = "15000";
const READY_TIMEOUT: Duration = Duration::from_secs(20);
/// Two seconds of silence, up to one housekeeping tick until the check goes
/// out, and room for a busy test host. Far below the connection timeout.
const REGISTERS_AGAIN_WITHIN: Duration = Duration::from_secs(7);

#[derive(Default)]
struct Group {
    id: Option<[u8; SRTLA_ID_LEN]>,
    members: HashSet<SocketAddr>,
    groups_made: u8,
    data_packets: u64,
    /// Every REG1 and REG2 the receiver saw: when, from whom, which type and
    /// whether a REG2 named the group the receiver knew at that moment.
    seen: Vec<(Instant, SocketAddr, u16, bool)>,
}

/// Answers REG1 with a new group, REG2 with REG3 for the group it knows and
/// with REG_NGP for any other, and echoes keepalives of registered sources
/// only, as a receiver does that has no entry for a source.
struct ForgetfulReceiver {
    port: u16,
    group: Arc<Mutex<Group>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ForgetfulReceiver {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let port = socket.local_addr().expect("receiver addr").port();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("receiver read timeout");
        let group = Arc::new(Mutex::new(Group::default()));
        let stop = Arc::new(AtomicBool::new(false));

        let shared = group.clone();
        let halt = stop.clone();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !halt.load(Ordering::Relaxed) {
                let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                if n >= 2 {
                    serve(&socket, &buf[..n], peer, &mut shared.lock().unwrap());
                }
            }
        });

        Self {
            port,
            group,
            stop,
            handle: Some(handle),
        }
    }

    fn members(&self) -> usize {
        self.group.lock().unwrap().members.len()
    }

    fn data_packets(&self) -> u64 {
        self.group.lock().unwrap().data_packets
    }

    /// REG2 packets seen so far, and how many of them asked for a group the
    /// receiver did not know.
    fn reg2_seen(&self) -> (usize, usize) {
        let group = self.group.lock().unwrap();
        let reg2 = group.seen.iter().filter(|seen| seen.2 == SRTLA_TYPE_REG2);
        (reg2.clone().count(), reg2.filter(|seen| !seen.3).count())
    }

    /// Lose the group and every source in it. Returns the moment it happened.
    fn forget(&self) -> Instant {
        let mut group = self.group.lock().unwrap();
        group.id = None;
        group.members.clear();
        Instant::now()
    }

    fn first_reg1_since(&self, since: Instant) -> Option<Instant> {
        let group = self.group.lock().unwrap();
        group
            .seen
            .iter()
            .find(|seen| seen.0 >= since && seen.2 == SRTLA_TYPE_REG1)
            .map(|seen| seen.0)
    }
}

impl Drop for ForgetfulReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve(socket: &UdpSocket, pkt: &[u8], peer: SocketAddr, group: &mut Group) {
    let reply = |packet_type: u16| {
        let _ = socket.send_to(&packet_type.to_be_bytes(), peer);
    };
    // SRT data has a clear high bit. A registered source gets it confirmed.
    if pkt[0] & 0x80 == 0 {
        if pkt.len() >= 4 && group.members.contains(&peer) {
            group.data_packets += 1;
            let mut ack = [0u8; 8];
            ack[..2].copy_from_slice(&SRTLA_TYPE_ACK.to_be_bytes());
            ack[4..].copy_from_slice(&pkt[..4]);
            let _ = socket.send_to(&ack, peer);
        }
        return;
    }
    match u16::from_be_bytes([pkt[0], pkt[1]]) {
        SRTLA_TYPE_REG1 if pkt.len() >= 2 + SRTLA_ID_LEN => {
            group
                .seen
                .push((Instant::now(), peer, SRTLA_TYPE_REG1, true));
            // The sender's half rides back; the receiver's half is new for
            // every group, so the group after the loss has another id.
            group.groups_made += 1;
            let mut id = [0u8; SRTLA_ID_LEN];
            id.copy_from_slice(&pkt[2..2 + SRTLA_ID_LEN]);
            id[SRTLA_ID_LEN / 2..].fill(0xa0 + group.groups_made);
            group.id = Some(id);
            group.members.clear();
            let mut reg2 = vec![0u8; 2 + SRTLA_ID_LEN];
            reg2[..2].copy_from_slice(&SRTLA_TYPE_REG2.to_be_bytes());
            reg2[2..].copy_from_slice(&id);
            let _ = socket.send_to(&reg2, peer);
        }
        SRTLA_TYPE_REG2 if pkt.len() >= 2 + SRTLA_ID_LEN => {
            let known = group
                .id
                .is_some_and(|id| id[..] == pkt[2..2 + SRTLA_ID_LEN]);
            group
                .seen
                .push((Instant::now(), peer, SRTLA_TYPE_REG2, known));
            if known {
                group.members.insert(peer);
                reply(SRTLA_TYPE_REG3);
            } else {
                reply(SRTLA_TYPE_REG_NGP);
            }
        }
        SRTLA_TYPE_KEEPALIVE if group.members.contains(&peer) => {
            let _ = socket.send_to(pkt, peer);
        }
        _ => {}
    }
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

/// Start the sender on a free SRT port and return that port with it. The
/// reader thread keeps draining stdout so the sender never blocks on its log.
fn spawn_sender(receiver_port: u16, ips: &std::path::Path) -> (Sender, u16) {
    let mut child = Command::new(BIN)
        .args([
            "0",
            "127.0.0.1",
            &receiver_port.to_string(),
            ips.to_str().unwrap(),
            "--conn-timeout-ms",
            CONN_TIMEOUT_MS,
        ])
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn srtla_send");
    let stdout = child.stdout.take().expect("capture stdout");
    // Owned by the kill-and-reap guard before the first step that can panic.
    let sender = Sender { child };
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
    let port = addr
        .parse::<SocketAddr>()
        .unwrap_or_else(|e| panic!("listener address {addr:?}: {e}"))
        .port();
    (sender, port)
}

/// Push a few SRT-shaped data packets at the sender's listener.
fn inject(encoder: &UdpSocket, port: u16, first_seq: u32) {
    let mut pkt = [0u8; 1316];
    for seq in first_seq..first_seq + 20 {
        pkt[..4].copy_from_slice(&seq.to_be_bytes());
        let _ = encoder.send_to(&pkt, ("127.0.0.1", port));
        thread::sleep(Duration::from_micros(300));
    }
}

fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    done()
}

#[test]
fn a_sender_registers_again_soon_after_the_receiver_forgets_the_group() {
    let receiver = ForgetfulReceiver::start();
    let dir = tempfile::tempdir().expect("tempdir");
    let ips = dir.path().join("ips.txt");
    std::fs::write(&ips, "127.0.0.1\n127.0.0.2\n").expect("write ips file");
    let (_sender, srt_port) = spawn_sender(receiver.port, &ips);

    assert!(
        wait_for(READY_TIMEOUT, || receiver.members() == 2),
        "both loopback uplinks must register first"
    );

    // An uplink takes the configured connection timeout when payload is first
    // scheduled, so the session has to carry some before the loss.
    let encoder = UdpSocket::bind("127.0.0.1:0").expect("bind encoder");
    let mut seq = 1_000;
    assert!(
        wait_for(READY_TIMEOUT, || {
            inject(&encoder, srt_port, seq);
            seq += 20;
            receiver.data_packets() > 0
        }),
        "the bond must carry payload before the loss"
    );

    // While the receiver answers the keepalives, no uplink is silent and the
    // sender has nothing to ask: longer than the silence that starts a check.
    // (The REG2 packets of the start are in the count: the sender measures
    // its uplinks with a REG2 for an id no receiver knows before it registers.)
    let at_start = receiver.reg2_seen();
    thread::sleep(Duration::from_millis(3_500));
    assert_eq!(
        receiver.reg2_seen(),
        at_start,
        "a group whose receiver answers must not be asked about"
    );

    let forgotten = receiver.forget();
    assert!(
        wait_for(REGISTERS_AGAIN_WITHIN, || receiver.members() == 2),
        "both uplinks must be registered again within {REGISTERS_AGAIN_WITHIN:?} of the loss, \
         long before the {CONN_TIMEOUT_MS} ms connection timeout"
    );
    let reg1 = receiver
        .first_reg1_since(forgotten)
        .expect("a new group starts with REG1");
    let registered = forgotten.elapsed();

    // The receiver counts a source once it has answered it; the sender counts
    // an uplink once it has taken the REG3. Payload goes out only on uplinks
    // the sender counts, so payload in the new group is the sender's side.
    let carried = receiver.data_packets();
    assert!(
        wait_for(REGISTERS_AGAIN_WITHIN, || {
            inject(&encoder, srt_port, seq);
            seq += 20;
            receiver.data_packets() > carried
        }),
        "the sender must carry payload in the new group"
    );

    let unknown = receiver.reg2_seen().1 - at_start.1;
    println!(
        "REG1 {:?} after the loss, both uplinks registered {registered:?} after it, payload again \
         {:?} after it, {unknown} REG2 for the lost group",
        reg1 - forgotten,
        forgotten.elapsed()
    );
    // The checks found the loss, and no faster than once per housekeeping
    // tick and uplink: the cadence itself is pinned with a controlled clock in
    // the housekeeping tests. This bound only catches a flood, and grows with
    // the time a busy host took to answer.
    let ticks = (reg1 - forgotten).as_millis() as usize / 500 + 2;
    assert!(
        (1..=2 * ticks).contains(&unknown),
        "{unknown} REG2 for the lost group in {:?}",
        reg1 - forgotten
    );
}
