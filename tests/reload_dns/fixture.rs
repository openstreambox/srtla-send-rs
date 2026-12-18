use std::cell::Cell;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use srtla_protocol::{
    SRTLA_ID_LEN, SRTLA_TYPE_ACK, SRTLA_TYPE_KEEPALIVE, SRTLA_TYPE_REG1, SRTLA_TYPE_REG2,
    SRTLA_TYPE_REG3,
};

pub const IPV4: &str = "127.0.0.1\n";
pub const IPV6: &str = "::1\n";
pub const PAYLOAD: usize = 1316;
const BOUND: Duration = Duration::from_secs(8);

pub struct Fixture {
    child: Child,
    scratch: tempfile::TempDir,
    pub receiver: UdpSocket,
    peer: Cell<Option<SocketAddr>>,
    // Preserve the IPv6 receiver port for the entire run, even when not read.
    ipv6: UdpSocket,
    encoder: UdpSocket,
    srt: SocketAddr,
    // DATA frames a wait consumed without expecting them; no test expects any.
    stray_data: Cell<usize>,
}

/// The `stats` topic, subscribed once and read later in arrival order.
pub struct StatsFeed(BufReader<UnixStream>);

impl StatsFeed {
    /// Every push that has arrived so far, without waiting for another.
    pub fn drain(&mut self) -> Vec<Value> {
        self.0.get_ref().set_nonblocking(true).unwrap();
        let mut pushes = Vec::new();
        let mut line = Vec::new();
        loop {
            match self.0.read_until(b'\n', &mut line) {
                Ok(0) => panic!("stats subscription closed"),
                Ok(_) if line.ends_with(b"\n") => {
                    let reply: Value = serde_json::from_slice(&line).unwrap();
                    line.clear();
                    if !reply["params"]["data"].is_null() {
                        pushes.push(reply["params"]["data"].clone());
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("stats subscription: {error}"),
            }
        }
        assert!(line.is_empty(), "partial stats push");
        self.0.get_ref().set_nonblocking(false).unwrap();
        pushes
    }
}

fn is_data(packet: &[u8]) -> bool {
    packet.len() == PAYLOAD && packet[0] & 0x80 == 0
}

impl Fixture {
    pub fn start(mapped: bool, ips: &str, initial_id: Option<&str>) -> Self {
        Self::spawn(mapped, ips, initial_id.as_slice())
    }

    pub fn spawn(mapped: bool, ips: &str, initial_ids: &[&str]) -> Self {
        Self::launch(mapped, ips, initial_ids, None)
    }

    /// `pair` pins the `--receiver-ipv6` pair with that liveness timeout (ms)
    /// in place of the resolver-backed hostname.
    fn launch(mapped: bool, ips: &str, initial_ids: &[&str], pair: Option<&str>) -> Self {
        let scratch = tempfile::Builder::new()
            .prefix("reload-")
            .tempdir()
            .unwrap();
        let root = scratch.path();
        let resolver = root.join("resolver.so");
        assert!(
            Command::new("cc")
                .args(["-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&resolver)
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/reload_dns.c"
                ))
                .arg("-ldl")
                .status()
                .unwrap()
                .success()
        );
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = receiver.local_addr().unwrap().port();
        let ipv6 = UdpSocket::bind(("::1", port)).unwrap();
        let encoder = UdpSocket::bind("127.0.0.1:0").unwrap();
        fs::write(root.join("ips"), ips).unwrap();
        if !initial_ids.is_empty() {
            write_map(root, ips, 1, initial_ids);
        }
        // One log fd for stdout and stderr: preserve owner/fixture ordering.
        let log = fs::File::create(root.join("log")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_srtla_send"));
        let host = if pair.is_some() {
            "127.0.0.1"
        } else {
            "reload-fixture.invalid"
        };
        command
            .args(["0", host, &port.to_string()])
            .arg(root.join("ips"))
            .args([
                "--listen-addr",
                "127.0.0.1",
                "--conn-timeout-ms",
                pair.unwrap_or("15000"),
                "--stats-file-interval",
                "100",
                "--stats-file",
            ])
            .arg(root.join("stats"))
            .arg("--control-socket")
            .arg(root.join("rpc"))
            .env("LD_PRELOAD", resolver)
            .env("RELOAD_FIXTURE_RELEASE", root.join("release"))
            .env("RELOAD_FIXTURE_IPV4_ONLY", root.join("v4-only"))
            .env("RELOAD_FIXTURE_MOVE", root.join("move"))
            .env("RELOAD_FIXTURE_UNPLUG", root.join("unplug"))
            .env("RELOAD_FIXTURE_FAIL_REPAIR", root.join("fail-repair"))
            .env("RELOAD_FIXTURE_FAIL_IPV6_REG2", root.join("fail-v6-reg2"))
            .env(
                "RELOAD_FIXTURE_PENDING_LOOPBACK_REG2",
                root.join("pending-loopback-reg2"),
            )
            .env(
                "RELOAD_FIXTURE_PENDING_IPV6_REG2",
                root.join("pending-v6-reg2"),
            )
            .env(
                "RELOAD_FIXTURE_FREEZE_AFTER_REG2",
                root.join("freeze-clock"),
            )
            .env("RELOAD_FIXTURE_IFACE_GONE", root.join("iface-gone"))
            .env("RUST_LOG", "debug")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        if mapped {
            command.arg("--bind-map").arg(root.join("map"));
        }
        if pair.is_some() {
            command.args(["--receiver-ipv6", "::1"]);
        }
        let mut fixture = Self {
            child: command.spawn().unwrap(),
            scratch,
            receiver,
            peer: Cell::new(None),
            ipv6,
            encoder,
            srt: SocketAddr::from(([127, 0, 0, 1], 0)),
            stray_data: Cell::new(0),
        };
        fixture.srt = eventually("sender listener", || {
            fixture
                .log()
                .lines()
                .find_map(|line| line.split_once("listening for SRT on "))
                .and_then(|(_, addr)| addr.split_whitespace().next()?.parse().ok())
        });
        fixture
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.scratch.path().join(name)
    }

    pub fn write_ips(&self, ips: &str) {
        fs::write(self.path("ips"), ips).unwrap();
    }

    pub fn write_map(&self, ips: &str, generation: u64, ids: &[&str]) {
        self.write_ips(ips);
        write_map(self.scratch.path(), ips, generation, ids);
    }

    pub fn hup(&self) {
        assert!(
            Command::new("kill")
                .args(["-HUP", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    pub fn release_dns(&self) {
        fs::write(self.path("release"), []).unwrap();
    }

    pub fn log(&self) -> String {
        fs::read_to_string(self.path("log")).unwrap()
    }

    pub fn wait_log(&self, text: &str) {
        self.wait(text, || self.log().contains(text).then_some(()));
    }

    pub fn move_receiver(&mut self, next: UdpSocket) {
        let port = self.receiver.local_addr().unwrap().port();
        assert_eq!(next.local_addr().unwrap().port(), port);
        self.peer.set(None);
        fs::write(self.path("move"), []).unwrap();
        eventually_bounded("actual receiver re-home", Duration::from_secs(40), || {
            self.log()
                .contains("re-homing the whole bond")
                .then_some(())
        });
        self.receiver = next;
    }

    /// Every later send from 127.0.0.1 reports its adapter as gone.
    pub fn unplug_ipv4_loopback(&self) {
        fs::write(self.path("unplug"), []).unwrap();
    }

    /// One reply from the receiver, whatever peer the automatic echo follows.
    pub fn send_to_peer(&self, packet: &[u8], peer: SocketAddr) {
        self.receiver.send_to(packet, peer).unwrap();
    }

    pub fn alternate_receiver(&self) -> UdpSocket {
        UdpSocket::bind(("127.0.0.2", self.receiver.local_addr().unwrap().port())).unwrap()
    }

    pub fn drain_ipv6(&self) {
        self.ipv6.set_nonblocking(true).unwrap();
        loop {
            match self.ipv6.recv_from(&mut [0; 2048]) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("draining retired peer: {error}"),
            }
        }
        self.ipv6.set_nonblocking(false).unwrap();
    }

    /// After a full housekeeping tick, nothing reached the IPv6 receiver.
    pub fn expect_no_ipv6(&self) {
        self.wait_next_stats(|_| true);
        self.ipv6.set_nonblocking(true).unwrap();
        let next = self.ipv6.recv_from(&mut [0; 2048]);
        self.ipv6.set_nonblocking(false).unwrap();
        assert_eq!(next.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    pub fn reg1(&self) -> (Vec<u8>, SocketAddr) {
        self.recv(BOUND, |p| p.starts_with(&SRTLA_TYPE_REG1.to_be_bytes()))
    }

    pub fn reply_reg2(&self, (packet, peer): (Vec<u8>, SocketAddr)) -> Vec<u8> {
        let packet = reg2_reply(packet);
        self.receiver.send_to(&packet, peer).unwrap();
        packet
    }

    pub fn finish_registration(&self, packet: &[u8], peer: SocketAddr) {
        let (_, from) = self.recv(Duration::from_millis(1800), |frame| frame == packet);
        assert_eq!(peer, from);
        self.receiver
            .send_to(&SRTLA_TYPE_REG3.to_be_bytes(), peer)
            .unwrap();
        self.peer.set(Some(peer));
    }

    pub fn register_ipv6(&self, group: &[u8]) {
        self.ipv6
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        let mut wire = [0; 2048];
        let (n, peer) = self.wait("IPv6 REG2 on the accepted reload", || {
            match self.ipv6.recv_from(&mut wire) {
                Ok(received) => Some(received),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(error) => panic!("receiving IPv6 REG2: {error}"),
            }
        });
        assert!(peer.is_ipv6());
        assert_eq!(&wire[..n], group);
        self.ipv6
            .send_to(&SRTLA_TYPE_REG3.to_be_bytes(), peer)
            .unwrap();
        eprintln!("wire IPv6 REG2 same group ({n} bytes), replied REG3 to {peer}");
    }

    pub fn register_group(&self) -> (SocketAddr, Vec<u8>) {
        let (reg1, peer) = self.reg1();
        let group = self.reply_reg2((reg1, peer));
        self.finish_registration(&group, peer);
        self.wait_stats(|s| s["links"][0]["connected"] == true);
        (peer, group)
    }

    pub fn register(&self) -> SocketAddr {
        self.register_group().0
    }

    pub fn replacement_reg2(&self, group: &[u8], source: std::net::Ipv4Addr) -> SocketAddr {
        let (packet, peer) = self.recv_from(BOUND, |p, from| {
            from.ip() == source && p.starts_with(&SRTLA_TYPE_REG2.to_be_bytes())
        });
        assert_eq!(packet, group);
        eprintln!("wire same-group staged REG2 from {peer}");
        peer
    }

    pub fn confirm(&self, peer: SocketAddr) {
        self.padded_reply(peer, SRTLA_TYPE_REG3);
    }

    pub fn padded_reply(&self, peer: SocketAddr, kind: u16) {
        let mut packet = [0; srtla_protocol::MIN_CONTROL_PKT_LEN];
        packet[..2].copy_from_slice(&kind.to_be_bytes());
        self.receiver.send_to(&packet, peer).unwrap();
    }

    pub fn keepalive_peer(&self, peer: SocketAddr) {
        self.peer.set(Some(peer));
    }

    /// Stop answering the registered uplink's keepalives, so it hears nothing.
    pub fn go_silent(&self) {
        self.peer.set(Some(SocketAddr::from(([127, 0, 0, 9], 9))));
    }

    pub fn shutdown(&mut self) {
        let signal = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(signal.success());
        let status = eventually("sender exit", || self.child.try_wait().unwrap());
        eprintln!("sender shutdown raw exit={:?}", status.code());
        assert_eq!(status.code(), Some(0));
    }

    /// No DATA beyond what the test sent, fenced by a full housekeeping tick:
    /// the sender has handled everything queued before the push arrives.
    pub fn expect_no_data(&self) {
        self.wait_next_stats(|_| true);
        self.receiver.set_nonblocking(true).unwrap();
        let mut buf = [0; 2048];
        loop {
            match self.receiver.recv_from(&mut buf) {
                Ok((n, from)) => {
                    assert!(!is_data(&buf[..n]), "extra DATA from {from}");
                    self.echo_keepalive(&buf[..n], from);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("listening for extra DATA: {error}"),
            }
        }
        self.receiver.set_nonblocking(false).unwrap();
        assert_eq!(
            self.stray_data.get(),
            0,
            "extra DATA consumed while waiting"
        );
    }

    pub fn data(&self, seq: u32, peer: SocketAddr) {
        let frame = self.send_data(seq);
        let (received, from) = self.recv(Duration::from_millis(500), |p| p == frame);
        self.ack_data(seq, peer, (&received, from));
    }

    pub fn send_data(&self, seq: u32) -> [u8; PAYLOAD] {
        let mut frame = [0; PAYLOAD];
        frame[..4].copy_from_slice(&seq.to_be_bytes());
        self.encoder.send_to(&frame, self.srt).unwrap();
        frame
    }

    pub fn ack_data(&self, seq: u32, peer: SocketAddr, (received, from): (&[u8], SocketAddr)) {
        assert_eq!(from, peer);
        assert_eq!(received.len(), PAYLOAD);
        let mut ack = [0; 8];
        ack[..2].copy_from_slice(&SRTLA_TYPE_ACK.to_be_bytes());
        ack[4..].copy_from_slice(&seq.to_be_bytes());
        self.receiver.send_to(&ack, peer).unwrap();
        eprintln!("wire DATA seq={seq} bytes={} source={from}", received.len());
    }

    fn recv(&self, budget: Duration, predicate: impl Fn(&[u8]) -> bool) -> (Vec<u8>, SocketAddr) {
        self.recv_from(budget, |p, _| predicate(p))
    }

    pub(super) fn recv_from(
        &self,
        budget: Duration,
        predicate: impl Fn(&[u8], SocketAddr) -> bool,
    ) -> (Vec<u8>, SocketAddr) {
        let deadline = Instant::now() + budget;
        let mut buf = [0; 2048];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "UDP witness deadline");
            self.receiver.set_read_timeout(Some(left)).unwrap();
            let (n, from) = self.receiver.recv_from(&mut buf).expect("UDP witness");
            let packet = &buf[..n];
            if predicate(packet, from) {
                return (packet.to_vec(), from);
            }
            if is_data(packet) {
                self.stray_data.set(self.stray_data.get() + 1);
            }
            self.echo_keepalive(packet, from);
        }
    }

    /// Listen for the whole budget and fail on any datagram `forbidden` matches.
    pub(super) fn expect_none_for(
        &self,
        budget: Duration,
        forbidden: impl Fn(&[u8], SocketAddr) -> bool,
    ) {
        let deadline = Instant::now() + budget;
        let mut buf = [0; 2048];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            self.receiver.set_read_timeout(Some(left)).unwrap();
            let (n, from) = match self.receiver.recv_from(&mut buf) {
                Ok(received) => received,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return;
                }
                Err(error) => panic!("listening for unexpected datagrams: {error}"),
            };
            let packet = &buf[..n];
            assert!(!forbidden(packet, from), "unexpected datagram from {from}");
            if is_data(packet) {
                self.stray_data.set(self.stray_data.get() + 1);
            }
            self.echo_keepalive(packet, from);
        }
    }

    fn echo_keepalive(&self, packet: &[u8], from: SocketAddr) {
        if self.peer.get().is_none_or(|peer| from == peer)
            && packet.starts_with(&SRTLA_TYPE_KEEPALIVE.to_be_bytes())
        {
            self.receiver.send_to(packet, from).unwrap();
        }
    }

    fn connect_control(&self) -> UnixStream {
        // The UDP listener reported by launch does not fence the detached
        // control task. This message comes after it binds and sets permissions.
        eventually("Unix control socket listener", || {
            self.log()
                .contains("unix control socket listening")
                .then_some(())
        });
        UnixStream::connect(self.path("rpc")).expect("connect to ready control socket")
    }

    pub fn stats(&self) -> Value {
        let mut socket = self.connect_control();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_stats\"}\n")
            .unwrap();
        read_json(&mut BufReader::new(socket))["result"].clone()
    }

    pub fn wait_stats(&self, predicate: impl Fn(&Value) -> bool) -> Value {
        self.wait("RPC snapshot", || {
            let stats = self.stats();
            predicate(&stats).then_some(stats)
        })
    }

    pub fn file_stats(&self, predicate: impl Fn(&Value) -> bool) -> Value {
        self.wait("stats-file snapshot", || {
            let stats = serde_json::from_slice(&fs::read(self.path("stats")).ok()?).ok()?;
            predicate(&stats).then_some(stats)
        })
    }

    pub fn stats_feed(&self) -> StatsFeed {
        let mut socket = self.connect_control();
        socket.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"subscribe\",\"params\":{\"topic\":\"stats\"}}\n").unwrap();
        let mut reader = BufReader::new(socket);
        let reply = read_json(&mut reader);
        assert!(reply["error"].is_null(), "subscribe refused: {reply}");
        StatsFeed(reader)
    }

    pub fn wait_next_stats(&self, predicate: impl Fn(&Value) -> bool) -> Value {
        let mut socket = self.connect_control();
        let deadline = Instant::now() + BOUND;
        socket.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"subscribe\",\"params\":{\"topic\":\"stats\"}}\n").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = Vec::new();
        loop {
            assert!(Instant::now() < deadline, "no matching stats notification");
            self.service_peer();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => panic!("stats subscription closed"),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("stats subscription: {error}"),
            }
            let reply: Value = serde_json::from_slice(&line).unwrap();
            line.clear();
            let value = &reply["params"]["data"];
            if !value.is_null() && predicate(value) {
                return value.clone();
            }
        }
    }

    fn wait<T>(&self, what: &str, mut observe: impl FnMut() -> Option<T>) -> T {
        eventually(what, || {
            self.service_peer();
            observe()
        })
    }

    fn service_peer(&self) {
        let Some(peer) = self.peer.get() else { return };
        self.receiver
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        let mut buf = [0; 2048];
        for _ in 0..8 {
            match self.receiver.recv_from(&mut buf) {
                Ok((n, from))
                    if from == peer
                        && buf[..n].starts_with(&SRTLA_TYPE_KEEPALIVE.to_be_bytes()) =>
                {
                    self.receiver.send_to(&buf[..n], peer).unwrap();
                }
                Ok((n, _)) if is_data(&buf[..n]) => {
                    self.stray_data.set(self.stray_data.get() + 1);
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("servicing registered peer {peer}: {error}"),
            }
        }
    }
}

/// The `--receiver-ipv6` pair (ADR-005), driven by `tests/receiver_pair.rs`.
#[allow(dead_code)]
impl Fixture {
    /// The sender pinned to both receivers by literal: 127.0.0.1 positionally
    /// and `--receiver-ipv6 ::1`, on the one shared port. No hostname exists.
    pub fn pair(ips: &str, initial_ids: &[&str], conn_timeout_ms: &str) -> Self {
        Self::launch(
            !initial_ids.is_empty(),
            ips,
            initial_ids,
            Some(conn_timeout_ms),
        )
    }

    pub fn port(&self) -> u16 {
        self.receiver.local_addr().unwrap().port()
    }

    /// The next matching datagram on the IPv6 receiver; others are dropped.
    /// The registered IPv4 peer keeps being answered meanwhile.
    pub fn recv_ipv6(&self, matches: impl Fn(&[u8], SocketAddr) -> bool) -> (Vec<u8>, SocketAddr) {
        self.ipv6
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let mut wire = [0; 2048];
        self.wait("matching IPv6 datagram", || {
            match self.ipv6.recv_from(&mut wire) {
                Ok((n, from)) => matches(&wire[..n], from).then(|| (wire[..n].to_vec(), from)),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(error) => panic!("receiving on IPv6: {error}"),
            }
        })
    }

    pub fn send_ipv6(&self, packet: &[u8], peer: SocketAddr) {
        self.ipv6.send_to(packet, peer).unwrap();
    }

    pub fn set_mode(&self, mode: &str) {
        let mut socket = self.connect_control();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = json!({"jsonrpc":"2.0","id":4,"method":"set_mode","params":{"mode":mode}});
        socket.write_all(format!("{request}\n").as_bytes()).unwrap();
        let reply = read_json(&mut BufReader::new(socket));
        assert!(reply["error"].is_null(), "set_mode refused: {reply}");
    }

    pub fn exit_status(&mut self) -> std::process::ExitStatus {
        eventually("sender exit", || self.child.try_wait().unwrap())
    }

    pub fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }
}

/// The receiver's REG2 answer to `reg1`: every byte of the receiver half
/// changed, deterministically.
pub fn reg2_reply(mut reg1: Vec<u8>) -> Vec<u8> {
    assert_eq!(reg1.len(), 2 + SRTLA_ID_LEN);
    reg1[0..2].copy_from_slice(&SRTLA_TYPE_REG2.to_be_bytes());
    for byte in &mut reg1[2 + SRTLA_ID_LEN / 2..] {
        *byte = !*byte;
    }
    reg1
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
        if std::thread::panicking() || std::env::var_os("RELOAD_FIXTURE_TRACE").is_some() {
            eprintln!("{}", self.log());
        }
    }
}

pub fn eventually<T>(what: &str, mut observe: impl FnMut() -> Option<T>) -> T {
    eventually_bounded(what, BOUND, &mut observe)
}

fn eventually_bounded<T>(
    what: &str,
    budget: Duration,
    mut observe: impl FnMut() -> Option<T>,
) -> T {
    let deadline = Instant::now() + budget;
    loop {
        if let Some(value) = observe() {
            return value;
        }
        assert!(Instant::now() < deadline, "missing {what}");
        std::thread::park_timeout(Duration::from_millis(10));
    }
}

fn read_json(reader: &mut impl BufRead) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"))
}

fn write_map(root: &std::path::Path, ips: &str, generation: u64, ids: &[&str]) {
    let links: Vec<_> = ips.lines().zip(ids).map(|(line, id)| {
        json!({"link_id": id, "ip": line.split_whitespace().next().unwrap(), "iface": "lo"})
    }).collect();
    let digest: String = Sha256::digest(ips)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(
        root.join("map"),
        json!({"schema_version":1, "generation":generation,
        "ips_file_sha256":digest, "links":links})
        .to_string(),
    )
    .unwrap();
}
