use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use srtla_core::registration::RegistrationEvent;
use srtla_protocol::SRTLA_TYPE_REG3;
use tokio::net::UdpSocket;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::{Context, SubscriberExt};

use super::*;
use crate::bind_map::IfaceName;
use crate::config::DynamicConfig;
use crate::net::{
    BatchUdpSocket, EgressLifecycle, IfaceResolver, SourceIpBinder, SystemIfaceResolver,
    UplinkBinder, create_uplink_socket,
};
use crate::sender::ClientDedup;
use crate::sender::packet_handler::handle_uplink_packet_at;
use crate::sender::uplink::ConnIo;

struct PreviousIndex(u32);

impl IfaceResolver for PreviousIndex {
    fn ifindex(&self, _: &str) -> Option<u32> {
        Some(self.0)
    }
}

struct MissingSource;

impl UplinkBinder for MissingSource {
    fn bind(&self, _: &socket2::Socket, _: IpAddr) -> Result<()> {
        Err(std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL).into())
    }
}

#[derive(Default)]
struct CountingSourceBinder(AtomicUsize);

impl UplinkBinder for CountingSourceBinder {
    fn bind(&self, socket: &socket2::Socket, ip: IpAddr) -> Result<()> {
        SourceIpBinder.bind(socket, ip)?;
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct EgressWarnings(Arc<AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EgressWarnings {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() == tracing::Level::WARN && meta.target().ends_with("::egress_tick") {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[tokio::test]
async fn the_first_successful_rebind_registers_on_its_new_socket() {
    // tracing caches for the whole process whether a log call is enabled, and
    // another test's thread reaching one of these warnings can cache it as disabled
    // while they are counted. A process started with exactly these arguments runs
    // only this test, so it has no such thread.
    const ALONE: [&str; 2] = [
        "--exact",
        "sender::housekeeping::tests::rebind::the_first_successful_rebind_registers_on_its_new_socket",
    ];
    if !std::env::args_os().skip(1).eq(ALONE) {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(ALONE)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        let only_this_passed = stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;"));
        assert!(
            child.status.success() && only_this_passed,
            "{stdout}{}",
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }

    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = receiver.local_addr().unwrap();
    // Keep the survivor's normal RTT probes out of the recovering link's witness.
    let survivor_receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ip = remote.ip();
    let binder = Arc::new(SourceIpBinder);
    let now = 10_000;
    let mut bond = RehomeFixture::new(remote).await;
    let recovering = bond.connections[0].conn_id;
    let survivor = bond.connections[1].conn_id;
    for conn in &mut bond.connections {
        let remote = if conn.conn_id == survivor {
            survivor_receiver.local_addr().unwrap()
        } else {
            remote
        };
        conn.local_ip = ip;
        conn.connected = false;
        let socket = create_uplink_socket(ip).unwrap();
        binder.bind(&socket, ip).unwrap();
        let socket = Arc::new(BatchUdpSocket::new(socket, remote).unwrap());
        bond.conn_io.insert(
            conn.conn_id,
            ConnIo::unmapped(socket, binder.clone(), remote, ip),
        );
    }

    // Settle the initial handshake and consume its one-off broadcast and grants.
    let reg3 = SRTLA_TYPE_REG3.to_be_bytes();
    let _ = bond.reg.build_reg1_for(survivor, now);
    let group_reg2 = bond.reg.current_group_reg2();
    assert!(matches!(
        bond.reg
            .process_registration_packet(survivor, &group_reg2, now),
        Some(RegistrationEvent::Reg2)
    ));
    assert_eq!(
        bond.reg
            .reg_driver_pending_sends(&bond.connections, now)
            .broadcast_reg2
            .map(|b| b.packet),
        Some(group_reg2)
    );
    for conn in &mut bond.connections {
        assert!(matches!(
            bond.reg
                .process_registration_packet(conn.conn_id, &reg3, now),
            Some(RegistrationEvent::Reg3)
        ));
        conn.on_registered(now);
    }

    // Model the old index without changing a real interface. Only the opening
    // error is injected; the replacement and both registration datagrams are real.
    let io = bond.conn_io.get_mut(&recovering).unwrap();
    let old_socket = io.socket.clone();
    io.spec.iface = Some(IfaceName::parse("lo").unwrap());
    io.egress = EgressLifecycle::for_spec(io.spec.iface.as_ref());
    let index = SystemIfaceResolver.ifindex("lo").unwrap();
    io.egress
        .resolve_for_bind(&PreviousIndex(index + 1))
        .unwrap();
    io.binder = Arc::new(MissingSource);

    let (tx, mut rx) = create_uplink_channel();
    let tick = async |bond: &mut RehomeFixture, at| {
        bond.connections[1].last_received = Some(at);
        handle_housekeeping(
            &mut bond.connections,
            &mut bond.conn_io,
            &mut bond.reg,
            &mut bond.seq_tracker,
            Some("127.0.0.1"),
            false,
            at,
            &mut bond.all_failed_at,
            &mut bond.reader_handles,
            &tx,
            &mut RehomeGate::new(false),
        )
        .await
        .unwrap();
        assert!(bond.connections[1].connected);
    };
    let warnings = Arc::new(AtomicUsize::new(0));
    let tracer = tracing::Dispatch::new(
        tracing_subscriber::registry().with(EgressWarnings(warnings.clone())),
    );
    tick(&mut bond, now).with_subscriber(tracer.clone()).await;
    assert_eq!(warnings.swap(0, Ordering::Relaxed), 2); // attempt and bind failure
    assert!(!bond.connections[0].connected);
    assert_eq!(bond.connections[0].reconnection.reconnect_failure_count, 1);
    assert_eq!(
        bond.conn_io[&recovering].socket.generation(),
        old_socket.generation()
    );

    tick(&mut bond, now + 100).with_subscriber(tracer).await;
    assert_eq!(bond.connections[0].reconnection.reconnect_failure_count, 1);
    let io = bond.conn_io.get_mut(&recovering).unwrap();
    let stale_after_failure = io.egress.needs_rebind();
    assert_eq!(io.socket.generation(), old_socket.generation());
    let retry_binder = Arc::new(CountingSourceBinder::default());
    io.binder = retry_binder.clone();

    let retry_at = now + 1000;
    tick(&mut bond, retry_at).await;
    // Count real binds for this uplink, not deltas in the process-wide generation counter.
    assert_eq!(
        retry_binder.0.load(Ordering::Relaxed),
        1,
        "the retry tick must bind exactly one replacement socket"
    );
    let replacement = &bond.conn_io[&recovering].socket;
    let generation = replacement.generation();
    assert_ne!(generation, old_socket.generation());
    assert_eq!(bond.connections[0].reconnection.reconnect_failure_count, 2);
    let mut buf = [0; 512];
    let (len, from) = tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut buf))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "replacement generation {generation} sent no REG2 in its rebuild tick (stale \
                 after failed open: {stale_after_failure})"
            );
        })
        .unwrap();
    assert_eq!(from, replacement.get_ref().local_addr().unwrap());
    assert_eq!(&buf[..len], &group_reg2);
    println!("first replacement sent group REG2 (stale after failed open: {stale_after_failure})");
    receiver.send_to(&reg3, from).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("replacement reader did not receive REG3")
        .unwrap();
    assert_eq!(
        (packet.conn_id, packet.generation),
        (recovering, generation)
    );

    let config = DynamicConfig::new();
    let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    handle_uplink_packet_at(
        packet,
        &mut bond.connections,
        &bond.conn_io,
        &mut bond.reg,
        &tokio::sync::mpsc::unbounded_channel().0,
        &mut ClientDedup::new(),
        None,
        &listener,
        &mut bond.seq_tracker,
        &config.snapshot(),
        &config,
        retry_at,
    )
    .await;
    assert!(bond.connections[0].connected);
    // A further due tick must not need a second replacement to rejoin.
    tick(&mut bond, retry_at + 1000).await;
    assert_eq!(bond.conn_io[&recovering].socket.generation(), generation);
    assert_eq!(
        warnings.load(Ordering::Relaxed),
        0,
        "egress warning during backoff"
    );
    for (_, reader) in bond.reader_handles {
        reader.handle.abort();
    }
}
