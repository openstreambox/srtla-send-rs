//! The group check: when no registered uplink has heard the receiver for
//! `GROUP_CHECK_SILENCE_MS`, housekeeping sends the group's REG2 on each of
//! them beside the keepalive. REG3 leaves everything as it is; REG_NGP makes
//! the bond register again at once.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use srtla_core::registration::GROUP_CHECK_SILENCE_MS;
use srtla_protocol::{Keepalive, RegPacket, SRTLA_ID_LEN, SRTLA_TYPE_REG_NGP, SRTLA_TYPE_REG3};
use tokio::net::UdpSocket;

use super::*;
use crate::config::DynamicConfig;
use crate::net::{BatchUdpSocket, SourceIpBinder, UplinkBinder, create_uplink_socket};
use crate::sender::ClientDedup;
use crate::sender::packet_handler::handle_uplink_packet_at;
use crate::sender::uplink::{ConnIo, UplinkPacket};

const NOW: u64 = 1_000_000;

/// Registration packets as the receiver saw them: source socket and bytes.
type Sends = Vec<(SocketAddr, Vec<u8>)>;

struct Bond {
    fixture: RehomeFixture,
    receiver: UdpSocket,
    listener: UdpSocket,
    client: UdpSocket,
}

impl Bond {
    /// Two registered uplinks towards one receiver socket, each last heard
    /// from `silent_ms` before [`NOW`].
    async fn silent_for(silent_ms: [u64; 2]) -> Self {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = receiver.local_addr().unwrap();
        let ip = remote.ip();
        let binder = Arc::new(SourceIpBinder);
        let mut fixture = RehomeFixture::new(remote).await;
        for (conn, silent_ms) in fixture.connections.iter_mut().zip(silent_ms) {
            let socket = create_uplink_socket(ip).unwrap();
            binder.bind(&socket, ip).unwrap();
            let socket = Arc::new(BatchUdpSocket::new(socket, remote).unwrap());
            fixture.conn_io.insert(
                conn.conn_id,
                ConnIo::unmapped(socket, binder.clone(), remote, ip),
            );
            conn.local_ip = ip;
            conn.connected = true;
            conn.last_received = Some(NOW - silent_ms);
        }
        fixture.reg.update_active_connections(&fixture.connections);
        Self {
            fixture,
            receiver,
            listener: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            client: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    fn id(&self, link: usize) -> ConnectionId {
        self.fixture.connections[link].conn_id
    }

    fn source(&self, link: usize) -> SocketAddr {
        self.fixture.conn_io[&self.id(link)]
            .socket
            .get_ref()
            .local_addr()
            .unwrap()
    }

    async fn tick(&mut self, now: u64) {
        self.fixture
            .tick(&mut RehomeGate::new(false), now)
            .await
            .unwrap();
    }

    /// One datagram from the receiver arrives on `link`.
    async fn hears(&mut self, link: usize, bytes: &[u8], now: u64) {
        let conn_id = self.id(link);
        let packet = UplinkPacket {
            conn_id,
            generation: self.fixture.conn_io[&conn_id].socket.generation(),
            bytes: SmallVec::from_slice_copy(bytes),
        };
        let config = DynamicConfig::new();
        handle_uplink_packet_at(
            packet,
            &mut self.fixture.connections,
            &self.fixture.conn_io,
            &mut self.fixture.reg,
            &tokio::sync::mpsc::unbounded_channel().0,
            &mut ClientDedup::new(),
            Some(self.client.local_addr().unwrap()),
            &self.listener,
            &mut self.fixture.seq_tracker,
            &config.snapshot(),
            &config,
            now,
        )
        .await;
    }

    /// The REG1 and REG2 packets the uplinks have sent to the receiver since
    /// the last call. Keepalives are left out.
    async fn registration_sends(&self) -> Sends {
        let mut sends = Vec::new();
        let mut buf = [0; 2048];
        while let Ok(received) = tokio::time::timeout(
            Duration::from_millis(100),
            self.receiver.recv_from(&mut buf),
        )
        .await
        {
            let (len, from) = received.unwrap();
            let packet = &buf[..len];
            if RegPacket::is_reg1(packet) || RegPacket::is_reg2(packet) {
                sends.push((from, packet.to_vec()));
            }
        }
        sends.sort();
        sends
    }

    fn both_sources(&self, packet: &[u8]) -> Sends {
        let mut expected = vec![
            (self.source(0), packet.to_vec()),
            (self.source(1), packet.to_vec()),
        ];
        expected.sort();
        expected
    }

    fn nothing_reached_the_client(&self) -> bool {
        self.client.try_recv(&mut [0; 64]).is_err()
    }
}

#[tokio::test]
async fn silent_links_are_asked_and_a_reg3_leaves_a_registered_link_as_it_is() {
    let mut bond = Bond::silent_for([GROUP_CHECK_SILENCE_MS, GROUP_CHECK_SILENCE_MS + 400]).await;
    let group = bond.fixture.reg.current_group_reg2();
    // A link that carries: a grown window, payload it is owed proof for and a
    // phase past warm-up. Registration would reset all three.
    let link = &mut bond.fixture.connections[0];
    link.window += 4_000;
    link.unproven_sends = 3;
    link.phase = srtla_core::connection::LinkPhase::Live;

    bond.tick(NOW).await;
    assert_eq!(bond.registration_sends().await, bond.both_sources(&group));

    let link = &bond.fixture.connections[0];
    let before = (
        link.window,
        link.unproven_sends,
        link.phase,
        link.last_received,
    );
    bond.hears(0, &SRTLA_TYPE_REG3.to_be_bytes(), NOW + 40)
        .await;
    let link = &bond.fixture.connections[0];
    assert!(link.connected);
    assert_eq!(
        (
            link.window,
            link.unproven_sends,
            link.phase,
            link.last_received
        ),
        before,
        "the answer to a group check must not register the link again"
    );
    assert_eq!(bond.fixture.reg.out_of_phase_reg3(), 0);
    assert!(bond.nothing_reached_the_client());

    // The links stay silent, so the next tick asks again, and only then.
    bond.tick(NOW + 400).await;
    assert_eq!(bond.registration_sends().await, Sends::new());
    bond.tick(NOW + 1_000).await;
    assert_eq!(bond.registration_sends().await, bond.both_sources(&group));
}

#[tokio::test]
async fn a_link_that_still_hears_the_receiver_keeps_the_check_off() {
    // One link in a hole, the other carrying.
    let mut bond = Bond::silent_for([3_500, 300]).await;
    bond.tick(NOW).await;
    assert_eq!(bond.registration_sends().await, Sends::new());
    assert!(!bond.fixture.reg.has_group_check(bond.id(0)));

    // Just short of the silence on the second link: still nothing.
    bond.fixture.connections[1].last_received = Some(NOW + 1_000 - GROUP_CHECK_SILENCE_MS + 1);
    bond.tick(NOW + 1_000).await;
    assert_eq!(bond.registration_sends().await, Sends::new());
}

#[tokio::test]
async fn a_reg_ngp_to_a_group_check_registers_again_at_once() {
    let mut bond = Bond::silent_for([2_300, 2_600]).await;
    let old_group = bond.fixture.reg.current_group_reg2();
    bond.tick(NOW).await;
    assert_eq!(
        bond.registration_sends().await,
        bond.both_sources(&old_group)
    );

    // The receiver does not know the group: REG1 leaves on the link that
    // was told so, without waiting for a tick.
    let ngp = SRTLA_TYPE_REG_NGP.to_be_bytes();
    bond.hears(1, &ngp, NOW + 30).await;
    let sends = bond.registration_sends().await;
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].0, bond.source(1));
    assert!(RegPacket::is_reg1(&sends[0].1));
    assert_eq!(bond.fixture.reg.pending_reg2_conn(), Some(bond.id(1)));
    assert!(bond.fixture.connections.iter().all(|conn| !conn.connected));

    // The other link's answer to the same round starts nothing new.
    bond.hears(0, &ngp, NOW + 45).await;
    assert_eq!(bond.registration_sends().await, Sends::new());
    assert_eq!(bond.fixture.reg.pending_reg2_conn(), Some(bond.id(1)));

    // The receiver names the new group: every link asks to join at once.
    let mut id = [0; SRTLA_ID_LEN];
    id.copy_from_slice(&sends[0].1[2..2 + SRTLA_ID_LEN]);
    id[SRTLA_ID_LEN / 2..].fill(0xcd);
    let new_group = RegPacket::reg2(&id);
    bond.hears(1, &new_group, NOW + 60).await;
    assert_eq!(
        bond.registration_sends().await,
        bond.both_sources(&new_group)
    );

    for link in 0..2 {
        bond.hears(link, &SRTLA_TYPE_REG3.to_be_bytes(), NOW + 90)
            .await;
    }
    assert!(bond.fixture.connections.iter().all(|conn| conn.connected));
    assert!(bond.nothing_reached_the_client());
}

#[tokio::test]
async fn an_unanswered_reg1_moves_to_the_uplink_that_answers_the_next_question() {
    let mut bond = Bond::silent_for([2_300, 2_600]).await;
    let ngp = SRTLA_TYPE_REG_NGP.to_be_bytes();
    bond.tick(NOW).await;
    bond.hears(1, &ngp, NOW + 30).await;
    let lost = NOW + 30;
    assert_eq!(bond.fixture.reg.pending_reg2_conn(), Some(bond.id(1)));
    let _ = bond.registration_sends().await;

    // The REG1 or its answer is lost. The next tick asks on both uplinks.
    let question = bond.fixture.reg.current_group_reg2();
    bond.tick(NOW + 1_000).await;
    assert_eq!(
        bond.registration_sends().await,
        bond.both_sources(&question)
    );
    bond.hears(0, &ngp, NOW + 1_030).await;
    let sends = bond.registration_sends().await;
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].0, bond.source(0));
    assert!(RegPacket::is_reg1(&sends[0].1));

    // The recovery goes with it, on the deadline it already had.
    let deadline = lost + srtla_protocol::REG2_TIMEOUT * 1_000;
    let reg = &bond.fixture.reg;
    assert_eq!(reg.group_recovery_uplink(deadline - 1), Some(bond.id(0)));
    assert_eq!(reg.group_recovery_uplink(deadline), None);
}

#[tokio::test]
async fn a_reg_ngp_no_check_asked_for_does_not_end_the_group() {
    let mut bond = Bond::silent_for([3_000, 3_000]).await;
    let ngp = SRTLA_TYPE_REG_NGP.to_be_bytes();

    // Silent links, but nothing was asked.
    bond.hears(0, &ngp, NOW).await;
    assert_eq!(bond.registration_sends().await, Sends::new());

    // Asked on both links; the first one's check is answered with REG3. A
    // REG_NGP on that link afterwards answers nothing.
    bond.tick(NOW).await;
    let _ = bond.registration_sends().await;
    bond.hears(0, &SRTLA_TYPE_REG3.to_be_bytes(), NOW + 30)
        .await;
    bond.hears(0, &ngp, NOW + 40).await;

    assert_eq!(bond.registration_sends().await, Sends::new());
    assert_eq!(bond.fixture.reg.pending_reg2_conn(), None);
    assert!(bond.fixture.connections.iter().all(|conn| conn.connected));
}

#[tokio::test]
async fn a_reg_ngp_after_the_receiver_is_heard_again_does_not_end_the_group() {
    let mut bond = Bond::silent_for([2_500, 2_500]).await;
    let ngp = SRTLA_TYPE_REG_NGP.to_be_bytes();
    bond.tick(NOW).await;
    let _ = bond.registration_sends().await;

    // Traffic comes back on one link before the next tick. The round that
    // asked is over on both, so a REG_NGP now answers nothing of ours.
    bond.hears(1, &Keepalive::encode(NOW), NOW + 300).await;
    assert!(!bond.fixture.reg.has_group_check(bond.id(0)));
    bond.hears(0, &ngp, NOW + 400).await;

    assert_eq!(bond.registration_sends().await, Sends::new());
    assert_eq!(bond.fixture.reg.pending_reg2_conn(), None);
    assert!(bond.fixture.connections.iter().all(|conn| conn.connected));
}

#[tokio::test]
async fn a_reg_ngp_on_a_link_whose_check_did_not_leave_does_not_end_the_group() {
    let mut bond = Bond::silent_for([2_500, 2_500]).await;
    let group = bond.fixture.reg.current_group_reg2();
    let ngp = SRTLA_TYPE_REG_NGP.to_be_bytes();

    // Link 0 has no socket during the tick, so its check cannot leave.
    let io = bond.fixture.conn_io.remove(&bond.id(0)).unwrap();
    bond.tick(NOW).await;
    bond.fixture.conn_io.insert(bond.id(0), io);
    assert_eq!(
        bond.registration_sends().await,
        vec![(bond.source(1), group.to_vec())]
    );
    assert!(!bond.fixture.reg.has_group_check(bond.id(0)));

    bond.hears(0, &ngp, NOW + 30).await;
    assert_eq!(bond.registration_sends().await, Sends::new());
    assert!(bond.fixture.connections.iter().all(|conn| conn.connected));

    // The link that was asked still gets its answer.
    bond.hears(1, &ngp, NOW + 40).await;
    let sends = bond.registration_sends().await;
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].0, bond.source(1));
    assert!(RegPacket::is_reg1(&sends[0].1));
}
