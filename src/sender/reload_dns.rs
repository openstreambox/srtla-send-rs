use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::Arc;

use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use tokio::sync::Semaphore;

use super::connections::ReloadPlan;
use super::uplink::ConnIoMap;
use crate::net::{DnsResolver, Receiver, ResolvedAddrs, UplinkSpec};

struct BondPin {
    remotes: ResolvedAddrs,
    rehomes: u64,
}

pub(super) enum ReloadAction {
    Apply(Option<ResolvedAddrs>),
    Replan,
}

pub(super) struct ResolvedReload {
    links: SmallVec<UplinkSpec, 4>,
    pin: BondPin,
    answer: Option<ResolvedAddrs>,
    retry_on_move: bool,
}

impl ResolvedReload {
    pub(super) fn revalidate(
        self,
        connections: &[SrtlaConnection],
        conn_io: &ConnIoMap,
        rehomes: u64,
    ) -> (SmallVec<UplinkSpec, 4>, ReloadPlan, ReloadAction) {
        let plan = ReloadPlan::inspect(connections, conn_io, &self.links);
        let action = match self.answer {
            // First REG2 negotiates the group without moving any receiver pin.
            addrs if self.pin.remotes == plan.pinned && self.pin.rehomes == rehomes => {
                ReloadAction::Apply(addrs)
            }
            Some(_) if self.retry_on_move && plan.needs_lookup() => ReloadAction::Replan,
            _ => ReloadAction::Apply(None),
        };
        (self.links, plan, action)
    }
}

pub(super) struct ReloadDns {
    slot: Arc<Semaphore>,
    latest: Option<Pin<Box<dyn Future<Output = ResolvedReload> + Send>>>,
}

impl ReloadDns {
    pub(super) fn new() -> Self {
        Self {
            slot: Arc::new(Semaphore::new(1)),
            latest: None,
        }
    }

    pub(super) fn supersede(&mut self) {
        self.latest = None;
    }

    /// Whether a lookup for a reload is still running.
    pub(super) fn in_flight(&self) -> bool {
        self.latest.is_some()
    }

    pub(super) fn start(
        &mut self,
        links: SmallVec<UplinkSpec, 4>,
        remotes: ResolvedAddrs,
        rehomes: u64,
        receiver: &Receiver,
        retry_on_move: bool,
    ) {
        let pin = BondPin { remotes, rehomes };
        let lookup = receiver.lookup_host().map(str::to_owned);
        let (port, pinned) = (receiver.port(), receiver.pinned());
        let slot = Arc::clone(&self.slot);
        self.latest = Some(Box::pin(async move {
            let answer = match lookup {
                Some(host) => DnsResolver::resolve_reload(host, port, slot).await,
                None => Some(pinned),
            };
            ResolvedReload {
                links,
                pin,
                answer,
                retry_on_move,
            }
        }));
    }

    // Keep the lookup alive across select! iterations that handle other events.
    pub(super) async fn next(&mut self) -> ResolvedReload {
        let result = match self.latest.as_mut() {
            Some(lookup) => lookup.await,
            None => pending().await,
        };
        self.latest = None;
        result
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;
    use std::net::IpAddr;
    use std::time::Duration;

    use srtla_core::registration::SrtlaRegistrationManager;
    use tokio::net::UdpSocket;

    use super::*;
    use crate::net::{SourceIpBinder, UplinkBinder};
    use crate::sender::connections::{
        ReloadPool, apply_reload, create_connections_from_links, stage_best_effort, stage_reload,
    };

    const SECOND: [u8; 4] = [127, 0, 0, 2];
    // macOS answers only on 127.0.0.1, so the second IPv4 identity binds there.
    const SECOND_WIRE: [u8; 4] = if cfg!(target_os = "macos") {
        [127, 0, 0, 1]
    } else {
        SECOND
    };

    struct LoopbackBinder;

    impl UplinkBinder for LoopbackBinder {
        fn bind(&self, sock: &socket2::Socket, ip: IpAddr) -> anyhow::Result<()> {
            let wire = if ip == IpAddr::from(SECOND) {
                IpAddr::from(SECOND_WIRE)
            } else {
                ip
            };
            SourceIpBinder.bind(sock, wire)
        }
    }

    #[tokio::test]
    async fn a_lookup_dials_only_if_its_receiver_pins_and_epoch_are_still_current() {
        enum BondChange {
            None,
            Remote,
            Rehome,
        }
        for change in [BondChange::None, BondChange::Remote, BondChange::Rehome] {
            let receiver = UdpSocket::bind("[::1]:0").await.unwrap();
            let port = receiver.local_addr().unwrap().port();
            let safe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let safe_remote = safe.local_addr().unwrap();
            let mut v4 = UplinkSpec::unmapped("127.0.0.1".parse().unwrap());
            let v6 = UplinkSpec::unmapped("::1".parse().unwrap());
            let extra = UplinkSpec::unmapped(IpAddr::from(SECOND));
            let pinned = ("127.0.0.1", port);
            let binder: Arc<dyn UplinkBinder> = Arc::new(LoopbackBinder);
            let mut conn_io = ConnIoMap::new();
            let mut connections = create_connections_from_links(
                std::slice::from_ref(&v4),
                &[std::net::SocketAddr::from(([127, 0, 0, 1], port))],
                pinned.0,
                port,
                &binder,
                &mut conn_io,
            )
            .await;
            let kept = connections[0].conn_id;
            let mut reg = SrtlaRegistrationManager::new();
            let mut dns = ReloadDns::new();
            let hold = dns.slot.clone().acquire_owned().await.unwrap();
            v4.weight = 3;
            let links = smallvec::smallvec![v4, extra, v6];
            let plan = ReloadPlan::inspect(&connections, &conn_io, &links);
            dns.start(links, plan.pinned, 0, &Receiver::host("::1", port), true);
            tokio::select! {
                biased;
                _ = dns.next() => panic!("lookup completed before its gate opened"),
                () = ready(()) => {}
            }

            match change {
                BondChange::None => {}
                BondChange::Remote => {
                    conn_io.get_mut(&kept).unwrap().remote = safe_remote;
                }
                BondChange::Rehome => reg.reset_for_rehome(),
            }
            drop(hold);
            let reload = tokio::time::timeout(Duration::from_secs(2), dns.next())
                .await
                .unwrap();
            let epoch = u64::from(matches!(change, BondChange::Rehome));
            let (links, plan, action) = reload.revalidate(&connections, &conn_io, epoch);
            let (plan, fresh, retry_endpoint) = match (action, &change) {
                (ReloadAction::Apply(answer), BondChange::None) => (plan, answer, None),
                (ReloadAction::Replan, BondChange::Remote | BondChange::Rehome) => {
                    let retry_endpoint = UdpSocket::bind("[::1]:0").await.unwrap();
                    let retry_port = retry_endpoint.local_addr().unwrap().port();
                    dns.start(
                        links,
                        plan.pinned,
                        epoch,
                        &Receiver::host("::1", retry_port),
                        false,
                    );
                    let retry = tokio::time::timeout(Duration::from_secs(2), dns.next())
                        .await
                        .unwrap();
                    // Another move invalidates the single retry. The safe IPv4
                    // work must still be applied using the current pin.
                    conn_io.get_mut(&kept).unwrap().remote = safe_remote;
                    let (_, plan, ReloadAction::Apply(answer)) =
                        retry.revalidate(&connections, &conn_io, epoch + 1)
                    else {
                        panic!("further drift must settle with existing pins only");
                    };
                    assert!(answer.is_none());
                    (plan, answer, Some(retry_endpoint))
                }
                _ => panic!("obsolete DNS must not dial, intent must survive"),
            };
            let target = Receiver::host(pinned.0, port);
            let staged = stage_best_effort(stage_reload(&plan, fresh, (&target, &binder)));
            apply_reload(
                ReloadPool {
                    connections: &mut connections,
                    conn_io: &mut conn_io,
                    last_selected_idx: &mut None,
                    seq_tracker: &mut crate::sender::SequenceTracker::new(),
                    reg: &mut reg,
                },
                plan,
                staged,
            );
            assert_eq!(connections[0].conn_id, kept);
            assert_eq!(connections[0].link_weight, 3);
            match change {
                BondChange::None => {
                    let new = &conn_io[&connections[2].conn_id];
                    new.socket.send(b"new uplink").await.unwrap();
                    let mut buf = [0; 32];
                    let (n, from) =
                        tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    assert!(from.is_ipv6());
                    assert_eq!(&buf[..n], b"new uplink");
                }
                BondChange::Remote | BondChange::Rehome => {
                    for conn in connections.iter().skip(1) {
                        conn_io[&conn.conn_id]
                            .socket
                            .send(b"safe uplink")
                            .await
                            .unwrap();
                    }
                    let mut buf = [0; 32];
                    let (n, from) =
                        tokio::time::timeout(Duration::from_secs(1), safe.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(from.ip(), IpAddr::from(SECOND_WIRE));
                    assert_eq!(&buf[..n], b"safe uplink");
                    // Every send above completed before `safe` received; a
                    // stray to either peer is already queued if it exists.
                    let stray = receiver.try_recv_from(&mut buf);
                    assert_eq!(stray.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
                    assert_eq!(conn_io.len(), 2);
                    let stray = retry_endpoint.unwrap().try_recv_from(&mut buf);
                    assert_eq!(stray.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
                }
            }
        }
    }
}
