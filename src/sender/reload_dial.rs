//! Where a reload's fresh sockets send to, decided without awaiting.
//!
//! The event loop applies a queued reload in its housekeeping branch. A fresh
//! socket there used to resolve the receiver hostname inline, so every link
//! that was already sending stopped until the resolver answered. The loop now
//! asks [`ReloadDialer`] what to do with each queued reload, and none of the
//! answers awaits a lookup:
//!
//! * the bond has a live link (or the receiver is an IP literal): apply now
//!   and dial its addresses, see [`super::connections::reload_receiver`];
//! * otherwise nothing is sending: start one lookup off the loop and hold the
//!   reload until it answers. A newer reload replaces the one held and is
//!   applied with that same answer. A bond that came alive meanwhile still
//!   decides the address, and a failed lookup falls back to the address the
//!   pool's links are pinned to, if there is one.

use tracing::warn;

use super::connections::{PendingConnectionChanges, ReceiverAddr, ReceiverAddrs};

/// What the event loop does with a queued reload.
#[derive(Debug)]
pub enum ReloadStep {
    /// Apply these changes now; fresh sockets dial this.
    Apply(Box<PendingConnectionChanges>, ReceiverAddr),
    /// Start a lookup of `host:port` off the loop; the changes wait for it.
    Resolve { host: String, port: u16 },
    /// A lookup is already running; the changes replaced the waiting ones.
    Wait,
}

/// The reload waiting for an off-loop lookup, if any.
#[derive(Default)]
pub struct ReloadDialer {
    waiting: Option<PendingConnectionChanges>,
    in_flight: bool,
}

impl ReloadDialer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A reload was queued. `bond` is [`super::connections::reload_receiver`]
    /// for the current pool: `Some` when the reload can dial without a lookup.
    pub fn queue(
        &mut self,
        changes: PendingConnectionChanges,
        bond: Option<ReceiverAddrs>,
    ) -> ReloadStep {
        if let Some(remotes) = bond {
            // Anything still waiting on a lookup is older than this reload.
            self.waiting = None;
            return ReloadStep::Apply(Box::new(changes), ReceiverAddr::Known(remotes));
        }
        let lookup = (!self.in_flight).then(|| ReloadStep::Resolve {
            host: changes.receiver_host.clone(),
            port: changes.receiver_port,
        });
        self.in_flight = true;
        self.waiting = Some(changes);
        lookup.unwrap_or(ReloadStep::Wait)
    }

    /// The off-loop lookup answered. Returns the reload to apply now, if one
    /// is still waiting. `context` gives, for the waiting reload, what
    /// [`super::connections::reload_receiver`] and
    /// [`super::connections::pinned_remotes`] say now.
    ///
    /// A bond that came alive meanwhile wins over the answer, so new links
    /// never split from it. Otherwise new links stay on the addresses the
    /// pool is pinned to that the answer still lists, the rule re-home uses
    /// to tell a moved receiver from a reordered answer: a bond re-homed a
    /// moment ago is not split by a round-robin answer, while a dead bond on
    /// an address the name no longer lists follows the answer. A failed
    /// lookup falls back to the pinned addresses.
    pub fn answer(
        &mut self,
        answer: Result<ReceiverAddrs, String>,
        context: impl FnOnce(&PendingConnectionChanges) -> (Option<ReceiverAddrs>, ReceiverAddrs),
    ) -> Option<(PendingConnectionChanges, ReceiverAddr)> {
        self.in_flight = false;
        let changes = self.waiting.take()?;
        let (bond, pinned) = context(&changes);
        let dial = match (bond, answer) {
            (Some(remotes), _) => ReceiverAddr::Known(remotes),
            (None, Ok(answer)) if !answer.is_empty() => {
                let kept: ReceiverAddrs = pinned
                    .iter()
                    .filter(|remote| answer.contains(remote))
                    .copied()
                    .collect();
                ReceiverAddr::Known(if kept.is_empty() { answer } else { kept })
            }
            (None, Ok(_)) => fallback(
                format!("no DNS result for {}", changes.receiver_host),
                pinned,
            ),
            (None, Err(reason)) => fallback(reason, pinned),
        };
        Some((changes, dial))
    }
}

fn fallback(reason: String, pinned: ReceiverAddrs) -> ReceiverAddr {
    if pinned.is_empty() {
        return ReceiverAddr::Failed(reason);
    }
    warn!("receiver lookup failed ({reason}); new uplinks join the bond's last address");
    ReceiverAddr::Known(pinned)
}

/// Resolve `host:port` on a thread of its own and answer on `tx`.
///
/// Not on tokio's blocking pool: the runtime waits for that pool when it shuts
/// down, so a resolver that does not answer would hold a SIGTERM exit for as
/// long as the lookup runs. A detached thread ends with the process. The error
/// text is what an inline lookup logged for each uplink it failed to add.
pub fn spawn_lookup(
    host: String,
    port: u16,
    tx: tokio::sync::mpsc::UnboundedSender<Result<ReceiverAddrs, String>>,
) {
    let fail = tx.clone();
    let spawned = std::thread::Builder::new()
        .name("srtla-reload-dns".into())
        .spawn(move || {
            use std::net::ToSocketAddrs;
            let answer = (host.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect)
                .map_err(|_| "dns lookup".to_string());
            let _ = tx.send(answer);
        });
    if let Err(e) = spawned {
        let _ = fail.send(Err(format!("dns lookup thread: {e}")));
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use smallvec::SmallVec;

    use super::*;
    use crate::net::UplinkSpec;

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), 5000)
    }

    fn addrs(list: &[SocketAddr]) -> ReceiverAddrs {
        list.iter().copied().collect()
    }

    fn changes(links: &[u8]) -> PendingConnectionChanges {
        PendingConnectionChanges {
            new_links: Some(
                links
                    .iter()
                    .map(|&l| UplinkSpec::unmapped(IpAddr::V4(Ipv4Addr::new(10, 0, 0, l))))
                    .collect::<SmallVec<_, 4>>(),
            ),
            receiver_host: "receiver.example".into(),
            receiver_port: 5000,
        }
    }

    fn link_ips(changes: &PendingConnectionChanges) -> Vec<IpAddr> {
        changes
            .new_links
            .as_ref()
            .unwrap()
            .iter()
            .map(|spec| spec.ip)
            .collect()
    }

    #[test]
    fn a_reload_with_a_live_bond_applies_at_once_at_its_addresses() {
        let mut dialer = ReloadDialer::new();
        match dialer.queue(changes(&[1, 2]), Some(addrs(&[addr(1)]))) {
            ReloadStep::Apply(c, dial) => {
                assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1)])));
                assert_eq!(link_ips(&c).len(), 2);
            }
            other => panic!("expected Apply, got {other:?}"),
        }
        assert!(
            dialer
                .answer(Ok(addrs(&[addr(9)])), |_| (None, addrs(&[])))
                .is_none()
        );
    }

    #[test]
    fn without_a_live_bond_one_lookup_runs_and_the_newest_reload_waits_for_it() {
        let mut dialer = ReloadDialer::new();
        match dialer.queue(changes(&[1]), None) {
            ReloadStep::Resolve { host, port } => {
                assert_eq!((host.as_str(), port), ("receiver.example", 5000));
            }
            other => panic!("expected Resolve, got {other:?}"),
        }
        // A second reload while the lookup runs starts no second lookup.
        assert!(matches!(
            dialer.queue(changes(&[2]), None),
            ReloadStep::Wait
        ));

        let (c, dial) = dialer
            .answer(Ok(addrs(&[addr(7), addr(8)])), |_| (None, addrs(&[])))
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(7), addr(8)])));
        assert_eq!(link_ips(&c), vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);

        // The lookup is done, so the next reload without a bond starts one.
        assert!(matches!(
            dialer.queue(changes(&[3]), None),
            ReloadStep::Resolve { .. }
        ));
    }

    #[test]
    fn a_failed_lookup_fails_the_waiting_reload_when_nothing_is_pinned() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Err("dns lookup".into()), |_| (None, addrs(&[])))
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Failed("dns lookup".into()));

        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Ok(addrs(&[])), |_| (None, addrs(&[])))
            .expect("waiting reload");
        assert_eq!(
            dial,
            ReceiverAddr::Failed("no DNS result for receiver.example".into())
        );
    }

    #[test]
    fn a_failed_lookup_falls_back_to_the_pinned_addresses() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Err("dns lookup".into()), |_| {
                (None, addrs(&[addr(1), addr(2)]))
            })
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1), addr(2)])));
    }

    /// The re-home rule: an answer that still lists a pinned address is a
    /// reordered answer, not a move, so new links stay with the bond (a bond
    /// re-homed a moment ago is not split by round-robin DNS).
    #[test]
    fn an_answer_that_still_lists_a_pinned_address_keeps_new_links_there() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Ok(addrs(&[addr(7), addr(2)])), |_| {
                (None, addrs(&[addr(1), addr(2)]))
            })
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(2)])));
    }

    /// A dead bond on an address the name no longer lists follows the answer.
    #[test]
    fn an_answer_without_any_pinned_address_moves_new_links_to_it() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Ok(addrs(&[addr(7)])), |_| (None, addrs(&[addr(1)])))
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(7)])));
    }

    /// The context is asked about the reload that is actually applied: the
    /// newest one queued while the lookup ran.
    #[test]
    fn the_context_sees_the_reload_that_is_applied() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        let _ = dialer.queue(changes(&[2]), None);
        let mut seen = Vec::new();
        let _ = dialer.answer(Ok(addrs(&[addr(7)])), |c| {
            seen = link_ips(c);
            (None, addrs(&[]))
        });
        assert_eq!(seen, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
    }

    #[test]
    fn a_bond_that_came_alive_meanwhile_wins_over_the_answer() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Ok(addrs(&[addr(7)])), |_| {
                (Some(addrs(&[addr(1)])), addrs(&[]))
            })
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1)])));

        let _ = dialer.queue(changes(&[1]), None);
        let (_, dial) = dialer
            .answer(Err("dns lookup".into()), |_| {
                (Some(addrs(&[addr(1)])), addrs(&[]))
            })
            .expect("waiting reload");
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1)])));
    }

    #[test]
    fn a_reload_with_a_live_bond_drops_one_still_waiting_for_a_lookup() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None);
        assert!(matches!(
            dialer.queue(changes(&[2]), Some(addrs(&[addr(1)]))),
            ReloadStep::Apply(..)
        ));
        // The lookup still answers later; nothing is left to apply.
        assert!(
            dialer
                .answer(Ok(addrs(&[addr(7)])), |_| (None, addrs(&[])))
                .is_none()
        );
        // And it is no longer in flight.
        assert!(matches!(
            dialer.queue(changes(&[3]), None),
            ReloadStep::Resolve { .. }
        ));
    }

    /// The lookup runs on its own thread and answers on the channel (an IP
    /// literal, so no DNS is asked).
    #[tokio::test]
    async fn the_lookup_answers_on_the_channel() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        spawn_lookup("127.0.0.1".into(), 5000, tx);
        assert_eq!(
            rx.recv().await.unwrap(),
            Ok(addrs(&["127.0.0.1:5000".parse().unwrap()]))
        );
    }
}
