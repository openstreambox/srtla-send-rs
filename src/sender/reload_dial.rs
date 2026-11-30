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
//!   decides the address, and so does a re-home that happened while the
//!   lookup ran. A failed lookup falls back to the address the pool's links
//!   are pinned to, if there is one.

use std::net::SocketAddr;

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

/// What the event loop does when the off-loop lookup answers.
#[derive(Debug)]
pub enum AnswerStep {
    /// Apply these changes now; fresh sockets dial this.
    Apply(Box<PendingConnectionChanges>, ReceiverAddr),
    /// The lookup failed; start another of `host:port`, the changes wait.
    Retry { host: String, port: u16 },
    /// Nothing is waiting for the answer.
    Idle,
}

/// The reload waiting for an off-loop lookup, if any.
#[derive(Default)]
pub struct ReloadDialer {
    waiting: Option<PendingConnectionChanges>,
    in_flight: bool,
    /// The re-home epoch when the running lookup series began.
    lookup_epoch: u64,
    /// Lookups made in the running series.
    attempts: usize,
}

impl ReloadDialer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A reload was queued. `bond` is [`super::connections::reload_receiver`]
    /// for the current pool: `Some` when the reload can dial without a lookup.
    /// `epoch` is [`super::RehomeGate::epoch`] now.
    pub fn queue(
        &mut self,
        changes: PendingConnectionChanges,
        bond: Option<ReceiverAddrs>,
        epoch: u64,
    ) -> ReloadStep {
        if let Some(remotes) = bond {
            // Anything still waiting on a lookup is older than this reload.
            self.waiting = None;
            return ReloadStep::Apply(Box::new(changes), ReceiverAddr::Known(remotes));
        }
        if !self.in_flight {
            self.lookup_epoch = epoch;
            self.attempts = 1;
        }
        let lookup = (!self.in_flight).then(|| ReloadStep::Resolve {
            host: changes.receiver_host.clone(),
            port: changes.receiver_port,
        });
        self.in_flight = true;
        self.waiting = Some(changes);
        lookup.unwrap_or(ReloadStep::Wait)
    }

    /// The off-loop lookup answered. Returns what to do with the reload
    /// waiting for it. `epoch` is [`super::RehomeGate::epoch`] now, and
    /// `context` gives, for the waiting reload, what
    /// [`super::connections::reload_receiver`] and
    /// [`super::connections::pinned_remotes`] say now.
    ///
    /// A bond that can now serve the reload wins over the answer, so new
    /// links never split from it, and so do the pinned addresses after a
    /// re-home since the lookup began: the pool was just pinned to a newer
    /// answer than this one (the answer's addresses in another family still
    /// follow them). Otherwise new links stay on the pinned addresses the
    /// answer still lists, the rule re-home uses to tell a moved receiver from
    /// a reordered answer, so a dead bond on an address the name no longer
    /// lists follows the answer. Answer addresses in a family no kept address
    /// covers are added after them, so a fresh socket in that family still has
    /// one.
    ///
    /// A failed or empty lookup is retried, up to one lookup per link in the
    /// reload: an inline reload gave each new link a lookup of its own, so one
    /// transient failure did not cost them all. After that the reload falls
    /// back to the pinned addresses, or fails its new links.
    pub fn answer(
        &mut self,
        answer: Result<ReceiverAddrs, String>,
        epoch: u64,
        context: impl FnOnce(&PendingConnectionChanges) -> (Option<ReceiverAddrs>, ReceiverAddrs),
    ) -> AnswerStep {
        self.in_flight = false;
        let Some(changes) = self.waiting.take() else {
            return AnswerStep::Idle;
        };
        let (bond, pinned) = context(&changes);
        let rehomed = epoch != self.lookup_epoch && !pinned.is_empty();
        let answer = answer.and_then(|answer| {
            if answer.is_empty() {
                Err(format!("no DNS result for {}", changes.receiver_host))
            } else {
                Ok(answer)
            }
        });
        let dial = match (bond, answer) {
            (Some(remotes), _) => ReceiverAddr::Known(remotes),
            (None, Ok(answer)) if rehomed => {
                ReceiverAddr::Known(with_other_families(pinned, &answer))
            }
            (None, Err(_)) if rehomed => ReceiverAddr::Known(pinned),
            (None, Ok(answer)) => {
                let listed = pinned
                    .iter()
                    .filter(|remote| answer.contains(remote))
                    .copied()
                    .collect();
                ReceiverAddr::Known(with_other_families(listed, &answer))
            }
            (None, Err(reason)) => {
                let budget = changes.new_links.as_ref().map_or(1, |l| l.len().max(1));
                if self.attempts < budget {
                    self.attempts += 1;
                    self.in_flight = true;
                    let retry = AnswerStep::Retry {
                        host: changes.receiver_host.clone(),
                        port: changes.receiver_port,
                    };
                    self.waiting = Some(changes);
                    return retry;
                }
                fallback(reason, pinned)
            }
        };
        AnswerStep::Apply(Box::new(changes), dial)
    }
}

/// `kept`, then the answer's addresses in any family none of `kept` covers,
/// so a fresh socket in that family still has one. With nothing kept, the
/// whole answer.
fn with_other_families(kept: ReceiverAddrs, answer: &[SocketAddr]) -> ReceiverAddrs {
    let covered = |remote: &SocketAddr| kept.iter().any(|k| k.is_ipv4() == remote.is_ipv4());
    let others: ReceiverAddrs = answer.iter().filter(|r| !covered(r)).copied().collect();
    kept.iter().chain(&others).copied().collect()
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
    use std::net::{IpAddr, Ipv4Addr};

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

    fn applied(step: AnswerStep) -> (PendingConnectionChanges, ReceiverAddr) {
        match step {
            AnswerStep::Apply(changes, dial) => (*changes, dial),
            other => panic!("expected Apply, got {other:?}"),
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
        match dialer.queue(changes(&[1, 2]), Some(addrs(&[addr(1)])), 0) {
            ReloadStep::Apply(c, dial) => {
                assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1)])));
                assert_eq!(link_ips(&c).len(), 2);
            }
            other => panic!("expected Apply, got {other:?}"),
        }
        assert!(matches!(
            dialer.answer(Ok(addrs(&[addr(9)])), 0, |_| (None, addrs(&[]))),
            AnswerStep::Idle
        ));
    }

    #[test]
    fn without_a_live_bond_one_lookup_runs_and_the_newest_reload_waits_for_it() {
        let mut dialer = ReloadDialer::new();
        match dialer.queue(changes(&[1]), None, 0) {
            ReloadStep::Resolve { host, port } => {
                assert_eq!((host.as_str(), port), ("receiver.example", 5000));
            }
            other => panic!("expected Resolve, got {other:?}"),
        }
        // A second reload while the lookup runs starts no second lookup.
        assert!(matches!(
            dialer.queue(changes(&[2]), None, 0),
            ReloadStep::Wait
        ));

        let (c, dial) =
            applied(dialer.answer(Ok(addrs(&[addr(7), addr(8)])), 0, |_| (None, addrs(&[]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(7), addr(8)])));
        assert_eq!(link_ips(&c), vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);

        // The lookup is done, so the next reload without a bond starts one.
        assert!(matches!(
            dialer.queue(changes(&[3]), None, 0),
            ReloadStep::Resolve { .. }
        ));
    }

    #[test]
    fn a_failed_lookup_fails_the_waiting_reload_when_nothing_is_pinned() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Err("dns lookup".into()), 0, |_| (None, addrs(&[]))));
        assert_eq!(dial, ReceiverAddr::Failed("dns lookup".into()));

        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Ok(addrs(&[])), 0, |_| (None, addrs(&[]))));
        assert_eq!(
            dial,
            ReceiverAddr::Failed("no DNS result for receiver.example".into())
        );
    }

    /// An inline reload gave each new link its own lookup; one transient
    /// failure must not cost every link, so the lookup is asked again, up to
    /// once per link in the reload.
    #[test]
    fn a_failed_lookup_is_retried_once_per_link_in_the_reload() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1, 2]), None, 0);
        assert!(matches!(
            dialer.answer(Err("dns lookup".into()), 0, |_| (None, addrs(&[]))),
            AnswerStep::Retry { .. }
        ));
        let (c, dial) = applied(dialer.answer(Ok(addrs(&[addr(7)])), 0, |_| (None, addrs(&[]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(7)])));
        assert_eq!(link_ips(&c).len(), 2);

        // A second failure exhausts two links' worth of lookups.
        let _ = dialer.queue(changes(&[1, 2]), None, 0);
        let _ = dialer.answer(Err("dns lookup".into()), 0, |_| (None, addrs(&[])));
        let (_, dial) = applied(dialer.answer(Err("dns lookup".into()), 0, |_| (None, addrs(&[]))));
        assert_eq!(dial, ReceiverAddr::Failed("dns lookup".into()));
    }

    #[test]
    fn a_failed_lookup_falls_back_to_the_pinned_addresses() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Err("dns lookup".into()), 0, |_| {
            (None, addrs(&[addr(1), addr(2)]))
        }));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1), addr(2)])));
    }

    /// The re-home rule: an answer that still lists a pinned address is a
    /// reordered answer, not a move, so new links stay with the bond (a bond
    /// re-homed a moment ago is not split by round-robin DNS).
    #[test]
    fn an_answer_that_still_lists_a_pinned_address_keeps_new_links_there() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Ok(addrs(&[addr(7), addr(2)])), 0, |_| {
            (None, addrs(&[addr(1), addr(2)]))
        }));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(2)])));
    }

    /// A dead bond on an address the name no longer lists follows the answer.
    #[test]
    fn an_answer_without_any_pinned_address_moves_new_links_to_it() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) =
            applied(dialer.answer(Ok(addrs(&[addr(7)])), 0, |_| (None, addrs(&[addr(1)]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(7)])));
    }

    /// The context is asked about the reload that is actually applied: the
    /// newest one queued while the lookup ran.
    #[test]
    fn the_context_sees_the_reload_that_is_applied() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let _ = dialer.queue(changes(&[2]), None, 0);
        let mut seen = Vec::new();
        let _ = dialer.answer(Ok(addrs(&[addr(7)])), 0, |c| {
            seen = link_ips(c);
            (None, addrs(&[]))
        });
        assert_eq!(seen, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
    }

    /// A re-home while the lookup ran pinned the pool to a newer answer than
    /// this one: new links join it, not the stale answer.
    #[test]
    fn a_rehome_while_the_lookup_ran_wins_over_the_answer() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 3);
        let (_, dial) =
            applied(dialer.answer(Ok(addrs(&[addr(7)])), 4, |_| (None, addrs(&[addr(2)]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(2)])));

        // A newer reload queued while that lookup still ran does not reset
        // the epoch the lookup began in.
        let _ = dialer.queue(changes(&[1]), None, 4);
        let _ = dialer.queue(changes(&[2]), None, 5);
        let (_, dial) =
            applied(dialer.answer(Ok(addrs(&[addr(7)])), 5, |_| (None, addrs(&[addr(2)]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(2)])));
    }

    /// A re-home during the lookup keeps its pin, but a replacement uplink in
    /// the other family still gets the answer's address in that family.
    #[test]
    fn a_rehome_keeps_its_pin_without_hiding_the_other_family() {
        let v6 = SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
            5000,
        );
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Ok(addrs(&[addr(7)])), 1, |_| (None, addrs(&[v6]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[v6, addr(7)])));

        let _ = dialer.queue(changes(&[1]), None, 1);
        let (_, dial) =
            applied(dialer.answer(Err("dns lookup".into()), 2, |_| (None, addrs(&[v6]))));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[v6])));
    }

    /// Keeping the listed pinned address must not leave a fresh socket in the
    /// other family without one: the answer's addresses in that family follow.
    #[test]
    fn a_kept_address_does_not_hide_the_answer_in_another_family() {
        let v6 = |last: u16| {
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
                5000,
            )
        };
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(
            Ok(addrs(&[v6(1), addr(7), v6(2), addr(8)])),
            0,
            |_| (None, addrs(&[v6(1)])),
        ));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[v6(1), addr(7), addr(8)])));
    }

    #[test]
    fn a_bond_that_came_alive_meanwhile_wins_over_the_answer() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Ok(addrs(&[addr(7)])), 0, |_| {
            (Some(addrs(&[addr(1)])), addrs(&[]))
        }));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1)])));

        let _ = dialer.queue(changes(&[1]), None, 0);
        let (_, dial) = applied(dialer.answer(Err("dns lookup".into()), 0, |_| {
            (Some(addrs(&[addr(1)])), addrs(&[]))
        }));
        assert_eq!(dial, ReceiverAddr::Known(addrs(&[addr(1)])));
    }

    #[test]
    fn a_reload_with_a_live_bond_drops_one_still_waiting_for_a_lookup() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), None, 0);
        assert!(matches!(
            dialer.queue(changes(&[2]), Some(addrs(&[addr(1)])), 0),
            ReloadStep::Apply(..)
        ));
        // The lookup still answers later; nothing is left to apply.
        assert!(matches!(
            dialer.answer(Ok(addrs(&[addr(7)])), 0, |_| (None, addrs(&[]))),
            AnswerStep::Idle
        ));
        // And it is no longer in flight.
        assert!(matches!(
            dialer.queue(changes(&[3]), None, 0),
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
