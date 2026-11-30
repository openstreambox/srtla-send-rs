//! Receiver lookups for a reload, made off the packet loop.
//!
//! A reload that opens a fresh socket used to resolve the receiver hostname
//! inside the event loop, once per fresh socket, so every link that was
//! already sending stopped until the resolver answered. Each fresh socket
//! still gets a lookup of its own and dials its first answer, and a failed
//! lookup still leaves that link out with the same log, but the lookups run
//! on a thread of their own and the reload is applied once they have
//! answered. The live links keep sending meanwhile.
//!
//! A reload that opens no fresh socket (a weight change, a reorder, a removal)
//! and a reload to an IP-literal receiver need no DNS, and apply at once. At
//! most one lookup batch runs at a time. A reload queued while it runs takes
//! the waiting one's place: the batch's failures are not held against it (it
//! asks again, as a second inline reload would have), and its links the batch
//! did not cover are looked up next; so does a reload queued after one that
//! applied at once while the batch ran. When the bond re-homes while a batch
//! runs, every answer held for the waiting reload in the new address's family
//! is replaced by that address: the inline path would have installed those
//! links first, and the re-home would then have moved them there with the
//! rest of the pool.

use std::net::IpAddr;

use smallvec::SmallVec;
use tokio::sync::mpsc::UnboundedSender;

use super::connections::{LookupKey, PendingConnectionChanges, ReceiverAddr, ResolvedLinks};
use super::rehome::RehomeEpoch;

/// What the event loop does with a reload, or with a lookup batch's answer.
#[derive(Debug)]
pub enum ReloadStep {
    /// Apply these changes now; fresh sockets dial as `ReceiverAddr` says.
    Apply(Box<PendingConnectionChanges>, ReceiverAddr),
    /// Look up `host:port` once for each of `keys`, off the loop.
    Resolve {
        host: String,
        port: u16,
        keys: Vec<LookupKey>,
    },
    /// A lookup batch is already running; the changes wait for it.
    Wait,
    /// Nothing is waiting for this answer.
    Idle,
}

/// The reload waiting for receiver lookups, if any, and what they answered.
#[derive(Default)]
pub struct ReloadDialer {
    waiting: Option<PendingConnectionChanges>,
    in_flight: bool,
    resolved: ResolvedLinks,
    /// The re-home count the running batch began at.
    batch_epoch: u64,
    /// A newer reload replaced the waiting one while the batch ran.
    superseded: bool,
}

impl ReloadDialer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A reload was queued. `fresh` is
    /// [`super::connections::fresh_lookup_keys`] for it against the current
    /// pool, and `epoch` is [`super::RehomeGate::epoch`] now.
    pub fn queue(
        &mut self,
        changes: PendingConnectionChanges,
        fresh: &[LookupKey],
        epoch: RehomeEpoch,
    ) -> ReloadStep {
        if fresh.is_empty() || changes.receiver_host.parse::<IpAddr>().is_ok() {
            // Anything still waiting on a lookup is older than this reload,
            // and so are the running batch's failures.
            self.waiting = None;
            self.resolved.clear();
            self.superseded |= self.in_flight;
            return ReloadStep::Apply(Box::new(changes), ReceiverAddr::Lookup);
        }
        if self.waiting.replace(changes).is_some() {
            // A second inline reload would have asked DNS again: the running
            // batch's failures will not count for this one.
            self.superseded |= self.in_flight;
        }
        if self.in_flight {
            return ReloadStep::Wait;
        }
        self.next(fresh, epoch)
    }

    /// A lookup batch answered. `epoch` is [`super::RehomeGate::epoch`] now,
    /// and `fresh` gives the fresh lookup keys of the waiting reload against
    /// the current pool.
    pub fn answer(
        &mut self,
        batch: ResolvedLinks,
        epoch: RehomeEpoch,
        fresh: impl FnOnce(&PendingConnectionChanges) -> SmallVec<LookupKey, 4>,
    ) -> ReloadStep {
        self.in_flight = false;
        let superseded = std::mem::take(&mut self.superseded);
        self.resolved.extend(
            batch
                .into_iter()
                .filter(|(_, answer)| !(superseded && answer.is_err())),
        );
        let (rehomes, rehomed_to) = epoch;
        if rehomes != self.batch_epoch
            && let Some(to) = rehomed_to
        {
            // The bond re-homed while this batch ran, maybe off the very
            // address these lookups gave: a link the inline path would have
            // installed first is one the re-home would have moved with the
            // pool. Only links of the new address's family move; another
            // family's answer is the only one such a link can use.
            for ((socket, _), answer) in &mut self.resolved {
                if answer.is_ok() && socket.ip.is_ipv4() == to.is_ipv4() {
                    *answer = Ok(to);
                }
            }
        }
        let Some(changes) = self.waiting.as_ref() else {
            self.resolved.clear();
            return ReloadStep::Idle;
        };
        let keys = fresh(changes);
        self.next(&keys, epoch)
    }

    /// Apply the waiting reload if every fresh socket has its answer, or look
    /// up the ones that do not.
    fn next(&mut self, fresh: &[LookupKey], epoch: RehomeEpoch) -> ReloadStep {
        let missing: Vec<LookupKey> = fresh
            .iter()
            .filter(|key| !self.resolved.contains_key(key))
            .cloned()
            .collect();
        if missing.is_empty() {
            let Some(changes) = self.waiting.take() else {
                return ReloadStep::Idle;
            };
            let resolved = std::mem::take(&mut self.resolved)
                .into_iter()
                .filter(|(key, _)| fresh.contains(key))
                .collect();
            return ReloadStep::Apply(Box::new(changes), ReceiverAddr::Resolved(resolved));
        }
        let Some(changes) = self.waiting.as_ref() else {
            return ReloadStep::Idle;
        };
        self.in_flight = true;
        self.batch_epoch = epoch.0;
        self.superseded = false;
        ReloadStep::Resolve {
            host: changes.receiver_host.clone(),
            port: changes.receiver_port,
            keys: missing,
        }
    }
}

/// Starts a reload's lookup batch off the event loop; a test seam.
pub trait ReloadLookup: Send + Sync {
    /// Look `host:port` up once for each of `keys` and answer on `tx`.
    fn spawn(
        &self,
        host: String,
        port: u16,
        keys: Vec<LookupKey>,
        tx: UnboundedSender<ResolvedLinks>,
    );
}

/// The production lookup: `getaddrinfo` once per key, one after another as
/// the inline path did, on a detached thread.
///
/// Not on tokio's blocking pool: the runtime waits for that pool when it shuts
/// down, so a resolver that does not answer would hold a SIGTERM exit for as
/// long as the lookups run. A detached thread ends with the process. If no
/// thread can be started, the blocking pool takes the batch instead, and only
/// then can a pending lookup hold the exit. Each
/// answer, and each error text, is what [`crate::net::resolve_remote`] gave
/// the inline path: the first address, `dns lookup`, or `no DNS result`.
pub struct ThreadLookup;

impl ReloadLookup for ThreadLookup {
    fn spawn(
        &self,
        host: String,
        port: u16,
        keys: Vec<LookupKey>,
        tx: UnboundedSender<ResolvedLinks>,
    ) {
        let job = std::sync::Arc::new(std::sync::Mutex::new(Some((host, port, keys, tx))));
        let run = {
            let job = job.clone();
            move || {
                if let Some((host, port, keys, tx)) = job.lock().ok().and_then(|mut j| j.take()) {
                    let _ = tx.send(lookup_batch(&host, port, keys));
                }
            }
        };
        let fallback = run.clone();
        if std::thread::Builder::new()
            .name("srtla-reload-dns".into())
            .spawn(run)
            .is_err()
        {
            tokio::task::spawn_blocking(fallback);
        }
    }
}

fn lookup_batch(host: &str, port: u16, keys: Vec<LookupKey>) -> ResolvedLinks {
    use std::net::ToSocketAddrs;
    keys.into_iter()
        .map(|key| {
            let answer = match (host, port).to_socket_addrs() {
                Ok(mut addrs) => addrs
                    .next()
                    .ok_or_else(|| format!("no DNS result for {host}")),
                Err(_) => Err("dns lookup".to_string()),
            };
            (key, answer)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;
    use crate::net::UplinkSpec;
    use crate::sender::connections::lookup_key;

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), 5000)
    }

    fn spec(last: u8) -> UplinkSpec {
        UplinkSpec::unmapped(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    fn key(last: u8) -> LookupKey {
        lookup_key(&spec(last))
    }

    fn keys(links: &[u8]) -> SmallVec<LookupKey, 4> {
        links.iter().map(|&l| key(l)).collect()
    }

    fn changes_to(host: &str, links: &[u8]) -> PendingConnectionChanges {
        PendingConnectionChanges {
            new_links: Some(links.iter().map(|&l| spec(l)).collect()),
            receiver_host: host.into(),
            receiver_port: 5000,
        }
    }

    fn changes(links: &[u8]) -> PendingConnectionChanges {
        changes_to("receiver.example", links)
    }

    fn batch(answers: &[(u8, Result<SocketAddr, &str>)]) -> ResolvedLinks {
        answers
            .iter()
            .map(|(l, a)| (key(*l), a.map_err(str::to_string)))
            .collect()
    }

    fn resolve_keys(step: ReloadStep) -> Vec<LookupKey> {
        match step {
            ReloadStep::Resolve { host, port, keys } => {
                assert_eq!((host.as_str(), port), ("receiver.example", 5000));
                keys
            }
            other => panic!("expected Resolve, got {other:?}"),
        }
    }

    fn applied(step: ReloadStep) -> (PendingConnectionChanges, ReceiverAddr) {
        match step {
            ReloadStep::Apply(changes, dial) => (*changes, dial),
            other => panic!("expected Apply, got {other:?}"),
        }
    }

    #[test]
    fn a_reload_without_fresh_sockets_or_to_an_ip_literal_applies_at_once() {
        let mut dialer = ReloadDialer::new();
        let (_, dial) = applied(dialer.queue(changes(&[1]), &[], (0, None)));
        assert_eq!(dial, ReceiverAddr::Lookup);
        let (_, dial) =
            applied(dialer.queue(changes_to("203.0.113.7", &[1]), &keys(&[1]), (0, None)));
        assert_eq!(dial, ReceiverAddr::Lookup);
    }

    #[test]
    fn fresh_sockets_wait_for_one_lookup_each_off_the_loop() {
        let mut dialer = ReloadDialer::new();
        assert_eq!(
            resolve_keys(dialer.queue(changes(&[1, 2]), &keys(&[1, 2]), (0, None))),
            keys(&[1, 2]).to_vec()
        );
        let answers = batch(&[(1, Ok(addr(7))), (2, Err("dns lookup"))]);
        let (c, dial) = applied(dialer.answer(answers.clone(), (0, None), |_| keys(&[1, 2])));
        assert_eq!(c.new_links.unwrap().len(), 2);
        assert_eq!(dial, ReceiverAddr::Resolved(answers));
    }

    /// A reload queued while a batch runs takes the waiting one's place and
    /// starts no second batch; its links the batch did not cover are looked
    /// up next, and only the applied reload's answers are passed on.
    #[test]
    fn a_newer_reload_waits_for_the_running_batch_and_then_its_own_lookups() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        assert!(matches!(
            dialer.queue(changes(&[1, 2]), &keys(&[1, 2]), (0, None)),
            ReloadStep::Wait
        ));
        let missing =
            resolve_keys(dialer.answer(batch(&[(1, Ok(addr(7)))]), (0, None), |_| keys(&[1, 2])));
        assert_eq!(missing, keys(&[2]).to_vec());
        let (_, dial) =
            applied(dialer.answer(batch(&[(2, Ok(addr(8)))]), (0, None), |_| keys(&[1, 2])));
        assert_eq!(
            dial,
            ReceiverAddr::Resolved(batch(&[(1, Ok(addr(7))), (2, Ok(addr(8)))]))
        );
    }

    /// A second SIGHUP while a lookup is failing asks DNS again, as a second
    /// inline reload would have, instead of inheriting the failure.
    #[test]
    fn a_newer_reload_does_not_inherit_a_failed_lookup() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        assert_eq!(
            resolve_keys(
                dialer.answer(batch(&[(1, Err("dns lookup"))]), (0, None), |_| keys(&[1]))
            ),
            keys(&[1]).to_vec()
        );
        let (_, dial) =
            applied(dialer.answer(batch(&[(1, Ok(addr(7)))]), (0, None), |_| keys(&[1])));
        assert_eq!(dial, ReceiverAddr::Resolved(batch(&[(1, Ok(addr(7)))])));
    }

    /// A batch that began before a re-home may name the address the bond just
    /// left: its answers become the address the re-home moved the pool to,
    /// where the inline path's re-home would have moved the link. A failed
    /// lookup stays failed, as inline.
    #[test]
    fn a_batch_from_before_a_rehome_dials_where_the_bond_moved() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1, 2]), &keys(&[1, 2]), (3, Some(addr(1))));
        let (_, dial) = applied(dialer.answer(
            batch(&[(1, Ok(addr(7))), (2, Err("dns lookup"))]),
            (4, Some(addr(9))),
            |_| keys(&[1, 2]),
        ));
        assert_eq!(
            dial,
            ReceiverAddr::Resolved(batch(&[(1, Ok(addr(9))), (2, Err("dns lookup"))]))
        );
    }

    /// A link in the other family keeps its own answer: the re-homed address
    /// is one it cannot send to.
    #[test]
    fn a_rehome_moves_only_links_of_its_family() {
        let v6 = SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
            5000,
        );
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        let (_, dial) =
            applied(dialer.answer(batch(&[(1, Ok(addr(7)))]), (1, Some(v6)), |_| keys(&[1])));
        assert_eq!(dial, ReceiverAddr::Resolved(batch(&[(1, Ok(addr(7)))])));
    }

    /// Answers cached from an earlier batch move too, not just the batch
    /// that answered after the re-home.
    #[test]
    fn a_rehome_moves_answers_cached_from_an_earlier_batch() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        let _ = dialer.queue(changes(&[1, 2]), &keys(&[1, 2]), (0, None));
        let _ =
            resolve_keys(dialer.answer(batch(&[(1, Ok(addr(7)))]), (0, None), |_| keys(&[1, 2])));
        let (_, dial) = applied(dialer.answer(
            batch(&[(2, Ok(addr(7)))]),
            (1, Some(addr(9))),
            |_| keys(&[1, 2]),
        ));
        assert_eq!(
            dial,
            ReceiverAddr::Resolved(batch(&[(1, Ok(addr(9))), (2, Ok(addr(9)))]))
        );
    }

    /// A reload that applies at once while a batch runs cancels that batch's
    /// reload: a later reload asks again instead of taking its failure.
    #[test]
    fn a_canceled_batch_does_not_fail_a_later_reload() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        assert!(matches!(
            dialer.queue(changes(&[]), &[], (0, None)),
            ReloadStep::Apply(..)
        ));
        assert!(matches!(
            dialer.queue(changes(&[1]), &keys(&[1]), (0, None)),
            ReloadStep::Wait
        ));
        assert_eq!(
            resolve_keys(
                dialer.answer(batch(&[(1, Err("dns lookup"))]), (0, None), |_| {
                    keys(&[1])
                })
            ),
            keys(&[1]).to_vec()
        );
    }

    /// A new link that takes over a socket key (a swapped modem with a new
    /// link id) gets a lookup of its own, not the old link's answer.
    #[test]
    fn a_swapped_modem_gets_its_own_lookup() {
        let mapped = |id: &str| UplinkSpec {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            iface: Some(crate::bind_map::IfaceName::parse("wwan0").unwrap()),
            link_id: Some(crate::bind_map::LinkId::parse(id).unwrap()),
            weight: 1,
        };
        let (old, new) = (mapped("modem-a"), mapped("modem-b"));
        assert_eq!(old.socket_key(), new.socket_key());
        let mut dialer = ReloadDialer::new();
        let mut first = changes(&[]);
        first.new_links = Some(std::iter::once(old.clone()).collect());
        let _ = dialer.queue(first, &[lookup_key(&old)], (0, None));
        let mut second = changes(&[]);
        second.new_links = Some(std::iter::once(new.clone()).collect());
        let _ = dialer.queue(second, &[lookup_key(&new)], (0, None));
        let answered: ResolvedLinks = std::iter::once((lookup_key(&old), Ok(addr(7)))).collect();
        assert_eq!(
            resolve_keys(dialer.answer(answered, (0, None), |_| {
                std::iter::once(lookup_key(&new)).collect()
            })),
            vec![lookup_key(&new)]
        );
    }

    /// A reload that needs no lookup applies at once and drops one still
    /// waiting; the running batch's answer then has nothing to apply, and the
    /// next reload looks up again rather than reusing it.
    #[test]
    fn a_reload_that_needs_no_lookup_drops_the_waiting_one() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]), (0, None));
        assert!(matches!(
            dialer.queue(changes(&[2]), &[], (0, None)),
            ReloadStep::Apply(..)
        ));
        assert!(matches!(
            dialer.answer(batch(&[(1, Ok(addr(7)))]), (0, None), |_| keys(&[1])),
            ReloadStep::Idle
        ));
        assert_eq!(
            resolve_keys(dialer.queue(changes(&[1]), &keys(&[1]), (0, None))),
            keys(&[1]).to_vec()
        );
    }

    /// The batch answers on the channel, one entry per key (an IP literal, so
    /// no DNS is asked).
    #[tokio::test]
    async fn the_lookup_answers_one_entry_per_key() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ThreadLookup.spawn("127.0.0.1".into(), 5000, keys(&[1, 2]).to_vec(), tx);
        let answers = rx.recv().await.unwrap();
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[&key(1)], Ok("127.0.0.1:5000".parse().unwrap()));
        assert_eq!(answers[&key(2)], Ok("127.0.0.1:5000".parse().unwrap()));
    }
}
