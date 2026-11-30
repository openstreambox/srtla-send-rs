//! Receiver lookups for a reload, made off the packet loop.
//!
//! A reload that opens a fresh socket used to resolve the receiver hostname
//! inside the event loop, once per fresh socket, so every link that was
//! already sending stopped until the resolver answered. The lookups are the
//! same now (one per fresh socket, the first answer, the same failure for each
//! socket whose lookup fails), but they run on a thread of their own, and the
//! reload is applied once they have answered. The live links keep sending
//! meanwhile.
//!
//! A reload that opens no fresh socket (a weight change, a reorder, a removal)
//! and a reload to an IP-literal receiver need no DNS, and apply at once. At
//! most one lookup batch runs at a time. A reload queued while it runs takes
//! the waiting one's place; its fresh sockets that the batch did not cover are
//! looked up next.

use std::net::IpAddr;

use smallvec::SmallVec;

use super::connections::{PendingConnectionChanges, ReceiverAddr, ResolvedLinks};
use crate::net::SocketKey;

/// What the event loop does with a reload, or with a lookup batch's answer.
#[derive(Debug)]
pub enum ReloadStep {
    /// Apply these changes now; fresh sockets dial as `ReceiverAddr` says.
    Apply(Box<PendingConnectionChanges>, ReceiverAddr),
    /// Look up `host:port` once for each of `keys`, off the loop.
    Resolve {
        host: String,
        port: u16,
        keys: SmallVec<SocketKey, 4>,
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
}

impl ReloadDialer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A reload was queued. `fresh` is
    /// [`super::connections::fresh_socket_keys`] for it against the current
    /// pool.
    pub fn queue(&mut self, changes: PendingConnectionChanges, fresh: &[SocketKey]) -> ReloadStep {
        if fresh.is_empty() || changes.receiver_host.parse::<IpAddr>().is_ok() {
            // Anything still waiting on a lookup is older than this reload.
            self.waiting = None;
            self.resolved.clear();
            return ReloadStep::Apply(Box::new(changes), ReceiverAddr::Lookup);
        }
        self.waiting = Some(changes);
        if self.in_flight {
            return ReloadStep::Wait;
        }
        self.next(fresh)
    }

    /// A lookup batch answered. `fresh` gives the fresh socket keys of the
    /// waiting reload against the current pool.
    pub fn answer(
        &mut self,
        batch: ResolvedLinks,
        fresh: impl FnOnce(&PendingConnectionChanges) -> SmallVec<SocketKey, 4>,
    ) -> ReloadStep {
        self.in_flight = false;
        self.resolved.extend(batch);
        let Some(changes) = self.waiting.as_ref() else {
            self.resolved.clear();
            return ReloadStep::Idle;
        };
        let keys = fresh(changes);
        self.next(&keys)
    }

    /// Apply the waiting reload if every fresh socket has its answer, or look
    /// up the ones that do not.
    fn next(&mut self, fresh: &[SocketKey]) -> ReloadStep {
        let missing: SmallVec<SocketKey, 4> = fresh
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
        ReloadStep::Resolve {
            host: changes.receiver_host.clone(),
            port: changes.receiver_port,
            keys: missing,
        }
    }
}

/// Look `host:port` up once for each of `keys`, one after another as the
/// inline path did, on a thread of its own, and answer on `tx`.
///
/// Not on tokio's blocking pool: the runtime waits for that pool when it shuts
/// down, so a resolver that does not answer would hold a SIGTERM exit for as
/// long as the lookups run. A detached thread ends with the process. Each
/// answer, and each error text, is what [`crate::net::resolve_remote`] gave
/// the inline path: the first address, `dns lookup`, or `no DNS result`.
pub fn spawn_lookup(
    host: String,
    port: u16,
    keys: SmallVec<SocketKey, 4>,
    tx: tokio::sync::mpsc::UnboundedSender<ResolvedLinks>,
) {
    let fail = (tx.clone(), keys.clone());
    let spawned = std::thread::Builder::new()
        .name("srtla-reload-dns".into())
        .spawn(move || {
            use std::net::ToSocketAddrs;
            let batch = keys
                .into_iter()
                .map(|key| {
                    let answer = match (host.as_str(), port).to_socket_addrs() {
                        Ok(mut addrs) => addrs
                            .next()
                            .ok_or_else(|| format!("no DNS result for {host}")),
                        Err(_) => Err("dns lookup".to_string()),
                    };
                    (key, answer)
                })
                .collect();
            let _ = tx.send(batch);
        });
    if let Err(e) = spawned {
        let (tx, keys) = fail;
        let reason = format!("dns lookup thread: {e}");
        let _ = tx.send(keys.into_iter().map(|k| (k, Err(reason.clone()))).collect());
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::net::UplinkSpec;

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), 5000)
    }

    fn spec(last: u8) -> UplinkSpec {
        UplinkSpec::unmapped(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    fn key(last: u8) -> SocketKey {
        spec(last).socket_key()
    }

    fn keys(links: &[u8]) -> SmallVec<SocketKey, 4> {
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

    fn resolve_keys(step: ReloadStep) -> SmallVec<SocketKey, 4> {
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
        let (_, dial) = applied(dialer.queue(changes(&[1]), &[]));
        assert_eq!(dial, ReceiverAddr::Lookup);
        let (_, dial) = applied(dialer.queue(changes_to("203.0.113.7", &[1]), &keys(&[1])));
        assert_eq!(dial, ReceiverAddr::Lookup);
    }

    #[test]
    fn fresh_sockets_wait_for_one_lookup_each_off_the_loop() {
        let mut dialer = ReloadDialer::new();
        assert_eq!(
            resolve_keys(dialer.queue(changes(&[1, 2]), &keys(&[1, 2]))),
            keys(&[1, 2])
        );
        let answers = batch(&[(1, Ok(addr(7))), (2, Err("dns lookup"))]);
        let (c, dial) = applied(dialer.answer(answers.clone(), |_| keys(&[1, 2])));
        assert_eq!(c.new_links.unwrap().len(), 2);
        assert_eq!(dial, ReceiverAddr::Resolved(answers));
    }

    /// A reload queued while a batch runs takes the waiting one's place and
    /// starts no second batch; its fresh sockets the batch did not cover are
    /// looked up next, and only the applied reload's answers are passed on.
    #[test]
    fn a_newer_reload_waits_for_the_running_batch_and_then_its_own_lookups() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]));
        assert!(matches!(
            dialer.queue(changes(&[2, 3]), &keys(&[2, 3])),
            ReloadStep::Wait
        ));
        let missing = resolve_keys(dialer.answer(batch(&[(1, Ok(addr(7)))]), |_| keys(&[2, 3])));
        assert_eq!(missing, keys(&[2, 3]));
        let (c, dial) = applied(
            dialer.answer(batch(&[(2, Ok(addr(7))), (3, Ok(addr(8)))]), |_| {
                keys(&[2, 3])
            }),
        );
        assert_eq!(c.new_links.unwrap().len(), 2);
        assert_eq!(
            dial,
            ReceiverAddr::Resolved(batch(&[(2, Ok(addr(7))), (3, Ok(addr(8)))]))
        );
    }

    /// A reload that needs no lookup applies at once and drops one still
    /// waiting; the running batch's answer then has nothing to apply, and the
    /// next reload looks up again rather than reusing it.
    #[test]
    fn a_reload_that_needs_no_lookup_drops_the_waiting_one() {
        let mut dialer = ReloadDialer::new();
        let _ = dialer.queue(changes(&[1]), &keys(&[1]));
        assert!(matches!(
            dialer.queue(changes(&[2]), &[]),
            ReloadStep::Apply(..)
        ));
        assert!(matches!(
            dialer.answer(batch(&[(1, Ok(addr(7)))]), |_| keys(&[1])),
            ReloadStep::Idle
        ));
        assert_eq!(
            resolve_keys(dialer.queue(changes(&[1]), &keys(&[1]))),
            keys(&[1])
        );
    }

    /// The batch answers on the channel (an IP literal, so no DNS is asked).
    #[tokio::test]
    async fn the_lookup_answers_one_entry_per_key() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        spawn_lookup("127.0.0.1".into(), 5000, keys(&[1, 2]), tx);
        let answers = rx.recv().await.unwrap();
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[&key(1)], Ok("127.0.0.1:5000".parse().unwrap()));
        assert_eq!(answers[&key(2)], Ok("127.0.0.1:5000".parse().unwrap()));
    }
}
