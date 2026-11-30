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
//! Everything else keeps the inline order. A reload that opens no fresh
//! socket (a weight change, a reorder, a removal) and a reload to an
//! IP-literal receiver need no DNS and apply at once. While a reload's lookups
//! run, a SIGHUP is read only once they have answered and the reload is
//! applied, and a reload queued before that waits for it, as both did behind
//! the blocked loop; re-home is held for that time too
//! ([`super::RehomeGate::hold`]).

use std::net::IpAddr;

use tokio::sync::mpsc::UnboundedSender;

use super::connections::{LookupKey, PendingConnectionChanges, ReceiverAddr, ResolvedLinks};

/// What the event loop does with a reload.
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
}

/// The reload waiting for its receiver lookups, if any.
#[derive(Default)]
pub struct ReloadDialer {
    waiting: Option<PendingConnectionChanges>,
}

impl ReloadDialer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A reload's lookups are running; the event loop takes no other reload
    /// and holds re-home until they answer.
    #[must_use]
    pub fn busy(&self) -> bool {
        self.waiting.is_some()
    }

    /// Take a queued reload, which must not arrive while [`Self::busy`].
    /// `fresh` is [`super::connections::fresh_lookup_keys`] for it against
    /// the current pool.
    pub fn queue(&mut self, changes: PendingConnectionChanges, fresh: &[LookupKey]) -> ReloadStep {
        debug_assert!(!self.busy(), "a reload was taken while lookups ran");
        if fresh.is_empty() || changes.receiver_host.parse::<IpAddr>().is_ok() {
            return ReloadStep::Apply(Box::new(changes), ReceiverAddr::Lookup);
        }
        let step = ReloadStep::Resolve {
            host: changes.receiver_host.clone(),
            port: changes.receiver_port,
            keys: fresh.to_vec(),
        };
        self.waiting = Some(changes);
        step
    }

    /// The lookups answered: the reload that waited for them, to apply with
    /// these answers. Nothing changes the pool while they run (no other
    /// reload is taken and re-home is held), so they cover its fresh sockets.
    pub fn answer(
        &mut self,
        batch: ResolvedLinks,
    ) -> Option<(PendingConnectionChanges, ReceiverAddr)> {
        let changes = self.waiting.take()?;
        Some((changes, ReceiverAddr::Resolved(batch)))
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
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::net::UplinkSpec;
    use crate::sender::connections::lookup_key;

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), 5000)
    }

    fn spec(last: u8) -> UplinkSpec {
        UplinkSpec::unmapped(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    fn keys(links: &[u8]) -> Vec<LookupKey> {
        links.iter().map(|&l| lookup_key(&spec(l))).collect()
    }

    fn changes_to(host: &str, links: &[u8]) -> PendingConnectionChanges {
        PendingConnectionChanges {
            new_links: Some(links.iter().map(|&l| spec(l)).collect()),
            receiver_host: host.into(),
            receiver_port: 5000,
        }
    }

    #[test]
    fn a_reload_without_fresh_sockets_or_to_an_ip_literal_applies_at_once() {
        let mut dialer = ReloadDialer::new();
        for (changes, fresh) in [
            (changes_to("receiver.example", &[1]), keys(&[])),
            (changes_to("203.0.113.7", &[1]), keys(&[1])),
        ] {
            match dialer.queue(changes, &fresh) {
                ReloadStep::Apply(_, dial) => assert_eq!(dial, ReceiverAddr::Lookup),
                other => panic!("expected Apply, got {other:?}"),
            }
            assert!(!dialer.busy());
        }
    }

    #[test]
    fn fresh_sockets_wait_for_one_lookup_each_and_get_their_answers() {
        let mut dialer = ReloadDialer::new();
        match dialer.queue(changes_to("receiver.example", &[1, 2]), &keys(&[1, 2])) {
            ReloadStep::Resolve {
                host,
                port,
                keys: asked,
            } => {
                assert_eq!((host.as_str(), port), ("receiver.example", 5000));
                assert_eq!(asked, keys(&[1, 2]));
            }
            other => panic!("expected Resolve, got {other:?}"),
        }
        assert!(dialer.busy());
        let answers: ResolvedLinks = keys(&[1, 2])
            .into_iter()
            .zip([Ok(addr(7)), Err("dns lookup".to_string())])
            .collect();
        let (changes, dial) = dialer.answer(answers.clone()).expect("waiting reload");
        assert_eq!(changes.new_links.unwrap().len(), 2);
        assert_eq!(dial, ReceiverAddr::Resolved(answers));
        assert!(!dialer.busy());
        assert!(dialer.answer(ResolvedLinks::new()).is_none());
    }

    /// The batch answers on the channel, one entry per key (an IP literal, so
    /// no DNS is asked).
    #[tokio::test]
    async fn the_lookup_answers_one_entry_per_key() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ThreadLookup.spawn("127.0.0.1".into(), 5000, keys(&[1, 2]), tx);
        let answers = rx.recv().await.unwrap();
        assert_eq!(answers.len(), 2);
        for key in keys(&[1, 2]) {
            assert_eq!(answers[&key], Ok("127.0.0.1:5000".parse().unwrap()));
        }
    }
}
