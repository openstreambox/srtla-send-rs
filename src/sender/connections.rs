use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use srtla_core::registration::SrtlaRegistrationManager;
use srtla_core::utils::now_ms;
use tracing::{debug, info, warn};

use super::sequence::SequenceTracker;
use super::uplink::{ConnIo, ConnIoMap};
use crate::bind_map::EffectiveLink;
use crate::net::{
    BatchUdpSocket, EgressLifecycle, Receiver, ReceiverResolver, RouteHealth, SocketKey,
    SystemIfaceResolver, UplinkBinder, UplinkSpec, create_uplink_socket, resolve_remote_all,
    select_remote_for_source,
};

pub struct PendingConnectionChanges {
    pub new_links: Option<SmallVec<UplinkSpec, 4>>,
    pub receiver_host: String,
    pub receiver_port: u16,
}

/// Legacy shape: uplinks identified by source IP alone, no bind-map.
#[must_use]
pub fn specs_from_ips(ips: &[IpAddr], weights: &[u8]) -> SmallVec<UplinkSpec, 4> {
    ips.iter()
        .zip(
            weights
                .iter()
                .copied()
                .chain(std::iter::repeat(srtla_core::connection::LINK_WEIGHT_MIN)),
        )
        .map(|(&ip, weight)| UplinkSpec {
            weight,
            ..UplinkSpec::unmapped(ip)
        })
        .collect()
}

/// Turn a resolved bind-map decision into uplink specs, in file order.
#[must_use]
pub fn specs_from_effective_links(links: &[EffectiveLink]) -> SmallVec<UplinkSpec, 4> {
    links.iter().map(UplinkSpec::from).collect()
}

/// Apply a reloaded uplink set to the live connection pool.
///
/// The pool is rebuilt in **ips-file order**: a surviving uplink keeps its
/// existing socket and registration state (no re-handshake, no disconnect) but
/// is repositioned to match the file, and a removed uplink is torn down. The
/// telemetry `conn_id` is the link's index in this vector, so reordering the
/// file reorders `conn_id` consistently — the C sender's "reload reassigns by
/// file order" semantics.
///
/// Survival is decided by **identity**, not by socket key: a mapped link whose
/// `link_id` is unchanged survives even when its IP or interface moved — but it
/// survives as a *fresh socket*, because every piece of state the old socket
/// held is scoped to an ifindex that no longer describes it.
#[allow(clippy::too_many_arguments)]
pub async fn apply_connection_changes(
    connections: &mut SmallVec<SrtlaConnection, 4>,
    conn_io: &mut ConnIoMap,
    new_links: &[UplinkSpec],
    receiver_host: &str,
    receiver_port: u16,
    last_selected_idx: &mut Option<usize>,
    seq_tracker: &mut SequenceTracker,
    binder: &Arc<dyn UplinkBinder>,
    resolver: &dyn ReceiverResolver,
    reg: &mut SrtlaRegistrationManager,
) {
    let plan = ReloadPlan::inspect(connections, conn_io, new_links);
    let fresh = if plan.needs_lookup() {
        resolver
            .resolve(receiver_host.to_owned(), receiver_port)
            .await
    } else {
        None
    };
    let receiver = Receiver::host(receiver_host, receiver_port);
    let staged = stage_best_effort(stage_reload(&plan, fresh, (&receiver, binder)));
    apply_reload(
        ReloadPool {
            connections,
            conn_io,
            last_selected_idx,
            seq_tracker,
            reg,
        },
        plan,
        staged,
    );
}

pub(super) struct ReloadPool<'a> {
    pub connections: &'a mut SmallVec<SrtlaConnection, 4>,
    pub conn_io: &'a mut ConnIoMap,
    pub last_selected_idx: &'a mut Option<usize>,
    pub seq_tracker: &'a mut SequenceTracker,
    pub reg: &'a mut SrtlaRegistrationManager,
}

pub(super) struct ReloadPlan {
    pub pinned: crate::net::ResolvedAddrs,
    /// Rows in the list, also those that `leave_out_unreachable` takes out.
    #[cfg(unix)]
    pub requested: usize,
    desired: SmallVec<UplinkSpec, 4>,
    claimed: SmallVec<Option<u64>, 4>,
    ambiguous_keys: HashSet<SocketKey>,
}

impl ReloadPlan {
    pub(super) fn inspect(
        connections: &[SrtlaConnection],
        conn_io: &ConnIoMap,
        new_links: &[UplinkSpec],
    ) -> Self {
        // Pin before any removals, even when the reload replaces every uplink.
        let pinned = pinned_remotes(connections, conn_io);
        // Only legacy deduplicates. A mapped row must be accounted for even
        // when its written IP aliases another row's effective bind.
        let mut seen = HashSet::new();
        let desired: SmallVec<_, 4> = new_links
            .iter()
            .filter(|spec| spec.link_id.is_some() || seen.insert(spec.socket_key()))
            .cloned()
            .collect();
        let mut survivors = Survivors::index(connections, conn_io);
        let claimed = desired.iter().map(|spec| survivors.claim(spec)).collect();
        let ambiguous_keys = ambiguous_mapped_keys(&desired);
        Self {
            pinned,
            #[cfg(unix)]
            requested: desired.len(),
            desired,
            claimed,
            ambiguous_keys,
        }
    }

    pub(super) fn needs_lookup(&self) -> bool {
        self.unreachable(&self.pinned).next().is_some()
    }

    /// The rows still to dial whose address family `answers` lack. An alias is
    /// not one of them: no receiver address makes it dialable.
    fn unreachable(&self, answers: &[SocketAddr]) -> impl Iterator<Item = (usize, anyhow::Error)> {
        self.desired
            .iter()
            .zip(&self.claimed)
            .enumerate()
            .filter(|(_, (spec, id))| {
                id.is_none() && !self.ambiguous_keys.contains(&spec.effective_bind_key())
            })
            .filter_map(|(row, (spec, _))| {
                let error = select_remote_for_source(answers, spec.ip).err()?;
                Some((row, error))
            })
    }

    /// The pinned addresses, plus those of a family they lack from a lookup.
    fn answers(&self, fresh: Option<&crate::net::ResolvedAddrs>) -> crate::net::ResolvedAddrs {
        let mut answers = self.pinned.clone();
        answers.extend(
            fresh
                .into_iter()
                .flatten()
                .copied()
                .filter(|addr| select_remote_for_source(&self.pinned, addr.ip()).is_err()),
        );
        answers
    }

    /// Leave out the rows the receiver has no address for, as startup does. If
    /// that is every row, the plan stays as it is and staging it fails.
    #[cfg(unix)]
    pub(super) fn leave_out_unreachable(
        &mut self,
        fresh: Option<&crate::net::ResolvedAddrs>,
        receiver: &Receiver,
    ) {
        let unreachable: SmallVec<_, 4> = self.unreachable(&self.answers(fresh)).collect();
        if unreachable.len() == self.desired.len() {
            return;
        }
        // From the back, so that the remaining row numbers stay valid.
        for (row, error) in unreachable.into_iter().rev() {
            let spec = self.desired.remove(row);
            self.claimed.remove(row);
            warn!(
                "failed to add uplink {} -> {receiver}: {error}",
                spec.origin()
            );
        }
    }

    /// A registered link is about to be dropped, so something else must show it
    /// can carry the stream first.
    #[cfg(unix)]
    pub(super) fn needs_handoff(&self, connections: &[SrtlaConnection], io: &ConnIoMap) -> bool {
        let now = now_ms();
        connections.iter().any(|conn| {
            !self.keeps(conn.conn_id) && super::uplink::has_live_registration(conn, io, now)
        })
    }

    /// The host no longer has the source address of any link this plan drops, so
    /// none of them can carry the stream again.
    #[cfg(unix)]
    pub(super) fn drops_only_lost_sources(&self, connections: &[SrtlaConnection]) -> bool {
        connections
            .iter()
            .filter(|conn| !self.keeps(conn.conn_id))
            .all(|conn| {
                std::net::UdpSocket::bind((conn.local_ip, 0))
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::AddrNotAvailable)
            })
    }

    #[cfg(unix)]
    pub(super) fn keeps(&self, conn_id: u64) -> bool {
        self.claimed.contains(&Some(conn_id))
    }

    /// The socket this remove-only reload would retire while its recovery
    /// exchange can still complete.
    #[cfg(unix)]
    pub(super) fn recovery_uplink_to_preserve(
        &self,
        reg: &SrtlaRegistrationManager,
        now: u64,
    ) -> Option<u64> {
        reg.group_recovery_uplink(now)
            .filter(|&id| !self.keeps(id) && self.keeps_only_existing_uplinks())
    }

    #[cfg(unix)]
    pub(super) fn keeps_only_existing_uplinks(&self) -> bool {
        !self.claimed.is_empty() && self.claimed.iter().all(Option::is_some)
    }

    #[cfg(unix)]
    pub(super) fn has_live_survivor(
        &self,
        connections: &[SrtlaConnection],
        io: &ConnIoMap,
        proof_after: Option<u64>,
    ) -> bool {
        let now = now_ms();
        connections.iter().any(|conn| {
            self.keeps(conn.conn_id)
                && proof_after.is_none_or(|asked| conn.echoed_keepalive_sent_ms > asked)
                && super::uplink::has_live_registration(conn, io, now)
        })
    }
}

/// Stop scheduling on the links a queued legacy reload removes.
///
/// A reload is applied on the housekeeping tick, up to a second after the
/// signal. A link the new list no longer names used to keep its share of the
/// payload for that long, and the usual reason a supervisor removes a link is
/// that its path is gone. This marks those links as leaving, so selection and
/// probing skip them at once. Nothing is torn down here: sockets,
/// registrations and counters stay until the reload is applied, so replies to
/// what the link already carries are still counted.
///
/// No link is marked unless a link that stays is registered and healthy, so a
/// reload never moves the stream onto a link that cannot carry it any sooner
/// than it did before. `queued` of `None`
/// clears every mark. Returns the links this call newly marked.
#[cfg(unix)]
pub(super) fn fence_leaving(
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    queued: Option<&[UplinkSpec]>,
) -> SmallVec<u64, 4> {
    let plan = queued.map(|links| ReloadPlan::inspect(connections, conn_io, links));
    fence_leaving_for_plan(connections, conn_io, plan.as_ref(), None)
}

/// Fence a mapped removal once its handoff has been admitted.
#[cfg(unix)]
pub(super) fn fence_leaving_for_plan(
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    plan: Option<&ReloadPlan>,
    proof_after: Option<u64>,
) -> SmallVec<u64, 4> {
    let stays = |conn_id| plan.is_some_and(|plan| plan.keeps(conn_id));
    let may_repair = |conn: &SrtlaConnection| {
        stays(conn.conn_id) && proof_after.is_none_or(|asked| conn.echoed_keepalive_sent_ms > asked)
    };
    for conn in connections.iter_mut() {
        if may_repair(conn) {
            conn.set_leaving(false);
        }
    }
    let fence = plan.is_some() && any_link_carries(connections, conn_io, plan, proof_after);
    let mut marked = SmallVec::new();
    for conn in connections.iter_mut() {
        if !may_repair(conn) && conn.set_leaving(fence) && fence && !stays(conn.conn_id) {
            marked.push(conn.conn_id);
        }
    }
    marked
}

/// Release the marks [`fence_leaving`] set once they have no reload behind
/// them, or once no other link can carry. Runs on the housekeeping tick.
/// Returns `true` when it released a mark.
#[cfg(unix)]
pub(super) fn settle_fence(
    connections: &mut [SrtlaConnection],
    conn_io: &ConnIoMap,
    reload_in_flight: bool,
) -> bool {
    if !connections.iter().any(SrtlaConnection::is_leaving)
        || (reload_in_flight && any_link_carries(connections, conn_io, None, None))
    {
        return false;
    }
    fence_leaving(connections, conn_io, None);
    true
}

/// Whether a link that is not leaving (and, with a plan, one it keeps)
/// is registered and can carry the stream right now.
#[cfg(unix)]
fn any_link_carries(
    connections: &[SrtlaConnection],
    conn_io: &ConnIoMap,
    plan: Option<&ReloadPlan>,
    proof_after: Option<u64>,
) -> bool {
    let now = now_ms();
    connections.iter().any(|conn| {
        plan.is_none_or(|plan| plan.keeps(conn.conn_id))
            && proof_after.is_none_or(|asked| conn.echoed_keepalive_sent_ms > asked)
            && conn.can_carry_payload(now)
            && super::uplink::has_live_registration(conn, conn_io, now)
    })
}

fn ambiguous_mapped_keys(links: &[UplinkSpec]) -> HashSet<SocketKey> {
    let mut seen = HashSet::new();
    links
        .iter()
        .filter(|spec| spec.link_id.is_some())
        .map(UplinkSpec::effective_bind_key)
        .filter(|key| !seen.insert(key.clone()))
        .collect()
}

fn check_bind_key(spec: &UplinkSpec, ambiguous: &HashSet<SocketKey>) -> Result<()> {
    if ambiguous.contains(&spec.effective_bind_key()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("ambiguous effective socket bind for {}", spec.origin()),
        )
        .into());
    }
    Ok(())
}

type OpenedUplink = (SrtlaConnection, ConnIo);
pub(super) type StagedUplinks = SmallVec<Option<OpenedUplink>, 4>;

/// One entry per desired row: a survivor needs no new socket. No live I/O
/// entry, registration, or weight changes until this staging is accepted.
pub(super) fn stage_reload<'a>(
    plan: &'a ReloadPlan,
    fresh: Option<crate::net::ResolvedAddrs>,
    target: (&'a Receiver, &'a Arc<dyn UplinkBinder>),
) -> impl Iterator<Item = Result<Option<OpenedUplink>>> + 'a {
    let answers = plan.answers(fresh.as_ref());
    plan.desired
        .iter()
        .zip(&plan.claimed)
        .map(move |(spec, id)| {
            check_bind_key(spec, &plan.ambiguous_keys)?;
            if id.is_some() {
                Ok(None)
            } else {
                open_uplink(spec, &answers, target).map(Some)
            }
        })
}

pub(super) fn stage_best_effort(
    staged: impl Iterator<Item = Result<Option<OpenedUplink>>>,
) -> StagedUplinks {
    staged
        .map(|result| match result {
            Ok(opened) => opened,
            Err(error) => {
                warn!("{error:#}");
                None
            }
        })
        .collect()
}

pub(super) fn apply_reload(pool: ReloadPool<'_>, plan: ReloadPlan, staged: StagedUplinks) {
    let ReloadPool {
        connections,
        conn_io,
        last_selected_idx,
        seq_tracker,
        reg,
    } = pool;
    let ReloadPlan {
        desired, claimed, ..
    } = plan;
    let retained: HashSet<_> = claimed.iter().flatten().copied().collect();
    let attempted_new = desired.len() - retained.len();
    let mut added = 0;
    let previous_order: SmallVec<u64, 4> = connections.iter().map(|c| c.conn_id).collect();
    // Drop the leaving links' sequence entries and I/O halves so a stale NAK
    // cannot be misattributed to whichever uplink later reuses that index.
    let mut survivors = HashMap::new();
    let mut leaving = SmallVec::<_, 4>::new();
    for conn in std::mem::take(connections) {
        if retained.contains(&conn.conn_id) {
            survivors.insert(conn.conn_id, conn);
        } else {
            leaving.push(conn.conn_id);
            seq_tracker.remove_connection(conn.conn_id);
            conn_io.remove(&conn.conn_id);
        }
    }
    reg.forget_connections(&leaving, now_ms());
    let removed = leaving.len();

    for ((spec, id), opened) in desired.into_iter().zip(claimed).zip(staged) {
        match id.and_then(|id| survivors.remove(&id)) {
            Some(mut conn) => {
                if conn.link_weight != spec.weight {
                    info!(
                        "uplink {} weight {} -> {}",
                        conn.label, conn.link_weight, spec.weight
                    );
                    conn.link_weight = spec.weight;
                }
                if let Some(io) = conn_io.get_mut(&conn.conn_id) {
                    io.spec = spec;
                }
                connections.push(conn);
            }
            None => {
                if let Some(opened) = opened {
                    connections.push(publish_uplink(opened, conn_io));
                    added += 1;
                }
            }
        }
    }

    if removed > 0 {
        info!("removed {removed} stale connections");
    }
    if added > 0 {
        info!("added {added} new connections");
    } else if attempted_new > 0 {
        warn!("failed to add any new connections (attempted {attempted_new})");
    }

    // A reorder invalidates the cached selection index, not just a removal.
    let new_order: SmallVec<u64, 4> = connections.iter().map(|c| c.conn_id).collect();
    if previous_order != new_order {
        *last_selected_idx = None;
    }
}

/// The pre-reload pool, indexed both ways so a link can be matched by identity
/// first and by socket key second.
struct Survivors {
    by_link_id: HashMap<String, (SocketKey, u64)>,
    by_key: HashMap<SocketKey, u64>,
}

impl Survivors {
    fn index(connections: &[SrtlaConnection], conn_io: &ConnIoMap) -> Self {
        let mut by_link_id = HashMap::new();
        let mut by_key = HashMap::new();
        for conn in connections {
            let spec = conn_io
                .get(&conn.conn_id)
                .map_or_else(|| UplinkSpec::unmapped(conn.local_ip), |io| io.spec.clone());
            let key = spec.socket_key();
            match spec.link_id {
                Some(id) => {
                    by_link_id.insert(id.as_str().to_string(), (key, conn.conn_id));
                }
                None => {
                    by_key.insert(key, conn.conn_id);
                }
            }
        }
        Self { by_link_id, by_key }
    }

    /// Claim the live connection that `spec` describes, if its socket is still
    /// the right one.
    ///
    /// A mapped link whose socket key moved is deliberately **not** returned:
    /// its window, packet log, in-flight count, and registration are all scoped
    /// to the interface it was bound to, so carrying them onto a new interface
    /// would credit the new link with the old one's history.
    fn claim(&mut self, spec: &UplinkSpec) -> Option<u64> {
        let key = spec.socket_key();
        let Some(id) = spec.link_id.as_ref() else {
            // Legacy identity: the socket key IS the link. A previously-mapped
            // survivor still matches on it, so falling back to legacy does not
            // needlessly tear down a bond that is otherwise unchanged.
            return self.by_key.remove(&key).or_else(|| {
                let matched = self
                    .by_link_id
                    .iter()
                    .find(|(_, (existing_key, _))| *existing_key == key)
                    .map(|(id, _)| id.clone())?;
                self.by_link_id.remove(&matched).map(|(_, conn)| conn)
            });
        };
        let (existing_key, _) = self.by_link_id.get(id.as_str())?;
        (*existing_key == key)
            .then(|| self.by_link_id.remove(id.as_str()))
            .flatten()
            .map(|(_, conn)| conn)
    }
}

pub async fn create_connections_from_ips(
    ips: &[IpAddr],
    weights: &[u8],
    answers: &[SocketAddr],
    receiver_host: &str,
    receiver_port: u16,
    binder: &Arc<dyn UplinkBinder>,
    conn_io: &mut ConnIoMap,
) -> SmallVec<SrtlaConnection, 4> {
    create_connections_from_links(
        &specs_from_ips(ips, weights),
        answers,
        receiver_host,
        receiver_port,
        binder,
        conn_io,
    )
    .await
}

/// Dial every link in `links`, each at the first of `answers` in its own
/// address family. A link whose family the answers lack is not dialed.
pub async fn create_connections_from_links(
    links: &[UplinkSpec],
    answers: &[SocketAddr],
    receiver_host: &str,
    receiver_port: u16,
    binder: &Arc<dyn UplinkBinder>,
    conn_io: &mut ConnIoMap,
) -> SmallVec<SrtlaConnection, 4> {
    dial_connections(
        links,
        answers,
        &Receiver::host(receiver_host, receiver_port),
        binder,
        conn_io,
    )
    .await
}

/// Each uplink's socket setup is synchronous, so a shutdown signal can only be
/// seen between uplinks; the loop gives the runtime a turn after each one.
pub(super) async fn dial_connections(
    links: &[UplinkSpec],
    answers: &[SocketAddr],
    receiver: &Receiver,
    binder: &Arc<dyn UplinkBinder>,
    conn_io: &mut ConnIoMap,
) -> SmallVec<SrtlaConnection, 4> {
    let mut connections = SmallVec::new();
    let ambiguous = ambiguous_mapped_keys(links);
    for spec in links {
        match check_bind_key(spec, &ambiguous)
            .and_then(|()| open_uplink(spec, answers, (receiver, binder)))
        {
            Ok(opened) => connections.push(publish_uplink(opened, conn_io)),
            Err(error) => warn!("{error:#}"),
        }
        tokio::task::yield_now().await;
    }
    connections
}

fn open_uplink(
    spec: &UplinkSpec,
    answers: &[SocketAddr],
    (receiver, binder): (&Receiver, &Arc<dyn UplinkBinder>),
) -> Result<OpenedUplink> {
    use anyhow::Context as _;

    (|| -> Result<_> {
        let remote = select_remote_for_source(answers, spec.ip)?;
        let (mut conn, io) = connect_uplink(spec, remote, receiver, binder)?;
        conn.set_link_weight(spec.weight);
        Ok((conn, io))
    })()
    .with_context(|| format!("failed to add uplink {} -> {receiver}", spec.origin()))
}

fn publish_uplink((conn, io): OpenedUplink, conn_io: &mut ConnIoMap) -> SrtlaConnection {
    info!("added uplink {} (weight {})", conn.label, conn.link_weight);
    conn_io.insert(conn.conn_id, io);
    conn
}

/// Open a UDP socket for `spec`, steered onto its egress, and pair it with a
/// fresh socket-free [`SrtlaConnection`]. The connection and its [`ConnIo`]
/// share a `conn_id` so the shell can key the I/O map by it.
fn connect_uplink(
    spec: &UplinkSpec,
    remote: SocketAddr,
    receiver: &Receiver,
    binder: &Arc<dyn UplinkBinder>,
) -> Result<(SrtlaConnection, ConnIo)> {
    use rand::RngCore;

    let mut egress = EgressLifecycle::for_spec(spec.iface.as_ref());
    // Re-resolve the interface by NAME before every socket creation: a replug
    // leaves the old ifindex describing nothing, and SO_BINDTODEVICE freezes
    // whatever index it is handed at setsockopt time.
    egress
        .resolve_for_bind(&SystemIfaceResolver)
        .map_err(|fault| anyhow::anyhow!("egress unavailable ({})", fault.as_str()))?;
    let link_binder = link_binder_for(spec, binder);

    let socket = open_bound_socket(&mut egress, link_binder.as_ref(), spec.ip, remote)?;

    let conn_id = rand::rng().next_u64();
    let label = spec.label(&receiver.label_host(remote), receiver.port());
    let conn = SrtlaConnection::new_registering(conn_id, label, spec.ip, now_ms());
    let route_health = observe_route_for(spec);
    let io = ConnIo {
        socket,
        binder: link_binder,
        remote,
        spec: spec.clone(),
        egress,
        route_health,
        source_lost: false,
    };
    Ok((conn, io))
}

fn open_bound_socket(
    egress: &mut EgressLifecycle,
    binder: &dyn UplinkBinder,
    ip: IpAddr,
    remote: SocketAddr,
) -> Result<Arc<BatchUdpSocket>> {
    let sock = create_uplink_socket(ip)?;
    #[cfg(target_os = "linux")]
    let before = egress.proc_key();
    binder.bind(&sock, ip)?;
    sock.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    let observed = if let (Some(key), Some(iface)) = (before, egress.iface())
        && let (Ok(Some(device)), Ok(local)) = (sock.device(), sock.local_addr())
        && device == iface.as_str().as_bytes()
        && local
            .as_socket()
            .is_some_and(|addr| addr.ip() == ip.to_canonical() && addr.port() != 0)
        && egress.proc_key() == Some(key)
    {
        Some((key, local))
    } else {
        None
    };
    let socket = Arc::new(BatchUdpSocket::new(sock, remote)?);
    #[cfg(target_os = "linux")]
    if let Some(((dev, inode), local)) = observed {
        let generation = socket.generation();
        egress.install_observation(generation, (dev, inode));
        let iface = egress
            .iface()
            .map_or("", crate::bind_map::IfaceName::as_str);
        info!(
            iface,
            dev,
            inode,
            ?local,
            generation,
            "mapped bind observation"
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = egress;
    Ok(socket)
}

/// The binder this link's socket is created with.
///
/// A mapped link gets `SO_BINDTODEVICE` + `bind(ip, 0)`; an unmapped one keeps
/// the process-wide binder verbatim, which is what makes a run without
/// `--bind-map` byte-identical to the legacy one.
fn link_binder_for(spec: &UplinkSpec, default: &Arc<dyn UplinkBinder>) -> Arc<dyn UplinkBinder> {
    match spec.iface.as_ref() {
        None => default.clone(),
        #[cfg(target_os = "linux")]
        Some(iface) => Arc::new(crate::net::DeviceBinder::new(iface.as_str())),
        #[cfg(not(target_os = "linux"))]
        Some(_) => default.clone(),
    }
}

/// Read the route invariant for a mapped link, in its own address family. An
/// unmapped link has no interface to observe, so it stays `Unknown` rather than
/// claiming anything.
fn observe_route_for(spec: &UplinkSpec) -> RouteHealth {
    spec.iface.as_ref().map_or(RouteHealth::Unknown, |iface| {
        crate::net::observe_default_route_for(iface.as_str(), spec.ip)
    })
}

/// Put a link into recovery and drop the sequence ownership it can no longer
/// answer for.
///
/// [`SrtlaConnection::mark_for_recovery`] is a pure method: it clears the link's
/// own `packet_log`, but it cannot reach the shell's [`SequenceTracker`], which
/// still maps every sequence this link queued to its `conn_id`. A NAK arriving
/// after the reset would then be attributed to — and shrink the window of — a
/// link that has been wiped and cannot be responsible for that loss. The two
/// halves belong together, so every recovery site calls this instead of
/// `mark_for_recovery` directly.
pub fn recover_connection(conn: &mut SrtlaConnection, seq_tracker: &mut SequenceTracker) {
    conn.mark_for_recovery();
    seq_tracker.remove_connection(conn.conn_id);
}

/// Re-open this uplink's socket in place (same egress binding and remote) and
/// reset the connection's protocol state. The pure state reset lives on
/// [`SrtlaConnection::reset_for_reconnect`]; only the socket work is here. The
/// caller must respawn the reader from the new `io.socket`. `receiver_host` is
/// `None` for a `--receiver-ipv6` pair, which has no hostname to drift.
pub async fn reconnect_uplink(
    conn: &mut SrtlaConnection,
    io: &mut ConnIo,
    receiver_host: Option<&str>,
    seq_tracker: &mut SequenceTracker,
    reg: &mut SrtlaRegistrationManager,
    now: u64,
) -> Result<()> {
    rebuild_uplink_socket(conn, io, seq_tracker, now)?;
    // The connection ID survives the rebuild, but the old socket's REG2
    // cannot authorize a REG3 on its replacement.
    reg.revoke_reg3_grant(conn.conn_id);
    if let Some(host) = receiver_host {
        spawn_receiver_dns_drift_check(host, io.remote, now);
    }
    Ok(())
}

/// Re-open this uplink's socket against whatever `io.remote` currently holds and
/// reset the connection's protocol state.
///
/// Shared by the per-uplink reconnect above and the whole-bond re-home in
/// [`super::rehome`], which repoints `io.remote` for *every* uplink first and
/// then rebuilds each socket through here. Re-home does not want the drift check
/// bolted onto `reconnect_uplink`: it has just re-resolved the hostname itself,
/// so re-asking would be a wasted lookup that could only warn about the address
/// it deliberately moved to.
pub(super) fn rebuild_uplink_socket(
    conn: &mut SrtlaConnection,
    io: &mut ConnIo,
    seq_tracker: &mut SequenceTracker,
    now: u64,
) -> Result<()> {
    // The interface is re-resolved by NAME here, never carried over: the socket
    // being replaced may be holding an ifindex that stopped describing the
    // device, which is the one failure `SO_BINDTODEVICE` cannot recover from.
    let mut replacement = io
        .egress
        .prepare_rebind(&SystemIfaceResolver)
        .map_err(|fault| anyhow::anyhow!("egress unavailable ({})", fault.as_str()))?;
    io.route_health = observe_route_for(&io.spec);

    io.socket = open_bound_socket(
        &mut replacement,
        io.binder.as_ref(),
        conn.local_ip,
        io.remote,
    )?;
    io.egress = replacement;
    io.source_lost = false;

    conn.reset_for_reconnect(now);
    // A reconnected link comes back with an empty packet log, so the tracker
    // must stop pointing already-queued sequences at it — same stale-ownership
    // problem `recover_connection` exists for, and a full socket reconnection is
    // the harder reset of the two.
    seq_tracker.remove_connection(conn.conn_id);
    Ok(())
}

/// At most one DNS-drift warning per minute across the whole process. Every
/// bonded uplink reconnects on its own schedule, so a receiver that really has
/// moved would otherwise print one line per link per retry.
const DNS_DRIFT_WARN_INTERVAL_MS: u64 = 60_000;
static LAST_DNS_DRIFT_WARN_MS: AtomicU64 = AtomicU64::new(0);

/// Claim the next drift-warning slot, or report that one was used recently.
///
/// `0` means "never warned", so the first drift always speaks up. The claim is
/// a compare-exchange: two uplinks reconnecting in the same millisecond produce
/// one warning, not two.
fn claim_dns_drift_warning(now: u64) -> bool {
    loop {
        let last = LAST_DNS_DRIFT_WARN_MS.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < DNS_DRIFT_WARN_INTERVAL_MS {
            return false;
        }
        // `now.max(1)` keeps 0 reserved for "never warned" on a clock that
        // could legitimately read 0.
        match LAST_DNS_DRIFT_WARN_MS.compare_exchange_weak(
            last,
            now.max(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(_) => continue,
        }
    }
}

/// Has the receiver's hostname stopped answering with the address this uplink is
/// pinned to? An empty answer is not drift — it is a lookup that told us nothing.
fn dns_drift_detected(cached: SocketAddr, fresh: &[SocketAddr]) -> bool {
    !fresh.is_empty() && !fresh.contains(&cached)
}

/// Every receiver address the bond's uplinks currently send to, deduplicated,
/// in connection order.
pub(super) fn pinned_remotes(
    connections: &[SrtlaConnection],
    conn_io: &ConnIoMap,
) -> SmallVec<SocketAddr, 4> {
    let mut pinned = SmallVec::new();
    for conn in connections {
        if let Some(io) = conn_io.get(&conn.conn_id)
            && !pinned.contains(&io.remote)
        {
            pinned.push(io.remote);
        }
    }
    pinned
}

/// Bond-wide form of [`dns_drift_detected`], used by the re-home trigger.
///
/// True only when the hostname answered with something and *none* of the
/// addresses the bond is currently pinned to appear in that answer. Requiring
/// every uplink to have been dropped from DNS (rather than any one of them) is
/// the conservative reading: a GeoDNS or round-robin zone that still lists one
/// of our addresses has not moved the receiver, it has merely reordered its
/// answer, and re-homing on that would thrash the bond for nothing.
///
/// A family the answer covers also counts on its own. An A record that stays says
/// nothing about the IPv6 uplinks of a dead bond, whose NAT64 prefix may be new.
pub(super) fn receiver_moved(current: &[SocketAddr], fresh: &[SocketAddr]) -> bool {
    let gone = |family: fn(&SocketAddr) -> bool| {
        fresh.iter().any(family)
            && current.iter().any(family)
            && current
                .iter()
                .filter(|c| family(c))
                .all(|c| dns_drift_detected(*c, fresh))
    };
    gone(|_| true) || gone(SocketAddr::is_ipv4) || gone(SocketAddr::is_ipv6)
}

/// Detect-only check that the receiver's hostname still resolves to the address
/// this uplink is pinned to.
///
/// This **never** swaps `io.remote`, not even when the re-resolution succeeds
/// and hands back a perfectly good new address. SRTLA registration binds the
/// whole bond to a receiver-generated connection ID (REG1/REG2/REG3): the ID
/// only means anything to the receiver instance that minted it. Repointing a
/// single uplink at a fresh DNS answer would split the bond across two receiver
/// identities — the new instance would not know our group, so that link would
/// end up worse off than it is talking to a stale address, while the rest of the
/// bond stayed where it was.
///
/// Migrating the *whole* bond together does exist — see [`super::rehome`] — but
/// it is deliberately not reachable from here. This check fires on a single
/// uplink's reconnect, which happens constantly on a healthy bond as individual
/// modems flap; tearing down a working stream because one link reconnected while
/// GeoDNS happened to answer differently would be far worse than the stale
/// address. Re-home only runs once the bond is *entirely* dead, where there is
/// nothing left to protect. On a healthy bond the operator still just gets this
/// warning and decides.
///
/// Runs detached so a slow or hanging resolver cannot delay the reconnect it was
/// triggered by — the reconnect is on the housekeeping tick of the main event
/// loop, and this is diagnostics.
fn spawn_receiver_dns_drift_check(receiver_host: &str, cached: SocketAddr, now: u64) {
    let host = receiver_host.to_string();
    tokio::spawn(async move {
        // A failed lookup is not a reconnect failure: DNS is often the first
        // thing to break when an uplink flaps, and the cached address is still
        // the best guess we have. Log at debug and stay put.
        match resolve_remote_all(&host, cached.port()).await {
            Ok(fresh) => {
                if dns_drift_detected(cached, &fresh) && claim_dns_drift_warning(now) {
                    let answers: SmallVec<String, 4> =
                        fresh.iter().map(|a| a.to_string()).collect();
                    warn!(
                        "receiver DNS drift: {host} no longer resolves to {cached} (now {}); \
                         keeping the current address because the bond is registered against this \
                         receiver instance",
                        answers.join(", ")
                    );
                }
            }
            Err(e) => debug!("could not re-resolve {host} on reconnect ({e}); keeping {cached}"),
        }
    });
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), 5000)
    }

    #[test]
    fn dns_drift_needs_a_fresh_answer_that_excludes_the_cached_address() {
        // The receiver still answers with the address we are pinned to.
        assert!(!dns_drift_detected(addr(1), &[addr(1)]));
        // Multi-A record: ours is still one of them.
        assert!(!dns_drift_detected(addr(1), &[addr(2), addr(1)]));
        // Our address is gone from the answer — that is drift.
        assert!(dns_drift_detected(addr(1), &[addr(2)]));
        // An empty answer told us nothing; it must not be read as drift.
        assert!(!dns_drift_detected(addr(1), &[]));
    }

    #[tokio::test]
    async fn pinned_remotes_dedups_in_connection_order() {
        let connections = crate::test_helpers::create_test_connections(3).await;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        for (conn, remote) in connections.iter().zip([addr(2), addr(1), addr(2)]) {
            conn_io.get_mut(&conn.conn_id).unwrap().remote = remote;
        }

        assert_eq!(
            pinned_remotes(&connections, &conn_io).as_slice(),
            &[addr(2), addr(1)]
        );
    }

    #[test]
    fn dns_drift_warning_is_rate_limited_across_the_process() {
        // The static is process-wide, so drive it from a base far past any
        // stamp another test could have left, and never reset it.
        let base = LAST_DNS_DRIFT_WARN_MS
            .load(Ordering::Relaxed)
            .saturating_add(DNS_DRIFT_WARN_INTERVAL_MS * 10);

        assert!(claim_dns_drift_warning(base), "first drift must warn");
        assert!(
            !claim_dns_drift_warning(base + DNS_DRIFT_WARN_INTERVAL_MS - 1),
            "a second uplink reconnecting inside the window must stay quiet"
        );
        assert!(
            claim_dns_drift_warning(base + DNS_DRIFT_WARN_INTERVAL_MS),
            "the warning is due again once the window has passed"
        );
    }

    #[test]
    fn remote_selection_follows_the_source_family_in_answer_order() {
        let v4a = addr(1);
        let v4b = addr(2);
        let v6: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();
        let answers = [v6, v4a, v4b];

        assert_eq!(
            crate::net::select_remote_for_source(&answers, v4a.ip()).unwrap(),
            v4a
        );
        assert_eq!(
            crate::net::select_remote_for_source(&answers, v6.ip()).unwrap(),
            v6
        );
        assert!(crate::net::select_remote_for_source(&[v4a], v6.ip()).is_err());
        assert!(crate::net::select_remote_for_source(&[v6], v4a.ip()).is_err());
        assert!(crate::net::select_remote_for_source(&[], v4a.ip()).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_plan_protects_a_dropped_link_while_its_source_address_exists() {
        let (mut connections, conn_io) = pinned_bond().await;
        let wanted = specs_from_ips(&["127.0.0.99".parse().unwrap()], &[]);
        let plan = ReloadPlan::inspect(&connections, &conn_io, &wanted);

        // 192.0.2.0/24 and 2001:db8::/32 are for documentation: no host has them.
        for (sources, all_lost) in [
            (["127.0.0.1", "127.0.0.2"], false),
            (["192.0.2.77", "127.0.0.2"], false),
            (["192.0.2.77", "2001:db8::77"], true),
        ] {
            for (conn, source) in connections.iter_mut().zip(sources) {
                conn.local_ip = source.parse().unwrap();
            }
            assert_eq!(
                plan.drops_only_lost_sources(&connections),
                all_lost,
                "{sources:?}"
            );
        }
    }

    const RELOAD_HOST: &str = "rec.example.com";
    const RELOAD_PORT: u16 = 5000;

    fn bond_remote() -> SocketAddr {
        "127.0.0.1:7001".parse().unwrap()
    }

    /// Two IPv4 links pinned to [`bond_remote`], labelled so a reload against
    /// [`RELOAD_HOST`] keeps them.
    async fn pinned_bond() -> (SmallVec<SrtlaConnection, 4>, ConnIoMap) {
        let mut connections = crate::test_helpers::create_test_connections(2).await;
        let mut conn_io = crate::test_helpers::create_test_conn_io_map(&connections);
        for conn in connections.iter_mut() {
            conn.label = format!("{RELOAD_HOST}:{RELOAD_PORT} via {}", conn.local_ip);
            conn_io.get_mut(&conn.conn_id).unwrap().remote = bond_remote();
        }
        (connections, conn_io)
    }

    async fn reload(
        connections: &mut SmallVec<SrtlaConnection, 4>,
        conn_io: &mut ConnIoMap,
        new_ips: &[IpAddr],
        resolver: &dyn ReceiverResolver,
    ) {
        use crate::net::SourceIpBinder;

        let binder: Arc<dyn UplinkBinder> = Arc::new(SourceIpBinder);
        apply_connection_changes(
            connections,
            conn_io,
            &specs_from_ips(new_ips, &[]),
            RELOAD_HOST,
            RELOAD_PORT,
            &mut None,
            &mut SequenceTracker::new(),
            &binder,
            resolver,
            &mut SrtlaRegistrationManager::new(),
        )
        .await;
    }

    fn remote_via(
        connections: &[SrtlaConnection],
        conn_io: &ConnIoMap,
        ip: IpAddr,
    ) -> Option<SocketAddr> {
        connections
            .iter()
            .find(|c| c.local_ip == ip)
            .map(|c| conn_io[&c.conn_id].remote)
    }

    #[cfg(unix)]
    fn leaving(connections: &[SrtlaConnection]) -> Vec<bool> {
        connections
            .iter()
            .map(SrtlaConnection::is_leaving)
            .collect()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queued_reload_holds_the_link_it_removes_at_once() {
        let (mut connections, conn_io) = pinned_bond().await;
        let kept = specs_from_ips(&[connections[0].local_ip], &[]);

        let held = fence_leaving(&mut connections, &conn_io, Some(&kept));
        assert_eq!(held.as_slice(), [connections[1].conn_id]);
        assert!(
            fence_leaving(&mut connections, &conn_io, Some(&kept)).is_empty(),
            "a link is reported once, when it is first held"
        );

        assert_eq!(leaving(&connections), [false, true]);
        assert!(connections[0].is_schedulable());
        assert!(
            !connections[1].is_schedulable(),
            "the removed link must take no payload before the reload is applied"
        );
        assert!(
            connections[1].connected && conn_io.contains_key(&connections[1].conn_id),
            "holding a link tears nothing down"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn no_link_is_held_unless_a_staying_link_can_carry() {
        let (mut connections, conn_io) = pinned_bond().await;
        let kept = specs_from_ips(&[connections[0].local_ip], &[]);

        // The link that stays is not registered: the removed one is all there is.
        connections[0].connected = false;
        assert!(fence_leaving(&mut connections, &conn_io, Some(&kept)).is_empty());
        assert_eq!(leaving(&connections), [false, false]);
        assert!(connections[1].is_schedulable());

        // A list that replaces every link leaves nothing that stays.
        connections[0].connected = true;
        let added: IpAddr = "127.0.0.1".parse().unwrap();
        let replaced = specs_from_ips(&[added], &[]);
        assert!(fence_leaving(&mut connections, &conn_io, Some(&replaced)).is_empty());
        assert_eq!(leaving(&connections), [false, false]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_newer_list_decides_which_links_are_held() {
        let (mut connections, conn_io) = pinned_bond().await;
        let ips = [connections[0].local_ip, connections[1].local_ip];

        fence_leaving(
            &mut connections,
            &conn_io,
            Some(&specs_from_ips(&ips[..1], &[])),
        );
        assert_eq!(leaving(&connections), [false, true]);

        // The next list removes the other link instead.
        fence_leaving(
            &mut connections,
            &conn_io,
            Some(&specs_from_ips(&ips[1..], &[])),
        );
        assert_eq!(leaving(&connections), [true, false]);

        // A list that names both again holds neither.
        fence_leaving(&mut connections, &conn_io, Some(&specs_from_ips(&ips, &[])));
        assert_eq!(leaving(&connections), [false, false]);

        // So does a reload that was refused or dropped.
        fence_leaving(
            &mut connections,
            &conn_io,
            Some(&specs_from_ips(&ips[..1], &[])),
        );
        assert!(fence_leaving(&mut connections, &conn_io, None).is_empty());
        assert_eq!(leaving(&connections), [false, false]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_held_link_is_released_when_nothing_else_can_carry() {
        let (mut connections, conn_io) = pinned_bond().await;
        let kept = specs_from_ips(&[connections[0].local_ip], &[]);
        fence_leaving(&mut connections, &conn_io, Some(&kept));

        assert!(
            !settle_fence(&mut connections, &conn_io, true),
            "a reload on its way keeps the link held while the other carries"
        );
        assert_eq!(leaving(&connections), [false, true]);

        // The staying link dies before the reload lands.
        connections[0].connected = false;
        assert!(settle_fence(&mut connections, &conn_io, true));
        assert_eq!(leaving(&connections), [false, false]);
        assert!(connections[1].is_schedulable());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_held_link_is_released_when_no_reload_is_behind_it() {
        let (mut connections, conn_io) = pinned_bond().await;
        let kept = specs_from_ips(&[connections[0].local_ip], &[]);
        fence_leaving(&mut connections, &conn_io, Some(&kept));

        assert!(settle_fence(&mut connections, &conn_io, false));
        assert_eq!(leaving(&connections), [false, false]);
        assert!(!settle_fence(&mut connections, &conn_io, false));
    }

    #[tokio::test]
    async fn reload_pin_dials_an_added_uplink_at_the_pinned_address() {
        let (mut connections, mut conn_io) = pinned_bond().await;
        let added: IpAddr = "127.0.0.1".parse().unwrap();
        let new_ips = [connections[0].local_ip, connections[1].local_ip, added];
        let resolver =
            crate::net::StubResolver::new(vec![Some(vec!["127.0.0.1:9999".parse().unwrap()])]);

        reload(&mut connections, &mut conn_io, &new_ips, &*resolver).await;

        assert_eq!(connections.len(), 3);
        assert_eq!(
            remote_via(&connections, &conn_io, added),
            Some(bond_remote())
        );
        assert_eq!(resolver.calls(), 0, "a family the bond has needs no lookup");
    }

    #[tokio::test]
    async fn reload_pin_replacing_every_ip_stays_on_the_bond_receiver() {
        let (mut connections, mut conn_io) = pinned_bond().await;
        let added: IpAddr = "127.0.0.1".parse().unwrap();
        let resolver =
            crate::net::StubResolver::new(vec![Some(vec!["127.0.0.1:9999".parse().unwrap()])]);

        reload(&mut connections, &mut conn_io, &[added], &*resolver).await;

        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].local_ip, added);
        assert_eq!(conn_io[&connections[0].conn_id].remote, bond_remote());
        assert_eq!(resolver.calls(), 0);
    }

    #[tokio::test]
    async fn reload_pin_looks_up_a_family_new_to_the_bond_once() {
        let (mut connections, mut conn_io) = pinned_bond().await;
        let kept = [connections[0].local_ip, connections[1].local_ip];
        let added: IpAddr = "::1".parse().unwrap();
        let resolver = crate::net::StubResolver::new(vec![Some(vec![
            "127.0.0.1:9999".parse().unwrap(),
            "[::1]:9999".parse().unwrap(),
        ])]);

        reload(
            &mut connections,
            &mut conn_io,
            &[kept[0], kept[1], added],
            &*resolver,
        )
        .await;

        assert_eq!(connections.len(), 3);
        assert_eq!(
            remote_via(&connections, &conn_io, added),
            Some("[::1]:9999".parse().unwrap())
        );
        for ip in kept {
            assert_eq!(
                remote_via(&connections, &conn_io, ip),
                Some(bond_remote()),
                "the fresh IPv4 answer must not move the bond"
            );
        }
        assert_eq!(resolver.calls(), 1);
    }

    #[tokio::test]
    async fn reload_pin_skips_a_new_family_when_the_lookup_fails() {
        let (mut connections, mut conn_io) = pinned_bond().await;
        let kept_ids: Vec<u64> = connections.iter().map(|c| c.conn_id).collect();
        let kept = [connections[0].local_ip, connections[1].local_ip];
        let added: IpAddr = "::1".parse().unwrap();
        let resolver = crate::net::StubResolver::new(vec![None]);

        reload(
            &mut connections,
            &mut conn_io,
            &[kept[0], kept[1], added],
            &*resolver,
        )
        .await;

        assert_eq!(
            connections.iter().map(|c| c.conn_id).collect::<Vec<_>>(),
            kept_ids
        );
        assert_eq!(remote_via(&connections, &conn_io, added), None);
        for ip in kept {
            assert_eq!(remote_via(&connections, &conn_io, ip), Some(bond_remote()));
        }
        assert_eq!(resolver.calls(), 1);
    }

    /// A shutdown signal is only seen between polls, so the dial loop must give
    /// the runtime a turn after each uplink instead of finishing them in one go.
    #[tokio::test]
    async fn the_dial_loop_yields_after_each_uplink() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Waker};

        /// Binds every source to 127.0.0.1 (the only loopback address macOS
        /// answers on) and counts the binds.
        struct CountingBinder(Arc<AtomicUsize>);
        impl UplinkBinder for CountingBinder {
            fn bind(&self, sock: &socket2::Socket, _ip: IpAddr) -> anyhow::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                crate::net::SourceIpBinder.bind(sock, IpAddr::from([127, 0, 0, 1]))
            }
        }

        let bound = Arc::new(AtomicUsize::new(0));
        let binder: Arc<dyn UplinkBinder> = Arc::new(CountingBinder(bound.clone()));
        let sources = ["127.0.0.1", "127.0.0.2", "127.0.0.3"].map(|s| s.parse::<IpAddr>().unwrap());
        let answers = [SocketAddr::from(([127, 0, 0, 1], 9000))];
        let mut io = ConnIoMap::new();
        let dial = create_connections_from_ips(
            &sources,
            &[],
            &answers,
            "127.0.0.1",
            9000,
            &binder,
            &mut io,
        );
        let mut dial = std::pin::pin!(dial);
        let mut cx = Context::from_waker(Waker::noop());

        assert!(
            dial.as_mut().poll(&mut cx).is_pending(),
            "the first poll must stop after one uplink, not dial all three"
        );
        assert_eq!(bound.load(Ordering::SeqCst), 1);
        let connections = (0..10)
            .find_map(|_| match dial.as_mut().poll(&mut cx) {
                Poll::Ready(connections) => Some(connections),
                Poll::Pending => None,
            })
            .expect("the dial finishes once polled again");
        assert_eq!(connections.len(), 3);
        assert_eq!(bound.load(Ordering::SeqCst), 3);
    }

    /// Shutdown becomes ready right after the first uplink's bind. The dial
    /// must stop before the second bind: the loop yields after each uplink so the
    /// race gets a turn between binds. That a ready signal beats a ready step is
    /// proven by `a_ready_signal_wins_over_a_ready_step` in `sender/mod.rs`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_shutdown_ready_after_one_bind_stops_the_dial_before_the_next() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::sync::Notify;

        struct NotifyingBinder {
            bound: Arc<AtomicUsize>,
            first_bound: Arc<Notify>,
        }
        impl UplinkBinder for NotifyingBinder {
            fn bind(&self, sock: &socket2::Socket, _ip: IpAddr) -> anyhow::Result<()> {
                crate::net::SourceIpBinder.bind(sock, IpAddr::from([127, 0, 0, 1]))?;
                self.bound.fetch_add(1, Ordering::SeqCst);
                self.first_bound.notify_one();
                Ok(())
            }
        }

        let bound = Arc::new(AtomicUsize::new(0));
        let first_bound = Arc::new(Notify::new());
        let binder: Arc<dyn UplinkBinder> = Arc::new(NotifyingBinder {
            bound: bound.clone(),
            first_bound: first_bound.clone(),
        });
        let sources = ["127.0.0.1", "127.0.0.2", "127.0.0.3"].map(|s| s.parse::<IpAddr>().unwrap());
        let answers = [SocketAddr::from(([127, 0, 0, 1], 9000))];
        let mut io = ConnIoMap::new();
        let dial = create_connections_from_ips(
            &sources,
            &[],
            &answers,
            "127.0.0.1",
            9000,
            &binder,
            &mut io,
        );

        let result = crate::sender::until_shutdown(
            dial,
            first_bound.notified(),
            std::future::pending::<()>(),
        )
        .await;

        assert!(matches!(result, Err("SIGTERM")), "shutdown must win");
        assert_eq!(
            bound.load(Ordering::SeqCst),
            1,
            "no second bind after shutdown was ready"
        );
    }

    #[tokio::test]
    async fn startup_dials_only_sources_the_receiver_has_a_family_for() {
        use crate::net::SourceIpBinder;

        let binder: Arc<dyn UplinkBinder> = Arc::new(SourceIpBinder);
        let sources: [IpAddr; 2] = ["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        for receiver in ["127.0.0.1", "::1"] {
            let mut io = ConnIoMap::new();
            let answers = [SocketAddr::new(receiver.parse().unwrap(), 9000)];
            let connections = create_connections_from_ips(
                &sources,
                &[],
                &answers,
                receiver,
                9000,
                &binder,
                &mut io,
            )
            .await;
            assert_eq!(connections.len(), 1);
            assert_eq!(connections[0].local_ip, receiver.parse::<IpAddr>().unwrap());
            let remote = io[&connections[0].conn_id].remote;
            assert_eq!(remote.ip(), receiver.parse::<IpAddr>().unwrap());
        }
    }

    /// An IPv4-mapped IPv6 source (`::ffff:a.b.c.d`) is an IPv4 address in
    /// IPv6 notation. It gets an IPv4 socket and dials the receiver's IPv4
    /// answer, so a receiver with only an A record still takes it, and a
    /// reconnect rebuilds it the same way.
    #[tokio::test]
    async fn a_mapped_ipv4_source_dials_the_ipv4_answer() {
        use crate::net::SourceIpBinder;

        let binder: Arc<dyn UplinkBinder> = Arc::new(SourceIpBinder);
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let v4: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let v6: SocketAddr = "[::1]:9000".parse().unwrap();
        assert_eq!(
            crate::net::select_remote_for_source(&[v6, v4], mapped).unwrap(),
            v4
        );

        let mut io = ConnIoMap::new();
        let connections =
            create_connections_from_ips(&[mapped], &[], &[v4], "127.0.0.1", 9000, &binder, &mut io)
                .await;
        assert_eq!(connections.len(), 1, "the mapped source must be dialed");
        let mut conn = connections.into_iter().next().unwrap();
        let entry = io.get_mut(&conn.conn_id).unwrap();
        assert_eq!(entry.remote, v4);

        rebuild_uplink_socket(&mut conn, entry, &mut SequenceTracker::new(), 100).unwrap();
        assert_eq!(entry.remote, v4);
    }

    #[tokio::test]
    async fn replacing_a_socket_retires_its_reg3_grant() {
        let mut conn = crate::test_helpers::create_test_connection().await;
        let mut io = crate::test_helpers::create_test_conn_io();
        let old_generation = io.socket.generation();
        let mut reg = SrtlaRegistrationManager::new();
        let _ = reg.build_reg2(conn.conn_id);
        assert!(reg.is_awaiting_reg3(conn.conn_id));

        reconnect_uplink(
            &mut conn,
            &mut io,
            Some("127.0.0.1"),
            &mut SequenceTracker::new(),
            &mut reg,
            1_000,
        )
        .await
        .unwrap();
        assert_ne!(io.socket.generation(), old_generation);
        assert!(!reg.is_awaiting_reg3(conn.conn_id));
    }

    /// The written form stays the link's identity, while the socket is bound to
    /// the plain IPv4 address and its datagrams really reach an IPv4-only
    /// receiver.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_mapped_ipv4_source_binds_ipv4_and_reaches_an_ipv4_receiver() {
        use crate::net::SourceIpBinder;

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = receiver.local_addr().unwrap();
        let binder: Arc<dyn UplinkBinder> = Arc::new(SourceIpBinder);
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mut io = ConnIoMap::new();
        let connections = create_connections_from_ips(
            &[mapped],
            &[],
            &[at],
            "127.0.0.1",
            at.port(),
            &binder,
            &mut io,
        )
        .await;
        assert_eq!(connections.len(), 1);
        assert_eq!(
            connections[0].local_ip, mapped,
            "the written form is the identity"
        );
        assert!(
            connections[0].label.contains("::ffff:127.0.0.1"),
            "{}",
            connections[0].label
        );
        let entry = &io[&connections[0].conn_id];
        let local = entry.socket.get_ref().local_addr().unwrap();
        assert!(local.is_ipv4(), "bound as {local}");
        entry.socket.send(b"hello").await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("the IPv4 receiver got nothing")
        .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unmapped_link_or_an_unverified_bind_carries_no_observation() {
        use crate::bind_map::IfaceName;
        use crate::net::SourceIpBinder;

        let binder: Arc<dyn UplinkBinder> = Arc::new(SourceIpBinder);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let remote = "127.0.0.1:9000".parse().unwrap();
        let unmapped = UplinkSpec {
            ip,
            iface: None,
            link_id: None,
            weight: 1,
        };
        let receiver = Receiver::host("127.0.0.1", 9000);
        let (_, io) = connect_uplink(&unmapped, remote, &receiver, &binder).unwrap();
        assert!(io.egress.observation_sample().is_none());

        // A binder that never binds the device leaves nothing to read back.
        let mut egress = EgressLifecycle::for_iface(IfaceName::parse("lo").unwrap());
        egress
            .resolve_for_bind(&crate::net::egress::SystemIfaceResolver)
            .unwrap();
        open_bound_socket(&mut egress, binder.as_ref(), ip, remote).unwrap();
        assert!(egress.observation_sample().is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn queued_observation_cannot_confirm_after_real_socket_rebuild() {
        use crate::bind_map::{IfaceName, LinkId};
        use crate::net::SourceIpBinder;

        let binder: Arc<dyn UplinkBinder> = Arc::new(SourceIpBinder);
        let spec = UplinkSpec {
            ip: "127.0.0.1".parse().unwrap(),
            iface: Some(IfaceName::parse("lo").unwrap()),
            link_id: Some(LinkId::parse("fixture").unwrap()),
            weight: 1,
        };
        let remote = "127.0.0.1:9000".parse().unwrap();
        let receiver = Receiver::host("127.0.0.1", 9000);
        let (mut conn, mut io) = connect_uplink(&spec, remote, &receiver, &binder).unwrap();
        let old_socket = io.socket.clone();
        let queued = io.egress.observation_sample().unwrap();
        let key = io.egress.proc_key().unwrap();
        assert!(queued.confirm(old_socket.generation(), key));
        assert!(!queued.confirm(old_socket.generation(), (key.0, 0)));
        let stats = crate::stats::SharedStats::new();
        stats.update_with_map(
            std::slice::from_ref(&conn),
            &crate::config::ConfigSnapshot::default(),
            None,
            None,
            None,
            None,
            [(conn.conn_id, queued.clone())].into(),
        );
        let before = serde_json::to_value(stats.control_snapshot()).unwrap();
        assert_eq!(
            before["links"][0]["bind_observation"]["generation"],
            old_socket.generation().to_string()
        );

        rebuild_uplink_socket(&mut conn, &mut io, &mut SequenceTracker::new(), 100).unwrap();
        assert_ne!(old_socket.generation(), io.socket.generation());
        assert!(!queued.confirm(old_socket.generation(), key));
        let after = serde_json::to_value(stats.control_snapshot()).unwrap();
        assert_eq!(after["links"].as_array().unwrap().len(), 1);
        assert!(after["links"][0].get("bind_observation").is_none());
        assert!(
            io.egress
                .observation_sample()
                .unwrap()
                .confirm(io.socket.generation(), key)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn failed_uplink_rebind_keeps_the_installed_binding_until_retry() {
        use crate::bind_map::IfaceName;
        use crate::net::{DeviceBinder, EgressFault, EgressPoll, IfaceResolver};
        use crate::sender::egress_tick::{TickFlow, handle_egress};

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

        let index = SystemIfaceResolver.ifindex("lo").unwrap();
        // Simulate the previous incarnation's ifindex without changing the host.
        for (old_index, send_fault, stale) in [
            (index + 1, false, true),
            (index, true, true),
            (index, false, false),
        ] {
            let remote: SocketAddr = "127.0.0.1:9000".parse().unwrap();
            let ip = remote.ip();
            let spec = UplinkSpec {
                ip,
                iface: Some(IfaceName::parse("lo").unwrap()),
                link_id: None,
                weight: 1,
            };
            let binder = Arc::new(DeviceBinder::new("lo"));
            let mut egress = EgressLifecycle::for_spec(spec.iface.as_ref());
            egress.resolve_for_bind(&PreviousIndex(old_index)).unwrap();
            egress.set_birth_map(19);
            let socket = open_bound_socket(&mut egress, binder.as_ref(), ip, remote).unwrap();
            let generation = socket.generation();
            let old_receipt = egress.observation_sample().unwrap();
            let key = egress.proc_key().unwrap();
            assert!(old_receipt.confirm(generation, key));
            if send_fault {
                assert_eq!(
                    egress.note_send_error(&std::io::Error::from_raw_os_error(libc::ENETUNREACH)),
                    Some(EgressFault::NetworkUnreachable)
                );
            }
            let mut io = ConnIo {
                socket,
                binder: Arc::new(MissingSource),
                remote,
                spec,
                egress,
                route_health: RouteHealth::Unknown,
                source_lost: false,
            };
            let mut conn = SrtlaConnection::new_registering(1, "lo".into(), ip, 0);
            let mut sequences = SequenceTracker::new();
            conn.record_reconnect_attempt(100);
            let err = rebuild_uplink_socket(&mut conn, &mut io, &mut sequences, 100).unwrap_err();
            recover_connection(&mut conn, &mut sequences);

            assert_eq!(
                err.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
                Some(libc::EADDRNOTAVAIL)
            );
            assert_eq!(io.socket.generation(), generation);
            assert!(io.egress.observation_sample().is_none());
            assert!(!old_receipt.confirm(generation, key));
            assert_eq!(
                io.egress.needs_rebind(),
                stale,
                "failed open at ifindex {index} changed staleness for installed ifindex \
                 {old_index}"
            );
            let poll = if old_index == index {
                EgressPoll::Unchanged
            } else {
                EgressPoll::Reenumerated {
                    from: old_index,
                    to: index,
                }
            };
            assert_eq!(io.egress.poll(&SystemIfaceResolver), poll);

            io.binder = binder;
            if stale {
                let (tx, _rx) = crate::sender::uplink::create_uplink_channel();
                let mut readers = HashMap::new();
                assert_eq!(
                    handle_egress(
                        &mut conn,
                        &mut io,
                        &mut readers,
                        &tx,
                        &mut sequences,
                        &mut SrtlaRegistrationManager::new(),
                        Some("127.0.0.1"),
                        1100,
                    )
                    .await,
                    TickFlow::Rebound
                );
                readers.remove(&conn.conn_id).unwrap().handle.abort();
            } else {
                rebuild_uplink_socket(&mut conn, &mut io, &mut sequences, 1100).unwrap();
            }
            let new_generation = io.socket.generation();
            assert_ne!(new_generation, generation);
            assert_eq!(io.egress.poll(&SystemIfaceResolver), EgressPoll::Unchanged);
            assert!(!io.egress.needs_rebind());
            assert!(!old_receipt.confirm(generation, key));
            let receipt = io.egress.observation_sample().unwrap();
            assert_eq!(receipt.1, Some(19));
            assert_eq!(
                receipt.with_current(|g, _, i| (g, i)),
                Some((new_generation, index))
            );
        }
    }

    /// The device binder binds the same plain IPv4 address as the source binder.
    /// Needs `SO_BINDTODEVICE`, which unprivileged processes may use on current
    /// kernels; where it is refused the test says so and checks nothing else.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_device_binder_binds_a_mapped_ipv4_source_as_ipv4() {
        use crate::net::{DeviceBinder, create_uplink_socket};

        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let sock = create_uplink_socket(mapped).unwrap();
        let binder = DeviceBinder::new("lo".to_string());
        match binder.bind(&sock, mapped) {
            Ok(()) => {
                let local = sock.local_addr().unwrap().as_socket().unwrap();
                assert_eq!(local.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
            }
            Err(e) if format!("{e:#}").contains("bind socket to device") => {
                eprintln!("SO_BINDTODEVICE refused here, device binder not exercised: {e:#}");
            }
            Err(e) => panic!("binding a mapped source failed: {e:#}"),
        }
    }

    /// A reload that adds a mapped source to an IPv4 bond pins it to the bond's
    /// IPv4 address without a lookup: the bond already has an address in that
    /// family. Choosing the IPv4 answer from an AAAA-first list is a separate
    /// check, in `a_mapped_ipv4_source_dials_the_ipv4_answer`.
    #[tokio::test]
    async fn reload_pin_dials_a_mapped_ipv4_source_at_the_bond_address() {
        let (mut connections, mut conn_io) = pinned_bond().await;
        let added: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let new_ips = [connections[0].local_ip, connections[1].local_ip, added];
        let resolver = crate::net::StubResolver::new(vec![]);

        reload(&mut connections, &mut conn_io, &new_ips, &*resolver).await;

        assert_eq!(connections.len(), 3);
        assert_eq!(
            remote_via(&connections, &conn_io, added),
            Some(bond_remote())
        );
        assert_eq!(resolver.calls(), 0, "the bond has an IPv4 address already");
    }

    /// A reload that adds a mapped source to an IPv6-only bond looks up the
    /// family new to the bond once, and takes the A record even when the answer
    /// lists the AAAA record first.
    #[tokio::test]
    async fn reload_looks_up_ipv4_for_a_mapped_source_new_to_an_ipv6_bond() {
        let (mut connections, mut conn_io) = pinned_bond().await;
        connections.truncate(1);
        let v6_remote: SocketAddr = "[::1]:7001".parse().unwrap();
        connections[0].local_ip = "::1".parse().unwrap();
        connections[0].label = format!("{RELOAD_HOST}:{RELOAD_PORT} via ::1");
        let id = connections[0].conn_id;
        conn_io.retain(|k, _| *k == id);
        conn_io.get_mut(&id).unwrap().remote = v6_remote;
        let added: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let resolver = crate::net::StubResolver::new(vec![Some(vec![
            "[::1]:9999".parse().unwrap(),
            "127.0.0.1:9999".parse().unwrap(),
        ])]);
        let kept = connections[0].local_ip;

        reload(&mut connections, &mut conn_io, &[kept, added], &*resolver).await;

        assert_eq!(resolver.calls(), 1, "IPv4 is new to the bond");
        assert_eq!(
            remote_via(&connections, &conn_io, added),
            Some("127.0.0.1:9999".parse().unwrap())
        );
    }

    /// The failure family matching prevents: an IPv4 socket cannot send to an
    /// IPv6 receiver address at all.
    #[cfg(target_os = "linux")]
    #[test]
    fn ipv4_socket_cannot_reach_an_ipv6_receiver_address() {
        use crate::net::SourceIpBinder;

        let source: IpAddr = "127.0.0.1".parse().unwrap();
        let sock = create_uplink_socket(source).unwrap();
        SourceIpBinder.bind(&sock, source).unwrap();
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        let err = sock.send_to(b"x", &v6.into()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EAFNOSUPPORT));
    }
}
