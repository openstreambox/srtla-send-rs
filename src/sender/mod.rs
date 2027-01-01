mod client_dedup;
mod client_pin;
mod connections;
mod egress_tick;
#[cfg(unix)]
mod handoff;
mod housekeeping;
mod links;
mod no_link_log;
mod packet_handler;
mod rehome;
mod reload;
#[cfg(unix)]
mod reload_dns;
#[cfg(unix)]
mod reload_join;
pub(crate) use reload::{normalise_link_weights, parse_ip_line};
mod sequence;
mod status;
mod uplink;
mod uplink_recv;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
pub(crate) use client_dedup::ClientDedup;
use client_pin::ClientPin;
// Re-export connection management functions for tests
pub use connections::{
    PendingConnectionChanges, apply_connection_changes, create_connections_from_ips,
    create_connections_from_links, recover_connection, specs_from_effective_links, specs_from_ips,
};
// Re-export public items used by tests
pub use housekeeping::GLOBAL_TIMEOUT_MS;
use housekeeping::handle_housekeeping;
// ADR-003: where the uplink set comes from (legacy ips file, or the bind-map
// pair read).
#[allow(unused_imports)]
pub use links::{LinkSource, SenderPaths, read_bind_map};
use no_link_log::NoLinkLog;
// Re-exported so the dead-link simulation can route payload through the send
// loop's own forwarding path.
#[cfg(test)]
pub(crate) use packet_handler::ForwardingPath;
// Re-exported so the ported DATA-padding test drives the same production flush
// path the send loop uses, not a mirrored copy.
#[cfg(test)]
pub(crate) use packet_handler::flush_all_batches;
// Re-exported so the ACK/NAK forward dedup tests drive the real receive path.
#[cfg(test)]
pub(crate) use packet_handler::handle_uplink_packet;
#[cfg(unix)]
use packet_handler::resend_unacknowledged;
// Re-exported for the NAK-attribution conformance tests so they drive the real
// production path rather than a mirrored copy.
#[cfg(test)]
pub(crate) use packet_handler::{
    PacketPriority, apply_link_feedback, attribute_nak, choose_link, note_srt_session_start,
    process_connection_events,
};
use packet_handler::{
    drain_packet_queue, flush_all_batches_at, handle_srt_datagram, handle_uplink_packet_at,
};
pub use rehome::{REHOME_MIN_INTERVAL_MS, RehomeGate};
pub use sequence::{SEQ_TRACKING_SIZE, SEQUENCE_TRACKING_MAX_AGE_MS, SequenceTracker};
use smallvec::SmallVec;
use srtla_core::registration::SrtlaRegistrationManager;
use status::log_connection_status;
use tokio::net::UdpSocket;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{self, Duration, Instant};
use tracing::{debug, info, warn};
// `ConnIo` is constructed only by tests (production builds it inside
// `connections::connect_uplink`); re-export it just for the test surface.
#[cfg(any(test, feature = "test-internals"))]
pub use uplink::ConnIo;
pub use uplink::ConnIoMap;
#[cfg(test)]
pub(crate) use uplink::UplinkPacket;
use uplink::{ConnectionId, ReaderHandle, create_uplink_channel, sync_readers};
// Re-exported so the handshake-sniffing tests drive the real receive path.
#[cfg(test)]
pub(crate) use uplink_recv::process_uplink_packet;
// The silent-cut tests drive the receive path on their own clock.
#[cfg(test)]
pub(crate) use uplink_recv::process_uplink_packet_at;

use crate::config::DynamicConfig;
pub use crate::net::ReceiverResolver;
// Scripted resolver seam for tests that drive the re-home trigger policy.
#[cfg(any(test, feature = "test-internals"))]
pub use crate::net::StubResolver;
use crate::net::{Receiver, resolve_remote_all};
use crate::stats::SharedStats;

pub const HOUSEKEEPING_INTERVAL_MS: u64 = 1000;
const STATUS_LOG_INTERVAL_MS: u64 = 30_000;

/// Cleanup callbacks run exactly once when the sender returns.
///
/// The sender drains and runs every registered hook on its way out — on
/// SIGTERM/SIGINT, when the uplink packet channel closes, or on any early
/// return/error — so a caller can guarantee that a resource it created for the
/// run is released with the run. Hooks run in registration order, synchronously,
/// and at most once: [`run`](Self::run) drains the set, and [`Drop`] routes
/// through the same drain as a safety net for the error paths.
///
/// This is the registration point the `--stats-file` sink (a later port) uses
/// to unlink its telemetry file and `.tmp` sibling, so no stale snapshot
/// outlives the process even if the run ends by returning `Err`.
///
/// Hooks are infallible and take no arguments; handle a cleanup step's own
/// error inside the hook (e.g. ignore a failed `remove_file`). A panicking hook
/// is a bug — it will abort during unwinding.
#[derive(Default)]
pub struct ShutdownHooks {
    hooks: Vec<Box<dyn FnOnce() + Send>>,
}

impl ShutdownHooks {
    /// An empty hook set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a cleanup callback to run on shutdown. Later registrations run
    /// later.
    pub fn register(&mut self, hook: impl FnOnce() + Send + 'static) {
        self.hooks.push(Box::new(hook));
    }

    /// Run every registered hook in registration order, exactly once.
    pub fn run(&mut self) {
        for hook in self.hooks.drain(..) {
            hook();
        }
    }
}

impl Drop for ShutdownHooks {
    fn drop(&mut self) {
        self.run();
    }
}

/// Run `step` unless `sigterm` or `sigint` completes first, and name which one
/// did. Takes the signals as plain futures so a stalled step can be tested
/// without sending a real signal.
#[cfg(unix)]
async fn until_shutdown<T>(
    step: impl Future<Output = T>,
    sigterm: impl Future,
    sigint: impl Future,
) -> Result<T, &'static str> {
    // `biased`: a signal that is already ready wins over a step that is too, so
    // the dials never start another uplink once shutdown is waiting.
    tokio::select! {
        biased;
        _ = sigterm => Err("SIGTERM"),
        _ = sigint => Err("SIGINT"),
        value = step => Ok(value),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_sender_with_config(
    local_srt_port: u16,
    listen_addr: IpAddr,
    receiver_host: &str,
    receiver_port: u16,
    ips_file: &str,
    bind_map: Option<&str>,
    config: DynamicConfig,
    shared_stats: SharedStats,
    critical_window: srtla_core::priority::CriticalWindow,
    subscription_hub: crate::subscriptions::SubscriptionHub,
    binder: std::sync::Arc<dyn crate::net::UplinkBinder>,
    on_shutdown: ShutdownHooks,
) -> Result<()> {
    run_sender_with_receiver(
        local_srt_port,
        listen_addr,
        Receiver::host(receiver_host, receiver_port),
        ips_file,
        bind_map,
        config,
        shared_stats,
        critical_window,
        subscription_hub,
        binder,
        on_shutdown,
    )
    .await
}

/// Exit status of a `--receiver-ipv6` start that lists uplinks and opens none:
/// sysexits `EX_UNAVAILABLE` (ADR-005).
const PAIR_UNAVAILABLE_EXIT: u8 = 69;

#[derive(Debug)]
struct PairUnavailable {
    ipv4: usize,
    ipv6: usize,
}

impl std::fmt::Display for PairUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "receiver pair: no uplink could be opened ({} IPv4, {} IPv6 configured)",
            self.ipv4, self.ipv6
        )
    }
}

impl std::error::Error for PairUnavailable {}

/// The process exit status for an error the sender returned, when it is not
/// the usual 1. Only a `--receiver-ipv6` start that opened no uplink has one.
#[must_use]
pub fn exit_status(error: &anyhow::Error) -> Option<u8> {
    error
        .downcast_ref::<PairUnavailable>()
        .map(|_| PAIR_UNAVAILABLE_EXIT)
}

/// [`run_sender_with_config`] for any [`Receiver`], including the
/// `--receiver-ipv6` pair (ADR-005).
#[allow(clippy::too_many_arguments)]
pub async fn run_sender_with_receiver(
    local_srt_port: u16,
    listen_addr: IpAddr,
    receiver: Receiver,
    ips_file: &str,
    bind_map: Option<&str>,
    config: DynamicConfig,
    shared_stats: SharedStats,
    critical_window: srtla_core::priority::CriticalWindow,
    subscription_hub: crate::subscriptions::SubscriptionHub,
    binder: std::sync::Arc<dyn crate::net::UplinkBinder>,
    mut on_shutdown: ShutdownHooks,
) -> Result<()> {
    info!(
        "starting srtla_send: local_srt_port={}, receiver={}, ips_file={}, mode={}",
        local_srt_port,
        receiver,
        ips_file,
        config.mode()
    );
    // Install the signal handlers before anything that can take time. Until a
    // handler exists the default action applies, so a SIGHUP or SIGTERM from the
    // supervisor during startup (the IP-list read, the receiver lookup, the
    // uplink dials) would kill the process; registered here, it waits for the
    // main loop instead. SIGTERM/SIGINT drive a graceful `Ok(())` return so the
    // process exits 0 well inside CeraUI's 10s SIGKILL window and any registered
    // shutdown hooks (the `--stats-file` unlink, a later port) run instead of
    // being skipped by an abrupt default-action kill.
    #[cfg(unix)]
    let mut sighup = signal(SignalKind::hangup())?;
    #[cfg(unix)]
    let mut sigterm = signal(SignalKind::terminate())?;
    #[cfg(unix)]
    let mut sigint = signal(SignalKind::interrupt())?;
    // A slow startup step (the IP-list read, the receiver lookup, the uplink
    // dials) must not hold SIGTERM/SIGINT past CeraUI's 10 s window: each step
    // is raced against them. The dials yield after each uplink, so a signal the
    // runtime has already seen is handled before the next uplink is set up.
    #[cfg(unix)]
    macro_rules! unless_shutdown {
        ($step:expr) => {
            match until_shutdown($step, sigterm.recv(), sigint.recv()).await {
                Ok(value) => value,
                Err(signal) => {
                    info!("received {signal} during startup - shutting down");
                    on_shutdown.run();
                    return Ok(());
                }
            }
        };
    }
    #[cfg(not(unix))]
    macro_rules! unless_shutdown {
        ($step:expr) => {
            $step.await
        };
    }

    // Bind the local SRT listener FIRST, ahead of reading the ips file and
    // dialing any uplink. An encoder is typically pointed at this port the
    // moment the process is spawned, with no readiness handshake, so every
    // await before the bind is a window where that connect finds a closed port.
    // Uplink setup is the worst offender: it resolves the receiver hostname once
    // and then dials each bonded link, so with a hostname receiver the window
    // spans an uncached DNS lookup. Binding a UDP port needs nothing from the
    // uplinks, so it belongs up here.
    //
    // It also removes a rare startup failure: an uplink's ephemeral source port
    // landing on `local_srt_port` used to make this wildcard bind fail with
    // AddrInUse.
    let listen = SocketAddr::new(listen_addr, local_srt_port);
    let local_listener = UdpSocket::bind(listen)
        .await
        .context("bind local SRT UDP listener")?;
    // The bound address: asked for port 0, the OS picks a free port at bind time.
    let bound = local_listener
        .local_addr()
        .context("read the local SRT listener address")?;
    info!("listening for SRT on {bound}");
    if listen_addr.is_unspecified() {
        info!(
            "the SRT listener accepts any interface; only the client pin guards it (use \
             --listen-addr 127.0.0.1 for an encoder on this device)"
        );
    }

    // Where the uplink set comes from. Without `--bind-map` this reads the ips
    // file exactly as it always has and every spec is unmapped, so the bind-map
    // module is never entered at all.
    let mut link_source = LinkSource::new(&SenderPaths { ips_file, bind_map });

    // A missing / empty / all-invalid ips file at startup is NOT fatal: bind no
    // uplinks, start with an EMPTY pool, and wait for a SIGHUP reload. CeraUI
    // writes the IP file and signals the sender only once interfaces appear, so
    // exiting here would crash-loop the device before the first modem is up.
    let (links, startup_map) = match unless_shutdown!(link_source.prepare_startup(false)) {
        Ok(prepared) => prepared,
        Err(e) => {
            warn!("ips file unreadable at startup ({e:#}); starting with an empty uplink pool");
            (SmallVec::new(), None)
        }
    };
    debug!(
        "uplinks loaded: {}",
        links
            .iter()
            .map(|spec| spec.origin())
            .collect::<SmallVec<_, 4>>()
            .join(", ")
    );
    if links.is_empty() {
        warn!("no valid source IPs at startup; waiting for SIGHUP reload");
    }

    // Shell-owned I/O half of every connection, keyed by conn_id (never by
    // index — so no lockstep with the connections vec through add/remove).
    let mut conn_io: ConnIoMap = std::collections::HashMap::new();
    // One answer for the whole bond, so every uplink in a family dials the same
    // receiver instance. A failed lookup is not fatal, for the same reason an
    // empty ips file is not: no uplink is dialed, and the next SIGHUP reload
    // looks the receiver up again.
    let answers = if links.is_empty() {
        SmallVec::new()
    } else if let Some(receiver_host) = receiver.lookup_host() {
        match unless_shutdown!(resolve_remote_all(receiver_host, receiver.port())) {
            Ok(answers) => answers,
            Err(e) => {
                warn!(
                    "could not resolve receiver {receiver_host} at startup ({e:#}); no uplink \
                     dialed, waiting for SIGHUP reload"
                );
                SmallVec::new()
            }
        }
    } else {
        receiver.pinned()
    };
    let mut connections = unless_shutdown!(connections::dial_connections(
        &links,
        &answers,
        &receiver,
        &binder,
        &mut conn_io,
    ));
    // A pair start that names uplinks but opens none fails, naming the families
    // it tried (ADR-005); each source's own error is already logged. An empty
    // list still waits for SIGHUP, and without the flag nothing changes.
    if receiver.lookup_host().is_none() && !links.is_empty() && connections.is_empty() {
        let ipv6 = links
            .iter()
            .filter(|spec| !spec.ip.to_canonical().is_ipv4())
            .count();
        return Err(PairUnavailable {
            ipv4: links.len() - ipv6,
            ipv6,
        }
        .into());
    }
    if let Some(update) = startup_map {
        #[cfg(target_os = "linux")]
        if let Some(generation) = update.generation() {
            for io in conn_io.values_mut() {
                io.egress.set_birth_map(generation);
            }
        }
        link_source.finish(update, links.len(), connections.len());
    }
    // Until the first housekeeping sample, `get_stats` must already report the
    // committed startup mode rather than the default `absent`.
    shared_stats.seed_bind_map(link_source.report().clone(), link_source.applied_map());

    let mut reg = SrtlaRegistrationManager::new();

    // Probing bootstraps the connection group. With an empty pool there is
    // nothing to probe, so it stays NotStarted and is restarted once a SIGHUP
    // reload populates the pool (see the queued-changes block in the main loop).
    if !connections.is_empty() {
        uplink::start_uplink_probes(
            &mut reg,
            &mut connections,
            &conn_io,
            srtla_core::utils::now_ms(),
        );
    }

    let (packet_tx, mut packet_rx) = create_uplink_channel();
    let mut reader_handles: HashMap<ConnectionId, ReaderHandle> = HashMap::new();
    sync_readers(&connections, &conn_io, &mut reader_handles, &packet_tx);

    // Create instant ACK forwarding channel (sends client addr with packet)
    let (instant_tx, mut instant_rx) =
        tokio::sync::mpsc::unbounded_channel::<(SocketAddr, SmallVec<u8, 64>)>();

    // Wrap local_listener in Arc for sharing
    let local_listener = Arc::new(local_listener);

    // Spawn instant forwarding task
    {
        let local_listener_clone = local_listener.clone();
        tokio::spawn(async move {
            while let Some((client_addr, ack_packet)) = instant_rx.recv().await {
                let _ = local_listener_clone.send_to(&ack_packet, client_addr).await;
            }
        });
    }

    let mut local_recv_buf = crate::net::RecvMmsgBuffer::new();
    let mut housekeeping_timer = time::interval_at(
        Instant::now() + Duration::from_millis(HOUSEKEEPING_INTERVAL_MS),
        Duration::from_millis(HOUSEKEEPING_INTERVAL_MS),
    );
    housekeeping_timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

    // Batch flush timer (15ms interval like Moblin), armed only while at least
    // one connection has queued packets or pending NAKs.
    const BATCH_FLUSH_INTERVAL_MS: u64 = 15;
    let batch_flush_sleep = time::sleep(Duration::from_millis(BATCH_FLUSH_INTERVAL_MS));
    tokio::pin!(batch_flush_sleep);
    let mut batch_flush_armed = false;

    let mut status_elapsed_ms: u64 = 0;
    let mut client_pin = ClientPin::new();
    let mut last_session_isn: Option<u32> = None;
    let mut no_link_log = NoLinkLog::default();
    // Zero-allocation ring buffer for sequence tracking
    let mut seq_tracker = SequenceTracker::new();
    let mut client_dedup = ClientDedup::new();
    let mut last_selected_idx: Option<usize> = None;
    let mut all_failed_at: Option<u64> = None;
    // Whole-bond re-home: only ever consulted once every uplink has been down
    // past the all-failed window, and only then to follow the receiver hostname
    // to a genuinely new address. `--no-rehome` turns it off entirely.
    let mut rehome = RehomeGate::new(config.rehome_on_failure());
    #[cfg(unix)]
    let mut reload_dns = reload_dns::ReloadDns::new();
    #[cfg(unix)]
    let mut pending_changes: Option<SmallVec<crate::net::UplinkSpec, 4>> = None;
    #[cfg(unix)]
    let mut pending_map: Option<links::MapUpdate> = None;
    #[cfg(unix)]
    let mut pending_handoff: Option<handoff::Handoff> = None;
    #[cfg(unix)]
    let mut reload_join = None;
    // Weak-link classifier. Its per-link `weak` verdict is consumed by
    // Enhanced selection as an admission gate.
    let mut weak_link_filter = srtla_core::selection::classifier::WeakLinkFilter::new();
    // Per-link CC soft-cap controller. `cc_target_bps` feeds the soft-cap
    // multiplier and in-flight cap; `loss_degraded` feeds the loss gate.
    let mut link_cc_controller = srtla_core::selection::link_cc::LinkCcController::new();

    // Answers from the off-loop ADR-003 pair read a SIGHUP spawns.
    #[cfg(unix)]
    let (bind_map_tx, mut bind_map_rx) =
        tokio::sync::mpsc::unbounded_channel::<(u64, links::PairReadResult)>();

    // Main loop - run housekeeping frequently like C version
    // Run housekeeping once before entering the main event loop so we start in a clean state.
    {
        let classic = config.mode().is_classic();
        if let Err(err) = handle_housekeeping(
            &mut connections,
            &mut conn_io,
            &mut reg,
            &mut seq_tracker,
            receiver.lookup_host(),
            classic,
            srtla_core::utils::now_ms(),
            &mut all_failed_at,
            &mut reader_handles,
            &packet_tx,
            &mut rehome,
        )
        .await
        {
            warn!("initial housekeeping failed: {err}");
        }
    }

    #[cfg(unix)]
    macro_rules! commit_reload {
        ($plan:expr, $staged:expr, $update:expr) => {{
            let plan = $plan;
            let requested = plan.requested;
            shared_stats.observe_session_bytes(&connections);
            connections::apply_reload(
                connections::ReloadPool {
                    connections: &mut connections,
                    conn_io: &mut conn_io,
                    last_selected_idx: &mut last_selected_idx,
                    seq_tracker: &mut seq_tracker,
                    reg: &mut reg,
                },
                plan,
                $staged,
            );
            // Whatever the applied list kept is not leaving any more.
            connections::fence_leaving(&mut connections, &conn_io, pending_changes.as_deref());
            if let Some(update) = $update {
                link_source.finish(update, requested, connections.len());
            }
            info!("connection changes applied successfully");
            sync_readers(&connections, &conn_io, &mut reader_handles, &packet_tx);
            // Bootstrap an empty start without restarting established groups.
            if !connections.is_empty() {
                uplink::start_uplink_probes(
                    &mut reg,
                    &mut connections,
                    &conn_io,
                    srtla_core::utils::now_ms(),
                );
            }
        }};
    }

    // An applied reload, mapped or plain: each socket it added asks to join
    // the live group now, not at the end of its startup grace.
    #[cfg(unix)]
    macro_rules! commit_reload_and_join {
        ($plan:expr, $staged:expr, $update:expr) => {{
            let staged = $staged;
            let added: SmallVec<_, 4> = staged
                .iter()
                .flatten()
                .map(|(conn, _)| conn.conn_id)
                .collect();
            commit_reload!($plan, staged, $update);
            reload_join = reload_join::ReloadJoin::start(
                &added,
                (&connections, &conn_io),
                (link_source.adopted_order(), rehome.rehome_count(), &reg),
            );
        }};
    }

    #[cfg(unix)]
    macro_rules! resend_leaving_packets {
        ($held:expr, $limit:expr, $message:literal) => {{
            let held = $held;
            let limit = $limit;
            if !held.is_empty() && limit != 0 {
                // What those links have not had acknowledged is most likely
                // lost with their path. Send it again now instead of waiting
                // for the receiver to ask.
                let resent = resend_unacknowledged(
                    (held.as_slice(), limit),
                    &mut connections,
                    &mut conn_io,
                    last_selected_idx,
                    &mut seq_tracker,
                    &config.snapshot(),
                    srtla_core::utils::now_ms(),
                )
                .await;
                shared_stats.record_reload_resends(resent);
                debug!(
                    packets_queued = resent,
                    uplinks_removed = held.len(),
                    "queued reload resends"
                );
                info!(
                    concat!(
                        $message,
                        " {} uplink(s), {} unacknowledged packet(s) sent again on the others"
                    ),
                    held.len(),
                    resent
                );
                resent
            } else {
                0
            }
        }};
    }

    #[cfg(unix)]
    macro_rules! check_reload_shutdown {
        () => {
            // Keep the loop fair, but don't dial or promote on a ready shutdown.
            let shutdown = tokio::select! {
                biased;
                _ = sigterm.recv() => Some("SIGTERM"),
                _ = sigint.recv() => Some("SIGINT"),
                () = std::future::ready(()) => None,
            };
            if let Some(signal) = shutdown {
                info!("received {signal} - shutting down");
                on_shutdown.run();
                return Ok(());
            }
        };
    }

    // Restrict repair copies to staying sockets while this owner handles the
    // resends. An uncommitted map must leave regular forwarding untouched.
    #[cfg(unix)]
    macro_rules! repair_mapped_removal {
        ($plan:expr, $budget:expr, $proof_after:expr) => {{
            let remaining = $budget;
            let held = connections::fence_leaving_for_plan(
                &mut connections,
                &conn_io,
                Some($plan),
                $proof_after,
            );
            if !held.is_empty() {
                let resent = resend_leaving_packets!(held, *remaining, "mapped reload repairs");
                *remaining -= resent;
                if resent != 0 {
                    packet_handler::flush_mapped_reload_repairs(
                        &mut connections,
                        &mut conn_io,
                        &mut seq_tracker,
                        srtla_core::utils::now_ms(),
                    )
                    .await;
                }
            }
            connections::fence_leaving(&mut connections, &conn_io, None);
        }};
    }

    // Joins every added socket that is not registered yet, including the
    // replacements that did not win a handoff. With no answering link left,
    // each addition sends one REG2 at once instead of waiting out its grace.
    #[cfg(unix)]
    macro_rules! commit_mapped_reload {
        ($plan:expr, $staged:expr, $update:expr, $proof_after:expr) => {{
            let plan = $plan;
            let mut staged = $staged;
            let mut update = $update;
            let protect_incumbent = plan.needs_handoff(&connections, &conn_io)
                && !plan.drops_only_lost_sources(&connections);
            repair_mapped_removal!(&plan, &mut update.repair_budget, $proof_after);
            let live_survivor = plan.has_live_survivor(&connections, &conn_io, $proof_after);
            if !live_survivor
                && update.repair_budget != 0
                && let Some(successor) =
                    staged.iter_mut().flatten().find(|(conn, _)| conn.connected)
            {
                let leaving: SmallVec<u64, 4> = connections
                    .iter()
                    .filter(|conn| !plan.keeps(conn.conn_id))
                    .map(|conn| conn.conn_id)
                    .collect();
                let resent = packet_handler::repair_on_staged_successor(
                    (&leaving, update.repair_budget),
                    &connections,
                    successor,
                    &mut seq_tracker,
                    config.snapshot().negotiated_latency_ms,
                    srtla_core::utils::now_ms(),
                )
                .await;
                shared_stats.record_reload_resends(resent);
            }
            if protect_incumbent
                && !live_survivor
                && !staged.iter().flatten().any(|(conn, _)| conn.connected)
            {
                warn!("mapped reload refused: survivor failed while sending repairs");
                link_source.admission_failed();
            } else {
                let added: SmallVec<_, 4> = staged
                    .iter()
                    .flatten()
                    .map(|(conn, _)| conn.conn_id)
                    .collect();
                commit_reload_and_join!(plan, staged, Some(update));
                if reload_join.is_none() {
                    reload_join = reload_join::ReloadJoin::start_dead_group(
                        &added,
                        (&connections, &conn_io),
                        (link_source.adopted_order(), rehome.rehome_count(), &reg),
                    );
                }
            }
        }};
    }

    #[cfg(unix)]
    macro_rules! admit_mapped_reload {
        ($plan:expr, $staged:expr, $update:expr) => {{
            let plan = $plan;
            let staged = $staged;
            let update = $update;
            let now = srtla_core::utils::now_ms();
            if !plan.keeps_only_existing_uplinks()
                && reg
                    .group_recovery_uplink(now)
                    .is_some_and(|id| !plan.keeps(id))
            {
                warn!("mapped reload refused: it would retire the group recovery socket");
                link_source.admission_failed();
            } else if plan.needs_handoff(&connections, &conn_io)
                || plan.recovery_uplink_to_preserve(&reg, now).is_some()
            {
                match handoff::Handoff::new(
                    (plan, staged, update),
                    (&connections, &conn_io),
                    (link_source.adopted_order(), rehome.rehome_count(), &reg),
                ) {
                    Ok(waiting) => {
                        info!("mapped reload waiting for a replacement to deliver");
                        pending_handoff = Some(waiting);
                    }
                    Err(error) => {
                        warn!("mapped reload refused; retaining live sockets: {error:#}");
                        link_source.admission_failed();
                        connections::fence_leaving(&mut connections, &conn_io, None);
                    }
                }
            } else {
                commit_mapped_reload!(plan, staged, update, None);
            }
        }};
    }

    #[cfg(unix)]
    macro_rules! apply_prepared_reload {
        ($plan:expr, $answer:expr) => {{
            check_reload_shutdown!();
            let mut plan = $plan;
            let answer = $answer;
            let update = pending_map.take();
            if update.as_ref().is_some_and(links::MapUpdate::is_candidate) {
                plan.leave_out_unreachable(answer.as_ref(), &receiver);
            }
            #[cfg(target_os = "linux")]
            let birth = update.as_ref().and_then(links::MapUpdate::generation);
            let staged = connections::stage_reload(&plan, answer, (&receiver, &binder));
            #[cfg(target_os = "linux")]
            let staged = staged.map(|opened| {
                let mut opened = opened?;
                if let (Some(generation), Some((_, io))) = (birth, &mut opened) {
                    io.egress.set_birth_map(generation);
                }
                Ok(opened)
            });
            match update {
                Some(update) if update.is_candidate() => {
                    match staged.collect::<Result<connections::StagedUplinks>>() {
                        Ok(staged) => admit_mapped_reload!(plan, staged, update),
                        Err(error) => {
                            warn!("mapped reload refused; retaining live sockets: {error:#}");
                            link_source.admission_failed();
                            connections::fence_leaving(&mut connections, &conn_io, None);
                        }
                    }
                }
                update => {
                    let staged = connections::stage_best_effort(staged);
                    commit_reload_and_join!(plan, staged, update);
                }
            }
        }};
    }

    // Use a macro to avoid duplicating the event loop for Unix/non-Unix
    // The only difference is SIGHUP handling on Unix
    macro_rules! event_loop {
        ($($sighup_branch:tt)*) => {
            loop {
                #[cfg(unix)]
                if let Some(mut waiting) = pending_handoff.take() {
                    let action = waiting.action(
                        (&connections, &conn_io),
                        (link_source.adopted_order(), rehome.rehome_count(), &reg),
                    );
                    match action {
                        handoff::HandoffAction::Wait => pending_handoff = Some(waiting),
                        handoff::HandoffAction::Commit => {
                            check_reload_shutdown!();
                            info!("mapped handoff safe without a new join");
                            commit_mapped_reload!(waiting.plan, waiting.staged, waiting.update, Some(waiting.asked_ms));
                        }
                        handoff::HandoffAction::Reevaluate => {
                            check_reload_shutdown!();
                            admit_mapped_reload!(waiting.plan, waiting.staged, waiting.update);
                        }
                    }
                }
                let needs_batch_timer = connections.iter().any(|c| c.needs_flush_timer());
                if needs_batch_timer && !batch_flush_armed {
                    batch_flush_sleep
                        .as_mut()
                        .reset(Instant::now() + Duration::from_millis(BATCH_FLUSH_INTERVAL_MS));
                    batch_flush_armed = true;
                } else if !needs_batch_timer && batch_flush_armed {
                    batch_flush_armed = false;
                }

                tokio::select! {
                    res = crate::net::recv_udp_batch(&local_listener, &mut local_recv_buf) => {
                        match res {
                            Ok(count) if count > 0 => {
                                let config_snap = config.snapshot();
                                for (src, pkt) in local_recv_buf.iter() {
                                    let Some(src) = src else {
                                        continue;
                                    };
                                    let packet_time_ms = srtla_core::utils::now_ms();
                                    handle_srt_datagram(
                                        pkt,
                                        src,
                                        &mut connections,
                                        &mut conn_io,
                                        &mut last_selected_idx,
                                        &mut seq_tracker,
                                        &mut client_pin,
                                        &mut no_link_log,
                                        &mut last_session_isn,
                                        reg.has_connected,
                                        &config_snap,
                                        &critical_window,
                                        packet_time_ms,
                                    )
                                    .await;
                                }
                                drain_packet_queue(
                                    &mut packet_rx,
                                    &mut connections,
                                    &conn_io,
                                    &mut reg,
                                    &instant_tx,
                                    &mut client_dedup,
                                    client_pin.addr(),
                                    &local_listener,
                                    &mut seq_tracker,
                                    &config_snap,
                                    &config,
                                )
                                .await;
                            }
                            Ok(_) => {}
                            Err(e) => warn!("error reading local SRT: {}", e),
                        }
                    }
                    packet = packet_rx.recv() => {
                        let config_snap = config.snapshot();
                        if let Some(packet) = packet {
                            let now_ms = srtla_core::utils::now_ms();
                            handle_uplink_packet_at(
                                packet,
                                &mut connections,
                                &conn_io,
                                &mut reg,
                                &instant_tx,
                                &mut client_dedup,
                                client_pin.addr(),
                                &local_listener,
                                &mut seq_tracker,
                                &config_snap,
                                &config,
                                now_ms,
                            ).await;
                            drain_packet_queue(
                                &mut packet_rx,
                                &mut connections,
                                &conn_io,
                                &mut reg,
                                &instant_tx,
                                &mut client_dedup,
                                client_pin.addr(),
                                &local_listener,
                                &mut seq_tracker,
                                &config_snap,
                                &config,
                            ).await;
                        } else {
                            on_shutdown.run();
                            return Ok(());
                        }
                    }
                    _ = housekeeping_timer.tick() => {
                        let classic = config.mode().is_classic();
                        let tick_now_ms = srtla_core::utils::now_ms();
                        if let Err(err) = handle_housekeeping(
                            &mut connections,
                            &mut conn_io,
                            &mut reg,
                            &mut seq_tracker,
                            receiver.lookup_host(),
                            classic,
                            tick_now_ms,
                            &mut all_failed_at,
                            &mut reader_handles,
                            &packet_tx,
                            &mut rehome,
                        ).await {
                            warn!("housekeeping failed: {err}");
                        }
                        #[cfg(unix)]
                        if pending_handoff.as_ref().is_some_and(|waiting| {
                            !waiting.still_current((&connections, &conn_io), rehome.rehome_count(), &reg)
                        }) {
                            pending_handoff = None;
                            warn!("mapped handoff refused: receiver changed before confirmation");
                            link_source.admission_failed();
                        }

                        // Run the weak-link classifier and per-link CC
                        // controller, stamp results onto each connection
                        // for selection to consume, and surface via stats.
                        let housekeeping_snap = config.snapshot();
                        let classification = weak_link_filter
                            .classify(&connections, housekeeping_snap.negotiated_latency_ms);
                        let link_cc_snapshots = link_cc_controller
                            .tick_all(&connections, tick_now_ms);
                        for conn in connections.iter_mut() {
                            let entry = classification
                                .per_link
                                .iter()
                                .find(|e| e.conn_id == conn.conn_id);
                            let cc_snap = link_cc_snapshots.get(&conn.conn_id);
                            conn.apply_tick_signals(srtla_core::connection::TickSignals {
                                weak: entry.map(|e| e.weak).unwrap_or(false),
                                weak_for_delay: entry.is_some_and(|e| e.reason.is_delay()),
                                cc_backing_off: cc_snap
                                    .is_some_and(|s| s.state == srtla_core::selection::link_cc::CcState::BackingOff),
                                cc_target_bps: cc_snap.map(|s| s.target_bps).unwrap_or(0),
                                loss_degraded: cc_snap.map(|s| s.loss_degraded).unwrap_or(false),
                            });
                        }
                        shared_stats.update_with_map(
                            &connections,
                            &housekeeping_snap,
                            Some(&classification),
                            Some(&link_cc_snapshots),
                            Some(&link_identities(&connections, &conn_io)),
                            Some((link_source.report(), link_source.applied_map())),
                            #[cfg(target_os = "linux")]
                            conn_io
                                .iter()
                                .filter_map(|(&id, io)| Some((id, io.egress.observation_sample()?)))
                                .collect(),
                        );

                        // Fan the fresh snapshot out to any `stats` subscribers
                        // on the async control socket; skip snapshot cloning
                        // and JSON serialization when nobody is subscribed.
                        if subscription_hub.has_subscribers() {
                            let snap = shared_stats.push_snapshot();
                            subscription_hub.publish_serialize("stats", &snap).await;
                        }

                        #[cfg(unix)]
                        if let Some(new_links) = pending_changes.take() {
                            info!("applying queued connection changes: {} uplinks", new_links.len());
                            let plan = connections::ReloadPlan::inspect(&connections, &conn_io, &new_links);
                            if plan.needs_lookup() {
                                reload_dns.start(new_links, plan.pinned, rehome.rehome_count(), &receiver, true);
                            } else {
                                apply_prepared_reload!(plan, None);
                            }
                        }
                        // A link is held out of selection only while the
                        // reload that removes it is on its way, and only
                        // while another link can carry.
                        #[cfg(unix)]
                        if connections::settle_fence(
                            &mut connections,
                            &conn_io,
                            reload_dns.in_flight() || pending_handoff.is_some(),
                        ) {
                            info!("links held for a reload are schedulable again");
                        }

                        status_elapsed_ms = status_elapsed_ms.saturating_add(HOUSEKEEPING_INTERVAL_MS);
                        if status_elapsed_ms >= STATUS_LOG_INTERVAL_MS {
                            log_connection_status(&connections, &conn_io, last_selected_idx, &config);
                            status_elapsed_ms = status_elapsed_ms.saturating_sub(STATUS_LOG_INTERVAL_MS);
                        }

                        sync_readers(&connections, &conn_io, &mut reader_handles, &packet_tx);
                        let config_snap = config.snapshot();
                        drain_packet_queue(
                            &mut packet_rx,
                            &mut connections,
                            &conn_io,
                            &mut reg,
                            &instant_tx,
                            &mut client_dedup,
                            client_pin.addr(),
                            &local_listener,
                            &mut seq_tracker,
                            &config_snap,
                            &config,
                        )
                        .await;
                    }
                    $($sighup_branch)*
                    _ = &mut batch_flush_sleep, if batch_flush_armed => {
                        batch_flush_armed = false;
                        let now = srtla_core::utils::now_ms();
                        flush_all_batches_at(&mut connections, &mut conn_io, &mut seq_tracker, now).await;
                        for c in connections.iter_mut() {
                            c.expire_pending_naks(now);
                        }
                    }
                }
            }
        };
    }

    #[cfg(unix)]
    event_loop! {
        _ = sighup.recv() => {
            info!("received SIGHUP - evaluating uplink IP reload from {}", ips_file);
            // With `--bind-map` the reload runs the ADR-003 pair protocol, whose
            // bounded hash-mismatch retry can take up to 2 s. Holding the event
            // loop for that long would stall packet forwarding, so the read goes
            // to a spawned task and answers back through `bind_map_rx`.
            if let Some(read) = link_source.begin_reload() {
                let tx = bind_map_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(read.run().await);
                });
            } else {
                // Legacy reload guard: refuse a reload that resolves to zero
                // usable IPs (missing, empty, or all-garbage file) and keep the
                // current links up rather than queuing an empty list, which
                // would tear down every connection. Mirrors the C sender.
                match reload::analyze_ip_reload(ips_file) {
                    reload::IpReload::Apply { ips, weights, first_invalid_line } => {
                        if let Some(line) = first_invalid_line {
                            warn!(
                                "ips file has an invalid entry starting at line {line}; applying valid IPs only"
                            );
                        }
                        reload_dns.supersede();
                        // A newer list fences a join that has not sent yet, as
                        // an adopted mapped read does through its order: the
                        // uplink it was for may not be on this list.
                        if reload_join.take().is_some() {
                            debug!("newer IP list read cancels the pending reload join");
                        }
                        pending_changes = Some(specs_from_ips(&ips, &weights));
                        info!(
                            "uplink IP changes queued for next processing cycle: {}",
                            describe_weights(&ips, &weights)
                        );
                        resend_leaving_packets!(connections::fence_leaving(
                            &mut connections, &conn_io, pending_changes.as_deref()
                        ), packet_handler::RESEND_MAX_PACKETS, "queued reload removes");
                    }
                    reload::IpReload::Refuse(reason) => {
                        warn!(
                            "refusing SIGHUP reload ({reason:?}); keeping current connections"
                        );
                    }

                }
            }
            let config_snap = config.snapshot();
            drain_packet_queue(
                &mut packet_rx,
                &mut connections,
                &conn_io,
                &mut reg,
                &instant_tx,
                &mut client_dedup,
                client_pin.addr(),
                &local_listener,
                &mut seq_tracker,
                &config_snap,
                &config,
            )
            .await;
        }
        Some((order, read)) = bind_map_rx.recv() => {
            match link_source.prepare_reload(order, read) {
                None => info!("bind-map reload finished after a newer one; ignoring it"),
                Some((new_links, mut update)) => {
                    // Even a failed newer pair read is adopted under ADR-003.
                    reload_dns.supersede();
                    if pending_handoff.take().is_some() {
                        debug!("newer bind-map read superseded pending handoff");
                    }
                    if new_links.is_empty() {
                        pending_changes = None;
                        pending_map = None;
                        connections::fence_leaving(&mut connections, &conn_io, None);
                        // An adopted refusal fences queued and in-flight work,
                        // but must never replan the already running mapped rows.
                        if update.is_candidate() {
                            warn!("mapped reload has no usable source rows; retaining live sockets");
                            link_source.admission_failed();
                        } else {
                            link_source.commit(update);
                        }
                    } else {
                        if update.is_candidate() {
                            connections::fence_leaving(&mut connections, &conn_io, None);
                            // Send still-useful copies before the survivor's
                            // new proof arrives and their playback budget expires.
                            let plan = connections::ReloadPlan::inspect(&connections, &conn_io, &new_links);
                            repair_mapped_removal!(&plan, &mut update.repair_budget, None);
                        } else {
                            resend_leaving_packets!(connections::fence_leaving(
                                &mut connections, &conn_io, Some(&new_links)
                            ), packet_handler::RESEND_MAX_PACKETS, "queued reload removes");
                        }
                        pending_changes = Some(new_links);
                        pending_map = Some(update);
                        info!("uplink changes queued for next processing cycle");
                    }
                }
            }
        }
        ready = reload_dns.next() => {
            let epoch = rehome.rehome_count();
            let (links, plan, action) = ready.revalidate(&connections, &conn_io, epoch);
            let answer = match action {
                reload_dns::ReloadAction::Apply(answer) => answer,
                reload_dns::ReloadAction::Replan => {
                    reload_dns.start(links, plan.pinned, epoch, &receiver, false);
                    continue;
                }
            };
            apply_prepared_reload!(plan, answer);
        }
        () = reload_join::finish(
            &mut reload_join,
            (&connections, &conn_io),
            (link_source.adopted_order(), rehome.rehome_count(), &mut reg),
        ) => {
            reload_join = None;
        }
        result = handoff::next(&mut pending_handoff) => {
            check_reload_shutdown!();
            if let Some(mut waiting) = pending_handoff.take() {
                let result = result.and_then(|witness| waiting.confirm(
                    witness,
                    (&connections, &conn_io),
                    (link_source.adopted_order(), rehome.rehome_count(), &mut reg),
                ));
                match result {
                    Ok(()) => {
                        info!("mapped handoff confirmed on the current receiver group");
                        commit_mapped_reload!(waiting.plan, waiting.staged, waiting.update, Some(waiting.asked_ms));
                    }
                    // The replaced links lost their addresses, so their sockets
                    // are not worth keeping, confirmed replacement or not.
                    Err(error)
                        if waiting.order == link_source.adopted_order()
                            && waiting.still_current((&connections, &conn_io), rehome.rehome_count(), &reg)
                            && waiting.plan.drops_only_lost_sources(&connections) =>
                    {
                        warn!("mapped handoff unconfirmed, but the replaced links lost their addresses; applying it: {error:#}");
                        commit_mapped_reload!(waiting.plan, waiting.staged, waiting.update, Some(waiting.asked_ms));
                    }
                    Err(error) => {
                        warn!("mapped handoff refused; retaining live sockets: {error:#}");
                        link_source.admission_failed();
                        connections::fence_leaving(&mut connections, &conn_io, None);
                    }
                }
            }
        }
        _ = sigterm.recv() => {
            info!("received SIGTERM - shutting down");
            on_shutdown.run();
            return Ok(());
        }
        _ = sigint.recv() => {
            info!("received SIGINT - shutting down");
            on_shutdown.run();
            return Ok(());
        }
    }

    #[cfg(not(unix))]
    event_loop! {}
}

/// The ADR-003 identity echo for every live uplink, keyed by `conn_id`.
///
/// Built from the I/O map rather than the connections themselves: `iface` and
/// `link_id` are facts about the socket, and the pure core deliberately does
/// not carry them. An unmapped link contributes an entry with both `None`, so
/// its telemetry record omits both keys entirely.
fn link_identities(
    connections: &[srtla_core::connection::SrtlaConnection],
    conn_io: &ConnIoMap,
) -> HashMap<ConnectionId, crate::stats::LinkIdentity> {
    connections
        .iter()
        .filter_map(|conn| {
            let io = conn_io.get(&conn.conn_id)?;
            Some((
                conn.conn_id,
                crate::stats::LinkIdentity {
                    iface: io.spec.iface.as_ref().map(|i| i.as_str().to_string()),
                    link_id: io.spec.link_id.as_ref().map(|i| i.as_str().to_string()),
                },
            ))
        })
        .collect()
}

pub async fn read_ip_list(path: &str) -> Result<SmallVec<IpAddr, 4>> {
    Ok(read_weighted_ip_list(path).await?.0)
}

/// `ip weight` pairs for a log line, e.g. `192.168.0.15 (weight 10), 192.168.0.2
/// (weight 1)`.
#[cfg(unix)]
fn describe_weights(ips: &[IpAddr], weights: &[u8]) -> String {
    ips.iter()
        .enumerate()
        .map(|(index, ip)| {
            format!(
                "{ip} (weight {})",
                weights
                    .get(index)
                    .copied()
                    .unwrap_or(srtla_core::connection::LINK_WEIGHT_MIN)
            )
        })
        .collect::<SmallVec<_, 4>>()
        .join(", ")
}

/// [`read_ip_list`] plus the normalised operator weight of each IP (same
/// order). An unweighted file yields all 1s.
pub async fn read_weighted_ip_list(path: &str) -> Result<(SmallVec<IpAddr, 4>, SmallVec<u8, 4>)> {
    // On the blocking pool: a read held up by slow storage must not stop the one
    // runtime thread, which also has to see a SIGTERM that arrives meanwhile.
    let owned = path.to_owned();
    let text = tokio::task::spawn_blocking(move || std::fs::read_to_string(Path::new(&owned)))
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
        .context("read IPs file")?;
    // Shares the SIGHUP reload guard's parser so startup and reload agree on what
    // counts as a valid IP. At startup an empty or all-invalid file is tolerated
    // (returns an empty list); the zero-valid-IP refusal only matters on reload,
    // where dropping every live link would be worse than ignoring a bad edit.
    match reload::analyze_ip_reload_text(&text) {
        reload::IpReload::Apply {
            ips,
            weights,
            first_invalid_line,
        } => {
            if let Some(line) = first_invalid_line {
                warn!("ips file has an invalid entry starting at line {line}; skipping it");
            }
            Ok((ips, weights))
        }
        reload::IpReload::Refuse(_) => Ok((SmallVec::new(), SmallVec::new())),
    }
}

#[cfg(test)]
mod shutdown_hook_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::ShutdownHooks;

    #[test]
    fn hooks_run_on_drop_in_registration_order() {
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let mut hooks = ShutdownHooks::new();
            for n in 0..3 {
                let order = order.clone();
                hooks.register(move || order.lock().unwrap().push(n));
            }
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
    }

    #[test]
    fn explicit_run_then_drop_runs_each_hook_exactly_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        {
            let mut hooks = ShutdownHooks::new();
            let calls = calls.clone();
            hooks.register(move || {
                calls.fetch_add(1, Ordering::SeqCst);
            });
            hooks.run();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "an explicit run drains the set, so Drop must not run the hook again"
        );
    }
}

#[cfg(all(test, unix))]
mod until_shutdown_tests {
    use std::future::{pending, ready};

    use super::until_shutdown;

    /// `pending` stands for any step that never finishes, a stalled DNS lookup
    /// included: the signal must win.
    #[tokio::test]
    async fn a_stalled_step_loses_to_sigterm() {
        let result = until_shutdown(pending::<()>(), ready(()), pending::<()>()).await;
        assert_eq!(result, Err("SIGTERM"));
    }

    #[tokio::test]
    async fn a_stalled_step_loses_to_sigint() {
        let result = until_shutdown(pending::<()>(), pending::<()>(), ready(())).await;
        assert_eq!(result, Err("SIGINT"));
    }

    #[tokio::test]
    async fn a_ready_signal_wins_over_a_ready_step() {
        let result = until_shutdown(ready(7), ready(()), pending::<()>()).await;
        assert_eq!(result, Err("SIGTERM"));
    }

    #[tokio::test]
    async fn a_finished_step_is_returned_when_no_signal_arrives() {
        let result = until_shutdown(ready(7), pending::<()>(), pending::<()>()).await;
        assert_eq!(result, Ok(7));
    }
}
