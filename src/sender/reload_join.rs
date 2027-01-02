//! First sends for applied uplink additions, polled by the forwarding owner.

use std::future::{Future, pending, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::Poll;

use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use srtla_core::registration::SrtlaRegistrationManager;
use srtla_core::utils::now_ms;
use srtla_protocol::{MIN_CONTROL_PKT_LEN, REG3_TIMEOUT, SRTLA_TYPE_REG2_LEN};
use tokio::time::{Duration, Instant, timeout_at};
use tracing::{info, warn};

use super::uplink::{ConnIoMap, ConnectionId, has_live_registration};

type Request = [u8; SRTLA_TYPE_REG2_LEN];
type SendReg2 = Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>;

struct Attempt {
    id: ConnectionId,
    generation: u64,
    send: SendReg2,
}

pub(super) struct ReloadJoin {
    request: Request,
    map_order: u64,
    receiver_epoch: u64,
    deadline: Instant,
    attempts: SmallVec<Attempt, 4>,
    /// No link answered when the join started: it rests on the group's
    /// admission instead of on a live link.
    dead_group: bool,
}

impl ReloadJoin {
    pub(super) fn start(
        added: &[ConnectionId],
        live: (&[SrtlaConnection], &ConnIoMap),
        authority: (u64, u64, &SrtlaRegistrationManager),
    ) -> Option<Self> {
        let (map_order, receiver_epoch, reg) = authority;
        let (connections, io) = live;
        let now = now_ms();
        if added.is_empty()
            || reg.group_registration_in_progress()
            || !connections
                .iter()
                .any(|conn| has_live_registration(conn, io, now))
        {
            return None;
        }

        Some(Self::new(
            added,
            io,
            (map_order, receiver_epoch, reg),
            false,
        ))
    }

    /// Additions to an admitted group with no answering link.
    ///
    /// Without this an added uplink waits out its startup grace before the
    /// housekeeping retry sends its first REG2, even though the receiver
    /// already admitted the group. Each addition is a new connection, so this
    /// yields at most one immediate REG2 per added uplink; later retries keep
    /// the ordinary pacing.
    pub(super) fn start_dead_group(
        added: &[ConnectionId],
        live: (&[SrtlaConnection], &ConnIoMap),
        authority: (u64, u64, &SrtlaRegistrationManager),
    ) -> Option<Self> {
        let (map_order, receiver_epoch, reg) = authority;
        let (connections, io) = live;
        let ids = dead_group_additions(added, live, reg, now_ms());
        if ids.is_empty() {
            return None;
        }
        for &id in &ids {
            if let Some(conn) = connections.iter().find(|conn| conn.conn_id == id) {
                info!(
                    "{} added to a registered group with no answering link; sending REG2 now",
                    conn.label
                );
            }
        }
        Some(Self::new(&ids, io, (map_order, receiver_epoch, reg), true))
    }

    fn new(
        ids: &[ConnectionId],
        io: &ConnIoMap,
        authority: (u64, u64, &SrtlaRegistrationManager),
        dead_group: bool,
    ) -> Self {
        let (map_order, receiver_epoch, reg) = authority;
        const { assert!(SRTLA_TYPE_REG2_LEN >= MIN_CONTROL_PKT_LEN) };
        let request = reg.current_group_reg2();
        let attempts = ids
            .iter()
            .map(|&id| {
                let socket = io[&id].socket.clone();
                let remote = io[&id].remote;
                Attempt {
                    id,
                    generation: socket.generation(),
                    send: Box::pin(async move { socket.send(&request, remote).await }),
                }
            })
            .collect();
        Self {
            request,
            map_order,
            receiver_epoch,
            deadline: Instant::now() + Duration::from_secs(REG3_TIMEOUT),
            attempts,
            dead_group,
        }
    }
}

fn dead_group_additions(
    added: &[ConnectionId],
    live: (&[SrtlaConnection], &ConnIoMap),
    reg: &SrtlaRegistrationManager,
    now: u64,
) -> SmallVec<ConnectionId, 4> {
    let (connections, io) = live;
    if added.is_empty()
        || !reg.group_joinable()
        || connections
            .iter()
            .any(|conn| has_live_registration(conn, io, now))
    {
        return SmallVec::new();
    }
    added
        .iter()
        .copied()
        .filter(|id| {
            io.get(id)
                .is_some_and(|entry| !entry.egress.is_removed() && !entry.egress.needs_rebind())
                && connections
                    .iter()
                    .any(|conn| conn.conn_id == *id && !conn.connected && !conn.is_timed_out(now))
        })
        .collect()
}

pub(super) async fn finish(
    join: &mut Option<ReloadJoin>,
    live: (&[SrtlaConnection], &ConnIoMap),
    authority: (u64, u64, &mut SrtlaRegistrationManager),
) {
    let Some(join) = join else {
        return pending().await;
    };
    let (map_order, receiver_epoch, reg) = authority;
    let (connections, io) = live;
    let send = poll_fn(|cx| {
        let now = now_ms();
        let group_ready = if join.dead_group {
            reg.group_joinable()
        } else {
            !reg.group_registration_in_progress()
                && connections
                    .iter()
                    .any(|conn| has_live_registration(conn, io, now))
        };
        if Instant::now() >= join.deadline
            || map_order != join.map_order
            || receiver_epoch != join.receiver_epoch
            || reg.current_group_reg2() != join.request
            || !group_ready
        {
            return Poll::Ready(());
        }
        let mut attempted = false;
        join.attempts.retain_mut(|attempt| {
            if !io.get(&attempt.id).is_some_and(|entry| {
                entry.socket.generation() == attempt.generation
                    && !entry.egress.is_removed()
                    && !entry.egress.needs_rebind()
            }) || !connections.iter().any(|conn| {
                conn.conn_id == attempt.id && !conn.connected && !conn.is_timed_out(now)
            }) {
                return false;
            }
            let Poll::Ready(result) = attempt.send.as_mut().poll(cx) else {
                return true;
            };
            match result {
                Ok(_) => {
                    // The owner cannot process a reply between the send and its grant.
                    reg.note_reg2_attempt(attempt.id);
                    attempted = true;
                }
                Err(error) => {
                    warn!(conn_id = attempt.id, %error, "Failed to send REG2 to added uplink");
                }
            }
            false
        });
        if attempted {
            // A reply can beat the next tick after the incumbent's first REG3.
            // Do not let the existing REG_NGP driver see that incumbent as absent.
            reg.update_active_connections(connections);
        }
        if join.attempts.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    // Expiry hands the link back to ordinary registration retry, without a grant.
    let _deadline = timeout_at(join.deadline, send).await;
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use srtla_protocol::SRTLA_TYPE_REG3;

    use super::*;
    use crate::test_helpers::{
        create_test_conn_io_for, create_test_conn_io_map, create_test_connection,
    };

    #[tokio::test]
    async fn an_invalidated_first_send_cannot_write_or_arm_a_grant() {
        #[derive(Debug)]
        enum Invalidation {
            None,
            Map,
            Group,
            Epoch,
            Socket,
            Deadline,
        }
        use Invalidation::{Deadline, Epoch, Group, Map, Socket};
        for invalidation in [Invalidation::None, Map, Group, Epoch, Socket, Deadline] {
            let incumbent = create_test_connection().await;
            let id = incumbent.conn_id.wrapping_add(1);
            let addition = SrtlaConnection::new_registering(
                id,
                "mapped addition".into(),
                incumbent.local_ip,
                now_ms(),
            );
            let connections = [incumbent, addition];
            let mut io = create_test_conn_io_map(&connections);
            let mut reg = SrtlaRegistrationManager::new();
            let mut join = ReloadJoin::start(&[id], (&connections, &io), (1, 1, &reg));

            let (release, wait) = tokio::sync::oneshot::channel();
            // Release the write only after making the original authority stale.
            let (write, mut writes) = tokio::sync::mpsc::unbounded_channel();
            join.as_mut().unwrap().attempts[0].send = Box::pin(async move {
                wait.await.unwrap();
                write.send(()).unwrap();
                Ok(SRTLA_TYPE_REG2_LEN)
            });
            {
                let mut task = Box::pin(finish(&mut join, (&connections, &io), (1, 1, &mut reg)));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(task.as_mut().poll(&mut cx).is_pending());
            }
            assert!(!reg.is_awaiting_reg3(id));

            let (mut order, mut epoch) = (1, 1);
            match invalidation {
                Invalidation::None => {}
                Map => order += 1,
                Group => reg.reset_for_rehome(),
                Epoch => epoch += 1,
                Socket => {
                    io.insert(id, create_test_conn_io_for(connections[1].local_ip));
                }
                Deadline => join.as_mut().unwrap().deadline = Instant::now(),
            }
            release.send(()).unwrap();
            finish(&mut join, (&connections, &io), (order, epoch, &mut reg)).await;
            let current = matches!(invalidation, Invalidation::None);
            assert_eq!(writes.try_recv().is_ok(), current, "{invalidation:?}");
            assert_eq!(
                reg.process_registration_packet(id, &SRTLA_TYPE_REG3.to_be_bytes(), now_ms())
                    .is_some(),
                current,
                "{invalidation:?}: only a sent REG2 may arm REG3",
            );
        }
    }

    #[tokio::test]
    async fn a_failed_reload_join_send_does_not_arm_a_reg3_grant() {
        let incumbent = create_test_connection().await;
        let id = incumbent.conn_id.wrapping_add(1);
        let addition = SrtlaConnection::new_registering(
            id,
            "failing addition".into(),
            incumbent.local_ip,
            now_ms(),
        );
        let connections = [incumbent, addition];
        let io = create_test_conn_io_map(&connections);
        let mut reg = SrtlaRegistrationManager::new();
        let mut join = ReloadJoin::start(&[id], (&connections, &io), (1, 1, &reg));
        join.as_mut().unwrap().attempts[0].send =
            Box::pin(async { Err(io::Error::from(io::ErrorKind::PermissionDenied)) });

        finish(&mut join, (&connections, &io), (1, 1, &mut reg)).await;

        assert!(
            !reg.is_awaiting_reg3(id),
            "a REG2 send that failed with a hard error must not arm REG3"
        );
        assert!(
            reg.process_registration_packet(id, &SRTLA_TYPE_REG3.to_be_bytes(), now_ms())
                .is_none()
        );
    }

    async fn admitted_group_with_addition() -> (
        [SrtlaConnection; 2],
        ConnIoMap,
        SrtlaRegistrationManager,
        ConnectionId,
    ) {
        let incumbent = create_test_connection().await;
        let id = incumbent.conn_id.wrapping_add(1);
        let addition =
            SrtlaConnection::new_registering(id, "added".into(), incumbent.local_ip, now_ms());
        let mut reg = SrtlaRegistrationManager::new();
        reg.arm_reg3_gate(incumbent.conn_id);
        assert!(
            reg.process_registration_packet(
                incumbent.conn_id,
                &SRTLA_TYPE_REG3.to_be_bytes(),
                now_ms()
            )
            .is_some()
        );
        let connections = [incumbent, addition];
        let io = create_test_conn_io_map(&connections);
        (connections, io, reg, id)
    }

    fn kill(conn: &mut SrtlaConnection) {
        conn.connected = false;
        conn.last_received = None;
    }

    async fn pending_send() -> io::Result<usize> {
        pending().await
    }

    #[tokio::test]
    async fn addition_to_a_dead_registered_group_sends_reg2_at_once() {
        let (mut connections, io, mut reg, id) = admitted_group_with_addition().await;
        kill(&mut connections[0]);
        assert!(ReloadJoin::start(&[id], (&connections, &io), (1, 1, &reg)).is_none());
        let mut join = ReloadJoin::start_dead_group(&[id], (&connections, &io), (1, 1, &reg));
        assert!(join.is_some());
        assert!(!reg.is_awaiting_reg3(id), "no grant before the send");
        finish(&mut join, (&connections, &io), (1, 1, &mut reg)).await;
        assert!(reg.is_awaiting_reg3(id), "the immediate REG2 arms REG3");
        assert!(!connections[1].is_timed_out(now_ms()));
        let reg3 = SRTLA_TYPE_REG3.to_be_bytes();
        assert!(
            reg.process_registration_packet(id, &reg3, now_ms())
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_pending_dead_group_send_does_not_hold_a_ready_sibling() {
        let ([mut incumbent, addition], mut io, mut reg, pending_id) =
            admitted_group_with_addition().await;
        kill(&mut incumbent);
        let ready = pending_id.wrapping_add(1);
        let sibling =
            SrtlaConnection::new_registering(ready, "ready".into(), incumbent.local_ip, now_ms());
        io.insert(ready, create_test_conn_io_for(sibling.local_ip));
        let connections = [incumbent, addition, sibling];
        let mut join =
            ReloadJoin::start_dead_group(&[pending_id, ready], (&connections, &io), (1, 1, &reg));
        let attempts = &mut join.as_mut().unwrap().attempts;
        attempts[0].send = Box::pin(pending_send());
        attempts[1].send = Box::pin(async { Ok(SRTLA_TYPE_REG2_LEN) });
        {
            let mut task = Box::pin(finish(&mut join, (&connections, &io), (1, 1, &mut reg)));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(task.as_mut().poll(&mut cx).is_pending());
        }
        assert!(reg.is_awaiting_reg3(ready));
        assert!(!reg.is_awaiting_reg3(pending_id));

        reg.reset_for_rehome();
        finish(&mut join, (&connections, &io), (1, 1, &mut reg)).await;
        assert!(!reg.is_awaiting_reg3(pending_id));
    }

    #[tokio::test]
    async fn addition_to_a_live_group_is_left_to_the_live_join() {
        let (connections, io, reg, id) = admitted_group_with_addition().await;
        assert!(ReloadJoin::start(&[id], (&connections, &io), (1, 1, &reg)).is_some());
        assert!(ReloadJoin::start_dead_group(&[id], (&connections, &io), (1, 1, &reg)).is_none());
    }

    #[tokio::test]
    async fn addition_before_any_registration_waits_for_the_group_start() {
        let (mut connections, io, _, id) = admitted_group_with_addition().await;
        kill(&mut connections[0]);
        let fresh = SrtlaRegistrationManager::new();
        assert!(ReloadJoin::start_dead_group(&[id], (&connections, &io), (1, 1, &fresh)).is_none());
    }

    #[tokio::test]
    async fn addition_during_a_group_start_or_after_a_rehome_waits() {
        let (mut connections, io, mut reg, id) = admitted_group_with_addition().await;
        kill(&mut connections[0]);
        let incumbent = connections[0].conn_id;
        reg.build_reg1_for(incumbent, now_ms());
        assert!(ReloadJoin::start_dead_group(&[id], (&connections, &io), (1, 1, &reg)).is_none());
        reg.reset_for_rehome();
        assert!(ReloadJoin::start_dead_group(&[id], (&connections, &io), (1, 1, &reg)).is_none());
    }

    #[tokio::test]
    async fn only_additions_with_a_socket_get_the_immediate_reg2() {
        let (mut connections, io, reg, id) = admitted_group_with_addition().await;
        kill(&mut connections[0]);
        assert!(dead_group_additions(&[], (&connections, &io), &reg, now_ms()).is_empty());
        let missing = id.wrapping_add(1);
        assert_eq!(
            dead_group_additions(&[id, missing], (&connections, &io), &reg, now_ms()).as_slice(),
            &[id]
        );
    }
}
