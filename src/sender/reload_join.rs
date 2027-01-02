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
use tracing::warn;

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

        const { assert!(SRTLA_TYPE_REG2_LEN >= MIN_CONTROL_PKT_LEN) };
        let request = reg.current_group_reg2();
        let attempts = added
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
        Some(Self {
            request,
            map_order,
            receiver_epoch,
            deadline: Instant::now() + Duration::from_secs(REG3_TIMEOUT),
            attempts,
        })
    }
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
        if Instant::now() >= join.deadline
            || map_order != join.map_order
            || receiver_epoch != join.receiver_epoch
            || reg.group_registration_in_progress()
            || reg.current_group_reg2() != join.request
            || !connections
                .iter()
                .any(|conn| has_live_registration(conn, io, now))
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
}
