//! A switch that drops a registered link waits for a staged socket to register
//! or a kept link to deliver. The wait never publishes a staged socket to the
//! live reader, registration manager, scheduler or telemetry.

use std::future::{Future, pending, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use anyhow::{Context, Result, anyhow, ensure};
use rand::RngCore;
use smallvec::SmallVec;
use srtla_core::connection::SrtlaConnection;
use srtla_core::registration::SrtlaRegistrationManager;
use srtla_core::utils::now_ms;
use srtla_protocol::{
    Keepalive, MIN_CONTROL_PKT_LEN, REG3_TIMEOUT, RegPacket, SRTLA_TYPE_REG_ERR,
    SRTLA_TYPE_REG2_LEN, SRTLA_TYPE_REG3_LEN,
};
use tokio::time::{Duration, Instant, timeout, timeout_at};

use super::connections::{ReloadPlan, StagedUplinks};
use super::links::MapUpdate;
use super::uplink::ConnIoMap;

type Request = [u8; SRTLA_TYPE_REG2_LEN];
type JoinAttempt = Pin<Box<dyn Future<Output = Result<Witness>> + Send>>;

/// How long a staged socket waits for an answer before it asks again.
const REPEAT_REG2: Duration = Duration::from_secs(1);

pub(super) struct Handoff {
    pub plan: ReloadPlan,
    pub staged: StagedUplinks,
    pub update: MapUpdate,
    pub order: u64,
    pub epoch: u64,
    request: Request,
    group_loss_epoch: u64,
    pub(super) asked_ms: u64,
    deadline: Instant,
    waiting_for_group_recovery: bool,
    attempt: JoinAttempt,
}

pub(super) enum HandoffAction {
    Wait,
    Commit,
    Reevaluate,
}

pub(super) struct Witness {
    index: usize,
    generation: u64,
    response: [u8; SRTLA_TYPE_REG3_LEN],
}

impl Handoff {
    pub(super) fn new(
        work: (ReloadPlan, StagedUplinks, MapUpdate),
        live: (&[SrtlaConnection], &ConnIoMap),
        authority: (u64, u64, &SrtlaRegistrationManager),
    ) -> Result<Self> {
        let (plan, staged, update) = work;
        let (order, epoch, reg) = authority;
        let request = reg.current_group_reg2();
        let asked_ms = now_ms();
        // One still joining counts: it can finish within the deadline.
        let kept_link = live.0.iter().any(|c| plan.keeps(c.conn_id));
        let waiting_for_group_recovery = plan.recovery_uplink_to_preserve(reg, asked_ms).is_some();
        let deadline = Instant::now() + Duration::from_secs(REG3_TIMEOUT);
        let mut joins = SmallVec::<JoinAttempt, 4>::new();
        for (index, (_, io)) in staged
            .iter()
            .enumerate()
            .filter_map(|(i, row)| row.as_ref().map(|opened| (i, opened)))
        {
            let socket = io.socket.clone();
            let remote = io.remote;
            joins.push(Box::pin(async move {
                let generation = socket.generation();
                let sent = socket.send(&request).await.context("sending staged REG2")?;
                ensure!(sent == request.len(), "short staged REG2 send");
                let mut buf = [0; 64];
                let mut challenge = None;
                loop {
                    ensure!(Instant::now() < deadline, "handoff registration timed out");
                    let answer = socket.get_ref().recv_from(&mut buf);
                    let Ok(received) = timeout(REPEAT_REG2, answer).await else {
                        // One lost packet must not refuse the whole switch. A
                        // failed send counts as lost; the deadline bounds both.
                        let _ = socket.send(&request).await;
                        continue;
                    };
                    let (n, from) = received.context("receiving staged registration")?;
                    let packet = &buf[..n];
                    let reg_reply = unpad_control(packet, SRTLA_TYPE_REG3_LEN);
                    if RegPacket::is_reg3(reg_reply) {
                        if from == remote {
                            return Ok(Witness {
                                index,
                                generation,
                                response: [buf[0], buf[1]],
                            });
                        }
                        if challenge.is_none() {
                            // A remapped REG3 alone proves nothing. The nonce
                            // is sent only to the dialed endpoint, on this socket.
                            let probe = Keepalive::encode(rand::rng().next_u64());
                            let mut padded = [0; MIN_CONTROL_PKT_LEN];
                            padded[..probe.len()].copy_from_slice(&probe);
                            let sent = socket
                                .send(&padded)
                                .await
                                .context("sending staged keepalive challenge")?;
                            ensure!(sent == padded.len(), "short staged keepalive send");
                            challenge = Some((probe, [buf[0], buf[1]]));
                        }
                    } else if from == remote && reg_reply == SRTLA_TYPE_REG_ERR.to_be_bytes() {
                        return Err(anyhow!("receiver {remote} refused staged REG2"));
                    } else if let Some((probe, response)) = challenge
                        && unpad_control(packet, probe.len()) == probe
                    {
                        return Ok(Witness {
                            index,
                            generation,
                            response,
                        });
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }
        ensure!(
            !joins.is_empty() || kept_link,
            "no link in the new map can replace the ones it drops"
        );
        // These futures run only while selected, and dropping them relinquishes
        // all provisional reads before handing the sockets to live readers.
        let attempt = Box::pin(async move {
            let mut last_error = anyhow!("no staged socket confirmed");
            let result = poll_fn(|cx| {
                let mut index = 0;
                while index < joins.len() {
                    match joins[index].as_mut().poll(cx) {
                        Poll::Ready(Ok(confirmed)) => return Poll::Ready(Some(confirmed)),
                        Poll::Ready(Err(error)) => {
                            last_error = error;
                            drop(joins.swap_remove(index));
                        }
                        Poll::Pending => index += 1,
                    }
                }
                // A kept link is judged by the owner; the deadline bounds that wait.
                if joins.is_empty() && !kept_link {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                }
            });
            match timeout_at(deadline, result).await {
                Ok(Some(confirmed)) => Ok(confirmed),
                Ok(None) => Err(last_error),
                Err(_) => Err(anyhow!("handoff registration timed out")),
            }
        });
        Ok(Self {
            plan,
            staged,
            update,
            order,
            epoch,
            request,
            group_loss_epoch: reg.group_loss_epoch(),
            asked_ms,
            deadline,
            waiting_for_group_recovery,
            attempt,
        })
    }

    pub(super) fn still_current(
        &self,
        live: (&[SrtlaConnection], &ConnIoMap),
        epoch: u64,
        reg: &SrtlaRegistrationManager,
    ) -> bool {
        self.same_receiver(live, epoch) && (self.waiting_for_group_recovery || self.same_group(reg))
    }

    fn same_group(&self, reg: &SrtlaRegistrationManager) -> bool {
        self.group_loss_epoch == reg.group_loss_epoch() && self.request == reg.current_group_reg2()
    }

    fn same_receiver(&self, live: (&[SrtlaConnection], &ConnIoMap), epoch: u64) -> bool {
        epoch == self.epoch
            && super::connections::pinned_remotes(live.0, live.1) == self.plan.pinned
    }

    /// The switch is safe without a staged join: a kept link has carried a
    /// keepalive sent after it was asked for, or nothing it drops still works
    /// and no socket is joining.
    /// An older reply says nothing about a path that has since died.
    pub(super) fn action(
        &mut self,
        live: (&[SrtlaConnection], &ConnIoMap),
        authority: (u64, u64, &SrtlaRegistrationManager),
    ) -> HandoffAction {
        let (order, epoch, reg) = authority;
        if order != self.order {
            return HandoffAction::Wait;
        }
        let now = now_ms();
        if self.plan.recovery_uplink_to_preserve(reg, now).is_some()
            && self.same_receiver(live, epoch)
        {
            self.waiting_for_group_recovery = true;
            return HandoffAction::Wait;
        }
        if self.waiting_for_group_recovery {
            return if self.same_receiver(live, epoch) {
                HandoffAction::Reevaluate
            } else {
                HandoffAction::Wait
            };
        }
        if !self.same_group(reg) {
            return HandoffAction::Wait;
        }
        let delivered = self
            .plan
            .has_live_survivor(live.0, live.1, Some(self.asked_ms));
        // Never apply early over a join in flight: its reply would be discarded.
        let nothing_to_protect =
            self.staged.iter().all(Option::is_none) && !self.plan.needs_handoff(live.0, live.1);
        if (delivered || nothing_to_protect)
            && Instant::now() < self.deadline
            && self.same_receiver(live, epoch)
        {
            HandoffAction::Commit
        } else {
            HandoffAction::Wait
        }
    }

    pub(super) fn confirm(
        &mut self,
        witness: Witness,
        live: (&[SrtlaConnection], &ConnIoMap),
        authority: (u64, u64, &mut SrtlaRegistrationManager),
    ) -> Result<()> {
        let (order, epoch, reg) = authority;
        if epoch == self.epoch && self.same_group(reg) {
            // The receiver answered this group's REG2, so it knows the group,
            // whether or not the socket is admitted below.
            reg.receiver_heard();
        }
        ensure!(
            order == self.order && self.same_receiver(live, epoch) && self.same_group(reg),
            "handoff no longer describes the current reload or receiver"
        );
        ensure!(
            Instant::now() < self.deadline,
            "handoff registration timed out before commit"
        );
        let (conn, io) = self
            .staged
            .get_mut(witness.index)
            .and_then(Option::as_mut)
            .context("confirmed socket no longer staged")?;
        ensure!(
            io.socket.generation() == witness.generation && !live.1.contains_key(&conn.conn_id),
            "confirmation did not match the staged socket"
        );
        ensure!(
            !matches!(
                io.egress.poll(&crate::net::SystemIfaceResolver),
                crate::net::EgressPoll::Removed | crate::net::EgressPoll::Reenumerated { .. }
            ),
            "staged socket's interface changed before commit"
        );
        ensure!(
            reg.complete_staged_join(conn, &self.request, &witness.response, now_ms()),
            "staged registration did not match the current group"
        );
        Ok(())
    }
}

fn unpad_control(packet: &[u8], bare_len: usize) -> &[u8] {
    if packet.len() == MIN_CONTROL_PKT_LEN && packet[bare_len..].iter().all(|&byte| byte == 0) {
        &packet[..bare_len]
    } else {
        packet
    }
}

pub(super) async fn next(handoff: &mut Option<Handoff>) -> Result<Witness> {
    match handoff {
        // Recheck the recovery on incoming packets and housekeeping ticks.
        // The handoff's original deadline only bounds its delivery wait.
        Some(handoff) if !handoff.waiting_for_group_recovery => handoff.attempt.as_mut().await,
        _ => pending().await,
    }
}
