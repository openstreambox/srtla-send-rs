//! The provisional registration wait never publishes a staged socket to the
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
use tokio::time::{Duration, Instant, timeout_at};

use super::connections::{ReloadPlan, StagedUplinks};
use super::links::MapUpdate;
use super::uplink::ConnIoMap;

type Request = [u8; SRTLA_TYPE_REG2_LEN];
type JoinAttempt = Pin<Box<dyn Future<Output = Result<Witness>> + Send>>;

pub(super) struct Handoff {
    pub plan: ReloadPlan,
    pub staged: StagedUplinks,
    pub update: MapUpdate,
    pub order: u64,
    pub epoch: u64,
    request: Request,
    deadline: Instant,
    attempt: JoinAttempt,
}

pub(super) struct Witness {
    index: usize,
    generation: u64,
    response: [u8; SRTLA_TYPE_REG3_LEN],
}

impl Handoff {
    pub(super) fn new(
        work: (ReloadPlan, StagedUplinks, MapUpdate),
        authority: (u64, u64, &SrtlaRegistrationManager),
    ) -> Result<Self> {
        let (plan, staged, update) = work;
        let (order, epoch, reg) = authority;
        let request = reg.current_group_reg2();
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
                    let (n, from) = socket
                        .get_ref()
                        .recv_from(&mut buf)
                        .await
                        .context("receiving staged registration")?;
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
            !joins.is_empty(),
            "no new staged socket can replace the last registered path"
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
                if joins.is_empty() {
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
            deadline,
            attempt,
        })
    }

    pub(super) fn same_bond(
        &self,
        live: (&[SrtlaConnection], &ConnIoMap),
        epoch: u64,
        reg: &SrtlaRegistrationManager,
    ) -> bool {
        epoch == self.epoch
            && self.request == reg.current_group_reg2()
            && super::connections::pinned_remotes(live.0, live.1) == self.plan.pinned
    }

    pub(super) fn confirm(
        &mut self,
        witness: Witness,
        live: (&[SrtlaConnection], &ConnIoMap),
        authority: (u64, u64, &mut SrtlaRegistrationManager),
    ) -> Result<()> {
        let (order, epoch, reg) = authority;
        if epoch == self.epoch && self.request == reg.current_group_reg2() {
            // The receiver answered this group's REG2, so it knows the group,
            // whether or not the socket is admitted below.
            reg.receiver_heard();
        }
        ensure!(
            order == self.order && self.same_bond(live, epoch, reg),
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
        Some(handoff) => handoff.attempt.as_mut().await,
        None => pending().await,
    }
}
