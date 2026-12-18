//! Per-incarnation delivery ledger: which of the originals a link carried did
//! the receiver report as arrived on that link.
//!
//! A consumer that has to decide whether a link can carry the stream (a
//! roaming coordinator about to move the other radio, say) needs a receipt it
//! can difference between two `get_stats` samples. The arrival report
//! (`srtla_ack_entries_total` against `data_packets_queued_total`) is not one:
//! it counts probes and retransmits, a duplicate ACK counts twice, and the
//! receiver's open batch of up to nine packets reads as a loss at every sample.
//! This ledger counts only first sends this link carried as the unique copy,
//! credits each at most once from an SRTLA ACK that arrived on this link, and
//! only calls one lost once the receiver has visibly moved past it.
//!
//! An incarnation is one registration of one socket: a fresh connection, a
//! replaced socket and every re-registration start a new one, with a value
//! drawn from the same process-wide counter as the arrival-report epoch, so it
//! never repeats within the process. Counters restart with it.

use std::collections::VecDeque;

use crate::config_snapshot::RECEIVER_ACK_INTERVAL_PACKETS;
use crate::seq::seq_diff;

/// Originals the ledger tracks at once before the oldest unsettled one is
/// given up as lost. Twenty seconds of a 4.5 Mbit/s stream on one link; past
/// that the receiver could not still be holding it in a batch.
pub const DELIVERY_LEDGER_CAP: usize = 8192;

/// How far (in this link's send order) an acknowledged original must be ahead
/// of an unacknowledged one before the older is counted lost. The receiver
/// acknowledges what arrived on a link in batches of ten in arrival order, so
/// an original that arrived sits in a batch no later than one that holds
/// packets sent ten places after it. The slack absorbs reordering on the path.
pub const DELIVERY_LOSS_SLACK: usize = RECEIVER_ACK_INTERVAL_PACKETS as usize;

#[derive(Debug, Clone, Copy)]
struct Pending {
    seq: i32,
    acked: bool,
}

/// Counters of one incarnation. All monotonic within it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryCounts {
    pub incarnation: u64,
    /// SRT DATA first sends routed to this link as their unique copy.
    pub originals_sent: u64,
    /// Of those, the ones an SRTLA ACK on this link reported as arrived.
    pub originals_acked: u64,
    /// Of those, the ones whose fate is known: acknowledged, or passed over by
    /// the receiver (see [`DELIVERY_LOSS_SLACK`]) or given up at the cap.
    pub originals_settled: u64,
    /// `now_ms()` of the last SRTLA ACK that named one of this link's
    /// originals; `0` = none yet in this incarnation.
    pub last_original_ack_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DeliveryLedger {
    counts: DeliveryCounts,
    /// Originals not yet settled, plus acknowledged ones still behind an
    /// unsettled older entry, in send order.
    pending: VecDeque<Pending>,
}

impl Default for DeliveryLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl DeliveryLedger {
    pub fn new() -> Self {
        let mut ledger = Self {
            counts: DeliveryCounts::default(),
            pending: VecDeque::new(),
        };
        ledger.begin_incarnation();
        ledger
    }

    /// Start a new incarnation: a new id and zeroed counters.
    pub fn begin_incarnation(&mut self) {
        self.counts = DeliveryCounts {
            incarnation: super::next_srtla_ack_epoch(),
            ..DeliveryCounts::default()
        };
        self.pending.clear();
    }

    #[inline]
    pub fn counts(&self) -> DeliveryCounts {
        self.counts
    }

    /// Record a first send of `seq` on this link.
    #[inline]
    pub fn note_original(&mut self, seq: i32) {
        self.counts.originals_sent += 1;
        if self.pending.len() >= DELIVERY_LEDGER_CAP
            && let Some(old) = self.pending.pop_front()
            && !old.acked
        {
            self.counts.originals_settled += 1;
        }
        self.pending.push_back(Pending { seq, acked: false });
        self.drop_settled_front();
    }

    /// An SRTLA ACK that arrived on this link named `seq`. Returns whether it
    /// was one of this link's unsettled originals.
    pub fn note_arrival(&mut self, seq: i32, now_ms: u64) -> bool {
        self.note_arrivals(&[seq], now_ms) == 1
    }

    /// One SRTLA ACK datagram that arrived on this link named `seqs`, in the
    /// receiver's order. Every entry is credited before anything is passed
    /// over, so an ACK that lists a later packet before an earlier one never
    /// counts the earlier one lost. Returns how many were this link's
    /// unsettled originals.
    pub fn note_arrivals(&mut self, seqs: &[i32], now_ms: u64) -> usize {
        let Some(front) = self.pending.front() else {
            return 0;
        };
        let front_seq = front.seq;
        let mut credited = 0;
        let mut furthest = None;
        for &seq in seqs {
            let target = seq_diff(seq, front_seq);
            if target < 0 {
                continue;
            }
            // Sends on one link are in serial order, so the offsets from the
            // front are increasing and a binary search finds the entry.
            let idx = self
                .pending
                .partition_point(|p| seq_diff(p.seq, front_seq) < target);
            let Some(entry) = self.pending.get_mut(idx) else {
                continue;
            };
            if entry.seq != seq || entry.acked {
                continue;
            }
            entry.acked = true;
            credited += 1;
            furthest = furthest.max(Some(idx));
        }
        if credited == 0 {
            return 0;
        }
        self.counts.originals_acked += credited as u64;
        self.counts.originals_settled += credited as u64;
        self.counts.last_original_ack_ms = now_ms;
        // Everything more than the slack behind the furthest acknowledged
        // original that is still open was passed over by the receiver.
        let passed = furthest.unwrap_or(0).saturating_sub(DELIVERY_LOSS_SLACK);
        for _ in 0..passed {
            if let Some(old) = self.pending.pop_front()
                && !old.acked
            {
                self.counts.originals_settled += 1;
            }
        }
        self.drop_settled_front();
        credited
    }

    #[inline]
    fn drop_settled_front(&mut self) {
        while self.pending.front().is_some_and(|p| p.acked) {
            self.pending.pop_front();
        }
    }

    /// Originals sent but not yet settled.
    #[inline]
    pub fn unsettled(&self) -> u64 {
        self.counts.originals_sent - self.counts.originals_settled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(l: &mut DeliveryLedger, seqs: std::ops::Range<i32>) {
        for s in seqs {
            l.note_original(s);
        }
    }

    #[test]
    fn a_new_incarnation_never_reuses_an_id_and_restarts_counts() {
        let mut l = DeliveryLedger::new();
        let first = l.counts().incarnation;
        send(&mut l, 0..5);
        l.begin_incarnation();
        assert_ne!(l.counts().incarnation, first);
        assert_eq!(l.counts().originals_sent, 0);
        assert_eq!(l.unsettled(), 0);
    }

    #[test]
    fn an_open_batch_is_unsettled_not_lost() {
        let mut l = DeliveryLedger::new();
        send(&mut l, 100..125);
        for s in 100..120 {
            assert!(l.note_arrival(s, 1_000));
        }
        let c = l.counts();
        assert_eq!(
            (c.originals_sent, c.originals_acked, c.originals_settled),
            (25, 20, 20)
        );
        assert_eq!(l.unsettled(), 5);
        assert_eq!(c.last_original_ack_ms, 1_000);
    }

    #[test]
    fn a_passed_over_original_settles_as_lost_only_beyond_the_slack() {
        let mut l = DeliveryLedger::new();
        send(&mut l, 0..40);
        // 5 never arrives; the receiver reports 0..5 and 6..40.
        for s in (0..40).filter(|&s| s != 5) {
            l.note_arrival(s, 10);
        }
        let c = l.counts();
        assert_eq!(c.originals_acked, 39);
        assert_eq!(c.originals_settled, 40, "5 is lost once 16+ is acked");
        assert_eq!(l.unsettled(), 0);
    }

    #[test]
    fn a_reordered_ack_within_the_slack_still_counts_as_delivered() {
        let mut l = DeliveryLedger::new();
        send(&mut l, 0..20);
        for s in (0..13).filter(|s| ![3, 4].contains(s)) {
            l.note_arrival(s, 10);
        }
        // 3 and 4 arrive late, less than the slack behind the highest acked.
        assert!(l.note_arrival(3, 11));
        assert!(l.note_arrival(4, 11));
        assert_eq!(l.counts().originals_acked, 13);
        assert_eq!(l.counts().originals_settled, 13);
        assert_eq!(l.unsettled(), 7);
    }

    #[test]
    fn duplicates_unknown_and_foreign_sequences_are_not_credited() {
        let mut l = DeliveryLedger::new();
        send(&mut l, 10..20);
        assert!(l.note_arrival(12, 1));
        assert!(!l.note_arrival(12, 2), "a duplicate ACK counts once");
        assert!(!l.note_arrival(9, 2), "older than anything tracked");
        assert!(!l.note_arrival(25, 2), "never sent here (a probe's twin)");
        assert_eq!(l.counts().originals_acked, 1);
    }

    #[test]
    fn sequences_across_the_wrap_settle() {
        let mut l = DeliveryLedger::new();
        let start = 0x7fff_fff0_i32;
        let seqs: Vec<i32> = (0..40)
            .map(|i| start.wrapping_add(i) & 0x7fff_ffff)
            .collect();
        for &s in &seqs {
            l.note_original(s);
        }
        for &s in &seqs {
            assert!(l.note_arrival(s, 1), "seq {s:#x}");
        }
        assert_eq!(l.counts().originals_settled, 40);
    }

    #[test]
    fn the_cap_gives_up_the_oldest_as_lost() {
        let mut l = DeliveryLedger::new();
        send(&mut l, 0..(DELIVERY_LEDGER_CAP as i32 + 3));
        assert_eq!(l.counts().originals_settled, 3);
        assert_eq!(l.unsettled(), DELIVERY_LEDGER_CAP as u64);
    }

    #[test]
    fn one_ack_that_lists_a_later_original_first_credits_both() {
        let mut l = DeliveryLedger::new();
        send(&mut l, 100..121);
        assert_eq!(l.note_arrivals(&[120, 100, 101], 5), 3);
        assert_eq!(l.counts().originals_acked, 3);
        assert_eq!(
            l.counts().originals_settled,
            3 + 8,
            "102..110 are passed over by 120, 100 and 101 are not"
        );
    }
}
