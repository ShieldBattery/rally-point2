//! Home-side drop finalization: sealing a dropped slot's generation against
//! readmission, snapshotting its gap-free forwarded count under that seal, and
//! answering repeats of the request from what was recorded.

use std::fmt;
use std::sync::atomic::Ordering;

use super::*;

/// One finalization attempt's claim on the seal it installed. No two attempts
/// in the process share one, whichever maker they sealed, so a seal can always
/// be told from another attempt's on the same slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::consensus) struct FinalizeAttempt(u64);

impl FinalizeAttempt {
    /// A claim no earlier attempt holds.
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// What stands behind a slot's finalization seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::consensus) enum DropSeal {
    /// The attempt that installed the seal is reading the slot's cursor. Only
    /// that attempt may stamp a count under the seal or lift it.
    Reading(FinalizeAttempt),
    /// A count is recorded for the slot. The seal stands for the rest of the
    /// session.
    Counted,
}

/// An inclusive run of one slot's turn seqs: every seq from `first` through
/// `last`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqRun {
    /// The lowest seq in the run.
    pub first: u64,
    /// The highest seq in the run, never below `first`.
    pub last: u64,
}

/// The most runs of receipts above a sealed count a home answers with. A gate
/// whose receipts above the count form more runs seals nothing.
///
/// The runs ride one mesh control frame, which the control stream caps at
/// `rally_point_proto::control_stream::MAX_CONTROL_FRAME_LEN` (64 KiB). A run
/// encodes in at most 24 bytes (a one-byte field tag and length, and two tagged
/// ten-byte varints), so this many take at most 24 KiB and leave the frame
/// comfortably inside the cap. A gate holds at most the sparse-set cap of seqs
/// above its prefix, so a gap-riddled gate can still form more runs than this.
pub const MAX_FORWARDED_RUNS: usize = 1024;

/// The home-side outcome of a drop finalization (see [`DecisionMakers::finalize_drop`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalizeOutcome {
    /// The slot's generation is sealed terminal and `final_turn_count` is its
    /// gap-free forwarded count — the authority may decide the leave with it.
    Finalized {
        /// The sealed count.
        final_turn_count: u64,
        /// Every seq the home's gate recorded above the count, as ascending,
        /// disjoint, maximal runs, each starting above the count; empty for a
        /// gap-free count. Those receipts entered the mesh before the seal and
        /// can never be released to a game, so an authority holding them need
        /// not refuse the count, while one holding any other receipt at or past
        /// the count must.
        forwarded_above_count: Vec<SeqRun>,
    },
    /// The slot has a live (reconnected) generation — the drop must not be
    /// decided; the game continues with the slot present.
    RejectedLive,
    /// This relay holds no count it may seal for the slot (a collapsed sparse
    /// window, a post-rehome home with no cursor continuity, receipts above a
    /// gap for a requester that cannot act on them or in too many runs to
    /// answer with, another attempt holding the seal mid-read, or no maker at
    /// all). The drop stays undecided — never a frame-scheduled fallback,
    /// which is exactly the unsoundness finalization exists to remove.
    RejectedNoCursor,
}

/// A one-line summary for logs: the count, and the number of runs above it with
/// the highest seq they reach, never the runs themselves.
impl fmt::Display for FinalizeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Finalized {
                final_turn_count,
                forwarded_above_count,
            } => match forwarded_above_count.last() {
                Some(highest) => write!(
                    f,
                    "finalized at {final_turn_count} below {} run(s) up to seq {}",
                    forwarded_above_count.len(),
                    highest.last,
                ),
                None => write!(f, "finalized at {final_turn_count}"),
            },
            Self::RejectedLive => f.write_str("rejected: live generation"),
            Self::RejectedNoCursor => f.write_str("rejected: no sealable count"),
        }
    }
}

/// What the home relay's session-level forward gate holds for a slot whose drop
/// is being finalized: the cursor read [`DecisionMakers::finalize_drop`] seals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardGateReading {
    /// The slot's seqs `0..n` were forwarded without a gap.
    Count(u64),
    /// The gate holds no record of any turn from the slot. Whether that means
    /// none ever entered the game, or only that this relay never saw them, is
    /// the maker's to judge (see `DecisionMaker::home_forwarded_nothing`).
    NeverForwarded,
    /// The recorded set is exactly seqs `0..count` plus the receipts in
    /// `above`, every one of them above a gap; `count` is 0 when seq 0 itself
    /// is missing. The prefix was never collapsed.
    Gapped {
        /// The gap-free prefix count.
        count: u64,
        /// The receipts above the gap, as ascending, disjoint, maximal runs,
        /// the first starting above `count`. Never empty, and never more than
        /// [`MAX_FORWARDED_RUNS`] runs.
        above: Vec<SeqRun>,
    },
    /// Turns were recorded, but the prefix was collapsed over a gap, so it no
    /// longer counts only turns that were really forwarded, or the receipts
    /// above a gap form more than [`MAX_FORWARDED_RUNS`] runs.
    Unsound,
}

impl DecisionMaker {
    /// Seals `slot`'s generation terminally-in-progress so its gap-free
    /// forwarded count can be snapshotted, or answers the request outright.
    ///
    /// `Ok` means this call installed the seal and its caller owns it under the
    /// returned claim: the caller must now read the cursor and hand the result
    /// and the claim to [`finish_finalize`](Self::finish_finalize), which
    /// either stamps a count under the seal or lifts it. `Err` is the whole
    /// answer, with no seal
    /// installed or lifted. The snapshot the caller then takes is stable
    /// because the slot has no live link (checked here, under the same lock
    /// admission uses) and the seal refuses any new one; the slot's own home is
    /// the only ingress that feeds its cursor.
    ///
    /// Idempotent: a re-request after the leave was already decided answers
    /// from the decided directive's finalized count (or `RejectedLive` when the
    /// slot was decided without one — nothing here may ever contradict a
    /// decided leave), and one for a departure already sealed with a count
    /// answers with that count, leaving the seal standing. Both answer the
    /// receipts recorded above the count with the seal too, whatever the new
    /// request accepts: the seal already stands. Re-reading the cursor instead
    /// could answer a different count than the one already handed out, or lift
    /// the seal the first answer rests on.
    ///
    /// One attempt at a time owns an in-progress seal. A request that finds
    /// the slot sealed with no count recorded has met another attempt between
    /// its seal and its cursor read, and is answered `RejectedNoCursor` with
    /// that seal untouched. Running its own read alongside could reach a
    /// different verdict on the same cursor (two requesters can differ in
    /// whether they accept a gapped count), and its lift on failure would then
    /// withdraw the seal the other attempt's count rests on. The requester's
    /// drop request repeats, so it re-asks and then meets the recorded count,
    /// or a seal free for a fresh attempt.
    ///
    /// `requested_epoch` is the departed connection generation the requester is
    /// finalizing, checked against this relay's own departure record for the
    /// slot: a mismatch means the request describes a generation this home has
    /// moved past (the slot reconnected and dropped again since the request was
    /// authored, or the record was seeded by a rehome), and sealing against it
    /// would answer for the wrong departure — rejected as `RejectedLive` so the
    /// requester re-asks with its current record.
    pub(in crate::consensus) fn seal_for_finalize(
        &mut self,
        slot: SlotId,
        requested_epoch: Option<u64>,
    ) -> Result<FinalizeAttempt, FinalizeOutcome> {
        if let Some(decided) = self.decided_leaves.get(&slot) {
            return Err(match (decided.finalized, decided.final_turn_count) {
                (true, Some(final_turn_count)) => FinalizeOutcome::Finalized {
                    final_turn_count,
                    forwarded_above_count: self.sealed_above_count(slot),
                },
                _ => FinalizeOutcome::RejectedLive,
            });
        }
        if self.connection_is_up(slot) {
            return Err(FinalizeOutcome::RejectedLive);
        }
        if self.departure_epoch(slot) != requested_epoch {
            return Err(FinalizeOutcome::RejectedLive);
        }
        if let Some(final_turn_count) = self
            .departures
            .get(&slot)
            .filter(|departure| departure.finalized)
            .and_then(|departure| departure.final_turn_count)
        {
            return Err(FinalizeOutcome::Finalized {
                final_turn_count,
                forwarded_above_count: self.sealed_above_count(slot),
            });
        }
        if self.finalizing_drops.contains_key(&slot) {
            return Err(FinalizeOutcome::RejectedNoCursor);
        }
        // A home gained mid-session (rehome) has a cursor covering only what
        // it forwarded itself, not the slot's whole ingress history — a
        // non-`None` prefix can still stop short of turns other relays'
        // clients already consumed, so it must never be sealed as a count.
        if self.rehomed_homes.contains(&slot) {
            return Err(FinalizeOutcome::RejectedNoCursor);
        }
        // Before any game loop runs (no slot has reported its loop started,
        // and no framed turn exists anywhere or on the slot's own record),
        // nothing is stalled and the leave the count would feed has no
        // scheduling basis — sealing admission here would only lock a lobby
        // or loading slot out of rejoining while the decide side could never
        // complete. Refuse without sealing; the drop stays held and a later
        // request, once a loop runs, finalizes normally.
        if !self.counted_leave_schedulable(slot) {
            return Err(FinalizeOutcome::RejectedNoCursor);
        }
        let attempt = FinalizeAttempt::next();
        self.finalizing_drops
            .insert(slot, DropSeal::Reading(attempt));
        Ok(attempt)
    }

    /// The receipts above the count recorded with `slot`'s seal, for a repeat
    /// answer.
    fn sealed_above_count(&self, slot: SlotId) -> Vec<SeqRun> {
        self.departures
            .get(&slot)
            .map(|departure| departure.sealed_above_count.clone())
            .unwrap_or_default()
    }

    /// Completes the finalization whose seal
    /// [`seal_for_finalize`](Self::seal_for_finalize) installed for this
    /// caller, with the caller's forward-gate read: stamps the count it yields
    /// into the departure record with the finalization proof, so the leave the
    /// authority then decides carries it (see
    /// [`commit_leave`](Self::commit_leave)). With no count, the seal is lifted
    /// again so a later reconnect can still resume the slot. The seal is this
    /// attempt's alone, which is what makes both safe: no other attempt can be
    /// between a seal and a read of its own, and none has answered a count from
    /// this one, since no count is recorded until this call stamps it.
    ///
    /// A gate with no record of the slot yields a count of zero only when
    /// [`home_forwarded_nothing`](Self::home_forwarded_nothing) holds; anywhere
    /// else an empty gate is ignorance, not proof, and yields no count.
    ///
    /// A gate holding receipts above a gap yields its prefix count only when
    /// the requester `accepts_gapped_count`. Sealing that count is sound: the
    /// turn at the count never enters the mesh once sealed, and clients release
    /// a slot's turns only as a gap-free run, so none of the receipts the home
    /// recorded above it can ever be released to a game. Those exact receipts
    /// are kept on the record and answered with the count, so the authority
    /// excuses them and nothing else: a receipt at or past the count that the
    /// home did not record entered through an ingress the seal does not cover.
    /// A requester that cannot read them would refuse the count as stale with
    /// the seal standing, so it gets no count.
    ///
    /// `attempt` is the claim `seal_for_finalize` returned. A slot whose seal
    /// is not that attempt's, or that has none, is on a maker the attempt never
    /// sealed: the session's maker was retired and another created while the
    /// cursor was read. Nothing kept the slot out of this maker across that
    /// read, and a seal standing here belongs to an attempt made on this maker,
    /// so the reading yields no count and the seal is left as it is.
    pub(in crate::consensus) fn finish_finalize(
        &mut self,
        slot: SlotId,
        attempt: FinalizeAttempt,
        reading: ForwardGateReading,
        accepts_gapped_count: bool,
    ) -> FinalizeOutcome {
        if self.finalizing_drops.get(&slot) != Some(&DropSeal::Reading(attempt)) {
            return FinalizeOutcome::RejectedNoCursor;
        }
        let sealed = match reading {
            ForwardGateReading::Count(count) => Some((count, Vec::new())),
            ForwardGateReading::Gapped { count, above } if accepts_gapped_count => {
                Some((count, above))
            }
            ForwardGateReading::NeverForwarded if self.home_forwarded_nothing(slot) => {
                Some((0, Vec::new()))
            }
            ForwardGateReading::NeverForwarded
            | ForwardGateReading::Gapped { .. }
            | ForwardGateReading::Unsound => None,
        };
        match sealed {
            Some((final_turn_count, forwarded_above_count)) => {
                self.note_departure(
                    slot,
                    DepartureStamps {
                        final_turn_count: Some(final_turn_count),
                        finalized: true,
                        ..DepartureStamps::default()
                    },
                    LEAVE_REASON_DROPPED,
                    None,
                );
                if let Some(departure) = self.departures.get_mut(&slot) {
                    departure
                        .sealed_above_count
                        .clone_from(&forwarded_above_count);
                }
                self.finalizing_drops.insert(slot, DropSeal::Counted);
                FinalizeOutcome::Finalized {
                    final_turn_count,
                    forwarded_above_count,
                }
            }
            None => {
                self.finalizing_drops.remove(&slot);
                FinalizeOutcome::RejectedNoCursor
            }
        }
    }

    /// Stamps the home's sealed count, with the finalization proof, onto the
    /// departure of `slot` that the authority is about to decide, so the leave
    /// carries it (see [`commit_leave`](Self::commit_leave)). `epoch` is the
    /// connection generation the count was sealed for.
    ///
    /// Returns `false`, changing nothing, when the slot's link is up or its
    /// departure is of another generation: the count describes a departure
    /// this maker no longer holds, and stamping it would turn a connected
    /// slot, or a later drop of it, into one departed at that count.
    pub(in crate::consensus) fn stamp_finalized_count(
        &mut self,
        slot: SlotId,
        epoch: Option<u64>,
        final_turn_count: u64,
    ) -> bool {
        if self.connection_is_up(slot) || self.departure_epoch(slot) != epoch {
            return false;
        }
        self.record_departure(
            slot,
            DepartureStamps {
                final_turn_count: Some(final_turn_count),
                finalized: true,
                ..DepartureStamps::default()
            },
            LEAVE_REASON_DROPPED,
        );
        true
    }

    /// Whether this relay knows first-hand that none of `slot`'s turns ever
    /// entered the game, so that a forward gate with no record of the slot
    /// is a count of zero rather than a gap in this relay's knowledge.
    ///
    /// The slot's home is its single ingress: every turn it originates enters
    /// the mesh through that home's forward gate, recorded before it is sent
    /// on. That makes an empty gate exact only on a home that has been the
    /// slot's single ingress for the whole session: strictly homed here since
    /// this maker's creation, never gained by a rehome or seeded by a resumed
    /// descriptor (`rehomed_homes`). The maker's own record of home turns
    /// forwarded (`forwarded_slots`), which lives as long as the session's
    /// descriptor rather than as long as the gate's per-session state, must
    /// agree, and so must the departure record: a slot that ever produced a
    /// framed turn forwarded it here. Any disagreement leaves the count
    /// unknown.
    ///
    /// Nothing can arrive after the answer: the slot's link is down, its turns
    /// are handled inline by that link's task, and the finalization seal
    /// refuses any new one.
    fn home_forwarded_nothing(&self, slot: SlotId) -> bool {
        self.strictly_homes(slot)
            && !self.rehomed_homes.contains(&slot)
            && !self.forwarded_slots.contains(&slot)
            && self
                .departures
                .get(&slot)
                .is_some_and(|departure| departure.last_frame.is_none())
    }
}
