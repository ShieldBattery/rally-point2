//! The drop-finalization handshake's mesh control-frame arms, split out of the
//! main dispatch: the home relay sealing a dropped slot's exact turn count, the
//! authority acting on the answer, and the home evicting a slot a rollback
//! verdict named, which ends in that same handshake.

use rally_point_proto::ids::SlotId;
use rally_point_proto::messages::{EvictSlot, FinalizeDrop, FinalizeDropResult, ForwardedSeqRun};

use crate::consensus::{MAX_FORWARDED_RUNS, SeqRun};
use crate::key::SessionKey;
use crate::routing;

use super::{
    FINALIZE_OUTCOME_FINALIZED, FINALIZE_OUTCOME_REJECTED_LIVE,
    FINALIZE_OUTCOME_REJECTED_NO_CURSOR, MeshState, fan_out_finalize_drop_result,
};

/// The authority's request that this slot's home finalize its drop, answered
/// with a broadcast result. A relay that does not strictly home the slot, or
/// whose session does not run the handshake at all, stays silent.
pub(super) fn dispatch_finalize_drop(request: FinalizeDrop, key: &SessionKey, mesh: &MeshState) {
    let session_id = key.session;
    let Ok(slot) = u8::try_from(request.slot).map(SlotId) else {
        tracing::warn!(
            session = session_id.0,
            slot = request.slot,
            "mesh FinalizeDrop names a slot id out of range; dropping",
        );
        return;
    };
    // The authority's request that this slot's home finalize its drop.
    // Only the relay whose descriptor STRICTLY homes the slot answers
    // (an open fallback would have every relay finalize with its own,
    // different cursor), and only in a session whose descriptor runs
    // the handshake at all. Everyone else stays silent — the request
    // was broadcast, so the one home is among the receivers.
    if !mesh.session.decision_makers.finalized_drops_enabled(key)
        || !mesh.session.decision_makers.strictly_homes(key, slot)
    {
        return;
    }
    // A refusal for want of a cursor is the fail-closed branch: the drop
    // stays undecided (survivors remain stalled and may retry), never a
    // frame fallback.
    let outcome = routing::finalize_home_drop(
        mesh,
        key,
        slot,
        request.connection_epoch,
        request.accepts_gapped_count,
    );
    tracing::info!(
        tenant = key.tenant.as_ref(),
        session = session_id.0,
        slot = slot.0,
        %outcome,
        "home-side drop finalization evaluated",
    );
    fan_out_finalize_drop_result(&mesh.links, key, slot, request.connection_epoch, outcome);
}

/// The home's finalization outcome, acted on only by the session authority in a
/// handshake-enabled session, and only while it still describes the departure
/// this relay currently holds.
pub(super) fn dispatch_finalize_drop_result(
    result: FinalizeDropResult,
    sessions: &routing::Sessions,
    key: &SessionKey,
    mesh: &MeshState,
) {
    let session_id = key.session;
    let Ok(slot) = u8::try_from(result.slot).map(SlotId) else {
        tracing::warn!(
            session = session_id.0,
            slot = result.slot,
            "mesh FinalizeDropResult names a slot id out of range; dropping",
        );
        return;
    };
    // The home's answer. Only the session authority acts on it (the
    // broadcast reaches everyone; a non-authority has no decide to
    // make), and only in a handshake-enabled session.
    if !mesh.session.decision_makers.is_authority(key)
        || !mesh.session.decision_makers.finalized_drops_enabled(key)
    {
        return;
    }
    // Bind the answer to the departure this relay currently holds: a
    // result that survived a partition or a slow link can describe a
    // generation the slot has since moved past (it reconnected to a
    // new home and dropped again), and its count then stops short of
    // turns survivors already consumed. The echoed epoch must match
    // the current record's — a reconnect clears the record (epoch
    // reads `None`) and a re-drop records the newer generation, so
    // either drift rejects the stale answer here; the requester's
    // next honored drop request re-asks with the current epoch.
    if result.connection_epoch != mesh.session.decision_makers.departure_epoch(key, slot) {
        tracing::warn!(
            tenant = key.tenant.as_ref(),
            session = session_id.0,
            slot = slot.0,
            result_epoch = ?result.connection_epoch,
            "drop-finalization result names a stale connection generation; ignoring",
        );
        return;
    }
    match (result.outcome, result.final_turn_count) {
        (FINALIZE_OUTCOME_FINALIZED, Some(final_turn_count)) => {
            // Runs that break the wire contract excuse nothing: read as
            // none, the staleness check refuses the count if this relay holds
            // any receipt at or past it, the fail-closed direction.
            let home_above = forwarded_runs(final_turn_count, &result.forwarded_above_count)
                .unwrap_or_else(|| {
                    tracing::warn!(
                        tenant = key.tenant.as_ref(),
                        session = session_id.0,
                        slot = slot.0,
                        final_turn_count,
                        runs = result.forwarded_above_count.len(),
                        "drop-finalization result lists malformed runs above its count; reading it as listing none",
                    );
                    Vec::new()
                });
            routing::complete_finalized_drop(
                sessions,
                mesh,
                key,
                slot,
                result.connection_epoch,
                final_turn_count,
                &home_above,
            );
            // The decide may have been the last undecided departure
            // deferring this relay's session-emptied close.
            routing::maybe_close_emptied_session(sessions, mesh, key);
        }
        (FINALIZE_OUTCOME_REJECTED_LIVE, _) => {
            tracing::info!(
                tenant = key.tenant.as_ref(),
                session = session_id.0,
                slot = slot.0,
                "drop finalization rejected; the slot has a live generation",
            );
        }
        (FINALIZE_OUTCOME_REJECTED_NO_CURSOR, _) => {
            tracing::warn!(
                tenant = key.tenant.as_ref(),
                session = session_id.0,
                slot = slot.0,
                "drop finalization rejected with no gap-free cursor; the drop stays                          undecided",
            );
            mesh.session.decision_makers.flight_recorder().record(
                key,
                crate::observability::flight_recorder::FlightEvent::DropFinalizeRejected {
                    slot: slot.0,
                    no_cursor: true,
                },
            );
        }
        (outcome, count) => {
            tracing::warn!(
                tenant = key.tenant.as_ref(),
                session = session_id.0,
                slot = slot.0,
                outcome,
                ?count,
                "unrecognized drop-finalization outcome; ignoring",
            );
        }
    }
}

/// The receipts a FINALIZED result lists above its count `final_turn_count`,
/// or `None` when the list breaks the wire contract: every run has `first <=
/// last`, the runs ascend with a gap between each and the next (disjoint and
/// maximal), the first starts strictly above the count, and there are at most
/// [`MAX_FORWARDED_RUNS`] of them. The list is peer input, and the staleness
/// check's single ordered walk over it is only exact for runs that keep this
/// shape; a run covering the count would excuse the one receipt that always
/// proves a count stale.
fn forwarded_runs(final_turn_count: u64, wire: &[ForwardedSeqRun]) -> Option<Vec<SeqRun>> {
    if wire.len() > MAX_FORWARDED_RUNS {
        return None;
    }
    // The lowest seq the next run may start at; `None` once no seq is left
    // above the previous run's gap.
    let mut lowest = final_turn_count.checked_add(1);
    let mut runs = Vec::with_capacity(wire.len());
    for run in wire {
        if run.first < lowest? || run.last < run.first {
            return None;
        }
        lowest = run.last.checked_add(2);
        runs.push(SeqRun {
            first: run.first,
            last: run.last,
        });
    }
    Some(runs)
}

/// The authority's order to evict a slot its rollback verdict named. Every
/// relay notes which step named it, so its state hash comparator takes the slot
/// out from that step on, as the authority's did, and passes an order that is
/// news to it on to its peers. Only the relay whose
/// descriptor strictly homes the slot acts on its link: it marks the slot
/// evicted, which refuses every later dial for it, and only then closes its
/// link, so a dial racing the close cannot reinstate it. The drop is finalized
/// once the link is down (see `routing::end_desynced_slot_link`).
pub(super) fn dispatch_evict_slot(
    evict: EvictSlot,
    sessions: &routing::Sessions,
    key: &SessionKey,
    mesh: &MeshState,
) {
    let Ok(slot) = u8::try_from(evict.slot).map(SlotId) else {
        tracing::warn!(
            session = key.session.0,
            slot = evict.slot,
            "mesh EvictSlot names a slot id out of range; dropping",
        );
        return;
    };
    // An order this relay didn't know yet goes on to every other peer, before the home closes the
    // link, so it doesn't depend on the authority's own link to each relay: one that missed it
    // hears it from the rest, ahead of the departure that follows the eviction. Old news stops
    // here, so the relaying ends.
    if mesh
        .session
        .decision_makers
        .exclude_from_state_hashes(key, slot, evict.sync_ordinal)
    {
        crate::mesh::fan_out_evict_slot(&mesh.links, key, slot, evict.sync_ordinal);
    }
    // A Join restates every order a peer knows, so the home sees one it already acted on again.
    if mesh.session.decision_makers.eviction(key, slot)
        == Some(crate::consensus::EvictionCause::Desync)
    {
        return;
    }
    if !mesh.session.decision_makers.mark_desync_evicted(key, slot) {
        return;
    }
    routing::record_desync_eviction(
        mesh.session.decision_makers.flight_recorder(),
        key,
        slot,
        evict.sync_ordinal,
    );
    routing::end_desynced_slot_link(sessions, mesh, key, slot);
}
