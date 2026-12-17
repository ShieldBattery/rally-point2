//! Overlapping finalization requests for one slot: the registry lock is
//! released around the cursor read, so a second request can arrive while the
//! first holds the seal, and only the attempt that installed it may stamp a
//! count under it or lift it.

use super::*;

/// The dropped slot under finalization.
const SUBJECT: SlotId = SlotId(1);

/// A home gate holding seqs 0-2 and 6: a count of 3 below one receipt above
/// the gap.
fn gapped_read() -> ForwardGateReading {
    ForwardGateReading::Gapped {
        count: 3,
        above: vec![SeqRun { first: 6, last: 6 }],
    }
}

/// The count the gapped gate seals for a requester that accepts it.
fn sealed_at_three() -> FinalizeOutcome {
    FinalizeOutcome::Finalized {
        final_turn_count: 3,
        forwarded_above_count: vec![SeqRun { first: 6, last: 6 }],
    }
}

/// The authority, strictly homing the subject, whose subject played and then
/// dropped under connection generation 7.
fn dropped_under_generation_seven(k: &SessionKey) -> DecisionMakers {
    let makers = new_decision_makers();
    create_dropped_maker(&makers, k);
    makers
}

/// Creates the session's maker on `makers` in the state
/// [`dropped_under_generation_seven`] describes.
fn create_dropped_maker(makers: &DecisionMakers, k: &SessionKey) {
    let _ = makers.sync_maker(
        k,
        MakerSync {
            homed_slots: [SUBJECT].into(),
            finalized_drops: true,
            ..MakerSync::new(bounds(0, 20), Authority::SelfRelay)
        },
    );
    makers.observe_frame(k, SlotId(0), GameFrameCount(40));
    makers.observe_frame(k, SUBJECT, GameFrameCount(50));
    assert!(makers.activate_connection_epoch(k, SUBJECT, 7));
    assert!(makers.record_departure_for_epoch(
        k,
        SUBJECT,
        DepartureStamps::default(),
        LEAVE_REASON_DROPPED,
        Some(7),
    ));
}

/// Runs a finalization for generation 7 that, between its seal and its
/// cursor read, meets a second request for the same slot. Returns the outer
/// request's answer, then the inner one's.
fn overlapping_requests(
    makers: &DecisionMakers,
    k: &SessionKey,
    outer_accepts_gapped_count: bool,
    inner_accepts_gapped_count: bool,
) -> (FinalizeOutcome, FinalizeOutcome) {
    let mut inner = None;
    let outer = makers.finalize_drop(k, SUBJECT, Some(7), outer_accepts_gapped_count, || {
        inner = Some(makers.finalize_drop(
            k,
            SUBJECT,
            Some(7),
            inner_accepts_gapped_count,
            gapped_read,
        ));
        gapped_read()
    });
    (outer, inner.expect("the outer request read the cursor"))
}

/// Whether a reconnect under generation 8 is admitted.
fn next_generation_admitted(makers: &DecisionMakers, k: &SessionKey) -> bool {
    matches!(
        makers
            .resolve_reconnect(k, SUBJECT, Some(8), true, || {})
            .admission,
        ReconnectAdmission::Admitted { .. }
    )
}

/// Whether the subject's drop is sealed against readmission.
fn sealed(makers: &DecisionMakers, k: &SessionKey) -> bool {
    makers
        .lock()
        .get(k)
        .unwrap()
        .finalizing_drops
        .contains_key(&SUBJECT)
}

/// An attempt that cannot accept the gapped count holds the seal when one that
/// could arrives. The second is turned away without touching the seal; the
/// first, finding no count it may seal, lifts its own. Nothing was finalized,
/// so the slot's next generation is admitted, and without a reconnect a fresh
/// request that accepts the gapped count finalizes at the count.
#[test]
fn a_request_meeting_a_seal_mid_read_is_turned_away_and_the_owner_lifts_its_own() {
    let k = key();
    let makers = dropped_under_generation_seven(&k);
    let (outer, inner) = overlapping_requests(&makers, &k, false, true);
    assert_eq!(
        inner,
        FinalizeOutcome::RejectedNoCursor,
        "the request arriving mid-read is turned away",
    );
    assert_eq!(outer, FinalizeOutcome::RejectedNoCursor);
    assert!(!sealed(&makers, &k), "the owner lifted its seal");
    assert!(
        next_generation_admitted(&makers, &k),
        "nothing was finalized, so the slot may come back",
    );

    let makers = dropped_under_generation_seven(&k);
    let _ = overlapping_requests(&makers, &k, false, true);
    assert_eq!(
        makers.finalize_drop(&k, SUBJECT, Some(7), true, gapped_read),
        sealed_at_three(),
        "a fresh request finds the seal free",
    );
}

/// An attempt that accepts the gapped count holds the seal when one that
/// cannot arrives. The second is turned away and lifts nothing, so the count
/// the first finalizes keeps its seal: the next generation is refused, and a
/// later request that cannot accept a gapped count gets the recorded answer
/// with the seal still standing.
#[test]
fn a_request_turned_away_mid_read_never_lifts_the_seal_a_finalized_count_rests_on() {
    let k = key();
    let makers = dropped_under_generation_seven(&k);
    let (outer, inner) = overlapping_requests(&makers, &k, true, false);
    assert_eq!(inner, FinalizeOutcome::RejectedNoCursor);
    assert_eq!(outer, sealed_at_three());
    assert!(sealed(&makers, &k), "the finalized count keeps its seal");
    assert!(
        !next_generation_admitted(&makers, &k),
        "the sealed slot's next generation is refused",
    );

    assert_eq!(
        makers.finalize_drop(&k, SUBJECT, Some(7), false, || {
            unreachable!("a recorded count is answered without reading the gate")
        }),
        sealed_at_three(),
        "a repeat answers the recorded count, whatever it accepts",
    );
    assert!(sealed(&makers, &k));
    assert!(!next_generation_admitted(&makers, &k));
}

/// The seal a completed finalization leaves standing is not a busy one: a
/// repeat request still answers the recorded count and receipts, before and
/// after the leave is decided.
#[test]
fn a_repeat_after_a_completed_finalization_answers_the_recorded_count() {
    let k = key();
    let makers = dropped_under_generation_seven(&k);
    assert_eq!(
        makers.finalize_drop(&k, SUBJECT, Some(7), true, gapped_read),
        sealed_at_three(),
    );
    for accepts_gapped_count in [true, false] {
        assert_eq!(
            makers.finalize_drop(&k, SUBJECT, Some(7), accepts_gapped_count, || {
                unreachable!("a recorded count is answered without reading the gate")
            }),
            sealed_at_three(),
        );
    }

    let leave = makers
        .decide_leave(&k, SUBJECT, LEAVE_REASON_DROPPED)
        .expect("the sealed count commits");
    assert_eq!(leave.final_turn_count, Some(3));
    assert_eq!(
        makers.finalize_drop(&k, SUBJECT, Some(7), false, || {
            unreachable!("a decided leave is answered without reading the gate")
        }),
        sealed_at_three(),
    );
}

/// The session's maker is retired and another created while an attempt reads
/// the cursor. The new maker never sealed the slot, so the attempt stamps no
/// count on it: the answer is a refusal and the new maker holds no finalized
/// record a later request could be answered from.
#[test]
fn an_attempt_whose_maker_was_replaced_mid_read_stamps_no_count() {
    let k = key();
    let makers = dropped_under_generation_seven(&k);
    let outcome = makers.finalize_drop(&k, SUBJECT, Some(7), true, || {
        makers.deregister_maker(&k);
        let _ = makers.sync_maker(
            &k,
            MakerSync {
                homed_slots: [SUBJECT].into(),
                finalized_drops: true,
                ..MakerSync::new(bounds(0, 20), Authority::SelfRelay)
            },
        );
        gapped_read()
    });
    assert_eq!(outcome, FinalizeOutcome::RejectedNoCursor);
    assert!(!sealed(&makers, &k));
    let registry = makers.lock();
    let maker = registry.get(&k).unwrap();
    assert!(
        maker
            .departures
            .get(&SUBJECT)
            .is_none_or(|departure| !departure.finalized),
        "no count was stamped on a maker that never sealed the slot",
    );
}

/// The session's maker is retired and another created while an attempt reads
/// the cursor, and a second attempt finalizes the slot on the new maker before
/// the first returns with no count. The first attempt's seal was the retired
/// maker's, so it lifts nothing: the count finalized on the new maker keeps its
/// seal, and the slot's next generation is refused.
#[test]
fn an_attempt_from_a_replaced_maker_never_lifts_the_new_makers_seal() {
    let k = key();
    let makers = dropped_under_generation_seven(&k);
    let outcome = makers.finalize_drop(&k, SUBJECT, Some(7), true, || {
        makers.deregister_maker(&k);
        create_dropped_maker(&makers, &k);
        assert_eq!(
            makers.finalize_drop(&k, SUBJECT, Some(7), true, gapped_read),
            sealed_at_three(),
        );
        ForwardGateReading::Unsound
    });
    assert_eq!(outcome, FinalizeOutcome::RejectedNoCursor);
    assert!(sealed(&makers, &k), "the new maker's count keeps its seal");
    assert!(!next_generation_admitted(&makers, &k));
    assert_eq!(
        makers.finalize_drop(&k, SUBJECT, Some(7), true, || {
            unreachable!("a recorded count is answered without reading the gate")
        }),
        sealed_at_three(),
    );
}

/// A claim taken on a retired maker meets the new maker's own attempt still
/// reading the cursor. Whatever the retired maker's attempt read, it neither
/// stamps a count under the new maker's seal nor lifts it, and the new maker's
/// attempt goes on to finalize under its own claim.
#[test]
fn a_claim_from_a_retired_maker_does_nothing_to_a_seal_mid_read() {
    let k = key();
    let retired = dropped_under_generation_seven(&k);
    let stale = retired
        .lock()
        .get_mut(&k)
        .unwrap()
        .seal_for_finalize(SUBJECT, Some(7))
        .expect("the retired maker's seal is installed");

    let makers = dropped_under_generation_seven(&k);
    let mut registry = makers.lock();
    let maker = registry.get_mut(&k).unwrap();
    let own = maker
        .seal_for_finalize(SUBJECT, Some(7))
        .expect("the new maker's seal is installed");
    for reading in [ForwardGateReading::Count(9), ForwardGateReading::Unsound] {
        assert_eq!(
            maker.finish_finalize(SUBJECT, stale, reading, true),
            FinalizeOutcome::RejectedNoCursor,
        );
        assert!(
            maker.finalizing_drops.contains_key(&SUBJECT),
            "the seal mid-read is left standing",
        );
        assert!(!maker.departures[&SUBJECT].finalized);
    }
    assert_eq!(
        maker.finish_finalize(SUBJECT, own, gapped_read(), true),
        sealed_at_three(),
    );
}
