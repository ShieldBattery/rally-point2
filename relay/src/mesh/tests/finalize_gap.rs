//! The drop-finalization handshake over a hole in the home's forward gate: the
//! home sealing its gap-free count with the exact receipts it holds above the
//! hole, and the authority excusing those receipts and no others.

use super::*;

use rally_point_proto::messages::ForwardedSeqRun;

const SUBJECT: SlotId = SlotId(FINALIZE_SUBJECT_SLOT);

/// The wire run of seqs `first..=last`.
fn run(first: u64, last: u64) -> ForwardedSeqRun {
    ForwardedSeqRun { first, last }
}

/// A request from an authority that cannot act on a count below receipts
/// above a gap (a build that predates `accepts_gapped_count`) to a home whose
/// gate holds one of the slot's turns above a gap: the home refuses to seal,
/// since that authority would refuse any count below the receipt, and a seal
/// would only lock out the reconnect whose resend could fill the gap.
#[test]
fn the_home_refuses_a_gapped_count_to_an_authority_that_cannot_accept_it() {
    let fixture = gapped_home(&[0, 1, 2, 5]);
    let (_echo_fwd_rx, mut ctl_rx) = register_link_channels(&fixture.mesh.links, &fixture.key);

    fixture.dispatch(finalize_request_accepting(&fixture, false));
    assert_eq!(
        home_answer(&mut ctl_rx),
        (FINALIZE_OUTCOME_REJECTED_NO_CURSOR, None),
    );
    assert!(
        matches!(
            fixture
                .mesh
                .session
                .decision_makers
                .resolve_reconnect(&fixture.key, SUBJECT, None, true, || {})
                .admission,
            crate::consensus::ReconnectAdmission::Admitted { .. }
        ),
        "no seal is left behind to refuse the slot's reconnect",
    );
}

/// The home of a slot whose link died during loss, asked by an authority that
/// accepts a gapped count, seals the gap-free prefix and lists its receipts
/// above the gap, and a repeat request (even one that does not accept a gapped
/// count) answers the same, with the seal still refusing a reconnect. The
/// authority, holding the same receipts above the hole, decides the leave at
/// the prefix count.
#[test]
fn a_hole_in_the_homes_gate_finalizes_at_the_prefix_count() {
    let home = gapped_home(&[0, 1, 2, 5, 6, 9]);
    let (_home_fwd, mut home_ctl) = register_link_channels(&home.mesh.links, &home.key);

    home.dispatch(finalize_request(&home));
    let result = home_result(&mut home_ctl);
    assert_eq!(result.outcome, FINALIZE_OUTCOME_FINALIZED);
    assert_eq!(result.final_turn_count, Some(3));
    assert_eq!(result.forwarded_above_count, [run(5, 6), run(9, 9)]);

    home.dispatch(finalize_request_accepting(&home, false));
    assert_eq!(
        home_result(&mut home_ctl),
        result,
        "the repeat answers from the seal, whatever it accepts",
    );
    assert!(
        !matches!(
            home.mesh
                .session
                .decision_makers
                .resolve_reconnect(&home.key, SUBJECT, None, true, || {})
                .admission,
            crate::consensus::ReconnectAdmission::Admitted { .. }
        ),
        "the seal stands against the slot's reconnect",
    );

    let authority = gapped_authority(&[0, 1, 2, 5, 6, 9]);
    let (_reg, mut survivor) = authority.survivor();
    authority.dispatch(result_frame(&authority, result));
    let leave = survivor
        .try_recv_leave()
        .expect("the authority decides on the gapped count");
    assert_eq!(leave.final_turn_count, Some(3));
    assert!(leave.finalized);
    assert!(
        !authority
            .mesh
            .session
            .drop_holds
            .is_pending(&authority.key, SUBJECT),
        "the hold was claimed by the decide",
    );
}

/// An authority whose own gate holds the turn at a gapped count refuses it:
/// that turn never entered the mesh through the sealed home, so it entered
/// through an ingress the seal did not cover.
#[test]
fn the_authority_refuses_a_gapped_count_whose_turn_it_holds() {
    let authority = gapped_authority(&[0, 1, 2, 3, 5]);
    let (_reg, mut survivor) = authority.survivor();

    authority.dispatch(gapped_result(&authority, 3, vec![run(5, 6)]));
    assert_stale(&authority, &mut survivor);
}

/// An authority holding a receipt past every run the home listed refuses the
/// gapped count: the home never forwarded that turn before its seal.
#[test]
fn the_authority_refuses_a_gapped_count_below_a_receipt_past_the_homes_runs() {
    let authority = gapped_authority(&[0, 1, 2, 5, 7]);
    let (_reg, mut survivor) = authority.survivor();

    authority.dispatch(gapped_result(&authority, 3, vec![run(5, 6)]));
    assert_stale(&authority, &mut survivor);
}

/// The home sealed 0-2 below its receipt of 6; the authority also holds 5,
/// which the home never recorded although it sits below the home's highest
/// receipt. That turn entered through another ingress, so the count is stale.
#[test]
fn the_authority_refuses_a_gapped_count_below_a_receipt_the_home_never_recorded() {
    let home = gapped_home(&[0, 1, 2, 6]);
    let (_home_fwd, mut home_ctl) = register_link_channels(&home.mesh.links, &home.key);
    home.dispatch(finalize_request(&home));
    let result = home_result(&mut home_ctl);
    assert_eq!(result.final_turn_count, Some(3));
    assert_eq!(result.forwarded_above_count, [run(6, 6)]);

    let authority = gapped_authority(&[0, 1, 2, 5, 6]);
    let (_reg, mut survivor) = authority.survivor();
    authority.dispatch(result_frame(&authority, result));
    assert_stale(&authority, &mut survivor);
}

/// The old home seals 0-2 below its receipt of 6. The slot then comes back
/// on a replacement home under a new generation and sends 5, 3 and 4; seq 5
/// reaches the authority before the old home's answer does, and before any
/// word of the reconnect. The authority must refuse the old count: deciding
/// the leave at 3 would let its survivor consume 3 and 4 once they arrive.
#[test]
fn a_replacement_homes_turn_inside_the_sealed_homes_span_refuses_its_count() {
    use crate::consensus::{Authority, MakerSync, ReconnectAdmission};

    let old = finalize_fixture(Authority::Peer, &[1], PeerDrop::Recorded(Some(7)));
    let replacement = finalize_fixture(Authority::Peer, &[2], PeerDrop::Recorded(Some(7)));
    let authority = finalize_fixture(Authority::SelfRelay, &[0], PeerDrop::Recorded(Some(7)));
    for fixture in [&old, &replacement, &authority] {
        fixture
            .mesh
            .session
            .decision_makers
            .note_slot_started(&fixture.key, SlotId(0));
        for seq in [0, 1, 2, 6] {
            let _ = mark_seen(&fixture.mesh.seen, &fixture.key, SUBJECT, seq);
        }
    }
    let (_reg, mut survivor) = authority.survivor();

    let (_old_fwd, mut old_ctl) = register_link_channels(&old.mesh.links, &old.key);
    old.dispatch(MeshControlFrame {
        session: old.key.session.0,
        kind: Some(mesh_control_frame::Kind::FinalizeDrop(FinalizeDrop {
            slot: u32::from(FINALIZE_SUBJECT_SLOT),
            connection_epoch: Some(7),
            accepts_gapped_count: true,
        })),
    });
    let result = home_result(&mut old_ctl);
    assert_eq!(result.final_turn_count, Some(3));
    assert_eq!(result.forwarded_above_count, [run(6, 6)]);

    // The replacement learns it homes the subject, and admits the subject's
    // next generation, before the authority hears of either.
    let _ = replacement.mesh.session.decision_makers.sync_maker(
        &replacement.key,
        MakerSync {
            homed_slots: [SlotId(1), SlotId(2)].into(),
            held_slots: [SUBJECT].into(),
            resumed_departed: Some(&[]),
            finalized_drops: true,
            ..MakerSync::new(
                rally_point_proto::control::BufferBounds::new(0, 20).unwrap(),
                Authority::Peer,
            )
        },
    );
    assert!(matches!(
        replacement
            .mesh
            .session
            .admit_reconnect(&replacement.key, SUBJECT, Some(8)),
        ReconnectAdmission::Admitted { reinstated: true }
    ));
    let (mut replacement_turns, _replacement_ctl) =
        register_link_channels(&replacement.mesh.links, &replacement.key);
    for seq in [5, 3, 4] {
        forward_client_turn(
            &replacement.sessions,
            &replacement.mesh,
            &replacement.key,
            SUBJECT,
            Payload {
                seq,
                slot: u32::from(FINALIZE_SUBJECT_SLOT),
                game_frame_count: Some(40),
                ..Default::default()
            },
        );
    }
    let mut relay_next_turn = || {
        let (_, payload) = replacement_turns
            .try_recv()
            .expect("the replacement forwarded a turn");
        deliver_mesh_turn(
            &authority.sessions,
            &authority.mesh,
            &authority.key,
            SUBJECT,
            payload,
            RelayId(8),
        );
        survivor
            .try_recv_forward()
            .expect("the authority delivers the turn")
            .seq
    };

    assert_eq!(relay_next_turn(), 5);
    authority.dispatch(result_frame(&authority, result));
    assert_eq!(relay_next_turn(), 3);
    assert_eq!(relay_next_turn(), 4);
    assert!(
        survivor.try_recv_leave().is_none(),
        "a count stale by a turn only the replacement sent decides nothing",
    );
}

/// Runs that break the wire contract are read as none, so the authority
/// applies the strict rule and refuses a count it holds any receipt past,
/// even receipts the runs claim to cover. Well-formed runs for the same
/// receipts are then accepted.
#[test]
fn malformed_runs_in_a_result_are_read_as_none() {
    let authority = gapped_authority(&[0, 1, 2, 5, 6, 9]);
    let (_reg, mut survivor) = authority.survivor();

    for malformed in [
        vec![run(9, 9), run(5, 6)],
        vec![run(5, 6), run(5, 6), run(9, 9)],
        vec![run(3, 6), run(9, 9)],
        vec![run(2, 6), run(9, 9)],
        vec![run(6, 5), run(9, 9)],
        vec![run(5, 6), run(7, 9)],
    ] {
        authority.dispatch(gapped_result(&authority, 3, malformed.clone()));
        assert!(
            survivor.try_recv_leave().is_none(),
            "{malformed:?} excuses nothing",
        );
        assert!(
            authority
                .mesh
                .session
                .drop_holds
                .is_pending(&authority.key, SUBJECT),
            "the hold survives {malformed:?}",
        );
    }

    authority.dispatch(gapped_result(&authority, 3, vec![run(5, 6), run(9, 9)]));
    let leave = survivor
        .try_recv_leave()
        .expect("well-formed runs covering every receipt decide the leave");
    assert_eq!(leave.final_turn_count, Some(3));
}

/// Asserts `authority` refused the gapped count it was just sent: no leave
/// reached its survivor and the drop is still held.
fn assert_stale(authority: &FinalizeFixture, survivor: &mut routing::SlotInbox) {
    assert!(
        survivor.try_recv_leave().is_none(),
        "a stale count decides nothing",
    );
    assert!(
        authority
            .mesh
            .session
            .drop_holds
            .is_pending(&authority.key, SUBJECT),
        "the hold survives the stale count",
    );
}

/// A home that has strictly homed the subject since the session began, whose
/// game ran (the subject's departure is framed), and whose forward gate holds
/// `receipts` of the subject's turns.
fn gapped_home(receipts: &[u64]) -> FinalizeFixture {
    let fixture = finalize_fixture(
        crate::consensus::Authority::Peer,
        &[FINALIZE_SUBJECT_SLOT],
        PeerDrop::Untouched,
    );
    fixture
        .mesh
        .session
        .decision_makers
        .note_peer_slot_started(&fixture.key, SlotId(0));
    fixture.mesh.session.decision_makers.record_departure(
        &fixture.key,
        SUBJECT,
        crate::consensus::DepartureStamps {
            last_frame: Some(rally_point_proto::ids::GameFrameCount(40)),
            ..crate::consensus::DepartureStamps::default()
        },
        crate::consensus::LEAVE_REASON_DROPPED,
    );
    for &seq in receipts {
        let _ = mark_seen(&fixture.mesh.seen, &fixture.key, SUBJECT, seq);
    }
    fixture
}

/// The session authority, its survivor's game loop running and the subject's
/// drop held, whose forward gate holds `receipts` of the subject's turns.
fn gapped_authority(receipts: &[u64]) -> FinalizeFixture {
    let fixture = finalize_fixture(crate::consensus::Authority::SelfRelay, &[0], PeerDrop::Held);
    fixture
        .mesh
        .session
        .decision_makers
        .note_slot_started(&fixture.key, SlotId(0));
    for &seq in receipts {
        let _ = mark_seen(&fixture.mesh.seen, &fixture.key, SUBJECT, seq);
    }
    fixture
}

/// The home's epoch-less FINALIZED answer for the subject slot, sealed at
/// `count` below the receipts `above` lists.
fn gapped_result(
    fixture: &FinalizeFixture,
    count: u64,
    above: Vec<ForwardedSeqRun>,
) -> MeshControlFrame {
    result_frame(
        fixture,
        FinalizeDropResult {
            slot: u32::from(FINALIZE_SUBJECT_SLOT),
            connection_epoch: None,
            outcome: FINALIZE_OUTCOME_FINALIZED,
            final_turn_count: Some(count),
            forwarded_above_count: above,
        },
    )
}
