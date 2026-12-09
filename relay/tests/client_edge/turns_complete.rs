//! The `turns_complete` stamp end to end: every packet a relay sends its own client in a rollback
//! session carries how many of every slot's turns the relay holds without a gap, so a stalled
//! client can tell its own downlink's lag from the session waiting on a player.

use std::sync::Arc;
use std::time::Duration;

use crate::helpers::*;
use rally_point_proto::control::{BufferBounds, SessionDescriptor, TenantId};
use rally_point_proto::ids::{SessionId, SlotId};
use rally_point_relay::consensus::{Authority, MakerSync};
use rally_point_relay::key::SessionKey;
use rally_point_transport::Link;

/// A rollback session over slots 0 and 1, both homed on a relay that is its authority.
fn rollback_relay(session: SessionId) -> (TestRelay, SessionKey, Tenant) {
    let tenant = make_default_tenant();
    let key = SessionKey {
        tenant: TenantId(TENANT.to_owned()),
        session,
    };
    let mesh = rally_point_relay::mesh::MeshState::default();
    let _ = mesh.session.decision_makers.sync_maker(
        &key,
        MakerSync {
            expected_slots: [SlotId(0), SlotId(1)].into(),
            homed_slots: [SlotId(0), SlotId(1)].into(),
            rollback: true,
            finalized_drops: true,
            ..MakerSync::new(BufferBounds::new(0, 20).unwrap(), Authority::SelfRelay)
        },
    );
    let relay = start_relay_with_mesh(registry_for_one(&tenant), mesh);
    (relay, key, tenant)
}

/// Receives on `link` until a packet stamps `count`, failing if none does within a few seconds.
/// Returns every stamp seen on the way, in arrival order.
async fn stamps_until(link: &mut Link, count: u64) -> Vec<u64> {
    let mut stamps = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let received = link.recv().await.expect("the link stays up");
            if let Some(stamp) = received.turns_complete {
                stamps.push(stamp);
                if stamp == count {
                    return;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no packet stamped {count}; saw {stamps:?}"));
    stamps
}

#[tokio::test]
async fn a_client_learns_how_many_of_every_slots_turns_its_relay_holds() {
    let session = SessionId(341);
    let (relay, key, tenant) = rollback_relay(session);
    let endpoint = client_endpoint(&relay.ca);
    let mut slots = Vec::new();
    for slot in 0..2 {
        slots.push(connect_slot(&endpoint, relay.addr, &tenant, session, SlotId(slot)).await);
    }
    wait_for_slots(&relay.sessions, &key, 2).await;

    // Slot 0 is ahead; slot 1, the one slot 0 waits on, has sent 6.
    for seq in 0..10 {
        slots[0]
            .send(Some(build_turn(0, seq, Some(10 + seq as u32))))
            .unwrap();
    }
    for seq in 0..6 {
        slots[1]
            .send(Some(build_turn(1, seq, Some(10 + seq as u32))))
            .unwrap();
    }
    let stamps = stamps_until(&mut slots[0], 6).await;
    assert!(
        stamps.iter().all(|&x| x <= 6),
        "never past slot 1: {stamps:?}"
    );

    for seq in 6..10 {
        slots[1]
            .send(Some(build_turn(1, seq, Some(10 + seq as u32))))
            .unwrap();
    }
    stamps_until(&mut slots[0], 10).await;
}

/// The game's turn cadence: roughly 24 turns a second.
const TURN_GAP: Duration = Duration::from_millis(40);

/// How often a relay link with no `turns_complete` count looks for one.
const TURNS_COMPLETE_LOOKUP_INTERVAL: Duration = Duration::from_millis(150);

/// What one client saw while it played a stretch of turns.
struct Played {
    /// The first `turns_complete` stamp it received, and how long into the
    /// stretch it came.
    first_stamp: Option<(u64, Duration)>,
    /// Packets from the relay that delivered no new turn. A healthy two-way
    /// stream gets none: the maintenance flush never fires.
    fresh_free: usize,
}

/// Plays `seqs` as `slot` at the game's cadence while receiving everything the
/// relay sends, returning once the last turn is sent.
async fn play(link: &mut Link, slot: u8, seqs: std::ops::Range<u64>) -> Played {
    let started = tokio::time::Instant::now();
    let mut seqs = seqs.into_iter();
    let mut ticks = tokio::time::interval(TURN_GAP);
    let mut played = Played {
        first_stamp: None,
        fresh_free: 0,
    };
    loop {
        tokio::select! {
            _ = ticks.tick() => match seqs.next() {
                Some(seq) => {
                    link.send(Some(build_turn(slot, seq, Some(10 + seq as u32))))
                        .unwrap();
                }
                None => return played,
            },
            received = link.recv() => {
                let received = received.expect("the link stays up");
                if received.fresh.is_empty() {
                    played.fresh_free += 1;
                }
                if let Some(stamp) = received.turns_complete {
                    played.first_stamp.get_or_insert((stamp, started.elapsed()));
                }
            }
        }
    }
}

/// Clients admitted before their session has a decision-maker start without the
/// shared count to stamp. When the rollback descriptor lands mid-game, on a
/// stream healthy enough that the relay's maintenance flush never fires, the
/// clients still start receiving `turns_complete` within about one lookup
/// interval, and it counts the turns forwarded before the descriptor too.
#[tokio::test]
async fn clients_admitted_before_the_descriptor_get_the_stamp_on_a_healthy_stream() {
    use rally_point_proto::ids::RelayId;
    use rally_point_relay::mesh::control::MeshControl;

    const BEFORE: u64 = 10;
    const AFTER: u64 = 25;
    let session = SessionId(342);
    let tenant = make_default_tenant();
    let key = SessionKey {
        tenant: TenantId(TENANT.to_owned()),
        session,
    };
    let relay = start_relay(registry_for_one(&tenant));
    // The same state the relay serves the session with, so the descriptor
    // below goes through the path a coordinator push takes.
    let control = MeshControl::new(RelayId(1), &relay.mesh, Arc::clone(&relay.sessions));
    let endpoint = client_endpoint(&relay.ca);
    let mut slot0 = connect_slot(&endpoint, relay.addr, &tenant, session, SlotId(0)).await;
    let mut slot1 = connect_slot(&endpoint, relay.addr, &tenant, session, SlotId(1)).await;
    wait_for_slots(&relay.sessions, &key, 2).await;
    assert!(
        relay
            .mesh
            .session
            .decision_makers
            .turns_complete_handle(&key)
            .is_none(),
        "both links were set up before the session had a decision-maker",
    );

    let (before0, before1) = tokio::join!(
        play(&mut slot0, 0, 0..BEFORE),
        play(&mut slot1, 1, 0..BEFORE),
    );
    assert!(before0.first_stamp.is_none() && before1.first_stamp.is_none());

    control.apply_descriptor(&SessionDescriptor {
        rollback: true,
        expected_slots: vec![SlotId(0), SlotId(1)],
        homed_slots: vec![SlotId(0), SlotId(1)],
        ..descriptor(TENANT, session)
    });

    let (after0, after1) = tokio::join!(
        play(&mut slot0, 0, BEFORE..BEFORE + AFTER),
        play(&mut slot1, 1, BEFORE..BEFORE + AFTER),
    );
    for (slot, before, after) in [(0, &before0, &after0), (1, &before1, &after1)] {
        assert_eq!(
            before.fresh_free + after.fresh_free,
            0,
            "slot {slot}: the stream was not healthy enough to keep the flush resting",
        );
        let (stamp, at) = after.first_stamp.unwrap_or_else(|| {
            panic!("slot {slot}: no turns_complete stamp in {AFTER} turns after the descriptor")
        });
        assert!(
            stamp >= BEFORE,
            "slot {slot}: the stamp {stamp} misses the turns forwarded before the descriptor",
        );
        // One lookup interval, plus a turn to carry it and slack for a loaded
        // scheduler.
        assert!(
            at <= TURNS_COMPLETE_LOOKUP_INTERVAL + Duration::from_millis(450),
            "slot {slot}: the first stamp came {at:?} after the descriptor",
        );
    }
}
