//! The relay's ack-beacon writes to a client: one per advancing datagram by
//! default, and when paced, spaced out with a trailing write that always
//! carries the newest cursor.

use std::time::Duration;

use crate::helpers::*;
use rally_point_proto::ids::{SessionId, SlotId};
use rally_point_relay::mesh::MeshState;
use rally_point_relay::session::{SessionState, Tunables};
use rally_point_transport::noq;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Short enough that a test never waits long for a trailing write, long
/// enough that a back-to-back burst on loopback lands well inside one.
const PACE: Duration = Duration::from_millis(60);

/// A relay spacing its beacon writes at least `interval` apart.
fn start_paced_relay(tenant: &Tenant, interval: Duration) -> TestRelay {
    start_relay_with_mesh(
        registry_for_one(tenant),
        MeshState::new(SessionState::with_tunables(Tunables {
            beacon_min_interval: interval,
            ..Tunables::default()
        })),
    )
}

/// Reads the relay's beacon stream frame by frame and reports every cursor it
/// wrote, in order. Unlike `spawn_beacon_reader`, which keeps only the newest
/// cursor per slot, this sees each write, so a test can count them.
fn record_beacon_frames(connection: noq::Connection) -> mpsc::UnboundedReceiver<(SlotId, u64)> {
    use rally_point_proto::beacon::{BEACON_FRAME_LEN, decode_frame};

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let Ok(mut stream) = connection.accept_uni().await else {
            return;
        };
        let mut frame = [0u8; BEACON_FRAME_LEN];
        while stream.read_exact(&mut frame).await.is_ok() {
            let decoded = decode_frame(&frame).expect("the relay writes well-formed frames");
            if tx.send(decoded).is_err() {
                return;
            }
        }
    });
    rx
}

/// Every cursor the relay wrote for `slot` up to and including the first one at
/// or past `through`. Panics if `through` is not reached within five seconds.
async fn cursors_through(
    frames: &mut mpsc::UnboundedReceiver<(SlotId, u64)>,
    slot: SlotId,
    through: u64,
) -> Vec<u64> {
    let mut cursors = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (frame_slot, cursor) = frames
                .recv()
                .await
                .expect("the beacon stream ended before the cursor arrived");
            assert_eq!(
                frame_slot, slot,
                "the relay beacons only its client's own slot"
            );
            cursors.push(cursor);
            if cursor >= through {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("cursor {through} never arrived; got {cursors:?}"));
    cursors
}

/// The default relay writes a cursor for every datagram that advanced its
/// client's delivered prefix: a burst of turns, each in its own datagram, comes
/// back as one frame per turn.
#[tokio::test]
async fn an_unpaced_relay_writes_a_cursor_for_every_advancing_datagram() {
    const TURNS: u64 = 24;
    let tenant = make_default_tenant();
    let TestRelay { addr, ca, .. } = start_relay(registry_for_one(&tenant));
    let endpoint = client_endpoint(&ca);

    let mut solo = connect_slot(&endpoint, addr, &tenant, SessionId(901), SlotId(0)).await;
    let mut frames = record_beacon_frames(solo.connection().clone());
    for seq in 0..TURNS {
        solo.send(Some(build_turn(0, seq, None))).unwrap();
    }

    let cursors = cursors_through(&mut frames, SlotId(0), TURNS - 1).await;
    assert_eq!(
        cursors,
        (0..TURNS).collect::<Vec<_>>(),
        "every advancing datagram is its own beacon write",
    );
}

/// A paced relay holds back the advances of a burst, but the client that sends
/// a burst and then goes quiet still hears the cursor for its last turn: the
/// trailing write carries it without the client sending anything further.
#[tokio::test]
async fn a_paced_relay_confirms_the_last_turn_of_a_burst_after_the_client_goes_quiet() {
    const TURNS: u64 = 10;
    let tenant = make_default_tenant();
    let TestRelay { addr, ca, .. } = start_paced_relay(&tenant, PACE);
    let endpoint = client_endpoint(&ca);

    let mut solo = connect_slot(&endpoint, addr, &tenant, SessionId(902), SlotId(0)).await;
    let mut frames = record_beacon_frames(solo.connection().clone());
    for seq in 0..TURNS {
        solo.send(Some(build_turn(0, seq, None))).unwrap();
    }
    // Nothing more is sent from here on: only the trailing write can carry the
    // burst's last cursor.
    let cursors = cursors_through(&mut frames, SlotId(0), TURNS - 1).await;
    assert_eq!(cursors.last(), Some(&(TURNS - 1)));
    assert!(
        cursors.len() < TURNS as usize,
        "the burst's advances were coalesced, so the last cursor came from a \
         trailing write: {cursors:?}",
    );
    assert!(
        cursors.windows(2).all(|pair| pair[0] < pair[1]),
        "only advancing cursors are written: {cursors:?}",
    );
}

/// Pacing bounds the number of writes by elapsed time rather than by turns:
/// turns sent faster than the interval come back as roughly one write per
/// interval, plus the leading write.
#[tokio::test]
async fn a_paced_relay_writes_far_fewer_cursors_than_turns() {
    const TURNS: u64 = 48;
    let tenant = make_default_tenant();
    let TestRelay { addr, ca, .. } = start_paced_relay(&tenant, PACE);
    let endpoint = client_endpoint(&ca);

    let mut solo = connect_slot(&endpoint, addr, &tenant, SessionId(903), SlotId(0)).await;
    let mut frames = record_beacon_frames(solo.connection().clone());
    let started = Instant::now();
    // Spread over several intervals, so the count exercises the steady
    // leading/trailing alternation and not just one burst.
    for seq in 0..TURNS {
        solo.send(Some(build_turn(0, seq, None))).unwrap();
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    let cursors = cursors_through(&mut frames, SlotId(0), TURNS - 1).await;
    let elapsed = started.elapsed();

    // At most one write per interval of elapsed time, plus the leading write
    // and one for rounding at the edges.
    let bound = (elapsed.as_millis() / PACE.as_millis()) as usize + 2;
    assert!(
        cursors.len() <= bound,
        "{} writes in {elapsed:?} exceeds the paced bound of {bound}: {cursors:?}",
        cursors.len(),
    );
    assert!(
        cursors.len() < TURNS as usize / 2,
        "{} writes for {TURNS} turns is not pacing: {cursors:?}",
        cursors.len(),
    );
}
