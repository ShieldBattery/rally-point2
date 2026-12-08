//! The relay's maintenance flush toward a client receiving forwarded turns: it
//! stays quiet while each forwarded turn is confirmed before the next, and it
//! retransmits once the stream stops with a turn still unconfirmed.

use std::time::Duration;

use crate::helpers::*;
use rally_point_proto::ids::{SessionId, SlotId};
use rally_point_transport::Link;
use rally_point_transport::beacon::BeaconWriter;
use tokio::time::Instant;

/// The relay's maintenance flush interval.
const FLUSH_INTERVAL: Duration = Duration::from_millis(150);

/// The sender's turn cadence: roughly the game's 24 turns a second.
const TURN_GAP: Duration = Duration::from_millis(40);

/// How long the receiver holds each confirmation. Loopback has no round trip,
/// so a confirmation sent at once would empty the relay's window long before
/// any flush could find a turn in it; holding it stands in for a real path,
/// leaving the forwarded turn in flight for most of the gap to the next one.
const CONFIRM_DELAY: Duration = Duration::from_millis(25);

/// What the receiving client saw while a stream of forwarded turns ran.
struct StreamSeen {
    /// Packets from the relay that delivered no new turn: a flush re-carrying
    /// something already delivered, or an ack-only packet.
    fresh_free: usize,
    /// When the last forwarded turn arrived.
    last_turn_at: Instant,
}

/// Sends `turns` turns from `sender` at the game's cadence while `receiver`
/// confirms each one over its beacon stream, after [`CONFIRM_DELAY`], except
/// the last when `confirm_last` is false. Returns once the receiver has every
/// turn and has written every confirmation it is going to.
async fn run_stream(
    sender: &mut Link,
    receiver: &mut Link,
    turns: u64,
    confirm_last: bool,
) -> StreamSeen {
    let send = async {
        for seq in 0..turns {
            sender.send(Some(build_turn(0, seq, None))).unwrap();
            tokio::time::sleep(TURN_GAP).await;
        }
    };
    let receive = async {
        let mut beacon_send = receiver.connection().open_uni().await.unwrap();
        let mut beacon = BeaconWriter::new();
        let mut fresh_free = 0;
        let mut received = 0;
        loop {
            let packet = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
                .await
                .expect("the forwarded turns keep arriving")
                .expect("the link stays up");
            if packet.fresh.is_empty() {
                fresh_free += 1;
                continue;
            }
            received += packet.fresh.len() as u64;
            let last_turn_at = Instant::now();
            if received == turns && !confirm_last {
                return StreamSeen {
                    fresh_free,
                    last_turn_at,
                };
            }
            tokio::time::sleep(CONFIRM_DELAY).await;
            let cursor = receiver
                .delivered_through(SlotId(0))
                .expect("a turn was delivered");
            beacon
                .flush(&mut beacon_send, std::iter::once((SlotId(0), cursor)))
                .await;
            if received == turns {
                return StreamSeen {
                    fresh_free,
                    last_turn_at,
                };
            }
        }
    };
    tokio::join!(send, receive).1
}

/// A healthy stream — each forwarded turn confirmed before the next goes out —
/// leaves the relay nothing to retransmit, so over several flush intervals the
/// receiver gets the forwarded turns and nothing else.
#[tokio::test]
async fn a_confirmed_stream_gets_no_flush_packets() {
    const TURNS: u64 = 20;
    let tenant = make_default_tenant();
    let TestRelay { addr, ca, .. } = start_relay(registry_for_one(&tenant));
    let endpoint = client_endpoint(&ca);
    let session = SessionId(911);

    let mut sender = connect_slot(&endpoint, addr, &tenant, session, SlotId(0)).await;
    let mut receiver = connect_slot(&endpoint, addr, &tenant, session, SlotId(1)).await;

    let started = Instant::now();
    let seen = run_stream(&mut sender, &mut receiver, TURNS, true).await;
    assert!(
        started.elapsed() > FLUSH_INTERVAL * 4,
        "the stream must outlast several flush intervals to mean anything",
    );
    assert_eq!(
        seen.fresh_free, 0,
        "the relay sent the receiver packets carrying no new turn",
    );
}

/// When the stream stops with its last forwarded turn unconfirmed, the relay
/// still retransmits it: a flush re-carrying it arrives about one flush
/// interval after the forward.
#[tokio::test]
async fn a_stream_that_stops_unconfirmed_is_flushed_within_an_interval() {
    const TURNS: u64 = 4;
    let tenant = make_default_tenant();
    let TestRelay { addr, ca, .. } = start_relay(registry_for_one(&tenant));
    let endpoint = client_endpoint(&ca);
    let session = SessionId(912);

    let mut sender = connect_slot(&endpoint, addr, &tenant, session, SlotId(0)).await;
    let mut receiver = connect_slot(&endpoint, addr, &tenant, session, SlotId(1)).await;

    let seen = run_stream(&mut sender, &mut receiver, TURNS, false).await;
    let flush = tokio::time::timeout(FLUSH_INTERVAL * 3, receiver.recv())
        .await
        .expect("the relay never retransmitted the unconfirmed turn")
        .expect("the link stays up");
    let after = seen.last_turn_at.elapsed();
    assert!(flush.fresh.is_empty(), "the flush delivers nothing new");
    assert!(
        flush.carried_payloads,
        "the flush re-carries the unconfirmed turn rather than going out ack-only",
    );
    // An interval after the forward, with slack for a loaded scheduler.
    assert!(
        after <= FLUSH_INTERVAL + Duration::from_millis(100),
        "the flush came {after:?} after the last forward",
    );
}
