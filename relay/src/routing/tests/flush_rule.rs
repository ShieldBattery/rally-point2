//! When a forwarded turn rests the slot link's maintenance flush, judged
//! against what a real `Link` reports for the sends that matter: the healthy
//! stream (nothing outstanding but the fresh turn), a re-carry, and the
//! blocked head of line the flush must still be left armed for.

use super::*;

use rally_point_transport::Link;
use rally_point_transport::test_util::{Edge, loopback};

fn turn(seq: u64, len: usize) -> Payload {
    Payload {
        seq,
        slot: 0,
        commands: vec![0x0C; len].into(),
        ..Default::default()
    }
}

/// Sends `payload` as a forward would and reports what the rule decides. The
/// peer never answers, so nothing sent here is ever acked.
fn forward(link: &mut Link, payload: Payload) -> bool {
    let redundant = link
        .send(Some(payload))
        .expect("the loopback accepts the send");
    forward_rests_flush(redundant, link.payloads_in_flight())
}

#[tokio::test]
async fn a_send_carrying_the_whole_window_or_a_re_carry_rests_the_flush() {
    let (_client, relay, _client_ep, _relay_ep) = loopback(Edge::Client).await;
    let mut link = Link::new(relay);

    // Nothing outstanding but the fresh turn: the healthy stream's every send.
    assert!(forward(&mut link, turn(0, 8)));
    // Turn 0 is still unacked and rides this packet as redundancy.
    assert!(forward(&mut link, turn(1, 8)));
}

/// A wide unacked turn that cannot share a packet with a wide fresh one is the
/// blocked head of line: the packet carries no redundancy at all, an older
/// payload stays outstanding, and only the flush can retransmit it, so the
/// forward must leave the timer alone.
#[tokio::test]
async fn a_send_that_left_an_older_payload_uncarried_keeps_the_flush_armed() {
    let (_client, relay, _client_ep, _relay_ep) = loopback(Edge::Client).await;
    let mut link = Link::new(relay);

    assert!(forward(&mut link, turn(0, 900)));
    let redundant = link
        .send(Some(turn(1, 900)))
        .expect("the loopback accepts the send");
    assert_eq!(redundant, 0, "two wide turns cannot share one datagram");
    assert_eq!(link.payloads_in_flight(), 2);
    assert!(!forward_rests_flush(redundant, link.payloads_in_flight()));
}

#[test]
fn the_rule_rests_only_on_a_re_carry_or_a_lone_fresh_turn() {
    assert!(forward_rests_flush(0, 1));
    assert!(forward_rests_flush(1, 2));
    assert!(forward_rests_flush(3, 10));
    assert!(!forward_rests_flush(0, 2));
    assert!(!forward_rests_flush(0, 40));
}
