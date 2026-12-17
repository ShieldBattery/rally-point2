//! Re-dialing a dropped home-relay link: the embedder-facing re-home hook and
//! its outcomes, what the driver carries across a session's life to re-dial
//! with, and the loop that retries the same relay and escalates to
//! coordinator-mediated failover when it stays unreachable.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rally_point_proto::close_codes;
use rally_point_proto::ids::SlotId;
use rally_point_transport::{Link, noq};
use tokio::time::Instant;

use crate::dial::{ClientEndpoint, DialError};
use crate::identity::Identity;
use crate::phase::PhaseSlew;

use super::DriverError;
use super::backoff::{Backoff, EscalationWait, WaitOutcome, await_rehome, wait_backoff};
use super::retention::{
    oldest_restaged_control_seq, redivert_oversize_retention_on_same_relay_resume,
    rehome_own_slot_anchor, reinject_retention, same_relay_resume_cursors,
};
use super::state::{
    GameSeam, LoopState, OUTAGE_OUTBOUND_BUFFER_CAP, RECONNECT_DIAL_TIMEOUT,
    REHOME_PROVIDER_DEADLINE,
};

/// Outcome returned by [`RehomeProvider::rehome`] when escalating a dead home
/// relay. The embedder performs the coordinator round-trip and pins the
/// replacement relay's cert; the driver never touches certs.
pub enum RehomeOutcome {
    /// Dial `endpoint` at `relay_addr`, then `fallback_addrs` in order, using
    /// the same identity and resume cursors.
    NewTarget {
        /// Replacement relay ID (adopted by the driver only on a successful dial).
        relay_id: u64,
        /// Endpoint whose trust roots pin the replacement relay's cert.
        endpoint: ClientEndpoint,
        /// Primary replacement address.
        relay_addr: SocketAddr,
        /// Secondary addresses (e.g., other IP family) tried in order on failure.
        fallback_addrs: Vec<SocketAddr>,
        /// TLS server name for the replacement relay.
        server_name: String,
    },
    /// Coordinator confirmed the home relay is still live; resume same-relay backoff.
    Stay,
    /// No replacement available yet (or unknown session); keep retrying and re-ask
    /// on `ESCALATE_RETRY`.
    Unavailable,
    /// This slot's departure is already decided; exits as [`DriverError::SlotDeparted`].
    Departed,
}

/// Boxed future returned by [`RehomeProvider::rehome`] (avoids an async-trait proc-macro dep).
pub type RehomeFuture<'a> = Pin<Box<dyn Future<Output = RehomeOutcome> + Send + 'a>>;

/// Embedder hook invoked when a started session's home relay stays unreachable
/// (immediately on TLS cert/pin rejection, otherwise after `ESCALATE_AFTER`).
pub trait RehomeProvider: Send + Sync {
    /// Resolves failover for `dead_relay_id` (tracked by the driver and advanced
    /// only on a successful re-home dial).
    fn rehome(&self, dead_relay_id: u64) -> RehomeFuture<'_>;
}

/// Configuration needed by [`LinkDriver::run_reconnecting`](super::LinkDriver::run_reconnecting)
/// to resume a dropped session without tearing down the game seam.
pub struct Reconnect {
    /// Endpoint to re-dial from (clone via [`ClientEndpoint::from_endpoint`] if shared).
    pub endpoint: ClientEndpoint,
    /// Primary home-relay address to try first.
    pub relay_addr: SocketAddr,
    /// Alternate home-relay addresses (e.g., other IP family) rotated on failed re-dials.
    pub fallback_addrs: Vec<SocketAddr>,
    /// Relay TLS server name.
    pub server_name: String,
    /// Initial home relay ID (owned and updated by the driver on successful re-homes).
    pub relay_id: u64,
    /// Re-authorization credentials; an expired token terminates reconnection.
    pub identity: Identity,
    /// Optional failover hook; `None` retries the same relay only.
    pub rehome: Option<Arc<dyn RehomeProvider>>,
    /// Override for `ESCALATE_AFTER` (cert rejections always escalate immediately).
    pub escalate_after: Option<Duration>,
    /// Override for `ESCALATE_RETRY`.
    pub escalate_retry: Option<Duration>,
    /// Rebind to a fresh ephemeral UDP port after a failed re-dial (escapes stale
    /// NAT mappings; disable only if external tooling filters by fixed local port).
    pub fresh_port_redials: bool,
}

/// The current re-dial target, mutable across sessions so a successful re-home
/// updates where subsequent drops reconnect to (the old relay is dead). The
/// identity and the [`RehomeProvider`] stay fixed for the driver's life; only the
/// endpoint/address/name move.
pub(super) struct ReconnectTarget {
    pub(super) endpoint: ClientEndpoint,
    /// Every address the relay is reachable at, never empty.
    addrs: Vec<SocketAddr>,
    /// The index into `addrs` the next same-relay re-dial dials. A failed dial
    /// advances it (wrapping), a successful one leaves it, so the address that last
    /// connected is the first one tried after a later drop.
    next_addr: usize,
    pub(super) server_name: String,
    /// The id of the relay this target dials — the driver's current relay id, passed
    /// to [`RehomeProvider::rehome`] as the dead relay. Seeded from
    /// [`Reconnect::relay_id`] and updated only on a successful re-home dial (never a
    /// failed one), so it always names the relay the driver is actually homed on.
    pub(super) relay_id: u64,
    /// The lowest own-slot anchor a same-relay resume to this relay may
    /// present (see [`same_relay_resume_cursors`]): 0 for the session's
    /// original home, whose receipts span the slot's whole stream, and the
    /// anchor the re-home dial presented for a replacement, which holds no
    /// receipts for anything the dead relay acknowledged below it.
    pub(super) own_anchor_floor: u64,
}

impl ReconnectTarget {
    /// A target over `primary` then `fallbacks`, the next re-dial starting at `addrs[first]`.
    pub(super) fn new(
        endpoint: ClientEndpoint,
        primary: SocketAddr,
        fallbacks: Vec<SocketAddr>,
        first: usize,
        server_name: String,
        relay_id: u64,
    ) -> Self {
        let mut addrs = Vec::with_capacity(1 + fallbacks.len());
        addrs.push(primary);
        addrs.extend(fallbacks);
        Self {
            endpoint,
            next_addr: first % addrs.len(),
            addrs,
            server_name,
            relay_id,
            own_anchor_floor: 0,
        }
    }

    /// The address the next same-relay re-dial dials.
    pub(super) fn current_addr(&self) -> SocketAddr {
        self.addrs[self.next_addr]
    }

    /// Moves the next re-dial on to the relay's next address, wrapping around.
    fn advance_addr(&mut self) {
        self.next_addr = (self.next_addr + 1) % self.addrs.len();
    }
}

/// The reconnect machinery [`run_reconnecting`](super::LinkDriver::run_reconnecting) owns
/// across a session's life: the current (mutable) re-dial target plus the fixed
/// credentials, re-home hook, and escalation timing. Bundled so `reconnect_link`
/// takes it as one argument.
pub(super) struct ReconnectDriver {
    pub(super) target: ReconnectTarget,
    pub(super) identity: Identity,
    pub(super) rehome: Option<Arc<dyn RehomeProvider>>,
    pub(super) escalate_after: Duration,
    pub(super) escalate_retry: Duration,
    pub(super) fresh_port_redials: bool,
}

/// Whether a session ended on a link/stream failure the reconnect loop should
/// re-dial through, as opposed to a terminal condition (a stalled game, an
/// exhausted window, a relay refusal) reconnecting cannot fix.
pub(super) fn is_link_failure(error: &DriverError) -> bool {
    matches!(
        error,
        DriverError::Link(_) | DriverError::ControlStream(_) | DriverError::ControlStreamLost
    )
}

/// A terminal relay refusal on an established connection. These policy outcomes
/// cannot be resolved by reconnecting or trying another address.
pub(super) fn eviction_code(connection: &noq::Connection) -> Option<u32> {
    let Some(noq::ConnectionError::ApplicationClosed(close)) = connection.close_reason() else {
        return None;
    };
    [
        close_codes::DESYNC_EVICTED,
        close_codes::LOBBY_VIOLATION,
        close_codes::EVIDENCE_REJECTED,
    ]
    .into_iter()
    .find(|&code| close.error_code == noq::VarInt::from_u32(code))
}

/// Whether the identity's authorization token has expired against the wall clock —
/// the relay would reject any re-dial, so reconnection stops. Matches the relay's
/// boundary: the expiry instant itself counts as expired.
pub(super) fn token_expired(identity: &Identity) -> bool {
    // Fails open on an unreadable clock: an unusable reading reads as "not
    // expired yet", leaving the re-dial to the relay's own verdict rather than
    // ending a live game on a local clock fault.
    rally_point_proto::time::unix_secs_fail_open() >= identity.token().claims.expires_at.0
}

/// The outcome of the reconnect loop for one dropped link.
pub(super) enum Reconnected {
    /// The relay accepted the re-dial and the link was rebound in place; the caller
    /// resumes the session over it.
    Resumed,
    /// Reconnection can't proceed (the slot departed, or the token expired); the
    /// caller ends the driver with this error.
    Terminal(DriverError),
    /// The game tore down its seam during the outage; end cleanly.
    GameGone,
}

/// Re-dials until the link is re-established, the game leaves, or a terminal
/// refusal — retrying the same relay, and escalating to coordinator-mediated
/// failover (the [`RehomeProvider`]) when it stays unreachable.
///
/// Backs off between attempts (buffering any turns the game produces meanwhile and
/// noticing a teardown), presents the resume cursors, and on success rebinds `link`
/// in place so the receive dedup and unacked window carry over. A slot-departed
/// refusal or an expired token ends it terminally; every other dial failure is
/// retried under a growing backoff, from a fresh local port when
/// `rc.fresh_port_redials` is set.
///
/// **Escalation.** Once the game has started (`state.game_started`) and a
/// [`RehomeProvider`] is configured, a run of failed same-relay dials escalates to
/// the provider — immediately on a cert/pin rejection (a restarted relay serving a
/// fresh cert, which no same-relay retry can pass), otherwise after
/// [`ESCALATE_AFTER`]. [`RehomeOutcome::Stay`] resumes the same-relay backoff and
/// resets the window; [`RehomeOutcome::Unavailable`] keeps it and re-escalates on
/// the [`ESCALATE_RETRY`] cadence; [`RehomeOutcome::Departed`] ends the loop as a
/// slot-departed refusal; [`RehomeOutcome::NewTarget`] dials the
/// replacement relay with the same identity and cursors, and on success rebinds,
/// re-injects the retained turns, and updates `target` so subsequent drops
/// reconnect there.
pub(super) async fn reconnect_link(
    rc: &mut ReconnectDriver,
    link: &mut Link,
    seam: &mut GameSeam,
    state: &mut LoopState,
    backoff: &mut Backoff,
) -> Reconnected {
    // This client's own slot, from its token — the slot whose receive window every
    // re-dial anchors on the (always fresh) relay-side link: the same-relay dial
    // below anchors from the oldest-unacked seq, the re-home dial from the retention
    // ring's front (see the NewTarget branch).
    let own_slot = rc.identity.token().claims.slot;
    // When escalation to the re-home provider is next due. It starts one window out
    // and is pulled to now on the first cert/pin rejection; each escalation advances
    // it, so continuous failures escalate on a bounded cadence, not every attempt.
    let mut next_escalate_at = Instant::now() + rc.escalate_after;
    let mut escalated_once = false;

    loop {
        // An expired token can never re-authorize: stop before wasting a dial.
        if token_expired(&rc.identity) {
            return Reconnected::Terminal(DriverError::TokenExpired);
        }
        match wait_backoff(backoff, seam, state).await {
            WaitOutcome::Elapsed => {}
            WaitOutcome::GameGone => return Reconnected::GameGone,
            WaitOutcome::BufferExhausted => {
                return Reconnected::Terminal(DriverError::OutageBufferExhausted {
                    buffered: state.outbound_buffer.len(),
                    cap: OUTAGE_OUTBOUND_BUFFER_CAP,
                });
            }
        }
        let cursors = state.reorder.cursors();
        // The relay builds a brand-new receive dedup on *every* re-dial (a fresh
        // `Link` per connection), so a same-relay resume must anchor our own slot's
        // window too — otherwise a game past ~4096 turns re-dials into an
        // out-of-window rejection that closes the link. The anchor is the oldest
        // seq this resume will actually re-send, across BOTH of its re-send
        // paths: the AckManager's oldest replayable unacked seq (the redundancy
        // pass re-carries the unacked window oldest-first over the rebound
        // connection) and the oldest OVERSIZE turn the fresh control stream will
        // carry (a retained one the resume restages, or one an earlier drain
        // wrote that no relay has confirmed — it never entered the unacked
        // window, and anchoring above it would have the relay's dedup discard
        // the restaged retry as a duplicate, permanently stranding peers on its
        // seq). With neither source, it is the next seq we will produce (the
        // buffered/live turns that flush on resume) — NOT the retention ring's
        // front, whose ordinary-sized turns a same-relay resume never re-sends.
        // Selective packet acks leave the unacked window sparse, so seqs above
        // the anchor that were already acked will never be re-sent either; the
        // relay closes those holes itself, seeding the fresh window from its
        // session-lifetime receipt records. (`cursors` stays peer-only; the
        // re-home dial builds its own set below with the retention-front anchor,
        // which it *does* re-inject.)
        let same_relay_cursors = same_relay_resume_cursors(
            &cursors,
            link.oldest_replayable_seq(own_slot),
            oldest_restaged_control_seq(state),
            own_slot,
            state.next_outbound_seq,
            rc.target.own_anchor_floor,
        );
        let addr = rc.target.current_addr();
        match rc
            .target
            .endpoint
            .reconnect_with_timeout(
                addr,
                &rc.target.server_name,
                &rc.identity,
                &same_relay_cursors,
                RECONNECT_DIAL_TIMEOUT,
            )
            .await
        {
            Ok(fresh) => {
                // A same-relay resume: the client-side receive dedup and unacked
                // window carry over, and the datagram/ack path needs no
                // retention re-injection — the rebound link's redundancy
                // re-carries the unacked tail, and the relay seeds its fresh
                // receive window's acked holes from its own session-lifetime
                // receipt records. An OVERSIZE turn is different: it
                // never rode the datagram/ack path at all (there is no
                // per-turn acknowledgment for a control-stream write), so a
                // drop between the local `write_all` succeeding and the relay
                // actually processing it is invisible to everything else here
                // — re-divert every still-retained oversize turn onto the
                // fresh connection's control stream, exactly as a re-home
                // does. See `redivert_oversize_retention_on_same_relay_resume`
                // for why this is safe to run unconditionally. Checked after
                // rebind, against the fresh connection's own datagram budget
                // — mirroring the re-home path's own rebind-then-reinject
                // order — though an oversize turn is definitionally oversize
                // on any realistic path.
                link.rebind_from(fresh);
                redivert_oversize_retention_on_same_relay_resume(link, state);
                backoff.reset();
                tracing::info!(relay = %addr, "re-dialed the home relay");
                return Reconnected::Resumed;
            }
            // The game moved on without us: no dial can bring the slot back.
            Err(DialError::SlotDeparted) => {
                return Reconnected::Terminal(DriverError::SlotDeparted);
            }
            Err(DialError::EvidenceRejected) => {
                return Reconnected::Terminal(DriverError::EvidenceRejected);
            }
            // A transient same-relay failure. Retry — over the relay's next address,
            // in case it was this one's path that died rather than the relay — and,
            // for an in-game session with a provider, escalate to
            // coordinator-mediated failover when the relay stays unreachable.
            Err(error) => {
                rc.target.advance_addr();
                // Clone the provider handle out so the escalation block can mutate
                // `rc.target` without holding a borrow of `rc.rehome` across it.
                let provider = rc.rehome.clone();
                if let Some(provider) = provider
                    && state.game_started
                {
                    // A cert/pin rejection can never be cured by a same-relay retry,
                    // so escalate at once rather than waiting out the timed window.
                    if !escalated_once && is_cert_rejection(&error) {
                        next_escalate_at = Instant::now();
                    }
                    if Instant::now() >= next_escalate_at {
                        escalated_once = true;
                        // The driver owns the current relay id: name the relay it is
                        // actually homed on as the dead one, never a guess. The ask
                        // runs under the driver's own deadline with the seam still
                        // serviced (see `await_rehome`), so a hung provider cannot
                        // freeze reconnection with it.
                        let answer = await_rehome(
                            &provider,
                            rc.target.relay_id,
                            REHOME_PROVIDER_DEADLINE,
                            seam,
                            state,
                        )
                        .await;
                        match answer {
                            EscalationWait::GameGone => return Reconnected::GameGone,
                            EscalationWait::BufferExhausted => {
                                return Reconnected::Terminal(DriverError::OutageBufferExhausted {
                                    buffered: state.outbound_buffer.len(),
                                    cap: OUTAGE_OUTBOUND_BUFFER_CAP,
                                });
                            }
                            EscalationWait::TimedOut => {
                                next_escalate_at = Instant::now() + rc.escalate_retry;
                                tracing::info!(
                                    "re-home escalation: provider deadline elapsed; re-asking later",
                                );
                            }
                            EscalationWait::Answered(outcome) => match outcome {
                                RehomeOutcome::Stay => {
                                    // The relay is live after all: resume same-relay
                                    // backoff, resetting the escalation window.
                                    next_escalate_at = Instant::now() + rc.escalate_after;
                                    tracing::info!("re-home escalation: coordinator says stay");
                                }
                                RehomeOutcome::Unavailable => {
                                    next_escalate_at = Instant::now() + rc.escalate_retry;
                                    tracing::info!(
                                        "re-home escalation: no relay available yet; re-asking later",
                                    );
                                }
                                RehomeOutcome::Departed => {
                                    tracing::info!(
                                        "re-home escalation: this slot's departure is on record",
                                    );
                                    return Reconnected::Terminal(DriverError::SlotDeparted);
                                }
                                RehomeOutcome::NewTarget {
                                    relay_id,
                                    endpoint,
                                    relay_addr,
                                    fallback_addrs,
                                    server_name,
                                } => {
                                    // The replacement relay has never seen this client, so
                                    // its receive-side dedup for our own slot would base at
                                    // seq 0 and reject our resumed (already high) seq stream
                                    // once it passed the window — dropping the link, and with
                                    // every re-homed slot crossing the window together, the
                                    // whole group. Declare our own-slot resume anchor at the
                                    // oldest seq the *datagram* re-send will actually replay,
                                    // so the relay bases the window there, the resumed stream
                                    // is accepted, and every seq above the anchor eventually
                                    // arrives (closing the window's contiguous prefix). Two
                                    // sources feed that re-send: the rebound link's replayable
                                    // unacked window (the redundancy pass re-carries it until
                                    // confirmed) and `reinject_retention`'s retained ring, so
                                    // the anchor is the retention front extended downward only
                                    // through contiguously unacked seqs (see
                                    // `rehome_own_slot_anchor` for the sparse-window trade).
                                    // No source means nothing to re-send, so no anchor is
                                    // needed (the window bases at 0, correct for a slot that
                                    // never sent).
                                    let mut rehome_cursors = cursors.clone();
                                    let rehome_anchor = rehome_own_slot_anchor(
                                        link,
                                        own_slot,
                                        state.retention.front_seq(),
                                    );
                                    if let Some(anchor) = rehome_anchor {
                                        rehome_cursors.push((own_slot, anchor));
                                    }
                                    let mut new_target = ReconnectTarget::new(
                                        endpoint,
                                        relay_addr,
                                        fallback_addrs,
                                        0,
                                        server_name,
                                        relay_id,
                                    );
                                    // Later same-relay resumes to the replacement
                                    // never anchor below what this dial promised it.
                                    new_target.own_anchor_floor = rehome_anchor.unwrap_or(0);
                                    match dial_each_address(
                                        &mut new_target,
                                        &rc.identity,
                                        &rehome_cursors,
                                    )
                                    .await
                                    {
                                        Ok(fresh) => {
                                            // A re-home resume onto a fresh relay: rebind, then
                                            // re-inject the retained turns so the new relay's
                                            // empty ring re-carries them to peers. Only now —
                                            // on a *successful* dial — does the driver adopt
                                            // the new relay id, so a failed dial never leaves
                                            // it naming a relay it isn't homed on.
                                            link.rebind_from(fresh);
                                            reinject_retention(link, state);
                                            // The send-phase delay was the dead relay's
                                            // command. The replacement holds no record of
                                            // it and takes this slot as holding none, and
                                            // its commands are absolute delays worked out
                                            // from that, so keeping ours would put its
                                            // first command's change on the wrong base.
                                            // Drop it at once rather than slewing: the
                                            // outage already broke the alignment it held.
                                            state.phase_slew = PhaseSlew::new(Instant::now());
                                            let _ = seam
                                                .phase_status
                                                .send_replace(state.phase_slew.status());
                                            let new_addr = new_target.current_addr();
                                            rc.target = new_target;
                                            backoff.reset();
                                            tracing::info!(
                                                relay = %new_addr,
                                                "re-homed onto a replacement relay",
                                            );
                                            return Reconnected::Resumed;
                                        }
                                        Err(DialError::SlotDeparted) => {
                                            return Reconnected::Terminal(
                                                DriverError::SlotDeparted,
                                            );
                                        }
                                        Err(DialError::EvidenceRejected) => {
                                            return Reconnected::Terminal(
                                                DriverError::EvidenceRejected,
                                            );
                                        }
                                        Err(new_error) => {
                                            next_escalate_at = Instant::now() + rc.escalate_retry;
                                            tracing::info!(
                                                %new_error,
                                                "re-home dial failed; retrying the old relay meanwhile",
                                            );
                                        }
                                    }
                                }
                            },
                        }
                    }
                }
                tracing::info!(%error, relay = %addr, "re-dial attempt failed; backing off");
                if rc.fresh_port_redials {
                    match rc.target.endpoint.rebind_fresh_port() {
                        Ok(local) => {
                            tracing::info!(%local, "next re-dial goes out from a fresh port")
                        }
                        Err(error) => tracing::warn!(
                            %error,
                            "binding a fresh port failed; re-dialing from the current one",
                        ),
                    }
                }
            }
        }
    }
}

/// Dials `target`'s addresses in order from its first until one connects, leaving the
/// target's next re-dial on the address that answered. A slot refusal ends the walk at
/// once (no other address can reverse it); otherwise a total failure returns the last
/// address's error.
async fn dial_each_address(
    target: &mut ReconnectTarget,
    identity: &Identity,
    cursors: &[(SlotId, u64)],
) -> Result<Link, DialError> {
    let mut index = 0;
    loop {
        target.next_addr = index;
        let addr = target.addrs[index];
        match target
            .endpoint
            .reconnect_with_timeout(
                addr,
                &target.server_name,
                identity,
                cursors,
                RECONNECT_DIAL_TIMEOUT,
            )
            .await
        {
            Ok(link) => return Ok(link),
            Err(error)
                if index + 1 < target.addrs.len()
                    && !matches!(error, DialError::SlotDeparted | DialError::EvidenceRejected) =>
            {
                tracing::info!(%error, relay = %addr, "re-home dial failed; trying the relay's next address");
                index += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Best-effort classification of a dial failure as a TLS certificate / pin
/// rejection — a relay that restarted with a fresh keypair, which no same-relay
/// retry can ever get past, so escalation need not wait out the timed window. It
/// inspects the crypto-handshake markers noq/rustls surface; a miss only defers
/// escalation to the [`ESCALATE_AFTER`] fallback rather than breaking it, so the
/// classifier is deliberately conservative.
pub(super) fn is_cert_rejection(error: &DialError) -> bool {
    if !matches!(error, DialError::Connection(_)) {
        return false;
    }
    let text = error.to_string().to_lowercase();
    text.contains("certificate")
        || text.contains("crypto")
        || text.contains("tls")
        || text.contains("handshake")
        || text.contains("unknownissuer")
        || text.contains("bad_certificate")
}
