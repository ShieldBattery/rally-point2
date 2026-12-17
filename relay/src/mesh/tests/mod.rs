//! Shared fixtures for the mesh tests, plus the per-topic test modules.
//!
//! Each child starts with `use super::*;`, which picks up this module's glob of
//! the mesh crate module along with the explicit imports below and the
//! fixtures here.

use super::*;

use std::collections::BTreeSet;

use rally_point_proto::ids::{RelayId, SessionId, SlotId};
use rally_point_proto::messages::{
    FinalizeDrop, FinalizeDropResult, GameChat, LeaveDirective, LinkConditions, LobbyCommand,
    MeshControlFrame, Payload, PlayerSkin, RequestDrop, SlotConditions, SlotConnectivity,
    SlotDeparted, SlotStarted, mesh_control_frame,
};
use tokio::sync::{Notify, mpsc};

use crate::routing::{self};

use super::dispatch::dispatch_mesh_control;
use super::fan_out::{apply_ack_cursors, fold_oversize_into_link, reconcile_ack_cursors};
use super::forward::{deliver_turn_to_locals, resume_replay_for_frame, send_turn_over_link};
use super::frames::*;
use super::join::{
    SentPresence, presence_catch_up, presence_statement, reconcile_evictions_on_join,
    reconcile_leaves_on_join, reconcile_local_slots_on_join, reconcile_resume_cursors_on_join,
    reconcile_session_clock_on_join, reconcile_started_slots_on_join,
};
use super::link_run::{MeshMaintenanceTimer, defer_flush_after_send};
use super::links::{
    JoinedSession, LeaseAwait, MESH_RTT_CACHE_TTL, MESH_UNACKED_WINDOW_CAP, MeshLinkRegistration,
    MeshRttCache, await_while_current, mesh_window_exhausted, next_mesh_link_id,
};
use super::seen::{SPARSE_SEEN_CAP, SlotSeen};

mod delivery;
mod dispatch_frames;
mod dispatch_local;
mod drop_request;
mod evict_slot;
mod fan_out_links;
mod finalize_drop;
mod finalize_gap;
mod gating;
mod join_departures;
mod join_reconcile;
mod leases;
mod leave_flow;
mod link_state;
mod registries;
mod seen_gate;
mod session_clock;

pub(super) fn control_key() -> SessionKey {
    SessionKey {
        tenant: rally_point_proto::control::TenantId("t".to_owned()),
        session: SessionId(1),
    }
}

/// Registers one link's `(forward, control)` pair into the mesh-links registry
/// and returns the receivers a test drains to observe what the link was told.
pub(super) fn register_link_channels(
    links: &MeshLinks,
    key: &SessionKey,
) -> (
    mpsc::Receiver<(SessionId, Payload)>,
    mpsc::UnboundedReceiver<MeshControlFrame>,
) {
    let (forward, forward_rx) = mpsc::channel(routing::FORWARD_CAPACITY);
    let (control, control_rx) = mpsc::unbounded_channel();
    links
        .lock()
        .entry(key.clone())
        .or_default()
        .push(MeshLinkTx {
            id: next_mesh_link_id(),
            forward,
            control,
            // Unobserved by every caller of this helper (none of them test
            // the reset signal); a fresh, otherwise-untouched `Notify` per
            // registration keeps them independent regardless.
            shutdown: Arc::new(Notify::new()),
        });
    (forward_rx, control_rx)
}

/// The `MeshState` a `dispatch_mesh_control` test runs against: production
/// wiring throughout, so a test registers its members and observes echoes
/// through the state's own registries (`mesh.links`, `mesh.session.chat`, …) rather
/// than building six of them up front. A test that needs to shape a field
/// itself overrides it: `MeshState { links, ..test_mesh_state() }`.
///
/// The one deviation from production is a zero drop-unlock floor, so a held
/// drop is "past the floor" from the first instant and a `RequestDrop`
/// dispatch can drive the honor path without a real wait. Tests that only hold
/// and release a drop are unaffected by the floor, and the abandoned-session
/// window keeps its production value — no dispatch test drives that path.
pub(super) fn test_mesh_state() -> MeshState {
    MeshState::new(crate::session::SessionState::with_tunables(
        crate::session::Tunables {
            drop_unlock: std::time::Duration::ZERO,
            ..Default::default()
        },
    ))
}

/// Makes a decision-maker exist for `key` under `authority`, with the wide
/// buffer bounds this area runs under — the one-line stand-in for the
/// `MakerSync` literal a dispatch test needs only so the session has a maker
/// at all.
pub(super) fn test_maker(
    makers: &crate::consensus::DecisionMakers,
    key: &SessionKey,
    authority: crate::consensus::Authority,
) {
    let _ = crate::test_support::seed_maker(makers, key, authority, &[], &[]);
}

/// The slot every drop-finalization test drops. It is homed on a peer relay,
/// so the relay under test learns its sealed count only from that home's
/// `FinalizeDropResult`.
pub(super) const FINALIZE_SUBJECT_SLOT: u8 = 1;

/// What [`finalize_fixture`] does about the subject slot before the test's own
/// frame arrives.
#[derive(Clone, Copy)]
pub(super) enum PeerDrop {
    /// Nothing — the test records the departure it needs itself.
    Untouched,
    /// Held undecided, the state a dropped peer-homed slot leaves behind.
    Held,
    /// Recorded first (optionally fenced to a connection generation), then
    /// held.
    Recorded(Option<u64>),
}

/// The state every drop-finalization test starts from: a maker with finalized
/// drops enabled, homing `homed` and deciding under `authority`; the mesh
/// state the dispatch runs against; and the per-link joined map the frame's
/// bare session id resolves through.
pub(super) struct FinalizeFixture {
    pub(super) sessions: routing::Sessions,
    pub(super) mesh: MeshState,
    pub(super) key: SessionKey,
    joined: HashMap<SessionId, JoinedSession>,
}

impl FinalizeFixture {
    /// Runs one mesh control frame through the dispatch, as a peer relay's
    /// link driver would.
    pub(super) fn dispatch(&self, frame: MeshControlFrame) {
        dispatch_mesh_control(
            frame,
            RelayId(9),
            0,
            &self.joined,
            &self.sessions,
            &self.mesh,
        );
    }

    /// A local survivor (slot 0) whose inbox receives whatever leave the
    /// relay decides for the subject slot.
    pub(super) fn survivor(&self) -> (routing::SlotRegistration, routing::SlotInbox) {
        routing::register(&self.sessions, &self.key, SlotId(0), 1).expect("survivor registers")
    }
}

pub(super) fn finalize_fixture(
    authority: crate::consensus::Authority,
    homed: &[u8],
    departure: PeerDrop,
) -> FinalizeFixture {
    let key = control_key();
    let mesh = test_mesh_state();
    let sessions: routing::Sessions = Arc::default();
    let _ = mesh.session.decision_makers.sync_maker(
        &key,
        crate::consensus::MakerSync {
            homed_slots: homed.iter().map(|&slot| SlotId(slot)).collect(),
            finalized_drops: true,
            ..crate::consensus::MakerSync::new(
                rally_point_proto::control::BufferBounds::new(0, 20).unwrap(),
                authority,
            )
        },
    );

    let subject = SlotId(FINALIZE_SUBJECT_SLOT);
    match departure {
        PeerDrop::Recorded(None) => mesh.session.decision_makers.record_departure(
            &key,
            subject,
            crate::consensus::DepartureStamps::default(),
            crate::consensus::LEAVE_REASON_DROPPED,
        ),
        PeerDrop::Recorded(epoch) => assert!(
            mesh.session.decision_makers.record_departure_for_epoch(
                &key,
                subject,
                crate::consensus::DepartureStamps::default(),
                crate::consensus::LEAVE_REASON_DROPPED,
                epoch
            ),
            "the subject's drop is recorded for its connection generation",
        ),
        PeerDrop::Untouched | PeerDrop::Held => {}
    }
    if !matches!(departure, PeerDrop::Untouched) {
        routing::hold_or_decide_leave(
            &mesh.session.drop_holds,
            &mesh.session.decision_makers,
            &sessions,
            &mesh.links,
            &key,
            subject,
            crate::consensus::LEAVE_REASON_DROPPED,
        );
        assert!(
            mesh.session.drop_holds.is_pending(&key, subject),
            "the peer-homed drop is held undecided until a finalize result lands",
        );
    }

    let joined = joined_state(&mesh.links, &key);
    FinalizeFixture {
        sessions,
        mesh,
        key,
        joined,
    }
}

/// The authority's `FinalizeDrop` for the subject slot, epoch-less, from an
/// authority that accepts a gapped count.
pub(super) fn finalize_request(fixture: &FinalizeFixture) -> MeshControlFrame {
    finalize_request_accepting(fixture, true)
}

/// The authority's `FinalizeDrop` for the subject slot, epoch-less, saying
/// whether it accepts a count below receipts above a gap.
pub(super) fn finalize_request_accepting(
    fixture: &FinalizeFixture,
    accepts_gapped_count: bool,
) -> MeshControlFrame {
    MeshControlFrame {
        session: fixture.key.session.0,
        kind: Some(mesh_control_frame::Kind::FinalizeDrop(FinalizeDrop {
            slot: u32::from(FINALIZE_SUBJECT_SLOT),
            connection_epoch: None,
            accepts_gapped_count,
        })),
    }
}

/// The `FinalizeDropResult` the home broadcast.
pub(super) fn home_result(
    ctl_rx: &mut tokio::sync::mpsc::UnboundedReceiver<MeshControlFrame>,
) -> FinalizeDropResult {
    match ctl_rx
        .try_recv()
        .expect("the home broadcast its answer")
        .kind
    {
        Some(mesh_control_frame::Kind::FinalizeDropResult(result)) => {
            assert_eq!(result.slot, u32::from(FINALIZE_SUBJECT_SLOT));
            result
        }
        other => panic!("expected a FinalizeDropResult, got {other:?}"),
    }
}

/// The outcome and count of the `FinalizeDropResult` the home broadcast.
pub(super) fn home_answer(
    ctl_rx: &mut tokio::sync::mpsc::UnboundedReceiver<MeshControlFrame>,
) -> (u32, Option<u64>) {
    let result = home_result(ctl_rx);
    (result.outcome, result.final_turn_count)
}

/// `result` as it arrives at `fixture`'s relay.
pub(super) fn result_frame(
    fixture: &FinalizeFixture,
    result: FinalizeDropResult,
) -> MeshControlFrame {
    MeshControlFrame {
        session: fixture.key.session.0,
        kind: Some(mesh_control_frame::Kind::FinalizeDropResult(result)),
    }
}

/// The home's FINALIZED answer for the subject slot: sealed at `count`, under
/// connection generation `epoch`.
pub(super) fn finalized_result(
    fixture: &FinalizeFixture,
    epoch: Option<u64>,
    count: u64,
) -> MeshControlFrame {
    MeshControlFrame {
        session: fixture.key.session.0,
        kind: Some(mesh_control_frame::Kind::FinalizeDropResult(
            FinalizeDropResult {
                slot: u32::from(FINALIZE_SUBJECT_SLOT),
                connection_epoch: epoch,
                outcome: FINALIZE_OUTCOME_FINALIZED,
                final_turn_count: Some(count),
                forwarded_above_count: Vec::new(),
            },
        )),
    }
}

/// Registers a single joined-session state for a mesh dispatch test, resolving
/// the frame's bare session id to `key` exactly as a post-`Join` driver would.
pub(super) fn joined_state(
    mesh_links: &MeshLinks,
    key: &SessionKey,
) -> HashMap<SessionId, JoinedSession> {
    let mut joined = HashMap::new();
    joined.insert(
        key.session,
        JoinedSession {
            key: key.clone(),
            flush_deadline: tokio::time::Instant::now(),
            acks_owed: false,
            _registration: MeshLinkRegistration {
                links: mesh_links.clone(),
                key: key.clone(),
                id: next_mesh_link_id(),
            },
        },
    );
    joined
}
