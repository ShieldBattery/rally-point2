//! Per-session [`DecisionMaker`] state, constructor, and plain accessors.
//!
//! Behavior is split across private sibling modules by concern (`authority`,
//! `buffer`, `clock`, `connection`, `departure`, `eviction`, `evidence`,
//! `finalize`, `homing`, `leave`, `lobby_policy`, `phase`, `session_start`,
//! `silence`, `state_hash`, `sync`).

use super::*;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

mod authority;
mod buffer;
mod clock;
mod connection;
mod departure;
mod eviction;
mod evidence;
mod finalize;
mod homing;
mod leave;
mod lobby_policy;
mod phase;
mod session_start;
mod silence;
mod state_hash;
mod sync;

pub use clock::{CLOCK_ANCHOR_QUIET, ClockUpdate};
pub use connection::MeshRtt;
pub use departure::{DepartureStamps, RecordedDeparture};
pub use eviction::{DesyncEviction, EvictionCause};
pub(in crate::consensus) use finalize::DropSeal;
#[cfg(test)]
pub(in crate::consensus) use finalize::FinalizeAttempt;
pub use finalize::{FinalizeOutcome, ForwardGateReading, MAX_FORWARDED_RUNS, SeqRun};
pub use silence::SilentSlot;

pub(in crate::consensus) use clock::ClockStart;
pub(in crate::consensus) use departure::Departure;

/// Pure per-session consensus state: link-condition history, buffer control law,
/// send-phase alignment, rollback clock, desync comparators, leaves, and
/// load/eviction tracking.
///
/// Fed observations on every serving relay so promotion is instant; issues
/// decisions only when `authority == Authority::SelfRelay`.
pub struct DecisionMaker {
    pub(in crate::consensus) key: SessionKey,
    pub(in crate::consensus) bounds: BufferBounds,
    pub(in crate::consensus) law: ControlLaw,
    pub(in crate::consensus) authority: Authority,

    /// Current buffer size clamped to bounds (starts at `bounds.min`).
    pub(in crate::consensus) buffer: BufferSize,
    /// Per-relay send-phase controller for home slots (also computes arrival-interval stretch).
    pub(in crate::consensus) phase: crate::consensus::phase::PhaseController,
    /// Per-slot condition history and newest validated frame.
    pub(in crate::consensus) slots: HashMap<SlotId, SlotState>,
    /// Physical connection epoch state per slot (equality-only; `Down(E)` is terminal;
    /// absent = legacy unfenced mode until an epoch is observed).
    pub(in crate::consensus) connection_states: HashMap<SlotId, ConnectionState>,
    /// Superseded random epochs tombstoned for the session's lifetime so delayed
    /// reliable `connected=true` frames can never resurrect an old generation.
    pub(in crate::consensus) retired_connection_epochs: HashMap<SlotId, HashSet<u64>>,
    /// Session frame at which the last buffer decision was made (gates lowers by `min_dwell_turns`).
    pub(in crate::consensus) last_decision_frame: Option<GameFrameCount>,
    /// Trailing target peaks spanning 4× `shrink_lookback_turns` (base slice = shrink floor;
    /// full span = edge-probation window when `edge_burned` is set).
    pub(in crate::consensus) target_peaks: BucketedMax<TARGET_FLOOR_BUCKETS>,
    /// Most recent shrink decision, checked against subsequent raises to detect edge burn.
    pub(in crate::consensus) last_shrink: Option<ShrinkRecord>,
    /// 1-strike edge probation flag: floor-level shrinks must clear 4× lookback until quiet expiry.
    pub(in crate::consensus) edge_burned: bool,
    /// Session frame of the most recent edge burn.
    pub(in crate::consensus) last_burn_frame: Option<u32>,
    /// Monotonic wire sequence ordering `BufferDirective`s (also tracks observed peer stamps).
    pub(in crate::consensus) decision_seq: u32,
    /// `authority_relay_id` of `decision_seq`, matching client tie-breaking on equal seqs.
    pub(in crate::consensus) decision_seq_tiebreak: Option<u64>,
    /// Last `decision_seq` that triggered an over-`GAME_SYNC_SAFE_BUFFER_MAX` warning (dedup).
    pub(in crate::consensus) over_ceiling_warned_seq: Option<u32>,
    /// Active buffer directive stamped on forwarded turns until the session reaches `apply_at_frame`.
    pub(in crate::consensus) pending_directive: Option<BufferDirective>,
    /// Control-law derivation for `pending_directive`, consumed once by flight recording.
    pub(in crate::consensus) pending_decision_inputs: Option<BufferDecisionInputs>,
    /// Drives one-shot broadcast of the initial buffer at the first framed turn (reset on promotion).
    pub(in crate::consensus) initial_directive_sent: bool,
    /// End-to-end delivery lag and hop tracking (feeds the buffer target's additive cushion).
    pub(in crate::consensus) delivery: crate::consensus::delivery::DeliveryTracking,
    /// Session frame of the last periodic control-law trace log (observability only).
    pub(in crate::consensus) last_trace_frame: Option<u32>,
    /// Decided synced leaves (authored or mesh-observed), keyed by slot; survives demotion for handoff.
    pub(in crate::consensus) decided_leaves: HashMap<SlotId, LeaveDirective>,
    /// Observed slot departures (retires slots from `slots`); survives demotion for re-derivation.
    pub(in crate::consensus) departures: HashMap<SlotId, Departure>,
    /// Next `leave_seq` to assign (distinct from `decision_seq`; kept above observed peer seqs).
    pub(in crate::consensus) next_leave_seq: u32,
    /// Observer slots excluded from desync comparisons (descriptor-driven).
    pub(in crate::consensus) observers: HashSet<SlotId>,
    /// First opaque end-of-game result reported per slot (embedded into `SlotDeparted`).
    pub(in crate::consensus) results: HashMap<SlotId, ResultEcho>,
    /// Immutable descriptor allow-list for pre-start client lobby commands.
    pub(in crate::consensus) lobby_policy: Option<LobbyPolicy>,
    pub(in crate::consensus) evidence_outbox:
        Option<std::sync::Arc<super::evidence_outbox::EvidenceOutbox>>,
    pub(in crate::consensus) evidence_history:
        HashMap<SlotId, rally_point_proto::control::EvidenceHistory>,
    pub(in crate::consensus) evidence_pending:
        HashMap<SlotId, (u64, rally_point_proto::control::EvidenceObservation)>,
    pub(in crate::consensus) periodic_evidence:
        HashMap<SlotId, (rally_point_proto::control::EvidenceObservation, u64)>,
    pub(in crate::consensus) evidence_config: EvidenceConfig,
    pub(in crate::consensus) evidence:
        HashMap<SlotId, rally_point_proto::control::EvidenceObservation>,
    /// Set once an attested failed-setup read closes future home-authored lobby ingress.
    pub(in crate::consensus) lobby_closed: bool,
    /// Lockstep `0x37` desync comparator (reset on authority promotion).
    pub(in crate::consensus) sync: SyncTracker,
    /// Per-origin ordered checksum metadata (retained across authority changes).
    pub(in crate::consensus) sync_turns: SyncTurns,
    /// Slots expected to connect before `SessionStart` fires (empty disables relay start).
    pub(in crate::consensus) expected_slots: HashSet<SlotId>,
    /// Slots assigned to home on this relay (empty = unenforced for dev/legacy descriptors).
    pub(in crate::consensus) homed_slots: HashSet<SlotId>,
    /// Slots currently registered anywhere in the session (local + mesh `SlotPresent`).
    pub(in crate::consensus) live_slots: HashSet<SlotId>,
    /// One-shot latch set once `SessionStart` fires or is adopted.
    pub(in crate::consensus) started: bool,
    /// Cumulative home slots whose link ever activated here (restated on heartbeats).
    pub(in crate::consensus) connected_slots: HashSet<SlotId>,
    /// Connection epoch of each home slot's most recent activation (retained across close).
    pub(in crate::consensus) last_link_epochs: HashMap<SlotId, u64>,
    /// Cumulative home slots that reported `GameStarted` directly to this relay.
    pub(in crate::consensus) started_slots: HashSet<SlotId>,
    /// Peer-homed slots reported started over the mesh (`SlotStarted`); kept separate from `started_slots`.
    pub(in crate::consensus) peer_started_slots: HashSet<SlotId>,
    /// First monotonic instant this relay learned each slot started (never overwritten; silence grace only).
    pub(in crate::consensus) start_learned_at: HashMap<SlotId, Instant>,
    /// Cumulative home slots for which this relay forwarded at least one validated turn.
    pub(in crate::consensus) forwarded_slots: HashSet<SlotId>,
    /// Permanently evicted home slots (first cause stands; refuses readmission).
    pub(in crate::consensus) evictions: HashMap<SlotId, EvictionCause>,
    /// Rollback desync verdicts awaiting `claim_desync_evictions` actuation (authority only).
    pub(in crate::consensus) pending_desync_evictions: Vec<(SlotId, u64)>,
    /// Monotonic instant each decided leave was recorded (kept in silence comparison until survivors advance past it).
    pub(in crate::consensus) decided_leave_at: HashMap<SlotId, Instant>,
    /// Decided leaves every live slot has resumed past (one-way retirement from silence watch).
    pub(in crate::consensus) recovered_leaves: HashSet<SlotId>,
    /// Dedup flag so the silence watch logs resumed-session stand-down only once.
    pub(in crate::consensus) resume_stand_down_logged: bool,
    /// Relay wall-clock (Unix ms) when session start was latched/adopted (first write wins).
    pub(in crate::consensus) started_at_ms: Option<u64>,
    /// One-shot latch set when a resumed (re-home) descriptor names this session.
    pub(in crate::consensus) resumed: bool,
    /// Immutable create-time flag enabling home-side drop finalization.
    pub(in crate::consensus) finalized_drops_enabled: bool,
    /// Immutable create-time flag enabling rollback mode (state hashes + session clock).
    pub(in crate::consensus) rollback_enabled: bool,
    /// Rollback session clock (authority anchors/stops; all relays merge copies).
    pub(in crate::consensus) clock: SessionClock,
    /// Clock-only suffix tracking on a fresh resumed rollback relay (never certifies full history).
    pub(in crate::consensus) clock_progress: Option<ClockProgress>,
    pub(in crate::consensus) clock_confirmed: u64,
    /// Per-slot lateness tracker against `clock` and `LeadReport` generator.
    pub(in crate::consensus) lead: LeadTracker,
    /// Count of `SessionClockStopped` flight events recorded (capped at `MAX_CLOCK_STOP_EVENTS`).
    pub(in crate::consensus) clock_stop_events: u32,
    /// `true` iff this relay started the session as authority and has remained authority.
    pub(in crate::consensus) started_session_as_authority: bool,
    /// When a non-starting authority began waiting for a peer clock copy before self-anchoring.
    pub(in crate::consensus) unanchored_authority_since: Option<Instant>,
    /// Per-slot arrival instants for the last lockstep-start turn (used to anchor `clock`).
    pub(in crate::consensus) lockstep_start_arrivals: HashMap<SlotId, Instant>,
    /// Recorded clock anchor placement for flight-recorder emission.
    pub(in crate::consensus) clock_start: Option<ClockStart>,
    /// Rollback state-hash comparator (retained on every relay across authority changes).
    pub(in crate::consensus) hashes: StateHashTracker,
    /// Minimum gap-free forwarded turn count across expected slots (lock-free read for rollback `Packet`s).
    pub(in crate::consensus) turns_complete: Arc<AtomicU64>,
    /// Active or completed home-side drop-finalization seals (refuses reconnects while present).
    pub(in crate::consensus) finalizing_drops: HashMap<SlotId, DropSeal>,
    /// Homed slots acquired via re-home or resumed descriptor (never sound for home drop finalization).
    pub(in crate::consensus) rehomed_homes: HashSet<SlotId>,
    /// Latch deduplicating `SessionClosed` reporting; cleared if a local slot connects again.
    pub(in crate::consensus) close_reported: bool,
    /// This relay's ID, stamped on `BufferDirective`s for equal-seq tie-breaking.
    pub(in crate::consensus) own_relay_id: Option<RelayId>,
    /// Descriptor-supplied one-way latency estimate (ms) for initial buffer sizing.
    pub(in crate::consensus) latency_hint_ms: Option<u32>,
    /// `true` when the session has no mesh peers (allows fully-observed initial depth sizing).
    pub(in crate::consensus) single_relay: bool,
    /// Initial buffer depth sized at `SessionStart` (adopted by peers; `None` on resumed relays).
    pub(in crate::consensus) initial_buffer_turns: Option<u32>,
    /// Whole-session `relay_id -> region` map from the descriptor.
    pub(in crate::consensus) region_labels: Vec<RegionLabel>,
    /// One-way latch set once `REGION_LABEL_RELEASE_DELAY` elapses after `started_at`.
    pub(in crate::consensus) region_labels_released: bool,
    /// First monotonic instant this relay latched session start (gates region labels and silence fallback).
    pub(in crate::consensus) started_at: Option<Instant>,
    /// One-way latch set once any framed turn is observed (survives slot departure for counted leaves).
    pub(in crate::consensus) framed_turn_seen: bool,
}

impl DecisionMaker {
    /// Creates a decision-maker starting at `bounds.min`.
    pub fn new(
        key: SessionKey,
        bounds: BufferBounds,
        law: ControlLaw,
        authority: Authority,
        observers: HashSet<SlotId>,
    ) -> Self {
        Self {
            key,
            buffer: BufferSize(bounds.min),
            bounds,
            phase: crate::consensus::phase::PhaseController::new(law.turn_duration_us),
            law,
            authority,
            slots: HashMap::new(),
            connection_states: HashMap::new(),
            retired_connection_epochs: HashMap::new(),
            last_decision_frame: None,
            target_peaks: BucketedMax::default(),
            last_shrink: None,
            edge_burned: false,
            last_burn_frame: None,
            decision_seq: 0,
            decision_seq_tiebreak: None,
            over_ceiling_warned_seq: None,
            pending_directive: None,
            pending_decision_inputs: None,
            initial_directive_sent: false,
            delivery: crate::consensus::delivery::DeliveryTracking::default(),
            last_trace_frame: None,
            decided_leaves: HashMap::new(),
            departures: HashMap::new(),
            next_leave_seq: 0,
            observers,
            results: HashMap::new(),
            lobby_policy: None,
            evidence_outbox: None,
            evidence_history: HashMap::new(),
            evidence_pending: HashMap::new(),
            periodic_evidence: HashMap::new(),
            evidence_config: EvidenceConfig::default(),
            evidence: HashMap::new(),
            lobby_closed: false,
            sync: SyncTracker::default(),
            sync_turns: SyncTurns::default(),
            expected_slots: HashSet::new(),
            homed_slots: HashSet::new(),
            live_slots: HashSet::new(),
            started: false,
            connected_slots: HashSet::new(),
            last_link_epochs: HashMap::new(),
            started_slots: HashSet::new(),
            peer_started_slots: HashSet::new(),
            start_learned_at: HashMap::new(),
            forwarded_slots: HashSet::new(),
            evictions: HashMap::new(),
            pending_desync_evictions: Vec::new(),
            decided_leave_at: HashMap::new(),
            recovered_leaves: HashSet::new(),
            resume_stand_down_logged: false,
            started_at_ms: None,
            resumed: false,
            finalized_drops_enabled: false,
            rollback_enabled: false,
            clock: SessionClock::default(),
            clock_progress: None,
            clock_confirmed: 0,
            lead: LeadTracker::default(),
            clock_stop_events: 0,
            started_session_as_authority: false,
            unanchored_authority_since: None,
            lockstep_start_arrivals: HashMap::new(),
            clock_start: None,
            hashes: StateHashTracker::default(),
            turns_complete: Arc::default(),
            finalizing_drops: HashMap::new(),
            rehomed_homes: HashSet::new(),
            close_reported: false,
            own_relay_id: None,
            latency_hint_ms: None,
            single_relay: true,
            initial_buffer_turns: None,
            region_labels: Vec::new(),
            region_labels_released: false,
            started_at: None,
            framed_turn_seen: false,
        }
    }

    /// Session key served by this decision-maker.
    pub fn key(&self) -> &SessionKey {
        &self.key
    }

    /// Mutable access to end-to-end delivery tracking for beacon/mesh feeds.
    pub fn delivery_mut(&mut self) -> &mut crate::consensus::delivery::DeliveryTracking {
        &mut self.delivery
    }

    /// `(worst_lag_turns, max_relay_hops)` for observability.
    pub fn delivery_view(&self) -> (Option<u64>, Option<u32>) {
        (
            self.delivery.worst_lag_turns(),
            self.delivery.max_relay_hops(),
        )
    }

    /// Current buffer size.
    pub fn buffer(&self) -> BufferSize {
        self.buffer
    }

    /// Session consensus frame: minimum observed frame across live (non-departed)
    /// slots, preventing a single client's inflated claim from advancing it.
    pub fn session_frame(&self) -> Option<GameFrameCount> {
        self.slots.values().filter_map(|s| s.frame).min()
    }
}
