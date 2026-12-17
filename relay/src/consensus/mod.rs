//! Relay-side runtime consensus: latency-buffer control law, send-phase
//! alignment, rollback session clock, desync detection/eviction, synced leaves,
//! finalized drops, and silent-slot verdicts.
//!
//! [`DecisionMaker`] is the pure, synchronous per-session core (no I/O, async,
//! or internal locks). [`DecisionMakers`] wraps the per-session map with
//! locking, logging, coordinator notices, and flight events.
//!
//! # Authority & handoff
//!
//! Relays sit in a coordinator-assigned priority order; the highest still
//! serving live players (tracked via reliable mesh presence) is the authority.
//! Authority is injected externally via [`DecisionMaker::sync`]. Non-authority
//! relays still ingest all observations so promotion is instant, and track
//! [`observe_directive`](DecisionMaker::observe_directive) so promoted decisions
//! outrank prior broadcasts.
//!
//! # Latency-buffer target formula
//!
//! Buffer changes ride forwarded turns as out-of-band `buffer_directive`
//! envelope metadata (never forged into SC:R command bytes) until the session
//! passes `apply_at_frame`:
//!
//! ```text
//! law_target = ceil(pairwise_path / turn_duration)
//!            + max(ceil(loss_risk / turn_duration), burst_turns)
//! target     = law_target + delivery_cushion + stretch_turns
//! ```
//!
//! - **Separate `ceil`s:** Redundant re-carries are quantized to whole turns
//!   (`turn_duration` ≈ 41.7 ms at 24/s), so loss recovery adds whole turns on
//!   top of path delay rather than absorbing into path remainder.
//! - **`pairwise_path`:** `(eff_rtt_A + eff_rtt_B) / 2` for the two slowest
//!   slots, where `eff_rtt` = recent max RTT (32-sample ring, jitter stand-in) +
//!   full measured relay-pair mesh RTT (`0` for local slots; divided by 2 in
//!   `pairwise_path`). Avoids overshooting when only one player has high latency.
//! - **`loss_risk` vs. `burst_turns`:** `loss_risk = max_slot(max(attack_rate,
//!   memory_rate) * eff_rtt)` (~1s attack / ~8s memory windows). `burst_turns`
//!   is the longest consecutive all-loss blackout run in memory (capped). Folded
//!   with `max` rather than summed so bursts aren't double-counted. Both exclude
//!   counters across `>= 1s` receive gaps (stalls/outages) so short fades aren't
//!   penalized harder than a reconnect epoch reset.
//! - **Raise fast, lower slow:** Raises jump immediately. Lowers step down by
//!   `lower_step` using a margined path (`ControlLaw::shrink_headroom_us`),
//!   gated by `min_dwell_turns`, all expected slots having RTT, and a trailing
//!   high-water shrink floor (`shrink_lookback_turns`). A promptly re-raised
//!   floor shrink triggers 1-strike edge probation (4× lookback peak-free
//!   window).
//! - **Consensus frame & horizon:** Scheduled at `slowest_slot_frame +
//!   max(old_buffer, new_buffer) + APPLY_HORIZON` so a hostile client inflating
//!   its own frame cannot advance the coordinate.

pub mod delivery;
pub mod phase;

#[cfg(test)]
mod buffer_law_sim;

mod clock;
mod clock_progress;
mod evidence_outbox;
mod law;
mod lead;
mod maker;
mod registry;
mod slot;
mod sync;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rally_point_proto::commands::command_length;
use rally_point_proto::control::{
    BufferBounds, DepartedSlot, DepartureKind, DepartureNotice, DesyncNotice, DivergedSlot,
    GAME_SYNC_SAFE_BUFFER_MAX, LobbyPolicy, LobbyViolationNotice, ResultEcho, ResultNotice,
    SessionDescriptor, SessionStartedNotice, SlotConnectedNotice, SlotStartedNotice, TenantId,
};
use rally_point_proto::ids::{GameFrameCount, RelayId, SessionId, SlotId};
use rally_point_proto::messages::{
    BufferDirective, LeadReport, LeaveDirective, LinkConditions, RegionLabel,
    SessionClock as SessionClockFrame, SlotConditions,
};
use rally_point_proto::time::unix_millis;
use tokio::sync::mpsc::UnboundedSender;

use crate::key::SessionKey;
// Only the event vocabulary — plain record shapes and the sink trait, a leaf
// module depending on nothing else here. The concrete recorder is named once,
// where the registry is built.
use crate::observability::events::{
    BufferDecisionInputs, FlightEvent, FlightEvents, LeadSamples, MAX_CLOCK_STOP_EVENTS,
    SlotEffRtt, SyncCoverage,
};

// Every submodule of this one reaches the rest of the module's internals
// through these globs: each file's own `use super::*` picks them up, so an item
// keeps resolving by its bare name wherever it was written.
use clock::*;
use clock_progress::ClockProgress;
use law::*;
use lead::*;
pub(crate) use registry::PeriodicEvidencePair;
use registry::*;
use slot::*;
use sync::*;

pub use law::ControlLaw;
pub use maker::{
    CLOCK_ANCHOR_QUIET, ClockUpdate, DecisionMaker, DepartureStamps, DesyncEviction, EvictionCause,
    FinalizeOutcome, ForwardGateReading, MAX_FORWARDED_RUNS, MeshRtt, RecordedDeparture, SeqRun,
    SilentSlot,
};
pub use registry::LobbyCommandVerdict;
pub(crate) use registry::next_evidence_sequence;

pub use registry::{
    DecisionMakers, EvidenceConfig, FrameRegression, MakerSync, RelayNotice, RetainedLoadState,
    new_decision_makers, new_decision_makers_with_region_delay, normalize_observed_leave,
};
pub use sync::SyncDivergence;

pub(crate) use slot::{
    ConnectionActivation, DepartureRecordOutcome, ReconnectAdmission, ReconnectTransition,
};

/// How long a relay withholds the session's `relay_id -> region` map from its
/// clients, measured on the relay's own monotonic clock from session start.
///
/// Prevents clients from inspecting opponents' regions and dodging immediately.
/// Uses relay wall-clock rather than client-claimed `game_frame_count` so no
/// client can prematurely unseal or stall release. A re-home replacement latches
/// start on adoption and re-conceals changed maps for one delay period.
pub const REGION_LABEL_RELEASE_DELAY: Duration = Duration::from_secs(10);

/// Native `pending_leave_reason` for an unclean drop (`strPLAYER_WAS_DROPPED`).
/// Any other nonzero reason renders as "player left".
pub const LEAVE_REASON_DROPPED: u32 = 0x4000_0006;

/// Canonical native `pending_leave_reason` for a voluntary quit (used when
/// synthesizing a `Left` departure, e.g. from a coordinator-seeded re-home).
pub const LEAVE_REASON_LEFT: u32 = 3;

/// Maximum opaque end-of-game result payload retained per slot, enforced across
/// both client-edge control frames and mesh `SlotDeparted` fold-ins.
pub const MAX_GAME_RESULT_PAYLOAD_LEN: usize = 4096;

/// Returns `true` for a non-empty result payload within [`MAX_GAME_RESULT_PAYLOAD_LEN`]
/// (empty is the wire sentinel for "no result").
fn result_payload_is_valid(payload: &[u8]) -> bool {
    !payload.is_empty() && payload.len() <= MAX_GAME_RESULT_PAYLOAD_LEN
}

/// Buffer size in turns (one unit = one step of dispatch delay applied
/// identically across all clients; plain `u32` so directives can exceed SC:R's
/// native 0–2 user-latency enum, up to `GAME_SYNC_SAFE_BUFFER_MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BufferSize(pub u32);

/// Whether this relay or a peer is the session's consensus authority.
/// Computed externally from priority order + mesh presence and injected via
/// [`DecisionMaker::sync`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// This relay issues decisions from local and mesh-forwarded observations.
    SelfRelay,
    /// A peer relay is the authority; this relay ingests observations only.
    Peer,
}

/// Most recent shrink decision, kept so a prompt re-raise can trigger edge
/// probation (`DecisionMaker::edge_burned`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShrinkRecord {
    from: u32,
    frame: u32,
}

/// A buffer-size change queued for broadcast via
/// [`DecisionMaker::active_directive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// New buffer depth, clamped to tenant bounds and `GAME_SYNC_SAFE_BUFFER_MAX`.
    pub buffer: BufferSize,
    /// Consensus frame at which all clients apply `buffer` (scheduled ahead of
    /// the slowest observed slot frame).
    pub applied_frame: GameFrameCount,
}
