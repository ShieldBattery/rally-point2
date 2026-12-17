//! Relay-authored notices sent up the control connection for player-visible
//! session events. Each notice carries `(tenant, session)` and descriptor-copied
//! correlation IDs so it remains self-describing across coordinator restarts.

use serde::{Deserialize, Serialize};

use crate::ids::{SessionId, SlotId};

use super::{EvidenceObservation, TenantId};

/// Relay left-vs-dropped classification derived from the native leave reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepartureKind {
    /// Clean departure (`strPLAYER_LEFT`).
    Left,
    /// Unclean drop (`strPLAYER_WAS_DROPPED`, `0x40000006`).
    Dropped,
}

/// Opaque end-of-game result embedded inside [`DepartureNotice`] so departure
/// webhooks carry terminal truth atomically (redundant with [`ResultNotice`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultEcho {
    pub payload: Vec<u8>,
    /// Relay wall-clock at receipt (Unix ms).
    pub arrival_ms: u64,
    /// Session consensus frame at receipt (`None` before any framed turn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_frame: Option<u32>,
    /// Reporting slot's newest observed frame at receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_frame: Option<u32>,
}

/// Permanent player departure reported via [`super::RelayToCoordinator::Departure`].
/// Every serving relay reports independently; the coordinator dedups by
/// `(tenant, session, slot)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepartureNotice {
    pub tenant: TenantId,
    pub session: SessionId,
    pub slot: SlotId,
    pub kind: DepartureKind,
    /// Raw native `pending_leave_reason` (`0x40000006` dropped, else left).
    pub reason: u32,
    pub leave_seq: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    /// Result reported by this slot before departing, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResultEcho>,
    /// Exact turn count copied from `LeaveDirective.final_turn_count` (retained
    /// for re-home [`super::DepartedSlot`] seeding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_turn_count: Option<u64>,
    /// Whether `final_turn_count` on a drop was home-finalized.
    #[serde(default)]
    pub finalized: bool,
}

/// Minority or missing slot named in [`DesyncNotice`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergedSlot {
    pub slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
}

/// Confirmed desync reported by the authority relay via
/// [`super::RelayToCoordinator::Desync`], deduped by `(tenant, session, sync_ordinal)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesyncNotice {
    pub tenant: TenantId,
    pub session: SessionId,
    /// Sync ordinal (lockstep) or state-hash step (rollback) where divergence occurred.
    pub sync_ordinal: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_frame: Option<u32>,
    /// Relay wall-clock at detection (Unix ms).
    pub detected_at_ms: u64,
    /// `true` when no strict majority agreed (e.g., 1v1 or even split); `diverged` is empty.
    pub no_majority: bool,
    /// Minority slots disagreeing with the majority (empty when `no_majority` is `true`).
    pub diverged: Vec<DivergedSlot>,
    /// Rollback slots that omitted their required state hash for `sync_ordinal`
    /// (may be non-empty even when `no_majority` is `true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<DivergedSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
}

/// Home-relay forward of a client's opaque end-of-game result bytes via
/// [`super::RelayToCoordinator::Result`]. `slot` is bound from the authenticated link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultNotice {
    pub tenant: TenantId,
    pub session: SessionId,
    pub slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    pub payload: Vec<u8>,
    /// Relay wall-clock at receipt (Unix ms).
    pub arrival_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_frame: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_frame: Option<u32>,
}

/// Home-relay slot activation (initial connect or reconnect) sent via
/// [`super::RelayToCoordinator::SlotConnected`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotConnectedNotice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<Box<super::EvidenceHistory>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceObservation>,
    pub tenant: TenantId,
    pub session: SessionId,
    pub slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    /// `true` if the dial presented resume cursors (reconnect or re-home).
    pub resumed: bool,
    /// Relay wall-clock at activation (Unix ms).
    pub connected_at_ms: u64,
}

/// Authority-relay notification that all expected slots arrived and `SessionStart`
/// fired ([`super::RelayToCoordinator::SessionStarted`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStartedNotice {
    pub tenant: TenantId,
    pub session: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Relay wall-clock when the start latch fired (Unix ms).
    pub started_at_ms: u64,
    /// Initial latency-buffer depth stamped on `SessionStart`, if sized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_buffer_turns: Option<u32>,
}

/// Home-relay notification that a client reported `GameStarted`
/// ([`super::RelayToCoordinator::SlotStarted`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotStartedNotice {
    pub tenant: TenantId,
    pub session: SessionId,
    pub slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    /// Relay wall-clock at receipt (Unix ms).
    pub arrival_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_frame: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_frame: Option<u32>,
}

/// Home-relay notification that a slot violated [`super::LobbyPolicy`] before
/// `GameStarted` and was evicted ([`super::RelayToCoordinator::LobbyViolation`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LobbyViolationNotice {
    pub tenant: TenantId,
    pub session: SessionId,
    pub slot: SlotId,
    /// Relay wall-clock at violation detection (Unix ms).
    pub arrival_ms: u64,
}

/// Home-relay periodic evidence sample ([`super::RelayToCoordinator::SlotEvidence`]),
/// sent independently of slot activation while periodic evidence is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotEvidenceNotice {
    /// Current admission paired with a current periodic sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<EvidenceObservation>,
    /// Original admission paired with a historical periodic sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_admission: Option<EvidenceObservation>,
    pub tenant: TenantId,
    pub session: SessionId,
    pub slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    /// Relay receipt time (Unix ms); not a freshness deadline.
    pub observed_at_ms: u64,
    /// Periodic observation (always carries a nonzero sample ID).
    pub evidence: EvidenceObservation,
}
