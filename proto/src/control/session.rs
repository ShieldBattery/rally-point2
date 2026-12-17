//! Session setup, consensus policy bounds, per-session relay descriptors, and
//! fleet-wide registry payloads distributed over the control connection.

use serde::{Deserialize, Serialize};

use crate::ids::{RelayId, SessionId, SlotId};
use crate::token::{ClientPublicKey, KeyId};

use super::{
    DepartureKind, EvidenceKey, RegionId, RelayEndpoint, RelayPeer, SlotEvidenceAssignment,
    TenantId,
};

// ---------------------------------------------------------------------------
// Consensus policy (coordinator → relay, at session setup)
// ---------------------------------------------------------------------------

/// Structural buffer-depth ceiling tolerated by StarCraft's native sync check.
///
/// StarCraft validates sync commands against a 16-entry ring addressed by a
/// 4-bit nibble with no wraparound detection. With 1-turn issue/execution skew,
/// depth 15 aliases and drops the sender on every client; depth 14 is the
/// zero-margin ceiling enforced on tenant `BufferBounds.max` at startup.
pub const GAME_SYNC_SAFE_BUFFER_MAX: u32 = 14;

/// Latency-buffer bounds set by the coordinator at session setup. The relay's
/// decision-maker clamps its output to `[min, max]` (capped at
/// [`GAME_SYNC_SAFE_BUFFER_MAX`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferBounds {
    pub min: u32,
    pub max: u32,
}

impl BufferBounds {
    /// Constructs bounds, rejecting `min > max`. `min == max` pins a fixed buffer.
    pub fn new(min: u32, max: u32) -> Result<Self, PolicyError> {
        if min > max {
            return Err(PolicyError::InvertedBounds { min, max });
        }
        Ok(Self { min, max })
    }

    /// Clamps `value` into `[min, max]`, defensively swapping if an unchecked
    /// wire-deserialized value has `min > max` so `u32::clamp` never panics.
    pub fn clamp(&self, value: u32) -> u32 {
        let (min, max) = if self.min <= self.max {
            (self.min, self.max)
        } else {
            (self.max, self.min)
        };
        value.clamp(min, max)
    }
}

/// Invalid coordinator policy configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("buffer bounds inverted: min {min} > max {max}")]
    InvertedBounds { min: u32, max: u32 },
}

// ---------------------------------------------------------------------------
// Session setup (app server → coordinator → relay)
// ---------------------------------------------------------------------------

/// Per-player handoff in [`SessionRequest`]. The coordinator binds
/// `client_pubkey` into the player's connection token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerHandoff {
    /// Whether this slot requires valid connection evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_evidence: bool,
    /// 0-based game slot bound to this player's turns.
    pub slot: SlotId,
    /// Ephemeral Ed25519 public key used for the relay connection-binding challenge.
    pub client_pubkey: ClientPublicKey,
    /// Optional tenant player ID (e.g., `SbUserId`), echoed in webhooks and used
    /// for presence queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    /// Marks an observer slot (excluded from desync checks since observers do
    /// not reliably emit sync commands).
    #[serde(default)]
    pub observer: bool,
    /// Preferred region for this player's home relay (falls back to region-blind
    /// selection if unrecognized or unserved).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<RegionId>,
}

/// App-server request (`POST /session/create`) to allocate relays and mint
/// per-player tokens for a formed lobby.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRequest {
    /// Enables optional periodic evidence on capable client connections.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub periodic_evidence: bool,
    /// Session-scoped keys accepted for connection evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_keys: Vec<EvidenceKey>,
    pub tenant: TenantId,
    pub players: Vec<PlayerHandoff>,
    /// Optional tenant session ID (e.g., `gameId`), echoed in webhooks and used
    /// as the create endpoint's idempotency key for safe HTTP retries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Optional app-estimated worst pairwise one-way latency (ms), folded by the
    /// authority relay into `SessionStart.initial_buffer_turns` when pre-start
    /// link observations are incomplete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_estimate_ms: Option<u32>,
    /// Requests rollback mode (granted only when every assigned relay supports
    /// it; echoed in [`SessionResponse::rollback`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rollback: bool,
    /// Optional allow-list of pre-start lobby commands; non-matching commands
    /// before `GameStarted` evict the sender and emit [`super::LobbyViolationNotice`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lobby_policy: Option<LobbyPolicy>,
}

/// Exact-match allow-list of pre-start lobby commands (empty admits nothing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LobbyPolicy {
    pub allowed: Vec<AllowedLobbyCommand>,
}

impl LobbyPolicy {
    /// Returns `true` if `slot` is allowed to send `payload`.
    pub fn admits(&self, slot: SlotId, payload: &[u8]) -> bool {
        self.allowed
            .iter()
            .any(|entry| entry.slot == slot && entry.payload == payload)
    }
}

/// One allowed `(slot, payload)` entry in a [`LobbyPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedLobbyCommand {
    pub slot: SlotId,
    #[serde(with = "super::serde_bytes")]
    pub payload: Vec<u8>,
}

/// Minted connection-bound token returned for one player in [`SessionResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerToken {
    pub slot: SlotId,
    /// Encoded [`SignedToken`](crate::token::SignedToken) wire bytes.
    #[serde(with = "super::serde_bytes")]
    pub token: Vec<u8>,
}

/// Per-slot home-relay override for cross-region sessions where a slot homes on
/// a relay other than [`SessionResponse::home_relay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotHome {
    pub slot: SlotId,
    pub relay: RelayEndpoint,
}

/// Coordinator response to `POST /session/create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResponse {
    pub session: SessionId,
    /// Primary home relay (all slots not listed in `slot_homes` connect here).
    pub home_relay: RelayEndpoint,
    /// Per-slot home overrides in multi-relay sessions (empty when single-relay).
    #[serde(default)]
    pub slot_homes: Vec<SlotHome>,
    pub tokens: Vec<PlayerToken>,
    pub bounds: BufferBounds,
    /// Per-relay region labels for tenant operator/debug tooling. Must not be
    /// forwarded to game clients before each relay's gameplay-elapsed release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_regions: Vec<RelayRegionLabel>,
    /// Whether rollback mode was enabled (all clients must launch in matching mode).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rollback: bool,
}

/// `(slot, external_ref)` pair carried in [`SessionDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotExternalRef {
    pub slot: SlotId,
    pub external_ref: String,
}

/// Per-session configuration pushed by the coordinator to each serving relay,
/// driving mesh joins, admission policy, and consensus setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDescriptor {
    /// Enables optional periodic evidence on capable client connections.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub periodic_evidence: bool,
    /// Session-scoped keys accepted for connection evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_keys: Vec<EvidenceKey>,
    /// Slots whose connections require valid evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_evidence_slots: Vec<SlotId>,
    /// Home assignment revisions used to order evidence observations across moves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_assignments: Vec<SlotEvidenceAssignment>,
    pub tenant: TenantId,
    pub session: SessionId,
    /// Other relays serving this session (lower ID dials higher).
    pub peers: Vec<RelayPeer>,
    pub bounds: BufferBounds,
    /// Relay priority order for consensus authority (most preferred first;
    /// primary home first, fallback: ascending `RelayId`). First relay still
    /// serving live players is the authority.
    #[serde(default)]
    pub authority_order: Vec<RelayId>,
    /// Tenant session ID echoed into notices so they survive coordinator restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Per-slot tenant player IDs echoed into notices.
    #[serde(default)]
    pub slot_refs: Vec<SlotExternalRef>,
    /// Observer slots excluded from desync checksum comparisons.
    #[serde(default)]
    pub observer_slots: Vec<SlotId>,
    /// All slots expected to connect before the authority fires `SessionStart`
    /// (empty disables relay-driven start).
    #[serde(default)]
    pub expected_slots: Vec<SlotId>,
    /// Slots assigned to home on this relay. Clients presenting a token for an
    /// unlisted slot are refused to prevent split-brain dual homing. Empty means
    /// unenforced (dev/legacy descriptors).
    #[serde(default)]
    pub homed_slots: Vec<SlotId>,
    /// `true` on re-home descriptors: latches the session already started so a
    /// fresh replacement never waits on departed slots or re-fires `SessionStart`.
    #[serde(default)]
    pub resumed: bool,
    /// Immutable create-time flag enabling home-side `FinalizeDrop` handshakes
    /// (set when all assigned relays advertise [`super::CAPABILITY_FINALIZED_DROP_V1`]).
    #[serde(default)]
    pub finalized_drops: bool,
    /// Immutable create-time flag enabling rollback mode (always implies
    /// `finalized_drops`).
    #[serde(default)]
    pub rollback: bool,
    /// Immutable create-time pre-start lobby command allow-list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lobby_policy: Option<LobbyPolicy>,
    /// Monotonic latch set once a load-state attestation closes pre-game lobby
    /// commands; survives descriptor rebuilds and re-homes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lobby_settled: bool,
    /// Already-decided departures seeded on re-home descriptors so a fresh
    /// replacement does not wait on departed slots.
    #[serde(default)]
    pub departed_slots: Vec<DepartedSlot>,
    /// Tenant one-way latency estimate (ms) folded into initial buffer sizing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_estimate_ms: Option<u32>,
    /// Complete `relay_id -> region` map for this session, released to local
    /// clients only after each relay's gameplay-elapsed delay.
    #[serde(default)]
    pub relay_regions: Vec<RelayRegionLabel>,
}

/// One `(relay_id, region)` entry in [`SessionDescriptor::relay_regions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegionLabel {
    pub relay_id: RelayId,
    pub region: RegionId,
}

/// Already-decided departure seeded in [`SessionDescriptor::departed_slots`]
/// during re-home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepartedSlot {
    pub slot: SlotId,
    pub kind: DepartureKind,
    /// Exact turn count from the original `LeaveDirective` (if counted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_turn_count: Option<u64>,
    /// Whether `final_turn_count` on a dropped departure was home-finalized.
    #[serde(default)]
    pub finalized: bool,
}

/// `(tenant, session)` key identifying a [`SessionDescriptor`] in delta updates.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DescriptorKey {
    pub tenant: TenantId,
    pub session: SessionId,
}

// ---------------------------------------------------------------------------
// Persistent control connection (coordinator ⇄ relay)
// ---------------------------------------------------------------------------

/// Enrolled mesh peer's relay ID and leaf-cert SHA-256 fingerprint, distributed
/// fleet-wide for inbound mTLS pinning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerIdentity {
    pub relay_id: RelayId,
    pub cert_sha256: [u8; 32],
}

/// Tenant token-verifying key pushed via [`super::CoordinatorToRelay::TenantKeys`].
/// Binds `kid` authoritatively to `tenant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantVerifyingKey {
    pub kid: KeyId,
    pub tenant: TenantId,
    /// Ed25519 verifying key ([`PUBLIC_KEY_LEN`](crate::token::PUBLIC_KEY_LEN) bytes).
    #[serde(with = "super::serde_bytes")]
    pub verifying_key: Vec<u8>,
}

/// Regional UDP ping beacon target (`host:port`, resolved at ping time) pushed
/// via [`super::CoordinatorToRelay::RegionBeacons`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionBeaconTarget {
    pub region: RegionId,
    pub beacon: String,
}

/// Median backbone RTT (ms) measured by a relay to `region`, reported
/// declaratively in [`super::RelayToCoordinator::Heartbeat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionRttReport {
    pub region: RegionId,
    pub rtt_ms: u32,
}
