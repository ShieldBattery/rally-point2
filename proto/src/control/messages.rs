//! Coordinator ⇄ relay WebSocket control-connection envelopes.
//!
//! [`CoordinatorToRelay`] and [`RelayToCoordinator`] are the two directions of
//! the persistent control connection; [`SessionPresence`] is the per-session
//! roster and retained load state carried by heartbeats and load-state snapshots.

use serde::{Deserialize, Serialize};

use crate::ids::{SessionId, SlotId};

use super::{
    DepartureNotice, DescriptorKey, DesyncNotice, LobbyViolationNotice, MeshPeerIdentity,
    RegionBeaconTarget, RegionRttReport, RelayHello, ResultNotice, SessionDescriptor,
    SessionStartedNotice, SlotConnectedNotice, SlotEvidence, SlotEvidenceNotice, SlotStartedNotice,
    TenantId, TenantVerifyingKey,
};

fn is_false(value: &bool) -> bool {
    !*value
}

/// Domain-separation prefix signed during enroll proof-of-possession
/// (`ENROLL_POP_CONTEXT ++ nonce`) so signatures cannot replay across protocols.
pub const ENROLL_POP_CONTEXT: &[u8] = b"rp2-enroll-pop-v1:";

/// Downbound message from coordinator to relay over the persistent control
/// connection. Internally tagged (`"type"`); unrecognized variants decode to
/// [`Unknown`](Self::Unknown) so older relays skip additive messages during
/// rolling deploys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoordinatorToRelay {
    /// Terminal disposition for an out-of-band historical [`EvidenceReport`](RelayToCoordinator::EvidenceReport).
    EvidenceReceipt(super::EvidenceReceipt),
    /// Full declarative session-descriptor set (sent on connect, on drain, and
    /// for relays below `DESCRIPTOR_DELTA_MIN`). The relay joins named sessions
    /// and leaves any absent ones.
    Descriptors {
        /// Optional cumulative installation barrier (monotone per connection);
        /// echoed via [`RelayToCoordinator::DescriptorsApplied`] after local apply.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ack_id: Option<u64>,
        /// Descriptors for every session this relay currently serves.
        descriptors: Vec<SessionDescriptor>,
        /// Coordinator wall-clock (Unix ms) when this snapshot was staged, used
        /// for coarse seconds-scale apply-lag telemetry (clamped at 0 on skew).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staged_at_unix_ms: Option<u64>,
    },
    /// Steady-state descriptor delta (requires negotiated protocol
    /// `>= ProtocolVersion::DESCRIPTOR_DELTA_MIN`). Applied identically to
    /// [`Descriptors`](Self::Descriptors) against the connect-time full baseline.
    DescriptorDelta {
        /// Optional cumulative installation barrier (see [`Descriptors`](Self::Descriptors)).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ack_id: Option<u64>,
        /// Coordinator wall-clock (Unix ms) when this delta was staged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        staged_at_unix_ms: Option<u64>,
        /// New or updated session descriptors to apply.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        upserts: Vec<SessionDescriptor>,
        /// Sessions dropped since the last push.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        removals: Vec<DescriptorKey>,
    },
    /// Reap directive closing the named slots' links (holdout or linger reap) so
    /// the normal link-death path runs. Unknown/unheld slots are ignored.
    CloseSlot {
        tenant: TenantId,
        session: SessionId,
        slots: Vec<SlotId>,
    },
    /// Acknowledges [`RelayToCoordinator::Draining`] after marking the relay
    /// ineligible for new assignments and pushing a full [`Descriptors`](Self::Descriptors)
    /// set immediately ahead of this frame (set-before-ack contract).
    DrainAck,
    /// Full declarative set of currently-enrolled mesh peers and their leaf-cert
    /// SHA-256 fingerprints, used to pin inbound mTLS mesh connections.
    MeshPeers { peers: Vec<MeshPeerIdentity> },
    /// Full declarative set of tenant token-verifying keys, pushed on connect
    /// ahead of the first descriptor.
    TenantKeys { keys: Vec<TenantVerifyingKey> },
    /// Full declarative list of regional UDP ping beacons for backbone RTT
    /// sweeps, pushed once on connect (omitted when no regions are configured).
    RegionBeacons { beacons: Vec<RegionBeaconTarget> },
    /// Random 32-byte nonce sent after `Hello` + version negotiation; relay must
    /// answer with [`RelayToCoordinator::IdentityProof`] signing
    /// [`ENROLL_POP_CONTEXT`] `++ nonce` using the key behind `Hello.cert_der`.
    IdentityChallenge { nonce: [u8; 32] },
    /// Grants [`RelayToCoordinator::FlightUploadRequest`] with a short-lived
    /// presigned PUT URL bound to the coordinator-chosen key and exact `bytes`.
    FlightUploadGrant { request: u64, url: String },
    /// Refuses [`RelayToCoordinator::FlightUploadRequest`] (no store configured,
    /// unknown tenant, over-cap bytes, or presign error); relay drops the blob.
    FlightUploadRefused { request: u64 },
    /// Requests an immediate [`RelayToCoordinator::LoadStateSnapshot`] ordered
    /// strictly after this frame (causal barrier for `POST /session/load-state`).
    LoadStateRequest {
        tenant: TenantId,
        session: SessionId,
        request_id: u64,
        /// When `true`, close the pre-game lobby policy epoch before snapshotting.
        #[serde(default, skip_serializing_if = "is_false")]
        settle_lobby: bool,
    },
    /// Forward-compatible catch-all for unrecognized message types.
    #[serde(other)]
    Unknown,
}

/// Upbound message from relay to coordinator over the persistent control
/// connection. Internally tagged (`"type"`); unrecognized variants decode to
/// [`Unknown`](Self::Unknown).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayToCoordinator {
    /// Out-of-band summary of failed/interrupted periodic evidence, retried
    /// independently of live descriptors until acknowledged by [`CoordinatorToRelay::EvidenceReceipt`].
    EvidenceReport(Box<super::EvidenceReport>),
    /// Confirms synchronous local installation of descriptor updates up through
    /// `ack_id` on this control connection.
    DescriptorsApplied { ack_id: u64 },
    /// First frame on connect: relay identity, advertised addresses, capabilities,
    /// protocol window, and leaf cert.
    Hello(RelayHello),
    /// Answer to [`CoordinatorToRelay::IdentityChallenge`]: signature over
    /// [`ENROLL_POP_CONTEXT`] `++ nonce` (ECDSA P-256 ASN.1 DER or 64-byte Ed25519).
    IdentityProof {
        #[serde(with = "super::serde_bytes")]
        signature: Vec<u8>,
    },
    /// Periodic liveness ping (resets the coordinator's 30s deadline) carrying
    /// the relay's full declarative roster, retained load state, and backbone RTTs.
    /// Slot-granular and PII-free.
    Heartbeat {
        /// `true` when `sessions` is the relay's complete roster (absent/false
        /// on legacy or truncated heartbeats, never treated as proof of emptiness).
        #[serde(default, skip_serializing_if = "is_false")]
        roster_complete: bool,
        /// Per-session live roster and retained load state.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sessions: Vec<SessionPresence>,
        /// Latest measured median backbone RTTs to other regions.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        region_rtts: Vec<RegionRttReport>,
    },
    /// Signals graceful shutdown: stops new session assignments and triggers a
    /// full [`Descriptors`](CoordinatorToRelay::Descriptors) push followed by
    /// [`DrainAck`](CoordinatorToRelay::DrainAck). Re-sent after reconnect mid-drain.
    Draining,
    /// Permanent player departure (every serving relay reports; coordinator dedups).
    Departure(DepartureNotice),
    /// Confirmed desync reported by the authority relay (deduped by sync ordinal).
    Desync(DesyncNotice),
    /// Opaque end-of-game result bytes reported by the slot's home relay.
    Result(ResultNotice),
    /// Home-relay slot activation (connect or reconnect); coordinator dedups
    /// evidence-free webhooks per `(tenant, session, slot)`.
    SlotConnected(SlotConnectedNotice),
    /// Periodic connection-evidence sample (distinct from slot activation).
    SlotEvidence(SlotEvidenceNotice),
    /// Authority-relay notification that every expected slot arrived and the
    /// session started.
    SessionStarted(SessionStartedNotice),
    /// Home-relay notification that a client reported `GameStarted`.
    SlotStarted(SlotStartedNotice),
    /// Home-relay notification that a slot was evicted for a pre-game lobby
    /// policy violation.
    LobbyViolation(LobbyViolationNotice),
    /// Local session teardown (last local slot gone). Coordinator emits
    /// `sessionClosed` once every assigned serving relay reports this.
    SessionClosed {
        tenant: TenantId,
        session: SessionId,
    },
    /// Requests a presigned PUT URL for a zstd-compressed flight recording.
    /// Coordinator binds the object key to this connection's enrolled relay ID
    /// and binds `bytes` into the signature.
    FlightUploadRequest {
        request: u64,
        tenant: TenantId,
        session: SessionId,
        /// Whether this recording contains a confirmed desync (selects pinned retention).
        desynced: bool,
        /// Exact compressed byte length to upload.
        bytes: u64,
    },
    /// Reports successful direct PUT for `request` so the coordinator can run
    /// post-upload bookkeeping and pinned-class sweeps.
    FlightUploadDone { request: u64 },
    /// Causal answer to [`CoordinatorToRelay::LoadStateRequest`].
    LoadStateSnapshot {
        request_id: u64,
        state: SessionPresence,
        /// `true` iff `fenced_live` holds and `closed_slots` is empty (absence
        /// from `state.started` proves no start report is queued in a client).
        #[serde(default, skip_serializing_if = "is_false")]
        fenced: bool,
        /// `true` iff every live unstarted home slot acked a `LoadStateProbe`
        /// on the connection epoch it still holds.
        #[serde(default, skip_serializing_if = "is_false")]
        fenced_live: bool,
        /// Slots that connected here and are now disconnected without starting
        /// (cannot be fenced), ascending.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_slots: Vec<ClosedSlot>,
        /// `true` iff this relay closed future home-authored lobby commands
        /// before taking this snapshot.
        #[serde(default, skip_serializing_if = "is_false")]
        setup_settled: bool,
        /// `true` when this relay populates [`SessionPresence::forwarded`]
        /// (needs no client fence; empty means no turns were forwarded).
        #[serde(default, skip_serializing_if = "is_false")]
        reports_turns: bool,
    },
    /// Forward-compatible catch-all for unrecognized message types.
    #[serde(other)]
    Unknown,
}

/// A slot in [`RelayToCoordinator::LoadStateSnapshot::closed_slots`]: connected
/// here, now disconnected without having started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClosedSlot {
    pub slot: SlotId,
    /// Connection epoch of the link whose closure left this slot disconnected.
    /// Matching epochs across two snapshots prove one unbroken disconnection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_epoch: Option<u64>,
}

/// Per-session live roster and cumulative retained load state carried in
/// [`RelayToCoordinator::Heartbeat`] and [`RelayToCoordinator::LoadStateSnapshot`].
///
/// An entry with empty `slots` is normal: the relay still holds the session's
/// retained load facts after local links closed and contributes no live presence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPresence {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "super::evidence::history_samples"
    )]
    pub evidence_history: Vec<super::SlotEvidenceHistory>,
    /// Latest periodic evidence sample per slot (separate from admission).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "super::evidence::periodic_samples"
    )]
    pub periodic_evidence: Vec<SlotEvidence>,
    /// Latest admission connection-evidence observations retained by this relay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<SlotEvidence>,
    pub tenant: TenantId,
    pub session: SessionId,
    /// Currently connected local slots (empty when the session has no live links here).
    pub slots: Vec<SlotId>,
    /// Slots whose link ever activated on this relay, ascending (cumulative).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ever_connected: Vec<SlotId>,
    /// Slots that ever reported `GameStarted` to this relay, ascending (cumulative).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub started: Vec<SlotId>,
    /// Home slots for which this relay ever forwarded at least one validated
    /// turn (including pre-loop pipe seeds; excludes lobby commands), ascending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarded: Vec<SlotId>,
    /// Home slots evicted for a pre-game lobby policy violation, ascending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lobby_violations: Vec<SlotId>,
    /// Relay wall-clock (Unix ms) when this relay latched or adopted session start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
}
