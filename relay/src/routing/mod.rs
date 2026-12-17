//! Per-session turn routing: validates inbound client turns and fans them out
//! immediately to peer slots (local and mesh) without reordering.
//!
//! Each authorized client connection runs in a single task owning its
//! [`Link`](rally_point_transport::Link) via `tokio::select!`. Fan-out pushes
//! payloads into peer tasks' bounded forward queues rather than locking peer
//! links. Origin `(slot, seq)` identity is preserved verbatim across all hops;
//! each link stamps its own packet `seq` solely as an ack handle, and clients
//! restore per-slot order above the transport.
//!
//! Sessions are keyed by `(TenantId, SessionId)`. A slot is registered before
//! sending `HANDSHAKE_OK` and deregistered when its link task exits.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use std::time::Duration;

use rally_point_proto::close_codes;
use rally_point_proto::ids::SlotId;
use rally_point_proto::messages::{
    LeadReport, LeaveDirective, Payload, PhaseDirective, RegionLabel,
};
use rally_point_transport::noq::WeakConnectionHandle;
use tokio::sync::{Notify, mpsc};

use crate::key::SessionKey;
use forward::{ForwardRx, ForwardSink};

mod close;
mod departure;
mod drops;
mod fan_out;
mod forward;
mod lifecycle;
mod lobby;
mod periodic;
mod registry;
mod silence;
mod slot_link;
mod state_hash;

#[cfg(test)]
mod tests;

pub(crate) use lifecycle::close_slots_for_overflow;
pub use lifecycle::{
    after_authority_change, announce_slot_present, close_quiet_slot_link, close_silent_slot_link,
    close_slots, close_slots_for_desync, close_slots_for_lobby_violation,
};
pub(crate) use lobby::{deliver_lobby_command, report_game_started};
pub use registry::{
    LinkReceipts, SlotRegistration, holds_any_slots, link_receipts, live_session_slot_epochs,
    live_slots, register, register_with_transport, session_count,
};
pub use silence::{SILENCE_CHECK_INTERVAL, SilenceLinks, run_silence_watch};
pub use slot_link::run_slot_link;
pub use state_hash::{DesyncEvictor, MeshEvictor, STATE_HASH_CHECK_INTERVAL, run_state_hash_watch};

pub(crate) use close::maybe_close_emptied_session;
pub(crate) use departure::{
    announce_departure, announce_departure_recorded, hold_or_decide_leave, reconcile_abandon,
};
pub(crate) use drops::{
    complete_finalized_drop, finalize_evicted_drop, finalize_home_drop, honor_drop_request,
};
pub(crate) use fan_out::{
    broadcast_connectivity, deliver_connectivity_to_slot, deliver_lead_report_to_slot,
    deliver_load_state_probe_to_slot, deliver_phase_directive_to_slot,
    deliver_region_labels_to_slot, deliver_session_start_to_slot, fan_out, fan_out_connectivity,
    fan_out_lead_reports, fan_out_leave, fan_out_phase_directives, fan_out_region_labels,
    fan_out_session_start,
};
pub(crate) use lifecycle::{abandon_refused_admission, deliver_session_start, reap_provisional};
pub(crate) use state_hash::{end_desynced_slot_link, record_desync_eviction};

/// Per-slot outbound forward queue payload cap (shared with mesh link tasks).
pub const FORWARD_CAPACITY: usize = 1024;

/// Aggregate resident-byte cap on one slot's forward queue (~2 MiB). Prevents a
/// client spraying max-size oversize turns from pinning 8 MiB per peer queue;
/// crossing either count or byte cap isolates the lagging slot.
const FORWARD_BYTE_BUDGET: usize = MAX_OVERSIZE_TURN_COMMANDS_LEN * FORWARD_CAPACITY / 4;

const LEAVE_PUSH_CAPACITY: usize = 16;
const LEAD_PUSH_CAPACITY: usize = 4;

/// Relay-authored connectivity level change: `(subject_slot, connected, epoch)`.
type ConnectivityChange = (SlotId, bool, Option<u64>);

/// Maintenance flush cadence (150 ms) when outbound traffic isn't covering
/// unacked turns or acks are owed. On client links, reset by any forward that
/// re-carried redundancy or left `in_flight <= 1` (healthy steady state).
pub(crate) const FLUSH_INTERVAL: Duration = Duration::from_millis(150);

/// Pre-start QUIC condition sampling cadence (500 ms) so the authority sizes
/// initial buffer depth from live RTTs while lobby traffic rides the control
/// stream. Stops once the session starts.
const PRE_START_SAMPLE_INTERVAL: Duration = Duration::from_millis(500);

/// Poll interval (150 ms) for a slot admitted before its decision-maker existed
/// to attach the session's `turns_complete` counter; disarms once found.
const TURNS_COMPLETE_LOOKUP_INTERVAL: Duration = Duration::from_millis(150);

/// Hard cap on unacked payloads forwarded to a client (below the 4096 receive
/// window). Crossing it after ack-beacon retirement indicates sustained
/// forward-path loss and isolates the slot.
pub const UNACKED_WINDOW_CAP: usize = 1024;

/// Sanity cap on a client's own-slot resume anchor (~1.3 years at 24 turns/s).
/// Rejects hostile/corrupt values near `u64::MAX` before they reach `Dedup`.
const MAX_SANE_RESUME_ANCHOR: u64 = 1_000_000_000;

/// Margin above this relay's forwarded prefix before a presented resume anchor
/// triggers a warning (sized to the 4096 transport receive window).
const RESUME_ANCHOR_LIE_MARGIN: u64 = 4096;

/// Why a slot's shutdown signal was fired. Stored before waking the link task
/// so it picks the matching log line and QUIC close code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum SlotCloseReason {
    /// No shutdown has been requested.
    Unspecified = 0,
    /// The slot's client stopped producing turns while its session advanced past
    /// it, stalling every other player behind it.
    SilentSlot = 1,
    /// A rollback session's state hash verdict named the slot: its game state
    /// diverged from the majority's, or it withheld its report.
    DesyncEvicted = 2,
    /// A pre-start lobby command violated the descriptor policy.
    LobbyViolation = 3,
    /// A terminal coordinator or mesh directive ended this assignment.
    Revoked = 4,
    /// The slot exceeded a turn-retention, delivery-queue, or unacknowledged-window bound.
    LaggingSlot = 5,
    /// The client announced a normal departure.
    SlotDeparted = 6,
    /// The slot's turns stopped and its link has received nothing for longer
    /// than the transport's idle timeout should allow: a lost connection the
    /// transport has not yet closed, ended here as the ordinary disconnect it is.
    QuietLink = 7,
}

impl SlotCloseReason {
    fn interruption(self) -> rally_point_proto::control::EvidenceInterruption {
        use rally_point_proto::control::EvidenceInterruption;
        match self {
            Self::Unspecified => EvidenceInterruption::ConnectionClosed,
            Self::SilentSlot => EvidenceInterruption::SilentSlot,
            Self::DesyncEvicted => EvidenceInterruption::DesyncEvicted,
            Self::LobbyViolation => EvidenceInterruption::LobbyViolation,
            Self::Revoked => EvidenceInterruption::Revoked,
            Self::LaggingSlot => EvidenceInterruption::LaggingSlot,
            Self::SlotDeparted => EvidenceInterruption::SlotDeparted,
            Self::QuietLink => EvidenceInterruption::ConnectionClosed,
        }
    }

    fn from_raw(raw: u8) -> Self {
        match raw {
            raw if raw == Self::SilentSlot as u8 => Self::SilentSlot,
            raw if raw == Self::DesyncEvicted as u8 => Self::DesyncEvicted,
            raw if raw == Self::LobbyViolation as u8 => Self::LobbyViolation,
            raw if raw == Self::Revoked as u8 => Self::Revoked,
            raw if raw == Self::LaggingSlot as u8 => Self::LaggingSlot,
            raw if raw == Self::SlotDeparted as u8 => Self::SlotDeparted,
            raw if raw == Self::QuietLink as u8 => Self::QuietLink,
            _ => Self::Unspecified,
        }
    }
}

/// Max command bytes accepted in an oversize turn on the control stream.
/// Far above legitimate turns (~hundreds of bytes) and below the 64 KiB frame
/// cap; over-cap turns close the link as malformed rather than dropping and
/// creating a permanent lockstep gap.
const MAX_OVERSIZE_TURN_COMMANDS_LEN: usize = 8192;

/// Per-slot roster entry. Shutdown goes through the entry's signal so the
/// link task closes and deregisters itself cleanly (preventing a replacement
/// from registering while the old task still runs).
pub struct SlotEntry {
    forward: ForwardSink,
    /// Per-origin next-needed cursors from this connection's handshake. Mesh recovery can
    /// bring older turns to a replacement after the client has registered; skip those
    /// already received by this destination before charging its bounded forward queue.
    /// Fan-out excludes this slot as an origin, so its own-slot window anchor is never a floor.
    peer_resume_cursors: HashMap<SlotId, u64>,
    /// Synced player-leaves to push down THIS client's reliable control stream.
    /// Fed by [`fan_out_leave`] when a *different* slot leaves; drained by this
    /// slot's link task, which writes each to its control stream. Separate from
    /// `forward` (datagram turns) because a leave must reach a stalled client,
    /// whose datagram turn flow has stopped — only the reliable stream still does.
    leave_push: mpsc::Sender<LeaveDirective>,
    /// Session-start directives to push down THIS client's reliable control
    /// stream. Fed by [`fan_out_session_start`] when the session's authority
    /// decides every expected slot has connected, and by
    /// [`deliver_session_start_to_slot`] for a slot that registers after the
    /// session already started; drained by this slot's link task, which writes a
    /// `SessionStart` frame to its control stream. Carries the session's computed
    /// initial latency-buffer depth (`None` when the authoring relay sized none),
    /// which the frame stamps for the game to apply before frame 0.
    start_push: mpsc::Sender<Option<u32>>,
    /// Slot-connectivity changes to push down THIS client's reliable control
    /// stream. Fed by [`fan_out_connectivity`] when any slot's link dies or
    /// (re)registers; drained by this slot's link task, which writes a
    /// `SlotConnectivity` frame. Rides the reliable stream like a leave so it
    /// still reaches a client whose datagram turn flow has stalled behind the
    /// very disconnect being reported. Carries `(slot, connected, epoch)`.
    conn_push: mpsc::Sender<ConnectivityChange>,
    /// The session's relay → region-label map to push down THIS client's
    /// reliable control stream. Fed by [`fan_out_region_labels`] when the
    /// session's release gate opens (or a later descriptor changes the map), and
    /// by [`deliver_region_labels_to_slot`] for a slot that connects after the
    /// gate opened; drained by this slot's link task, which writes a
    /// `RegionLabels` frame. Each message is the complete map, so a client
    /// replaces rather than merges and a repeat is idempotent.
    region_push: mpsc::Sender<Vec<RegionLabel>>,
    /// THIS client's send-phase directive to push down its reliable control
    /// stream. Fed by [`fan_out_phase_directives`] when the session's phase
    /// controller issues corrections, and by the connect-time re-push for a
    /// slot that registers after one was issued; drained by this slot's link
    /// task, which writes a `PhaseDirective` frame. Unlike the region-label
    /// push, each slot's value is its own — corrections are per-slot, so
    /// there is no session-wide map to share. Each message carries the whole
    /// commanded delay (absolute, newest wins), so a repeat is idempotent.
    phase_push: mpsc::Sender<PhaseDirective>,
    /// THIS client's lead reports in a rollback session, to push down its
    /// reliable control stream. Fed by [`fan_out_lead_reports`] and
    /// [`deliver_lead_report_to_slot`] as its turns are measured and when the
    /// session clock stops, and by the connect-time re-send; drained by this
    /// slot's link task, which writes a `LeadReport` frame. Each report restates
    /// the whole window (absolute, newest wins).
    lead_push: mpsc::Sender<LeadReport>,
    /// Load-state fence probe ids to push down THIS client's reliable control
    /// stream. Fed by [`deliver_load_state_probe_to_slot`] when this relay is
    /// about to answer a coordinator load-state question and needs to rule out a
    /// report of this slot's still queued in its client; drained by this slot's
    /// link task, which writes a `LoadStateProbe` frame and later resolves the
    /// client's echoed ack against the fence. Purely a question about stream
    /// position — nothing here reaches the game.
    probe_push: mpsc::Sender<u64>,
    /// The lifecycle epoch of the QUIC connection this entry was registered for —
    /// the same value its link task carries and stamps on everything it publishes.
    /// A reconnect registers a *fresh* entry with a new epoch, so `(slot, epoch)`
    /// names one link generation where `slot` alone names only a seat that a
    /// different connection may have taken over in the meantime.
    connection_epoch: u64,
    /// The QUIC connection this entry's link runs over, held weakly so the
    /// roster never keeps a connection alive past its link task. Read for the
    /// one thing only the transport knows: whether the client is still sending
    /// packets at all (see [`link_receipts`](registry::link_receipts)). `None`
    /// for a seat registered without one, which reads as no evidence.
    transport: Option<WeakConnectionHandle>,
    shutdown: Arc<Notify>,
    /// The [`SlotCloseReason`] behind the pending `shutdown` signal, stored here
    /// before the signal is fired. Shared with the link task, which reads it when
    /// it wakes.
    close_reason: Arc<AtomicU8>,
    /// Fired by the provisional-admission sweep when this slot's session was
    /// admitted with no applied descriptor and its deadline passed with none
    /// arriving (see [`crate::session::provisional`]). Separate from `shutdown` so the
    /// closed connection carries [`close_codes::PROVISIONAL_EXPIRED`] specifically,
    /// distinguishable from the generic reap/isolation close `shutdown` signals.
    provisional_reap: Arc<Notify>,
}

/// The receiving end of a registered slot, handed to its link task: the queue of
/// turns to deliver to the client, and the signal to shut the link down.
pub struct SlotInbox {
    evidence_stream: Option<periodic::EvidenceStream>,
    forward_rx: ForwardRx,
    /// Leaves to push down this client's control stream (see [`SlotEntry::leave_push`]).
    leave_push_rx: mpsc::Receiver<LeaveDirective>,
    /// Session-start directives to push down this client's control stream (see
    /// [`SlotEntry::start_push`]).
    start_push_rx: mpsc::Receiver<Option<u32>>,
    /// Slot-connectivity changes to push down this client's control stream (see
    /// [`SlotEntry::conn_push`]).
    conn_push_rx: mpsc::Receiver<ConnectivityChange>,
    /// Region-label maps to push down this client's control stream (see
    /// [`SlotEntry::region_push`]).
    region_push_rx: mpsc::Receiver<Vec<RegionLabel>>,
    /// Send-phase directives to push down this client's control stream (see
    /// [`SlotEntry::phase_push`]).
    phase_push_rx: mpsc::Receiver<PhaseDirective>,
    /// Lead reports to push down this client's control stream (see
    /// [`SlotEntry::lead_push`]).
    lead_push_rx: mpsc::Receiver<LeadReport>,
    /// Load-state fence probes to push down this client's control stream (see
    /// [`SlotEntry::probe_push`]).
    probe_push_rx: mpsc::Receiver<u64>,
    shutdown: Arc<Notify>,
    /// Why the `shutdown` signal was fired (see [`SlotEntry::close_reason`]).
    close_reason: Arc<AtomicU8>,
    /// The provisional-reap signal (see [`SlotEntry::provisional_reap`]).
    provisional_reap: Arc<Notify>,
}

impl SlotInbox {
    pub(crate) fn set_evidence_stream(
        &mut self,
        send: rally_point_transport::noq::SendStream,
        recv: rally_point_transport::noq::RecvStream,
        request: rally_point_proto::handshake::EvidenceRequest,
    ) {
        self.evidence_stream = Some(periodic::EvidenceStream {
            send,
            recv,
            request,
        });
    }

    /// Non-blockingly pulls the next turn forwarded to this slot, for
    /// cross-module tests of the local-delivery boundary. `None` when nothing
    /// is queued.
    #[cfg(test)]
    pub(crate) fn try_recv_forward(&mut self) -> Option<Payload> {
        self.forward_rx.try_recv()
    }

    /// The slot's shutdown signal, for a cross-module test that drives a close and
    /// asserts the link task would be told to exit.
    #[cfg(test)]
    pub(crate) fn shutdown_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.shutdown)
    }

    /// The cause stamped behind the pending shutdown signal, read back the way
    /// the woken link task reads it, for a test asserting which close code the
    /// signaler asked for.
    #[cfg(test)]
    fn close_reason(&self) -> SlotCloseReason {
        SlotCloseReason::from_raw(self.close_reason.load(std::sync::atomic::Ordering::Acquire))
    }

    /// The slot's provisional-reap signal, for a test that drives the
    /// bounded-admission sweep's close path directly without waiting out a
    /// real deadline.
    #[cfg(test)]
    pub(crate) fn provisional_reap_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.provisional_reap)
    }

    /// Non-blockingly pulls the next slot-connectivity change pushed to this
    /// slot, whole, for a test asserting which connection generation the level
    /// describes as well as the level itself. `None` when nothing is queued.
    #[cfg(test)]
    fn try_recv_connectivity_change(&mut self) -> Option<ConnectivityChange> {
        self.conn_push_rx.try_recv().ok()
    }

    /// [`try_recv_connectivity_change`](Self::try_recv_connectivity_change)
    /// without the generation, for the cross-module tests that only assert
    /// which slot was reported at which level.
    #[cfg(test)]
    pub(crate) fn try_recv_connectivity(&mut self) -> Option<(SlotId, bool)> {
        self.try_recv_connectivity_change()
            .map(|(slot, connected, _)| (slot, connected))
    }

    /// Non-blockingly pulls the next synced leave pushed to this slot, for a
    /// cross-module test asserting whether (or that nothing) was fanned out.
    /// `None` when nothing is queued.
    #[cfg(test)]
    pub(crate) fn try_recv_leave(&mut self) -> Option<LeaveDirective> {
        self.leave_push_rx.try_recv().ok()
    }

    /// Non-blockingly pulls the next session-start directive pushed to this slot,
    /// for a cross-module test asserting the start directive reached a connected
    /// client. The outer `Option` reports whether a directive was queued; the
    /// inner carries the stamped initial buffer depth. `None` when nothing is
    /// queued.
    #[cfg(test)]
    pub(crate) fn try_recv_start(&mut self) -> Option<Option<u32>> {
        self.start_push_rx.try_recv().ok()
    }

    /// Non-blockingly pulls the next lead report pushed to this slot, for a
    /// cross-module test asserting a report reached a connected client. `None`
    /// when nothing is queued.
    #[cfg(test)]
    pub(crate) fn try_recv_lead_report(&mut self) -> Option<LeadReport> {
        self.lead_push_rx.try_recv().ok()
    }

    /// Non-blockingly pulls the next load-state fence probe pushed to this slot,
    /// for a cross-module test that stands in for the slot's link task and acks
    /// the probe. `None` when nothing is queued.
    #[cfg(test)]
    pub(crate) fn try_recv_load_state_probe(&mut self) -> Option<u64> {
        self.probe_push_rx.try_recv().ok()
    }

    /// Non-blockingly pulls the next region-label map pushed to this slot, for a
    /// cross-module test asserting whether (or that nothing) the release gate
    /// sent. `None` when nothing is queued.
    #[cfg(test)]
    pub(crate) fn try_recv_region_labels(&mut self) -> Option<Vec<RegionLabel>> {
        self.region_push_rx.try_recv().ok()
    }

    /// Non-blockingly pulls the next send-phase directive pushed to this slot,
    /// for a cross-module test asserting whether (or that nothing) the phase
    /// controller sent. `None` when nothing is queued.
    #[cfg(test)]
    pub(crate) fn try_recv_phase_directive(&mut self) -> Option<PhaseDirective> {
        self.phase_push_rx.try_recv().ok()
    }
}

/// Live membership of every routing group on this relay: each `(tenant, session)`
/// key → its connected slots. Shared across all connection tasks. A plain
/// (non-async) mutex is deliberate: every critical section here is a short,
/// await-free roster edit — senders are cloned out before any send — so the lock is
/// never held across a turn's delivery, and freeing a slot can run from a `Drop`
/// without an executor.
pub type Sessions = Arc<Mutex<HashMap<SessionKey, HashMap<SlotId, SlotEntry>>>>;
