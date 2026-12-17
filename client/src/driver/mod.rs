//! Tokio-side link driver bridging an authorized home-relay [`Link`] to the
//! game thread via [`TurnChannels`].
//!
//! Responsibilities:
//! - **Datagram turn delivery & forward recovery:** sends game turns with
//!   piggybacked redundancy, runs a maintenance flush when outbound traffic
//!   stops covering unacked turns or acks are owed, diverts oversize turns onto
//!   the reliable control stream, and drives the ack-beacon side-channel.
//! - **Per-slot ordering:** buffers received turns by `(slot, seq)` and
//!   releases only each slot's contiguous prefix to the game.
//! - **Control-stream side-channels:** handles clean departure
//!   ([`TurnChannels::leave_intent`], draining outbound + unacked turns and any
//!   expected [`TurnChannels::result`] first), [`TurnChannels::game_started`]
//!   (re-asserted on every new control stream), lobby commands, chat, cosmetic
//!   skins, and relay directives.
//! - **Lifecycle:** returns `Ok(())` when the game closes its seam, or a
//!   [`DriverError`] on link failure (triggering reconnect/re-home) or a
//!   terminal condition.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use rally_point_transport::control::ControlSendError;
use rally_point_transport::{Link, LinkError};

use state::GameSeam;

mod backoff;
mod channels;
mod connectivity;
mod inbound;
mod lobby;
mod outbound;
mod reconnect;
mod reorder;
mod retention;
mod run;
mod send;
mod session;
mod state;
mod teardown;
mod wire;

#[cfg(test)]
mod tests;

pub use channels::{ChatOut, TurnChannels};
pub use reconnect::{Reconnect, RehomeFuture, RehomeOutcome, RehomeProvider};

/// Default depth of each turn channel between the game thread and the driver.
/// Turns are small and drained every tick, so this is a generous backstop against
/// a brief scheduling hiccup rather than a tuned buffer; a real backpressure model
/// is future work.
const TURN_CHANNEL_CAPACITY: usize = 1024;

/// Depth of the driver → game leave channel. Leaves are rare (one per departing
/// peer), so a small buffer is ample.
const LEAVE_CHANNEL_CAPACITY: usize = 16;

/// Depth of the game → driver leave-intent channel. The game signals its own
/// departure at most once, so capacity 1 is enough; a second signal (there
/// shouldn't be one) would simply wait for the driver to drain the first.
const LEAVE_INTENT_CHANNEL_CAPACITY: usize = 1;

/// Depth of the game → driver result channel. The game hands over its
/// end-of-game report at most once, so capacity 1 is enough; the driver sends
/// the first payload and drops any extra.
const RESULT_CHANNEL_CAPACITY: usize = 1;

/// Depth of the game → driver game-started channel. The game announces its loop
/// once, so capacity 1 is enough; the driver sends the first signal and drops
/// any extra.
const GAME_STARTED_CHANNEL_CAPACITY: usize = 1;

/// Depth of each lobby-command channel between the game thread and the driver.
/// Lobby commands flow only during pre-game setup — a burst of slot/color
/// assignments and the game-init, then silence — so a generous backstop against
/// a scheduling hiccup is ample; it is not a tuned buffer.
const LOBBY_CHANNEL_CAPACITY: usize = 256;

/// Depth of each chat channel between the game thread and the driver. Chat is
/// bursty but small (a human typing), so a generous backstop against a
/// scheduling hiccup is ample here too; it is not a tuned buffer.
const CHAT_CHANNEL_CAPACITY: usize = 256;

/// Depth of each skin channel between the game thread and the driver. A session
/// sends at most one blob per member plus the relay's replays on reconnect, so
/// this generous backstop against a scheduling hiccup is ample; it is not a tuned
/// buffer.
const SKIN_CHANNEL_CAPACITY: usize = 32;

/// Most turns the send-phase hold queue may retain before it starts sending
/// the oldest early. A real game holds at most a turn or two (the delay is a
/// fraction of one turn interval), so this is a memory backstop against a
/// runaway producer, not a tuned buffer — and it degrades the *delay*, never
/// the data: an over-cap turn still reaches the wire, just sooner than its
/// phase deadline asked.
pub(super) const HELD_TURN_CAP: usize = 64;

/// Depth of the manual-drop-request channel from the game thread to the driver.
/// A human clicks the drop button a handful of times at most; the relay
/// rate-limits the requests regardless, so a small backstop against a scheduling
/// hiccup is ample.
const REQUEST_DROP_CHANNEL_CAPACITY: usize = 16;

/// Injectable waiting windows for [`LinkDriver`]. Production uses [`Default`];
/// tests inject shorter windows via [`LinkDriver::with_timing`].
#[derive(Debug, Clone, Copy)]
pub struct DriverTiming {
    /// Shared deadline during game-closed teardown to drain unacked datagrams
    /// and let the relay confirm reading the control stream before closing.
    pub teardown_settle: Duration,
    /// Max wait after `leave_intent` for outbound turns, unacked payloads, and
    /// any expected result to drain before sending `LeaveIntent` anyway.
    pub leave_intent_timeout: Duration,
    /// Maintenance flush cadence when outbound turns aren't re-carrying
    /// redundancy (idle link, near-MTU turns, or spacing gap). Silent when
    /// nothing is unacked and no acks are owed.
    pub flush_interval: Duration,
}

impl Default for DriverTiming {
    fn default() -> Self {
        Self {
            teardown_settle: Duration::from_secs(1),
            leave_intent_timeout: Duration::from_secs(2),
            flush_interval: Duration::from_millis(150),
        }
    }
}

/// Hard cap on unacked in-flight payloads (well below the relay's 4096 receive
/// window). Crossing it after ack-beacon retirement indicates sustained
/// forward-path loss and exits terminally with
/// [`DriverError::UnackedWindowExhausted`].
pub(super) const UNACKED_WINDOW_CAP: usize = 1024;

/// Drives one authorized home-relay [`Link`] until the game closes its
/// [`TurnChannels`] or an error stops the loop.
pub struct LinkDriver {
    link: Link,
    seam: GameSeam,
    /// Set by the game when an end-of-game result will follow, holding a
    /// pending `LeaveIntent` behind the result on the ordered control stream.
    result_expected: Arc<AtomicBool>,
    timing: DriverTiming,
}

/// Why [`LinkDriver`] exited with an error instead of a clean shutdown.
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    /// Home-relay link failed (connection lost or malformed/inconsistent packet).
    /// Triggers reconnect/resume.
    #[error("home-relay link failed: {0}")]
    Link(#[from] LinkError),
    /// Oversize turn failed to write on the reliable control stream (or exceeded
    /// the control frame cap). Triggers reconnect when the stream broke.
    #[error("oversize turn could not be diverted: {0}")]
    ControlStream(#[from] ControlSendError),
    /// Control-stream reader ended while the connection was still up; triggers
    /// reconnect to rebuild streams cleanly.
    #[error("control stream reader ended")]
    ControlStreamLost,
    /// A correctness-critical driver → game channel filled (turns, leaves,
    /// lobby commands, or session start). Non-blocking sends never stall acks;
    /// best-effort channels (chat, skins, connectivity) drop instead.
    #[error("game stopped draining a correctness-critical channel; its buffer is full")]
    GameStalled,
    /// Unacked window exceeded `UNACKED_WINDOW_CAP` under sustained forward
    /// loss. Terminal (re-dialing cannot fix a peer that is genuinely behind).
    #[error("unacked window exhausted: {in_flight} payloads in flight exceeds the {cap}-turn cap")]
    UnackedWindowExhausted { in_flight: usize, cap: usize },
    /// Outbound outage buffer exceeded `OUTAGE_OUTBOUND_BUFFER_CAP` while
    /// disconnected. Terminal rather than dropping turns and silently desyncing.
    #[error(
        "outbound outage buffer exhausted: {buffered} turns produced during the outage exceeds the {cap}-turn cap"
    )]
    OutageBufferExhausted { buffered: usize, cap: usize },
    /// Relay refused re-dial because this slot's leave is already decided. Terminal.
    #[error("relay refused the re-dial: slot already departed")]
    SlotDeparted,
    /// Relay rejected connection evidence policy. Terminal.
    #[error("relay refused the connection")]
    EvidenceRejected,
    /// Relay evicted this slot (`DESYNC_EVICTED`, `LOBBY_VIOLATION`, or
    /// `EVIDENCE_REJECTED`). Terminal.
    #[error("relay evicted this slot (close code {code:#04x})")]
    Evicted { code: u32 },
    /// Auth token expired while reconnecting. Terminal.
    #[error("authorization token expired; cannot reconnect")]
    TokenExpired,
}

impl LinkDriver {
    /// Wraps `link` with default channel capacity (`TURN_CHANNEL_CAPACITY`).
    pub fn new(link: Link) -> (Self, TurnChannels) {
        Self::with_capacity(link, TURN_CHANNEL_CAPACITY)
    }

    /// Wraps `link` with an explicit per-direction turn channel depth.
    pub fn with_capacity(link: Link, capacity: usize) -> (Self, TurnChannels) {
        let (seam, channels, result_expected) = GameSeam::with_capacity(capacity);
        let driver = Self {
            link,
            seam,
            result_expected,
            timing: DriverTiming::default(),
        };
        (driver, channels)
    }

    /// Overrides waiting windows (for tests; production uses [`DriverTiming::default`]).
    pub fn with_timing(mut self, timing: DriverTiming) -> Self {
        self.timing = timing;
        self
    }
}
