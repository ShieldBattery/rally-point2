//! Session lifecycle: per-session ordered webhook dispatch, `sessionClosed`
//! emission, and reap policies.
//!
//! - **Ordered dispatch:** Lifecycle webhooks for one `(tenant, session)` drain
//!   from a single FIFO queue so a delivered `sessionClosed` implies every
//!   earlier *enqueued* lifecycle notice was delivered or exhausted (ordinary
//!   notices can be shed before enqueueing if the 128-slot queue is full).
//!   Periodic evidence uses a separate best-effort gate and never alters
//!   lifecycle state.
//! - **`sessionClosed`:** Enqueued once every assigned serving relay reports
//!   `SessionClosed`, retiring session state.
//! - **Reap policies:** A player slot is *accounted* once it has a result or
//!   departure. **Holdout reap** closes the last silent player's link; **linger
//!   reap** closes remaining links after all players are accounted; **never-started**
//!   and **empty-session** reaps retire membership directly so idle relays can
//!   scale to zero.
//! - **Persistence:** Ledger-backed coordinators persist and restore live
//!   lifecycle facts across restarts; ledger-less coordinators deliver late
//!   webhooks lazily without re-arming `sessionClosed` or reaps.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::{Mutex, MutexGuard};
use rally_point_proto::control::{DepartedSlot, DepartureKind, SessionPresence, TenantId};
use rally_point_proto::ids::{RelayId, SessionId, SlotId};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::descriptors::SlotClose;
use crate::notify::{self, NoticeDedup};
use crate::session::SessionSetup;
use crate::tenant::{NotifyConfig, TenantStore};

/// Grace before closing a silent holdout slot when all other players are accounted.
pub const HOLDOUT_REAP_GRACE: Duration = Duration::from_secs(60);

/// Grace before closing remaining open links once all players are accounted.
pub const LINGER_REAP_GRACE: Duration = Duration::from_secs(60);

/// Idle grace before reaping a lazily created webhook-only state (restart amnesia,
/// no serving relays); exceeds one webhook's retry span.
pub const WEBHOOK_ONLY_REAP_GRACE: Duration = Duration::from_secs(300);

/// Grace before retiring a created session that no client ever joined (disarmed
/// by first presence, `slotConnected`, or any accounting event).
pub const NEVER_STARTED_REAP_GRACE: Duration = Duration::from_secs(15 * 60);

/// Grace before retiring a started session whose complete, generation-fenced
/// heartbeat rosters prove every assigned relay continuously empty. Any
/// occupied, partial, stale, re-homed, or disconnected roster resets the proof.
pub const EMPTY_SESSION_REAP_GRACE: Duration = Duration::from_secs(15 * 60);

/// Max age of a complete heartbeat roster that still counts as continuous
/// emptiness (matches active-presence TTL; silence is never proof of emptiness).
pub const EMPTY_ROSTER_FRESHNESS: Duration = Duration::from_secs(35);

/// How long a retired session's start time and four load-progress ever-sets
/// remain answerable via `POST /session/load-state` (in-memory only).
pub const CLOSED_LOAD_FACTS_RETENTION: Duration = Duration::from_secs(5 * 60);

/// Per-session ordered webhook queue cap. Ordinary notices stop at `capacity - 1`,
/// reserving one slot for terminal `sessionClosed`.
const NOTICE_QUEUE_CAPACITY: usize = 128;

/// Process-wide count of non-terminal notices dropped from a full session queue.
static DROPPED_NOTICE_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Returns the process-wide count of dropped non-terminal notices for metrics.
pub(crate) fn dropped_notice_count() -> u64 {
    DROPPED_NOTICE_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

type SessionRef = (TenantId, SessionId);

/// Accumulated load-progress ever-sets and current evidence returned by
/// [`Lifecycle::load_state`]. Positive slot facts merge by union; reading
/// absences as proof requires `created_here`, `attestable`, and fresh fenced
/// relay snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLoadState {
    /// Current-assignment admission and latest periodic observations
    /// (`historical: false`), followed by retained first/latest failure history
    /// (`historical: true`, which may include previous home assignments).
    pub evidence: Vec<rally_point_proto::control::SlotEvidence>,
    /// `true` when registered (or ledger-restored) in this coordinator; `false`
    /// for retired kept facts or post-amnesia lazy states.
    pub created_here: bool,
    /// `true` while relay memory covering the session is unbroken (cleared
    /// permanently on re-home or relay process restart).
    pub attestable: bool,
    /// Relays currently serving the session (empty if unregistered or retired).
    pub serving_relays: Vec<RelayId>,
    /// Relay wall-clock (Unix ms) for session start (first reported instant wins).
    pub started_at_ms: Option<u64>,
    /// Slots whose links ever activated, ascending.
    pub connected_slots: Vec<SlotId>,
    /// Slots that ever reported `GameStarted`, ascending.
    pub started_slots: Vec<SlotId>,
    /// Slots whose home relay ever forwarded a validated turn, ascending.
    pub forwarded_slots: Vec<SlotId>,
    /// Slots whose home relay evicted them for a pre-game lobby violation, ascending.
    pub lobby_violation_slots: Vec<SlotId>,
}

/// A slot set as an ascending vector, so a load-state answer is deterministic
/// rather than following the hash set's iteration order.
fn sorted_slots(slots: &HashSet<SlotId>) -> Vec<SlotId> {
    let mut sorted: Vec<SlotId> = slots.iter().copied().collect();
    sorted.sort_unstable();
    sorted
}

/// One assigned relay's continuous proof that a session is empty.
#[derive(Debug, Clone, Copy)]
struct EmptyRosterEvidence {
    /// The control-connection generation that supplied the proof.
    generation: u64,
    /// When the most recent complete empty roster refreshed the proof.
    last_seen: Instant,
}

/// The control connection epoch currently recognized by lifecycle bookkeeping.
/// Enrollment, disconnect, heartbeat, and terminal-close handling serialize on
/// the map's mutex so an old connection cannot cross a reconnect boundary between
/// its registry check and its lifecycle mutation.
#[derive(Debug, Clone, Copy)]
struct RelayEpoch {
    generation: u64,
    connected: bool,
}

/// One armed globally-empty timer. `token` prevents an aborted task that already
/// passed its sleep from consuming a newer timer's freshly-established evidence.
struct EmptyTimer {
    token: u64,
    abort: AbortHandle,
}

/// One webhook ready to sign and POST — enqueued onto a session's ordered queue.
struct WebhookJob {
    tenant: TenantId,
    session: SessionId,
    config: NotifyConfig,
    body: Bytes,
    kind: &'static str,
}

/// The retained data one departed slot's rehome seed carries — everything a
/// [`DepartedSlot`] needs beyond the slot id itself, taken from the departure
/// notice when the slot departed.
#[derive(Debug, Clone, Copy)]
struct DepartureSeed {
    /// The relay's left-vs-dropped classification.
    kind: DepartureKind,
    /// The leave directive's exact turn count, `None` when it carried none.
    final_turn_count: Option<u64>,
    /// Whether a dropped count carries the home-finalization proof
    /// ([`DepartureNotice::finalized`]) — without it a dropped count is
    /// stripped at this ingress, and with it the proof rides back out through
    /// [`DepartedSlot::finalized`] on a rehome seed.
    finalized: bool,
}

/// One session's lifecycle state.
struct SessionState {
    evidence: std::collections::BTreeMap<SlotId, evidence::StoredEvidence>,
    periodic_evidence: std::collections::BTreeMap<SlotId, periodic::StoredPeriodic>,
    evidence_history: std::collections::BTreeMap<SlotId, evidence_history::StoredHistory>,
    /// The relays the coordinator assigned to serve the session — the distinct
    /// home relays of its slots — or empty for a webhook-only state lazily created
    /// for a session this coordinator lifetime never created (restart amnesia). The
    /// reap fans a `CloseSlot` out to all of these.
    serving_relays: Vec<RelayId>,
    /// Whether `register_session` created this state — the session was set up
    /// against *this* coordinator process, so everything it has accumulated since
    /// covers the session's whole life. `false` for a state lazily created by an
    /// arriving notice or heartbeat for a session this process never created
    /// (restart amnesia), where the accumulated sets start wherever the coordinator
    /// happened to come up. Only the load-state read distinguishes the two: an
    /// absent slot is evidence of a no-show only in the first case.
    created_here: bool,
    /// The session's player (non-observer) slots — the reap accounting universe.
    player_slots: HashSet<SlotId>,
    /// The session's observer slots — never accounted (they don't report), reaped
    /// like stragglers at session end.
    observer_slots: HashSet<SlotId>,
    /// Player slots that have a result or a departure — the accounted set. Grows
    /// monotonically (a slot never un-accounts).
    accounted: HashSet<SlotId>,
    /// Slots (player or observer) whose links have ever activated on a serving
    /// relay, from the relays' slot-connected notices. Grows monotonically — the
    /// question it answers is "did this player ever arrive", so a later
    /// disconnect never removes an entry (live connectivity is the presence
    /// store's job, not this set's).
    connected_slots: HashSet<SlotId>,
    /// Slots that have ever reported their game loop running. Grows
    /// monotonically for the same reason as `connected_slots`.
    started_slots: HashSet<SlotId>,
    /// Slots whose home relay reported forwarding at least one of their turns —
    /// the relay's own observation, unlike `started_slots`. Grows monotonically;
    /// only ever restated by heartbeats and load-state snapshots, never notified.
    forwarded_slots: HashSet<SlotId>,
    /// Slots whose home relay observed a pre-game lobby policy violation.
    /// Positive evidence only; retained heartbeats repair a lost notice.
    lobby_violation_slots: HashSet<SlotId>,
    /// Whether an unbroken chain of relay memory still covers this session's whole
    /// life, so a snapshot the serving relays produce today can still speak for
    /// what happened at its beginning.
    ///
    /// A relay's load state lives in its process memory. When a serving relay is
    /// replaced (a re-home) or its process restarts, whatever it observed since its
    /// last restatement is gone, and no relay that comes after can vouch for that
    /// interval — the facts are simply unrecoverable, however promptly everyone
    /// answers afterwards. So this starts `true` at registration and is cleared
    /// **permanently** the first time such a break is observed: nothing later
    /// restores it, because nothing later can recover what was lost. A cleared flag
    /// costs only the negative inference; every fact the record holds still stands.
    attestable: bool,
    /// Relay wall-clock (unix epoch ms) of the session's start, from the authority
    /// relay's session-started notice or any relay's heartbeat restatement. First
    /// report wins — an at-least-once re-send, a second authority after a
    /// promotion, or a peer's later adoption instant must not move an instant the
    /// tenant may already have recorded.
    started_at_ms: Option<u64>,
    /// Slots (player or observer) that have a departure record, each with the
    /// data a coordinator-mediated re-home seeds into a fresh relay's consensus
    /// ([`Lifecycle::departed_slots`]): the left-vs-dropped classification and
    /// the leave directive's exact turn count. The first record for a slot wins
    /// (a slot never departs twice). The linger reap closes the slots *not* in
    /// this map.
    departures: HashMap<SlotId, DepartureSeed>,
    /// Serving relays that have reported `SessionClosed`, scoped to the control
    /// connection generation that supplied the terminal notice.
    closed_relays: HashMap<RelayId, u64>,
    /// Whether the final `sessionClosed` webhook has been enqueued, so it fires
    /// exactly once.
    session_closed_enqueued: bool,
    /// The sender onto the session's ordered dispatch queue, bounded to
    /// [`NOTICE_QUEUE_CAPACITY`] (see [`Lifecycle::enqueue_webhook`] and
    /// [`Lifecycle::push_terminal`] for how the two kinds of push treat it
    /// differently).
    queue: mpsc::Sender<WebhookJob>,
    /// The armed holdout-reap timer, if any (aborted on disarm/re-arm).
    holdout_timer: Option<AbortHandle>,
    /// The armed linger-reap timer, if any.
    linger_timer: Option<AbortHandle>,
    /// The armed webhook-only reap timer, if any — set only while this is a
    /// webhook-only state (empty serving set). Reset on every webhook enqueued, so
    /// it measures idle time since the last one; disarmed if the state ever gains a
    /// serving relay (it then has the normal all-relays-closed removal path).
    webhook_timer: Option<AbortHandle>,
    /// Whether this session has been observed to have actually started: a
    /// relay's heartbeat reported a connected slot for it
    /// ([`Lifecycle::on_presence_seen`]), or some accounting event
    /// (departure/result) arrived — either only possible once a real client
    /// has dialed in. Distinguishes "created but no client ever showed up"
    /// from "legitimately still setting up" so [`fire_never_started`] can
    /// re-check this under the lock rather than trusting its timer's abort
    /// alone to have won the race against a client dialing in right at the
    /// edge of the grace window.
    started: bool,
    /// The armed never-started reap timer, if any — set at
    /// [`Lifecycle::register_session`] and disarmed the moment `started`
    /// becomes true. `None` once the session has started (or been reaped);
    /// never re-armed after that.
    never_started_timer: Option<AbortHandle>,
    /// Per-serving-relay complete-roster evidence that this session is empty.
    /// Missing means unknown or occupied. A relay that reported `SessionClosed`
    /// is terminal evidence and need not appear here.
    empty_relays: HashMap<RelayId, EmptyRosterEvidence>,
    /// The armed globally-empty reap timer, if every serving relay currently has
    /// fresh empty evidence (or has already reported `SessionClosed`).
    empty_timer: Option<EmptyTimer>,
}

impl SessionState {
    /// Whether every assigned serving relay has reported closed. `false` for a
    /// webhook-only state (no serving set), so its `sessionClosed` never fires.
    fn all_relays_closed(&self) -> bool {
        !self.serving_relays.is_empty()
            && self
                .serving_relays
                .iter()
                .all(|r| self.closed_relays.contains_key(r))
    }

    /// The player slots not yet accounted (no result and no departure).
    fn unaccounted_players(&self) -> Vec<SlotId> {
        self.player_slots
            .iter()
            .filter(|s| !self.accounted.contains(s))
            .copied()
            .collect()
    }

    /// Whether every assigned relay is freshly known empty at `now`. A normal
    /// `SessionClosed` is stronger than a heartbeat omission and remains valid
    /// even after that relay disconnects.
    fn all_relays_confirmed_empty(&self, now: Instant, freshness: Duration) -> bool {
        !self.serving_relays.is_empty()
            && self.serving_relays.iter().all(|relay| {
                self.closed_relays.contains_key(relay)
                    || self.empty_relays.get(relay).is_some_and(|evidence| {
                        now.saturating_duration_since(evidence.last_seen) <= freshness
                    })
            })
    }

    /// Whether every heartbeat-based proof belongs to the still-current control
    /// connection. Closed relays are terminal within an epoch and are cleared by
    /// the next enrollment while the same epoch gate is held.
    fn empty_evidence_matches_epochs(&self, epochs: &HashMap<RelayId, RelayEpoch>) -> bool {
        self.serving_relays.iter().all(|relay| {
            self.closed_relays.contains_key(relay)
                || self.empty_relays.get(relay).is_some_and(|evidence| {
                    epochs.get(relay).is_some_and(|epoch| {
                        epoch.connected && epoch.generation == evidence.generation
                    })
                })
        })
    }
}

/// The coordinator's per-session lifecycle tracker. Cloned cheaply (one `Arc`) so
/// the api layer, the dispatch queues, and the reap timers all share one map.
#[derive(Clone)]
pub struct Lifecycle {
    inner: Arc<Inner>,
}

struct Inner {
    setup: SessionSetup,
    sessions: Mutex<HashMap<SessionRef, SessionState>>,
    /// The load facts of sessions whose state was retired from `sessions`, kept
    /// for the retention window (see `closed_facts.rs`). Locked only while
    /// `sessions` is already held, never the other way round.
    closed_load_facts: Mutex<HashMap<SessionRef, closed_facts::ClosedSessionLoadFacts>>,
    /// Also serves as the connection-epoch linearization gate. Every production
    /// registry enrollment/removal is committed while this lock is held.
    relay_epochs: Mutex<HashMap<RelayId, RelayEpoch>>,
    /// Process-wide timer identities prevent a callback from an already-retired
    /// session key matching a timer on a later state with the same key.
    next_empty_timer_token: AtomicU64,
    /// Every window and capacity this tracker's reaps and queues run on.
    tunables: LifecycleTunables,
    /// The notice dedup sets every ingested notice collapses against, pruned
    /// when a session's state is removed. Constructed with the lifecycle — one
    /// object graph, in production and in tests alike — because the ingest that
    /// claims an entry and the retirement that drops it are both here.
    notices: NoticeDedup,
    /// Webhook jobs accepted onto any session's dispatch queue and not yet
    /// delivered or given up on — what a shutdown waits on before exiting (see
    /// [`Lifecycle::drain_webhooks`]). Counted up before a push and down after
    /// its dispatch returns (or the push failed), so it never under-counts.
    pending_webhooks: Arc<AtomicUsize>,
}

/// A scrape-time census of the lifecycle map, produced by
/// [`Lifecycle::metrics_census`] for the metrics exporter.
#[derive(Debug, Default)]
pub(crate) struct LifecycleMetrics {
    /// Per-tenant counts of sessions with an assigned serving relay, split by
    /// whether a client has been observed.
    pub(crate) sessions: HashMap<TenantId, SessionCensus>,
    /// Per-tenant total depth of pending webhook queues across all of the
    /// tenant's lifecycle states (serving and webhook-only alike).
    pub(crate) notices_pending: HashMap<TenantId, u64>,
}

/// One tenant's serving-session counts, split by whether a real client has been
/// seen for the session yet.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SessionCensus {
    /// Sessions registered with a serving relay but not yet observed to have a
    /// client present.
    pub(crate) loading: u64,
    /// Sessions a client has been observed to have dialed into.
    pub(crate) started: u64,
    /// Started sessions currently inside the globally-confirmed-empty grace.
    pub(crate) empty_grace: u64,
}

/// Every window and capacity the lifecycle's reaps and queues run on.
/// Production uses [`Default`]; a test builds one from `Default` and overrides
/// only the fields whose real windows it cannot afford to wait out.
#[derive(Debug, Clone, Copy)]
pub struct LifecycleTunables {
    /// How long a holdout slot may stay silent — all-but-one player accounted —
    /// before the coordinator closes its link ([`HOLDOUT_REAP_GRACE`]).
    pub holdout_grace: Duration,
    /// How long a session's stragglers may linger with every player accounted
    /// but links still open ([`LINGER_REAP_GRACE`]).
    pub linger_grace: Duration,
    /// How long a webhook-only state may sit idle, measured from the last
    /// webhook enqueued onto it, before it is reaped
    /// ([`WEBHOOK_ONLY_REAP_GRACE`]).
    pub webhook_grace: Duration,
    /// How long a created session may sit with no client ever having connected
    /// before it is retired ([`NEVER_STARTED_REAP_GRACE`]).
    pub never_started_grace: Duration,
    /// How long a started session may stay continuously empty on every assigned
    /// relay before it is retired ([`EMPTY_SESSION_REAP_GRACE`]).
    pub empty_session_grace: Duration,
    /// The longest gap between the complete heartbeat rosters proving that
    /// emptiness that may still count as continuous ([`EMPTY_ROSTER_FRESHNESS`]).
    pub empty_roster_freshness: Duration,
    /// How long a retired session's load facts stay answerable by the load-state
    /// read ([`CLOSED_LOAD_FACTS_RETENTION`]).
    pub closed_load_facts_retention: Duration,
    /// Each new session's ordered dispatch queue capacity —
    /// `NOTICE_QUEUE_CAPACITY` in production. Shrinking it lets a
    /// queue-overflow test observe the drop policy without pushing the full
    /// production headroom through a fake endpoint.
    pub queue_capacity: usize,
}

impl Default for LifecycleTunables {
    fn default() -> Self {
        Self {
            holdout_grace: HOLDOUT_REAP_GRACE,
            linger_grace: LINGER_REAP_GRACE,
            webhook_grace: WEBHOOK_ONLY_REAP_GRACE,
            never_started_grace: NEVER_STARTED_REAP_GRACE,
            empty_session_grace: EMPTY_SESSION_REAP_GRACE,
            empty_roster_freshness: EMPTY_ROSTER_FRESHNESS,
            closed_load_facts_retention: CLOSED_LOAD_FACTS_RETENTION,
            queue_capacity: NOTICE_QUEUE_CAPACITY,
        }
    }
}

impl Lifecycle {
    /// Creates a lifecycle tracker over `setup` with the production windows.
    pub fn new(setup: SessionSetup) -> Self {
        Self::with_tunables(setup, LifecycleTunables::default())
    }

    /// Creates a lifecycle tracker with its windows and capacities injected, so
    /// a test never waits out a production grace.
    pub fn with_tunables(setup: SessionSetup, tunables: LifecycleTunables) -> Self {
        Self {
            inner: Arc::new(Inner {
                setup,
                sessions: Mutex::new(HashMap::new()),
                closed_load_facts: Mutex::new(HashMap::new()),
                relay_epochs: Mutex::new(HashMap::new()),
                next_empty_timer_token: AtomicU64::new(1),
                tunables,
                notices: NoticeDedup::new(),
                pending_webhooks: Arc::new(AtomicUsize::new(0)),
            }),
        }
    }
}

/// Aborts every armed reap timer on a state being removed, so no timer fires
/// against a session id that no longer exists.
fn abort_timers(state: &SessionState) {
    if let Some(timer) = &state.holdout_timer {
        timer.abort();
    }
    if let Some(timer) = &state.linger_timer {
        timer.abort();
    }
    if let Some(timer) = &state.webhook_timer {
        timer.abort();
    }
    if let Some(timer) = &state.never_started_timer {
        timer.abort();
    }
    if let Some(timer) = &state.empty_timer {
        timer.abort.abort();
    }
}

/// Drains one session's ordered dispatch queue, delivering each webhook to
/// completion (its full retry span) before the next. Exits when every sender is
/// dropped — the session state was reaped — after the last job is delivered.
/// Each finished dispatch releases the job's count in `pending`.
async fn drain_queue(
    mut rx: mpsc::Receiver<WebhookJob>,
    tenants: TenantStore,
    pending: Arc<AtomicUsize>,
) {
    while let Some(job) = rx.recv().await {
        notify::dispatch(
            tenants.clone(),
            job.tenant,
            job.session,
            job.config,
            job.body,
            job.kind,
        )
        .await;
        pending.fetch_sub(1, Ordering::AcqRel);
    }
}

mod close;
mod closed_facts;
mod evidence;
mod evidence_history;
mod heartbeat;
mod notices;
mod periodic;
mod persist;
mod reaps;
mod relays;
mod sessions;

pub use heartbeat::{
    MAX_HEARTBEAT_REGION_RTTS, MAX_HEARTBEAT_SESSION_SLOTS, MAX_HEARTBEAT_SESSIONS,
};
pub(crate) use heartbeat::{
    RegionRttIngest, RelayHeartbeat, bound_session_slot_lists, retain_home_turn_evidence,
};
pub(crate) use notices::NoticeKey;
pub use notices::SessionNotice;
pub(crate) use persist::LifecycleFacts;

#[cfg(test)]
mod tests;
