//! Indefinite holds on the authority's synced-leave decision for dropped slots,
//! per-requester `RequestDrop` rate caps, and abandoned-session force-decide
//! timers.
//!
//! A dropped slot's departure is recorded immediately, but for ordinary
//! disconnects and silent-slot evictions its permanent
//! [`LeaveDirective`](rally_point_proto::messages::LeaveDirective) is **never
//! auto-decided while survivors remain** — a surviving player must send
//! `RequestDrop` after [`DROP_UNLOCK`]. (Clean `LeaveIntent` quits decide
//! immediately, and rollback desync evictions deliberately bypass the wait by
//! attempting home-side finalization on disconnect, falling back to a held drop
//! if refused.) Holds are local, ephemeral `(session, slot) -> first_observed`
//! markers, swept only once a slot's leave is decided so an undecided hold
//! survives local roster emptying — both to keep authorizing reconnects for
//! non-evicted, unsealed slots and to remain the clock/token that a drop
//! decision (including for evicted slots, which are refused readmission) runs
//! against.
//!
//! Claiming a hold (`release` / `take_if_pending`) is atomic so a concurrent
//! reconnect and drop decision cannot both act on the same hold; only when a
//! started session goes globally empty does [`ABANDONED_SESSION_TIMEOUT`]
//! force-decide remaining holds.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rally_point_proto::ids::SlotId;
use tokio::sync::oneshot;

use crate::key::SessionKey;
use crate::rate_limit::TokenBucket;

/// The map of live drop holds: each held `(session, slot)` mapped to the instant
/// the drop was first observed on this relay. Presence means the slot is an
/// undecided drop; the instant is the basis for [`DropHolds::held_for`].
type Holds = Arc<Mutex<HashMap<(SessionKey, SlotId), Instant>>>;

/// The map of per-requester token buckets, keyed by the session and the requesting
/// slot. Kept separate from [`Holds`] because it is keyed by *who asked*, not *who
/// dropped*.
type RequestLimiters = Arc<Mutex<HashMap<(SessionKey, SlotId), TokenBucket>>>;

/// The map of live abandoned-session timers: one per session that has gone empty
/// session-wide with an undecided departure. A present entry means a timer is
/// running for that session.
type AbandonTimers = Arc<Mutex<HashMap<SessionKey, AbandonTimer>>>;

/// One running abandoned-session timer, as the map holds it: the task's cancel
/// handle plus what the task must learn about the window it is timing.
struct AbandonTimer {
    /// The timer task's cancel handle. Dropping it (via
    /// [`DropHolds::cancel_abandon`], or when the timer fires and removes its own
    /// entry) sends the task down its cancel branch.
    _cancel: oneshot::Sender<()>,
    /// Whether the relay reported this session's close while the timer ran (see
    /// [`DropHolds::note_session_closed`]). The timer task holds the same handle
    /// and reads it at expiry, so the answer survives the map entry's removal: a
    /// `cancel_abandon` racing the fire must not turn a reported close back into
    /// an unreported one.
    close_reported: Arc<AtomicBool>,
    /// This timer's identity, compared at expiry so an old timer can never
    /// remove (and thereby prematurely fire for) a fresh timer armed after its
    /// cancellation — see [`DropHolds::claim_expiry`].
    generation: u64,
}

/// Anti-grief minimum hold before the authority honors a survivor's `RequestDrop`
/// (the client UI enables its Drop button at 45s, giving 15s skew margin).
pub const DROP_UNLOCK: Duration = Duration::from_secs(30);

const DROP_REQUEST_BURST: u32 = 2;
const DROP_REQUEST_REFILL_INTERVAL: Duration = Duration::from_secs(2);

/// Grace before force-deciding undecided departures when the session has zero
/// live slots anywhere (cancelled on any reconnect).
pub const ABANDONED_SESSION_TIMEOUT: Duration = Duration::from_secs(45);

/// Per-relay registry of undecided drop holds, per-requester rate limiters, and
/// abandoned-session timers. Cheap to clone (`Arc`-backed).
#[derive(Clone)]
pub struct DropHolds {
    holds: Holds,
    /// Per-requester token buckets admitting `RequestDrop`.
    limiters: RequestLimiters,
    /// Independent per-requester token buckets for rejection diagnostics so
    /// log/event suppression never consumes legitimate `RequestDrop` tokens.
    rejection_limiters: RequestLimiters,
    /// Not swept by [`end_session`](Self::end_session) (armed when the last local
    /// slot disconnects; self-removes on expiry or cancels on re-register).
    abandon_timers: AbandonTimers,
    /// Injectable unlock floor (`DROP_UNLOCK` in production).
    unlock: Duration,
    /// Injectable abandoned-session timeout (`ABANDONED_SESSION_TIMEOUT` in production).
    abandon_timeout: Duration,
    /// Monotonic id source for abandoned-session timers, so an expired timer
    /// can prove the registry entry it is about to remove is its own (see
    /// [`claim_expiry`](Self::claim_expiry)) — a bare remove-by-key could
    /// consume a *fresh* timer armed by a second abandonment after this one's
    /// cancellation, stealing that timer's full window.
    abandon_generation: Arc<AtomicU64>,
    /// The burst size each requester's token bucket is built with. A field for
    /// the same reason `unlock` is: a test drives the cap without waiting on
    /// production numbers. Production builds it with [`DROP_REQUEST_BURST`].
    request_burst: u32,
    /// How often one drop-request token is refilled, up to `request_burst`.
    /// Production builds it with [`DROP_REQUEST_REFILL_INTERVAL`].
    request_refill_interval: Duration,
}

impl DropHolds {
    /// A registry whose holds unlock for a manual drop after `unlock`, and whose
    /// abandoned sessions are closed out after `abandon_timeout`.
    pub fn new(unlock: Duration, abandon_timeout: Duration) -> Self {
        Self {
            holds: Arc::new(Mutex::new(HashMap::new())),
            limiters: Arc::new(Mutex::new(HashMap::new())),
            rejection_limiters: Arc::new(Mutex::new(HashMap::new())),
            abandon_timers: Arc::new(Mutex::new(HashMap::new())),
            unlock,
            abandon_timeout,
            abandon_generation: Arc::new(AtomicU64::new(0)),
            request_burst: DROP_REQUEST_BURST,
            request_refill_interval: DROP_REQUEST_REFILL_INTERVAL,
        }
    }

    /// The same registry with a different per-requester rate cap. Both the
    /// request-admission and rejection-diagnostic buckets built after this call
    /// use these numbers, but they keep independent maps and creation instants.
    /// It is meant to be chained onto [`new`](Self::new) before any request is
    /// admitted — a test naming a cap it can exercise in full rather than the
    /// production one.
    #[must_use]
    pub fn with_request_rate(self, burst: u32, refill_interval: Duration) -> Self {
        Self {
            request_burst: burst,
            request_refill_interval: refill_interval,
            ..self
        }
    }

    /// The unlock floor a hold must exceed before the authority honors a request
    /// to drop it — [`held_for`](Self::held_for) is compared against this.
    pub fn unlock(&self) -> Duration {
        self.unlock
    }

    /// Marks `(key, slot)` as an undecided drop, stamping now as the observation
    /// instant — unless a hold for the slot already exists, in which case the
    /// original instant is kept (a duplicate drop signal never restarts the
    /// window). Records nothing to decide: a dropped slot is removed only by an
    /// honored `RequestDrop`, or never.
    pub fn hold(&self, key: SessionKey, slot: SlotId) {
        self.hold_at(key, slot, Instant::now());
    }

    /// [`hold`](Self::hold) with the observation instant supplied rather than
    /// read off the clock, and the instant the hold ended up stamped with
    /// returned — so the duplicate-hold rule can be asserted exactly, on one
    /// synthetic timeline, instead of through elapsed wall-clock time.
    fn hold_at(&self, key: SessionKey, slot: SlotId, at: Instant) -> Instant {
        *self.holds.lock().entry((key, slot)).or_insert(at)
    }

    /// Runs `record` and installs the corresponding drop hold only when the
    /// callback's boolean requests it, all before releasing the holds lock. The
    /// callback may take the decision-maker lock; every combined hold/consensus
    /// transition follows this same `holds -> decision-maker` order.
    ///
    /// This makes a dropped departure linearizable. A reconnect sees either
    /// neither the departure nor its hold, or both of them; it can never land
    /// in the former record-then-hold gap and mistake an undecided drop for a
    /// final leave.
    pub(crate) fn record_and_maybe_hold<T>(
        &self,
        key: &SessionKey,
        slot: SlotId,
        record: impl FnOnce() -> (T, bool),
    ) -> T {
        let map_key = (key.clone(), slot);
        let mut holds = self.holds.lock();
        let (value, install_hold) = record();
        if install_hold {
            holds.entry(map_key).or_insert_with(Instant::now);
        }
        value
    }

    /// Resolves one reconnect while holding the drop-hold map stable. The
    /// callback always runs, even when no hold is currently present, so its
    /// consensus transition can atomically admit a fresh generation or reject
    /// a departure that linearized first. It returns `(value, consume_hold)`;
    /// `consume_hold` removes a present hold before this lock is released.
    ///
    /// The callback may take the decision-maker lock. It must not call back
    /// into this registry, and all combined transitions use the same
    /// `holds -> decision-maker` lock order.
    pub(crate) fn resolve_reconnect<T>(
        &self,
        key: &SessionKey,
        slot: SlotId,
        resolve: impl FnOnce(bool) -> (T, bool),
    ) -> T {
        let map_key = (key.clone(), slot);
        let mut holds = self.holds.lock();
        let pending = holds.contains_key(&map_key);
        let (value, consume_hold) = resolve(pending);
        if pending && consume_hold {
            holds.remove(&map_key);
        }
        value
    }

    /// Claims the hold on `(key, slot)` for a decide that must first commit
    /// something of its own: with a hold pending, runs `commit` while the hold
    /// map stays locked and removes the hold only if it returns `true`. Returns
    /// whether the hold was claimed; `commit` does not run when none is pending.
    ///
    /// A reconnect resolves under this same lock
    /// ([`resolve_reconnect`](Self::resolve_reconnect)), so it lands wholly
    /// before this call, which then finds no hold and commits nothing, or
    /// wholly after it, and finds the hold already claimed. `commit` may take
    /// the decision-maker lock, in the `holds -> decision-maker` order every
    /// combined transition uses, and must not call back into this registry.
    #[must_use]
    pub(crate) fn claim_with(
        &self,
        key: &SessionKey,
        slot: SlotId,
        commit: impl FnOnce() -> bool,
    ) -> bool {
        let map_key = (key.clone(), slot);
        let mut holds = self.holds.lock();
        if !holds.contains_key(&map_key) || !commit() {
            return false;
        }
        holds.remove(&map_key);
        true
    }

    /// Releases the hold on `(key, slot)`, if one is pending, and reports whether
    /// it found one to release. Called when a clean-leave intent supersedes a
    /// drop (where the boolean is informational only — a clean leave decides
    /// either way), when the authority honors a drop request for the slot (where
    /// the boolean gates the decision), and by
    /// [`take_if_pending`](Self::take_if_pending) internally for a re-registering
    /// client.
    ///
    /// The boolean is this hold's claim signal: `true` means *this* call is the
    /// one that removed a still-pending entry, so the caller — and only the
    /// caller — owns whatever happens next for this slot. `false` means the hold
    /// was already gone (a concurrent claimant, or nothing was ever held), so the
    /// caller must not decide (or resurrect) a departure on the strength of a
    /// hold it did not actually win.
    #[must_use]
    pub fn release(&self, key: &SessionKey, slot: SlotId) -> bool {
        // The map key is owned; clone the session key to look it up.
        self.holds.lock().remove(&(key.clone(), slot)).is_some()
    }

    /// Atomically decides a re-registering slot's fate against its hold: if a
    /// hold is pending, runs `reinstate` (the caller's `DecisionMakers::reinstate_slot`)
    /// and removes the hold entry, all inside one acquisition of the holds lock,
    /// then returns whatever `reinstate` reported. Returns `false` outright, never
    /// calling `reinstate`, when no hold is pending.
    ///
    /// This is the single linearization point a reconnect races every decide path
    /// against: whichever side observes the hold present — this call, an honored
    /// `RequestDrop`'s [`release`](Self::release), or the abandoned-session
    /// force-decide — is the one, and only one, side that acts on it, because the
    /// removal happens under the same lock the presence check ran under, so no
    /// concurrent caller can find the hold still pending once it is gone.
    ///
    /// Running `reinstate` *inside* the lock, before the entry is removed, is
    /// what closes the narrower window the module docs describe: an external
    /// reader of [`pending_slots`](Self::pending_slots) (an authority promotion's
    /// re-derive) takes the same lock, so it can never observe "hold gone,
    /// departure record still present" — it either reads before this call (hold
    /// present, record present: an ordinary undecided drop) or after (hold gone,
    /// and — because `reinstate` already ran — the record gone too).
    ///
    /// `reinstate` returning `false` (the slot's leave was already decided under
    /// `consensus`'s own lock — a concurrent `RequestDrop` or abandoned-session
    /// force-decide won a photo finish) still removes the hold: a hold whose slot
    /// just got decided against it is exactly as resolved as one this call
    /// reinstated, and nothing should ever act on it again.
    #[must_use]
    pub fn take_if_pending(
        &self,
        key: &SessionKey,
        slot: SlotId,
        reinstate: impl FnOnce() -> bool,
    ) -> bool {
        let map_key = (key.clone(), slot);
        let mut holds = self.holds.lock();
        if !holds.contains_key(&map_key) {
            return false;
        }
        let reinstated = reinstate();
        holds.remove(&map_key);
        reinstated
    }

    /// Whether an undecided drop is currently held for `(key, slot)`. Read at
    /// re-register time to tell a client returning within its hold (a hold is
    /// pending, so release it and resume) from one whose leave was already decided
    /// (no hold, so refuse), and at the client edge to sanity-check a drop request
    /// names a slot this relay actually sees as dropped.
    pub fn is_pending(&self, key: &SessionKey, slot: SlotId) -> bool {
        self.holds.lock().contains_key(&(key.clone(), slot))
    }

    /// The slots of `key` whose drop is currently held on this relay. Read at an
    /// authority promotion so it re-derives leaves only for slots that are *not*
    /// held as undecided drops — a held drop's fate is decided only by a manual
    /// request, never by a promotion.
    pub fn pending_slots(&self, key: &SessionKey) -> HashSet<SlotId> {
        self.holds
            .lock()
            .keys()
            .filter(|(hold_key, _)| hold_key == key)
            .map(|(_, slot)| *slot)
            .collect()
    }

    /// How long the hold on `(key, slot)` has stood, or `None` when no hold is
    /// pending. The authority compares this against [`unlock`](Self::unlock)
    /// before honoring a manual drop request: a request past the floor is honored,
    /// one before it is refused (the drop may still be a recoverable blip).
    pub fn held_for(&self, key: &SessionKey, slot: SlotId) -> Option<Duration> {
        self.holds
            .lock()
            .get(&(key.clone(), slot))
            .map(Instant::elapsed)
    }

    /// Charges one drop-request token to `requester` in `key`'s session, returning
    /// whether the request may proceed. A fresh requester starts with a full burst;
    /// over-cap requests return `false` and are dropped by the caller without ever
    /// closing the link. Mirrors the side channels' rate cap
    /// ([`crate::session::side_channel`]).
    pub fn admit_request(&self, key: &SessionKey, requester: SlotId) -> bool {
        self.limiters
            .lock()
            .entry((key.clone(), requester))
            .or_insert_with(|| TokenBucket::new(self.request_burst, self.request_refill_interval))
            .try_take()
    }

    /// Charges the independent diagnostic budget for a rejected request. Callers
    /// use this only after choosing to emit a rejection diagnostic; the budget is
    /// shared by every rejection reason and target for this requester in this
    /// session, while request admission continues to use [`admit_request`](Self::admit_request).
    pub(crate) fn admit_rejection_diagnostic(&self, key: &SessionKey, requester: SlotId) -> bool {
        self.admit_rejection_diagnostic_at(key, requester, Instant::now())
    }

    /// [`admit_rejection_diagnostic`](Self::admit_rejection_diagnostic) evaluated
    /// at `now`, so the entire registry-level bucket lifecycle can be tested on a
    /// synthetic monotonic timeline without sleeping.
    fn admit_rejection_diagnostic_at(
        &self,
        key: &SessionKey,
        requester: SlotId,
        now: Instant,
    ) -> bool {
        self.rejection_limiters
            .lock()
            .entry((key.clone(), requester))
            .or_insert_with(|| {
                TokenBucket::new_at(self.request_burst, self.request_refill_interval, now)
            })
            .try_take_at(now)
    }

    /// Arms an abandoned-session timer for `key`: after `abandon_timeout`, `on_expire`
    /// runs — unless [`cancel_abandon`](Self::cancel_abandon) removed it first (a slot
    /// re-registered). Idempotent per session: if a timer is already running, the
    /// existing one is kept, so a second empty-presence observation does not restart
    /// the window. Must be called from within a Tokio runtime — it spawns the timer.
    ///
    /// `on_expire` is the decide-and-broadcast step; it runs once, at expiry, on the
    /// timer task. It is synchronous (a force-decide plus channel sends, no awaits)
    /// so the timer needs no borrowed state past the fire. Its argument is whether
    /// the relay reported the session's close during the window (see
    /// [`note_session_closed`](Self::note_session_closed)): the force-decide is owed
    /// either way, but a close already reported is not owed a second time.
    ///
    /// Expiry is not proof the abandonment still holds: a cancellation can land
    /// in the same instant the window elapses (the select is biased toward the
    /// cancel, but a cancel arriving after the sleep completes still loses), and
    /// the close-reported flag can miss a close that lands after the timer
    /// removed its entry. `on_expire` must therefore re-derive the abandoned
    /// condition itself before deciding anything, rather than trusting that
    /// reaching it means the session is still empty.
    /// Returns the armed timer's generation (for tests pinning the expiry-claim
    /// identity check), or `None` when a timer was already running.
    pub fn arm_abandon<F>(&self, key: SessionKey, on_expire: F) -> Option<u64>
    where
        F: FnOnce(bool) + Send + 'static,
    {
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let close_reported = Arc::new(AtomicBool::new(false));
        let generation = self.abandon_generation.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut timers = self.abandon_timers.lock();
            if timers.contains_key(&key) {
                // A timer is already running for this session; keep it, so a
                // redundant empty-presence observation cannot push the deadline out.
                return None;
            }
            timers.insert(
                key.clone(),
                AbandonTimer {
                    _cancel: cancel_tx,
                    close_reported: Arc::clone(&close_reported),
                    generation,
                },
            );
        }
        let registry = self.clone();
        let timeout = self.abandon_timeout;
        tokio::spawn(async move {
            // `biased` polls the cancel branch first, so a cancellation that
            // lands by the deadline deterministically wins when both branches
            // are ready in the same poll — an unbiased pick could run the
            // expiry over a cancellation that already happened. A cancellation
            // arriving *after* the sleep completes can still lose; the
            // generation-checked claim below and `on_expire`'s own re-derivation
            // of the abandoned condition (see its caller) make losing that
            // residual race harmless.
            tokio::select! {
                biased;
                _ = cancel_rx => {
                    // Cancelled (a slot re-registered). The canceller already removed
                    // the entry; nothing to decide here.
                }
                () = tokio::time::sleep(timeout) => {
                    if let Some(close_reported) = registry.claim_expiry(&key, generation) {
                        on_expire(close_reported);
                    }
                }
            }
        });
        Some(generation)
    }

    /// The expired-timer identity check: removes `key`'s timer entry and returns
    /// its close-reported flag **only when the entry is this timer's own**
    /// (matching `generation`), else `None` — the timer must then fire nothing.
    ///
    /// An expired timer cannot simply remove by key: between its sleep elapsing
    /// and this claim, a reconnect can cancel it and a second abandonment can
    /// arm a *fresh* timer under the same key. A bare remove would consume that
    /// fresh timer's entry and fire immediately, stealing the full window the
    /// second abandonment is owed. Finding a different generation (or nothing)
    /// proves this timer was cancelled, however late the cancellation landed.
    fn claim_expiry(&self, key: &SessionKey, generation: u64) -> Option<bool> {
        let mut timers = self.abandon_timers.lock();
        match timers.get(key) {
            Some(entry) if entry.generation == generation => {
                let entry = timers
                    .remove(key)
                    .expect("entry checked present under the lock");
                Some(entry.close_reported.load(Ordering::Relaxed))
            }
            _ => None,
        }
    }

    /// Cancels `key`'s abandoned-session timer, if one is running — a slot
    /// re-registered, so the session is no longer empty. A no-op when none is armed.
    /// Removing the entry drops its cancel sender, sending the timer task down its
    /// cancel branch.
    pub fn cancel_abandon(&self, key: &SessionKey) {
        self.abandon_timers.lock().remove(key);
    }

    /// Records that this relay has reported `key`'s session close, so an
    /// abandoned-session timer still running for it force-decides at expiry
    /// without re-running the close (see [`arm_abandon`](Self::arm_abandon)).
    ///
    /// A no-op when no timer is armed, which is safe in both directions. A timer
    /// armed *after* the close cannot re-run it either: arming takes an undecided
    /// departure, so the session's decision-maker still exists, and while it does
    /// it holds the claimed close-report latch that refuses a second report. Only a
    /// timer spanning the close needs to be told, because the descriptor removal
    /// that retires the session takes that maker — and the latch with it — while
    /// the timer runs on.
    pub fn note_session_closed(&self, key: &SessionKey) {
        if let Some(timer) = self.abandon_timers.lock().get(key) {
            timer.close_reported.store(true, Ordering::Relaxed);
        }
    }

    /// Whether an abandoned-session timer is currently armed for `key` — for tests
    /// (including this crate's own integration tests, which link against this
    /// crate as an external dependency and so cannot see a `#[cfg(test)]` item).
    pub fn abandon_armed(&self, key: &SessionKey) -> bool {
        self.abandon_timers.lock().contains_key(key)
    }

    /// Drops request limiters for `key` unconditionally, and holds whose slot's
    /// leave is in `decided` — called when the relay's last local slot for the
    /// session leaves, mirroring how the roster group, lobby, chat, and turn-ring
    /// state are dropped then. Idempotent.
    ///
    /// **Deliberately does not sweep a hold for a slot not in `decided`.** Every
    /// disconnect on a session split across relays empties that relay's *local*
    /// roster (each relay is home to only its own slots), which is exactly the
    /// moment this fires — including the disconnect that just marked the hold this
    /// call would otherwise erase before anything ever decided it. `decided` is the
    /// caller's read of which slots' leaves are already committed (see
    /// [`DecisionMakers::decided_slots`](crate::consensus::DecisionMakers::decided_slots)); a hold outside that set still gates an
    /// undecided drop and must survive to keep serving as the reconnect-admission
    /// check and the unlock clock. See the module docs for why this is still
    /// memory-bounded rather than a leak.
    ///
    /// The abandoned-session timer is, separately, never swept here either: it
    /// arms at the very moment this relay's last local slot leaves (a fully-empty
    /// session), so cancelling it in the same teardown would defeat its whole
    /// purpose — the force-decide that releases the undecided holds this sweep
    /// deliberately keeps. It self-removes when it fires, or is cancelled by a
    /// re-register. A close running alongside this sweep marks it instead (see
    /// [`note_session_closed`](Self::note_session_closed)), so the expiry still
    /// force-decides but does not re-run the close.
    pub fn end_session(&self, key: &SessionKey, decided: &HashSet<SlotId>) {
        self.holds
            .lock()
            .retain(|(hold_key, slot), _| hold_key != key || !decided.contains(slot));
        self.limiters
            .lock()
            .retain(|(limiter_key, _), _| limiter_key != key);
        self.rejection_limiters
            .lock()
            .retain(|(limiter_key, _), _| limiter_key != key);
    }

    /// Drops every hold and limiter for `key` unconditionally — the *terminal*
    /// counterpart to [`end_session`](Self::end_session), for the session's
    /// descriptor retirement rather than a local roster emptying.
    ///
    /// `end_session` deliberately preserves undecided holds: while the session
    /// is still served, a hold is the reconnect-admission token and unlock
    /// clock for a drop nobody has decided. Retirement ends that service — no
    /// admission path remains for the slot's reconnect and no decide path for
    /// its leave — so a preserved hold could never again be read by anything
    /// and would sit in the registry forever (and poison an accidental reuse
    /// of the session key). The caller cancels the abandon timer alongside
    /// this for the same reason.
    pub fn end_session_terminal(&self, key: &SessionKey) {
        self.holds.lock().retain(|(hold_key, _), _| hold_key != key);
        self.limiters
            .lock()
            .retain(|(limiter_key, _), _| limiter_key != key);
        self.rejection_limiters
            .lock()
            .retain(|(limiter_key, _), _| limiter_key != key);
    }
}

#[cfg(test)]
mod tests;
