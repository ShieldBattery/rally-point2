//! The ack-beacon side-channel driver helpers, shared by the client and relay.
//!
//! Not the region ping beacon: that one is a UDP echo endpoint a client times
//! its round trip against to rank regions
//! (`rally_point_proto::control::RegionBeaconTarget` names one, and
//! `dev-beacon/` stands one up on loopback). This beacon carries delivery
//! cursors inside an established session and never leaves it.
//!
//! [`spawn_beacon_reader`] and [`BeaconWriter`] own no `Link` state, so they live
//! here in the transport crate where both endpoints use one tested copy rather
//! than two divergent duplicates. Cancel-safety is the whole reason this is a
//! module: the reader task assembles complete frames off a dedicated read-loop
//! (never a `read_exact` dropped mid-frame inside a `select!`), and
//! [`BeaconWriter`] pushes only on advance so a healthy link sends nothing.
//! [`BeaconPacer`] lets a sender space those pushes out, deferring an advance
//! that lands too soon after the last write to one trailing write rather than
//! ever dropping it.
//!
//! See `proto::beacon` for the wire frame these helpers read and write.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use rally_point_proto::beacon;
use rally_point_proto::ids::SlotId;
use tokio::sync::Notify;

/// The driver's receive handle for the beacon reader task: a per-slot
/// latest-value cell, not a queue.
///
/// Cursors are cumulative — a slot's newer cursor subsumes every older one — so
/// whatever a driver misses while it isn't draining collapses to exactly one
/// pending value per slot: the newest. That coalescing (rather than a bounded
/// queue that drops on full) is load-bearing, not an optimization: the sender
/// pushes a cursor only when it *advances*, and the beacon may be the only
/// retirement path left when the reverse datagram path is lost. The last
/// cursor before traffic stops therefore has no successor to supersede it — a
/// queue that dropped it on overflow would leave the peer re-carrying its
/// already-delivered unacked tail for the rest of the connection, exactly the
/// stall the beacon exists to rescue.
pub struct BeaconCursors {
    inner: Arc<CursorCell>,
}

/// The shared state between the reader task (folds cursors in) and the driver
/// (takes them out).
struct CursorCell {
    /// Per-slot newest delivered-through cursor not yet taken by the driver.
    /// Max-merged on every decoded frame; each slot is independent (a slot-0
    /// advance never subsumes a slot-1 advance), which is why this is a map and
    /// not a single latest value.
    pending: Mutex<HashMap<SlotId, u64>>,
    /// Wakes the driver's [`BeaconCursors::recv`].
    notify: Notify,
    /// Set (then notified) when the reader task ends — the peer's beacon stream
    /// closed or errored, or the connection closed before one was opened.
    closed: AtomicBool,
}

impl BeaconCursors {
    /// The newest pending cursor for some slot, or `None` once the reader task
    /// has ended and every pending cursor has been taken.
    ///
    /// Cancel-safe for a `select!` branch: a returned value is removed and
    /// yielded within a single poll, and the only await point holds nothing —
    /// a cancelled `recv` loses no cursor. Like an `mpsc` receiver, `None` is
    /// terminal, and a caller should disable its branch on it (every later
    /// poll would return `None` again, spinning the loop).
    pub async fn recv(&mut self) -> Option<(SlotId, u64)> {
        loop {
            if let Some(entry) = self.take_pending() {
                return Some(entry);
            }
            if self.inner.closed.load(Ordering::Acquire) {
                // A cursor folded in between the take above and this check is
                // the reader's last word: hand it out before going terminal.
                return self.take_pending();
            }
            // A fold between the empty take above and this await left a stored
            // permit, so `notified` returns at once — no wakeup is missable.
            self.inner.notify.notified().await;
        }
    }

    /// Removes and returns some slot's pending cursor.
    fn take_pending(&self) -> Option<(SlotId, u64)> {
        let mut pending = self.inner.pending.lock().unwrap();
        let slot = *pending.keys().next()?;
        let cursor = pending.remove(&slot).expect("key was just read");
        Some((slot, cursor))
    }
}

/// Push-on-advance beacon state for one link.
///
/// The writer owns both the per-slot last-sent cursors and a reusable wire
/// buffer. One flush can accept any iterator of `(slot, delivered-through)`
/// pairs; every advancing cursor is encoded into that buffer and the whole
/// batch is written with one stream operation. Callers therefore do not need
/// to allocate a temporary `HashMap`, and a multi-slot client update does not
/// perform one write per twelve-byte frame.
#[derive(Default)]
pub struct BeaconWriter {
    last_sent: HashMap<SlotId, u64>,
    write_buf: Vec<u8>,
}

impl BeaconWriter {
    /// Creates empty writer state for a new beacon stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes every cursor that advanced past the last value successfully sent
    /// for its slot. `delivered_through` must contain at most one value per slot.
    ///
    /// A static receive prefix produces an empty batch and no write. A stream
    /// failure leaves `last_sent` unchanged; the link is already failing, and
    /// retaining the old cursor truth is the conservative state if its caller
    /// gets another chance to flush before teardown.
    pub async fn flush<I>(&mut self, beacon_send: &mut noq::SendStream, delivered_through: I)
    where
        I: IntoIterator<Item = (SlotId, u64)>,
    {
        self.write_buf.clear();
        for (slot, cursor) in delivered_through {
            if matches!(self.last_sent.get(&slot), Some(prev) if *prev >= cursor) {
                continue;
            }
            self.write_buf
                .extend_from_slice(&beacon::encode_frame(slot, cursor));
        }

        if self.write_buf.is_empty() || beacon_send.write_all(&self.write_buf).await.is_err() {
            return;
        }

        // The buffer contains only frames produced by `encode_frame` above, so
        // every chunk has the exact valid width. Decode after the successful
        // write so a failed write cannot advance `last_sent` prematurely.
        for frame in self.write_buf.as_chunks::<{ beacon::BEACON_FRAME_LEN }>().0 {
            let (slot, cursor) = beacon::decode_frame(frame)
                .expect("BeaconWriter only buffers frames produced by encode_frame");
            self.last_sent.insert(slot, cursor);
        }
    }
}

/// What a [`BeaconPacer`] says to do about a cursor that just advanced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconPace {
    /// Write the current cursor now.
    WriteNow,
    /// Hold it: [`BeaconPacer::deadline`] names when the trailing write that
    /// carries it is due.
    Deferred,
}

/// Optional minimum spacing between one link's beacon writes.
///
/// Each beacon write leaves as its own small packet, so a sender whose cursor
/// advances on every received turn pays a packet per turn even when the
/// datagram path's own acks are already retiring the peer's window. The pacer
/// writes an advance at once when the last write is at least `min_interval`
/// old, and otherwise defers it to a single trailing write at
/// `last write + min_interval`, which carries whatever the cursor has reached
/// by then. The trailing write is never skipped: the newest cursor before
/// traffic stops has no successor, and on a link whose datagram acks are being
/// lost it may be the only thing that retires the peer's window.
///
/// A zero interval is unpaced: every advance is written at once and no
/// deadline is ever armed. Pure state over caller-supplied instants, so it
/// works under any clock and is tested without a runtime.
#[derive(Debug, Clone)]
pub struct BeaconPacer {
    min_interval: Duration,
    /// When the last write went out, if any has.
    last_write: Option<Instant>,
    /// Whether an advance is waiting for the trailing write.
    trailing_due: bool,
}

impl BeaconPacer {
    /// A pacer spacing writes at least `min_interval` apart; zero disables it.
    pub fn new(min_interval: Duration) -> Self {
        BeaconPacer {
            min_interval,
            last_write: None,
            trailing_due: false,
        }
    }

    /// Whether this pacer spaces writes at all.
    pub fn is_paced(&self) -> bool {
        !self.min_interval.is_zero()
    }

    /// Reports a cursor advance at `now`. On [`BeaconPace::WriteNow`] the
    /// caller writes the current cursor, which also satisfies any trailing
    /// write that was pending. On [`BeaconPace::Deferred`] it writes nothing
    /// and waits for [`deadline`](Self::deadline).
    pub fn on_advance(&mut self, now: Instant) -> BeaconPace {
        if !self.is_paced() {
            return BeaconPace::WriteNow;
        }
        // An interval too large to add to an instant falls back to writing at
        // once: spacing too little is only a cost, never a lost cursor.
        let next_allowed = self
            .last_write
            .and_then(|last| last.checked_add(self.min_interval));
        if next_allowed.is_some_and(|next| now < next) {
            self.trailing_due = true;
            return BeaconPace::Deferred;
        }
        self.last_write = Some(now);
        self.trailing_due = false;
        BeaconPace::WriteNow
    }

    /// When the trailing write is due, or `None` while nothing is deferred.
    pub fn deadline(&self) -> Option<Instant> {
        if !self.trailing_due {
            return None;
        }
        // `on_advance` deferred only after this same sum succeeded.
        self.last_write
            .and_then(|last| last.checked_add(self.min_interval))
    }

    /// Records that the trailing write went out at `now`; the caller writes
    /// the current cursor.
    pub fn on_deadline(&mut self, now: Instant) {
        self.last_write = Some(now);
        self.trailing_due = false;
    }
}

/// Folds a decoded cursor into the cell (max-merge — a stale or reordered frame
/// never regresses a newer pending value) and wakes the driver.
fn fold_cursor(inner: &CursorCell, slot: SlotId, cursor: u64) {
    {
        let mut pending = inner.pending.lock().unwrap();
        let entry = pending.entry(slot).or_insert(cursor);
        if *entry < cursor {
            *entry = cursor;
        }
    }
    inner.notify.notify_one();
}

/// Marks the cell closed and wakes the driver so its `recv` can go terminal.
/// A no-op if the driver already dropped its handle.
fn close_cell(cell: &Weak<CursorCell>) {
    if let Some(inner) = cell.upgrade() {
        inner.closed.store(true, Ordering::Release);
        inner.notify.notify_one();
    }
}

/// Spawns a dedicated task that reads the peer's beacon uni-stream and folds
/// each complete `(slot, delivered-through)` cursor into the returned
/// [`BeaconCursors`] cell (per-slot latest value — see its doc for why the
/// newest cursor must always survive a slow driver).
///
/// The stream is accepted lazily *inside* the task: `open_uni` completes locally
/// (no peer round-trip), but the peer's outbound stream isn't visible to
/// `accept_uni` until its first write, and a one-way-traffic link may never send
/// a beacon — accepting in the dial/link-setup flow would block until a timeout
/// on every such link. Accepting here means a link with no inbound beacons just
/// waits harmlessly.
///
/// Reading the stream here — not in the driver's `select!` — is what makes the
/// beacon cancel-safe: a `read_exact` dropped mid-frame inside a `select!` branch
/// would lose the consumed bytes and desync the framing, handing a garbage
/// `(slot, cursor)` to `retire_through`. This task assembles complete frames and
/// folds them; [`BeaconCursors::recv`] in the driver's `select!` is cancel-safe.
pub fn spawn_beacon_reader(connection: noq::Connection) -> BeaconCursors {
    let inner = Arc::new(CursorCell {
        pending: Mutex::new(HashMap::new()),
        notify: Notify::new(),
        closed: AtomicBool::new(false),
    });
    // The task holds only a weak handle, so a driver that dropped its
    // `BeaconCursors` doesn't keep the cell alive, and the task can notice the
    // orphaning (a failed upgrade) and stop.
    let cell = Arc::downgrade(&inner);
    tokio::spawn(async move {
        // Lazy accept: waits for the peer to open its beacon stream. A link that
        // never sends a beacon (one-way traffic, or the peer has nothing to retire)
        // parks here forever, which is harmless — the driver's `recv()` never
        // fires and `retire_through` is simply never called.
        let mut recv = match connection.accept_uni().await {
            Ok(recv) => recv,
            // The connection closed before the peer opened a beacon stream.
            // Close the cell so the driver's `recv()` goes terminal, surfacing
            // the ended beacon.
            Err(_) => {
                close_cell(&cell);
                return;
            }
        };

        let mut buf = [0u8; beacon::BEACON_FRAME_LEN];
        loop {
            // read_exact assembles a complete frame before returning; if it is
            // dropped (task cancelled, stream closed), no partial frame escapes.
            match recv.read_exact(&mut buf).await {
                Ok(()) => {
                    match beacon::decode_frame(&buf) {
                        Ok((slot, cursor)) => {
                            // The driver dropped its handle: the task is
                            // orphaned with nowhere to fold, so stop.
                            let Some(inner) = cell.upgrade() else {
                                return;
                            };
                            fold_cursor(&inner, slot, cursor);
                        }
                        // A malformed slot (out of SlotId range). Drop the frame
                        // rather than fold garbage into retire_through; the stream
                        // stays framed, so the next read resyncs cleanly.
                        Err(error) => {
                            tracing::debug!(%error, "dropping malformed beacon frame");
                        }
                    }
                }
                // Stream ended (peer closed) or errored. Close the cell so the
                // driver learns the beacon is gone.
                Err(_) => {
                    close_cell(&cell);
                    return;
                }
            }
        }
    });
    BeaconCursors { inner }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;
    use crate::test_util::{Edge, loopback};

    #[tokio::test]
    async fn writer_batches_advances_and_suppresses_static_cursors() {
        let (writer_conn, reader_conn, _writer_ep, _reader_ep) = loopback(Edge::Client).await;
        let mut rx = spawn_beacon_reader(reader_conn);
        let mut send = writer_conn.open_uni().await.unwrap();
        let mut writer = BeaconWriter::new();

        writer
            .flush(&mut send, [(SlotId(0), 3), (SlotId(1), 7)])
            .await;
        assert_eq!(
            writer.write_buf.len(),
            2 * beacon::BEACON_FRAME_LEN,
            "both advancing cursors share one wire buffer",
        );

        let mut received = HashMap::new();
        for _ in 0..2 {
            let (slot, cursor) = timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("both batched cursors must arrive")
                .expect("the reader remains live");
            received.insert(slot, cursor);
        }
        assert_eq!(received.get(&SlotId(0)), Some(&3));
        assert_eq!(received.get(&SlotId(1)), Some(&7));

        writer
            .flush(&mut send, [(SlotId(0), 3), (SlotId(1), 6)])
            .await;
        assert!(
            writer.write_buf.is_empty(),
            "equal and regressing cursors produce no write batch",
        );
        // Nothing was written, so nothing can arrive. Proving an absence needs
        // a window, but only a short one: a regression here writes the frame
        // straight away rather than late.
        assert!(
            timeout(Duration::from_millis(25), rx.recv()).await.is_err(),
            "a static prefix stays quiet",
        );

        writer
            .flush(&mut send, [(SlotId(0), 4), (SlotId(1), 7)])
            .await;
        assert_eq!(writer.write_buf.len(), beacon::BEACON_FRAME_LEN);
        assert_eq!(
            timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("the later advance must arrive"),
            Some((SlotId(0), 4)),
        );
    }

    /// The final cursor before traffic stops must survive an arbitrarily slow
    /// driver: it has no successor to supersede it, and the sender pushes only
    /// on advance, so losing it would leave the peer re-carrying its
    /// already-delivered unacked tail for the rest of the connection. Each
    /// slot's cursor is its own durable fact too — a slot-0 advance never
    /// subsumes a slot-1 advance — so a flood far past any queue's depth on
    /// two slots must still yield the newest value for *both*, not one global
    /// latest.
    #[tokio::test]
    async fn the_newest_cursor_of_every_slot_survives_a_driver_that_drains_late() {
        let (writer_conn, reader_conn, _writer_ep, _reader_ep) = loopback(Edge::Client).await;
        let mut rx = spawn_beacon_reader(reader_conn);

        // Flood two slots without draining `rx` at all — every intermediate
        // value is superseded, but the last of each is the durable fact.
        let mut send = writer_conn.open_uni().await.unwrap();
        const FLOOD: u64 = 400;
        for cursor in 0..FLOOD {
            send.write_all(&beacon::encode_frame(SlotId(0), cursor))
                .await
                .unwrap();
            send.write_all(&beacon::encode_frame(SlotId(1), cursor * 2))
                .await
                .unwrap();
        }

        // Drain until both slots report their newest cursor. The reader folds
        // as it consumes, so an intermediate value may be handed out before
        // the whole flood has been read; polling to the expected cursor is
        // what proves the newest is never lost, with no wall-clock wait for
        // the reader to catch up.
        let mut newest: HashMap<SlotId, u64> = HashMap::new();
        while newest.get(&SlotId(0)) != Some(&(FLOOD - 1))
            || newest.get(&SlotId(1)) != Some(&((FLOOD - 1) * 2))
        {
            let (slot, cursor) = timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("the flood's newest cursors must arrive")
                .expect("the reader is still alive");
            newest.insert(slot, cursor);
        }

        // And the reader keeps serving later advances after the flood.
        send.write_all(&beacon::encode_frame(SlotId(0), 9999))
            .await
            .unwrap();
        let later = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a later advance must still arrive")
            .expect("the reader is still alive");
        assert_eq!(later, (SlotId(0), 9999));
    }

    /// A closed beacon stream goes terminal — but never before the last folded
    /// cursor has been handed out.
    #[tokio::test]
    async fn recv_goes_terminal_only_after_the_last_cursor_is_taken() {
        let (writer_conn, reader_conn, _writer_ep, _reader_ep) = loopback(Edge::Client).await;
        let mut rx = spawn_beacon_reader(reader_conn);

        let mut send = writer_conn.open_uni().await.unwrap();
        send.write_all(&beacon::encode_frame(SlotId(3), 42))
            .await
            .unwrap();
        // Finish the stream: the reader ends after folding the frame.
        send.finish().unwrap();

        let first = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the folded cursor must be receivable");
        assert_eq!(first, Some((SlotId(3), 42)));
        let second = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("recv must go terminal, not park");
        assert_eq!(
            second, None,
            "an ended reader with nothing pending is terminal"
        );
    }

    const PACE: Duration = Duration::from_millis(150);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn an_unpaced_pacer_writes_every_advance_and_never_arms_a_deadline() {
        let mut pacer = BeaconPacer::new(Duration::ZERO);
        let t0 = Instant::now();
        assert!(!pacer.is_paced());
        for offset in [0, 0, 1, 1, 2, 500] {
            assert_eq!(pacer.on_advance(t0 + ms(offset)), BeaconPace::WriteNow);
            assert_eq!(pacer.deadline(), None);
        }
    }

    #[test]
    fn a_paced_pacer_writes_the_leading_edge_at_once() {
        let mut pacer = BeaconPacer::new(PACE);
        let t0 = Instant::now();
        assert_eq!(pacer.on_advance(t0), BeaconPace::WriteNow);
        assert_eq!(pacer.deadline(), None, "nothing is deferred yet");
    }

    #[test]
    fn a_burst_inside_one_interval_collapses_to_one_trailing_write() {
        let mut pacer = BeaconPacer::new(PACE);
        let t0 = Instant::now();
        assert_eq!(pacer.on_advance(t0), BeaconPace::WriteNow);
        for offset in [1, 40, 80, 120, 149] {
            assert_eq!(pacer.on_advance(t0 + ms(offset)), BeaconPace::Deferred);
            assert_eq!(
                pacer.deadline(),
                Some(t0 + PACE),
                "every deferral shares the one deadline a full interval after the write",
            );
        }
        pacer.on_deadline(t0 + PACE);
        assert_eq!(pacer.deadline(), None, "the trailing write satisfied it");
        // The trailing write is a write: an advance right after it waits again.
        assert_eq!(pacer.on_advance(t0 + ms(160)), BeaconPace::Deferred);
        assert_eq!(pacer.deadline(), Some(t0 + PACE + PACE));
    }

    #[test]
    fn an_advance_past_the_interval_after_a_trailing_write_is_immediate() {
        let mut pacer = BeaconPacer::new(PACE);
        let t0 = Instant::now();
        pacer.on_advance(t0);
        pacer.on_advance(t0 + ms(10));
        pacer.on_deadline(t0 + PACE);
        let later = t0 + PACE + PACE;
        assert_eq!(pacer.on_advance(later), BeaconPace::WriteNow);
        assert_eq!(pacer.deadline(), None);
        assert_eq!(pacer.on_advance(later + ms(1)), BeaconPace::Deferred);
        assert_eq!(pacer.deadline(), Some(later + PACE));
    }

    /// A deferred advance has no other way out than the trailing write, so its
    /// deadline must stay armed however much time passes until the caller
    /// performs it.
    #[test]
    fn a_deferred_advance_stays_armed_until_its_trailing_write() {
        let mut pacer = BeaconPacer::new(PACE);
        let t0 = Instant::now();
        pacer.on_advance(t0);
        assert_eq!(pacer.on_advance(t0 + ms(5)), BeaconPace::Deferred);
        // Reading the deadline, late or repeatedly, never clears it.
        for _ in 0..3 {
            assert_eq!(pacer.deadline(), Some(t0 + PACE));
        }
        // An advance that arrives after the deadline passed but before the
        // trailing write ran writes at once, and that write carries the
        // deferred cursor with it, so nothing is left pending.
        assert_eq!(pacer.on_advance(t0 + ms(400)), BeaconPace::WriteNow);
        assert_eq!(pacer.deadline(), None);
    }

    #[test]
    fn an_interval_too_large_for_the_clock_writes_at_once() {
        let mut pacer = BeaconPacer::new(Duration::MAX);
        let t0 = Instant::now();
        assert_eq!(pacer.on_advance(t0), BeaconPace::WriteNow);
        assert_eq!(pacer.on_advance(t0 + ms(1)), BeaconPace::WriteNow);
        assert_eq!(pacer.deadline(), None);
    }
}
