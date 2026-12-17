//! One transport link: a QUIC connection paired with its [`AckManager`] and
//! per-slot `Dedup`.
//!
//! Instantiated per connection by both `client` and `relay`. [`Link::send`]
//! packs fresh + redundant unacked payloads sized to the live datagram budget;
//! [`Link::recv`] decodes an incoming packet, folds in selective acks, and
//! delivers each `(slot, seq)` payload at most once (sorted within each packet,
//! arrival order across packets — per-slot ordering is restored above this
//! layer). Also exposes the ack-beacon hooks ([`Link::delivered_through`] and
//! monotonic [`Link::retire_through`]).

use prost::Message;
use rally_point_proto::ids::SlotId;
use rally_point_proto::messages::{Packet, Payload};

use crate::ack_manager::{AckError, AckManager, PacketSeqExhausted};

mod dedup;

#[allow(unused_imports)]
pub(crate) use dedup::SlotDedup;
pub(crate) use dedup::{Dedup, Delivery, retain_fresh_payloads};

/// Max distance a payload `seq` may run ahead of a slot's contiguous delivered
/// prefix before the link fails with [`LinkError::PayloadOutOfWindow`]. Also
/// bounds the per-slot out-of-order set.
pub const RECEIVE_WINDOW: u64 = 4096;

/// Single transport link over one QUIC connection.
pub struct Link {
    connection_task: Option<ConnectionTask>,
    connection: noq::Connection,
    acks: AckManager,
    dedup: Dedup,
    /// When set (single-client relay edge), rewrites every incoming payload's
    /// wire slot to this authorized slot before dedup keys on it.
    ingress_slot: Option<SlotId>,
}

struct ConnectionTask(tokio::task::JoinHandle<()>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Failure on a [`Link`] send or receive.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// Peer did not negotiate QUIC datagram support.
    #[error("peer does not support QUIC datagrams")]
    DatagramsUnsupported,
    /// Underlying QUIC connection closed or errored.
    #[error("QUIC connection lost: {0}")]
    Connection(#[from] noq::ConnectionError),
    /// QUIC datagram send failed.
    #[error("sending datagram failed: {0}")]
    Send(#[from] noq::SendDatagramError),
    /// Datagram exceeded the link's admission floor or live path budget.
    #[error("datagram of {needed} bytes exceeds the {budget}-byte path budget")]
    PayloadTooLarge { needed: usize, budget: usize },
    /// Incoming datagram failed protobuf decoding.
    #[error("decoding incoming packet failed: {0}")]
    Decode(#[from] prost::DecodeError),
    /// Payload `seq` exceeded [`RECEIVE_WINDOW`] past the contiguous prefix.
    #[error("payload (slot {}, seq {seq}) is beyond the receive window", slot.0)]
    PayloadOutOfWindow { slot: SlotId, seq: u64 },
    /// Payload wire slot exceeded `SlotId` range (`0..=255`); whole packet rejected.
    #[error("payload names slot {0}, out of range for a SlotId (0..=255)")]
    MalformedSlot(u32),
    /// Incoming packet carried internally inconsistent ack fields.
    #[error(transparent)]
    Ack(#[from] AckError),
    /// Connection exhausted its `u32` packet seq space; must reconnect cleanly.
    #[error(transparent)]
    PacketSeqExhausted(#[from] PacketSeqExhausted),
}

impl Link {
    /// Wraps a multi-slot QUIC connection (client fan-in or mesh link) that
    /// demuxes payloads by wire `slot`. Single-slot client edges on the relay
    /// use [`with_ingress_slot`](Self::with_ingress_slot).
    pub fn new(connection: noq::Connection) -> Self {
        Self {
            connection,
            connection_task: None,
            acks: AckManager::new(),
            dedup: Dedup::new(),
            ingress_slot: None,
        }
    }

    /// Wraps a single-slot ingress edge (relay ← client), rewriting every
    /// incoming payload's wire `slot` to `slot` before dedup.
    ///
    /// Keeps dedup keys, returned payloads, and [`anchor_receive_window`](Self::anchor_receive_window)
    /// aligned on the token-authorized slot regardless of the untrusted wire
    /// slot, and prevents a client from opening phantom per-slot dedup entries.
    pub fn with_ingress_slot(connection: noq::Connection, slot: SlotId) -> Self {
        Self {
            connection,
            connection_task: None,
            acks: AckManager::new(),
            dedup: Dedup::new(),
            ingress_slot: Some(slot),
        }
    }

    /// Attaches an auxiliary task aborted when this link drops or rebinds.
    pub fn with_connection_task(mut self, task: tokio::task::JoinHandle<()>) -> Self {
        self.connection_task = Some(ConnectionTask(task));
        self
    }

    /// Rebinds to `fresh`'s connection, transferring its auxiliary task.
    pub fn rebind_from(&mut self, mut fresh: Self) {
        self.rebind(fresh.connection.clone());
        self.connection_task = fresh.connection_task.take();
    }

    /// Underlying QUIC connection.
    pub fn connection(&self) -> &noq::Connection {
        &self.connection
    }

    /// Rebinds this link onto a fresh QUIC connection to resume the session:
    /// resets per-connection packet seq/ack state while preserving unacked
    /// payloads, receive-side dedup prefixes, and `ingress_slot`.
    ///
    /// Safe against datagram sizing because every establishment path enforces
    /// [`verify_datagram_budget`](crate::quic::verify_datagram_budget) against
    /// the same floor used to admit preserved payloads.
    pub fn rebind(&mut self, connection: noq::Connection) {
        self.connection_task = None;
        self.connection = connection;
        self.acks.reset_connection();
    }

    /// Count of sent payloads not yet retired by acks or the ack beacon.
    pub fn payloads_in_flight(&self) -> usize {
        self.acks.payloads_in_flight()
    }

    /// Cumulative peer-numbered packets missing past the 32-bit ack window on
    /// this connection (observability only; client-influenceable).
    pub fn upstream_lost_packets(&self) -> u64 {
        self.acks.upstream_lost_packets()
    }

    /// Lowest still-unacked datagram `seq` for `slot` (same-relay resume anchor;
    /// relies on the relay seeding acked holes via [`seed_delivered`](Self::seed_delivered)).
    /// Re-homes must use [`contiguous_replayable_anchor`](Self::contiguous_replayable_anchor).
    pub fn oldest_replayable_seq(&self, slot: SlotId) -> Option<u64> {
        self.acks.oldest_replayable_seq(slot)
    }

    /// Re-home resume anchor for `slot`: `front` extended downward only through
    /// contiguously unacked seqs (never below an acked hole on a fresh relay).
    pub fn contiguous_replayable_anchor(&self, slot: SlotId, front: u64) -> u64 {
        self.acks.contiguous_replayable_anchor(slot, front)
    }

    /// Marks `seq` as delivered for `slot` during resume seeding so acked holes
    /// above the client's anchor do not stall the contiguous receive prefix.
    pub fn seed_delivered(&mut self, slot: SlotId, seq: u64) {
        self.dedup.mark_delivered(slot, seq);
    }

    /// Bulk form of [`seed_delivered`](Self::seed_delivered): marks `0..=through`
    /// delivered for `slot` without rewinding an already-advanced prefix.
    pub fn seed_delivered_through(&mut self, slot: SlotId, through: u64) {
        self.dedup.mark_delivered_through(slot, through);
    }

    /// Highest `seq` such that `0..=seq` have all been delivered for `slot`
    /// (the cursor pushed over the ack-beacon stream).
    pub fn delivered_through(&self, slot: SlotId) -> Option<u64> {
        self.dedup.delivered_through(slot)
    }

    /// Monotonically force-retires unacked payloads in `slot` up through
    /// `through_seq`, ignoring non-advancing cursors. Callers must assemble
    /// beacon frames off a cancel-safe reader so partial reads never reach here.
    pub fn retire_through(&mut self, slot: SlotId, through_seq: u64) -> usize {
        if self.dedup.advance_retired_through(slot, through_seq) {
            self.acks.retire_payloads_through(slot, through_seq)
        } else {
            0
        }
    }

    /// Re-registers a retained payload as unacked for redundancy re-carry after
    /// a re-home [`rebind`](Self::rebind) (leaves already-unacked turns alone).
    pub fn reinject_unacked(&mut self, payload: Payload) {
        self.acks.reinject_unacked(payload);
    }

    /// Connection-lifetime admission budget shared by [`payload_fits`](Self::payload_fits)
    /// and [`send`](Self::send): `min(live_max_datagram_size, GUARANTEED_DATAGRAM_BUDGET)`.
    /// Computed in one place so `payload_fits` and `send` never disagree.
    fn datagram_admission_budget(&self) -> Result<usize, LinkError> {
        let live = self
            .connection
            .max_datagram_size()
            .ok_or(LinkError::DatagramsUnsupported)?;
        Ok(live.min(crate::ack_manager::GUARANTEED_DATAGRAM_BUDGET))
    }

    /// Returns `true` if `payload` fits alone (under worst-case header state)
    /// within this link's static datagram admission floor; `false` means the
    /// caller must divert it to the reliable control stream.
    pub fn payload_fits(&self, payload: &Payload) -> Result<bool, LinkError> {
        Ok(crate::ack_manager::lone_packet_len(payload) <= self.datagram_admission_budget()?)
    }

    /// Anchors a pristine slot's receive window at `anchor` (treating `< anchor`
    /// as delivered) so mid-game resumes past [`RECEIVE_WINDOW`] are accepted.
    /// No-op for `anchor == 0` or a slot that already has deliveries.
    pub fn anchor_receive_window(&mut self, slot: SlotId, anchor: u64) {
        self.dedup.anchor(slot, anchor);
    }

    /// Folds an oversize payload received on the reliable control stream into
    /// this link's dedup without touching ack state, keeping `delivered_through`
    /// contiguous across diverted turns. Returns `true` if newly delivered.
    pub fn deliver_external(&mut self, slot: SlotId, seq: u64) -> Result<bool, LinkError> {
        match self.dedup.accept(slot, seq) {
            Delivery::New => Ok(true),
            Delivery::Duplicate => Ok(false),
            Delivery::OutOfWindow => Err(LinkError::PayloadOutOfWindow { slot, seq }),
        }
    }

    /// Packs `payload` (or a maintenance flush when `None`) plus due unacked
    /// redundancy sized to the live `max_datagram_size()`, sends one QUIC
    /// datagram, and returns the count of redundant payloads re-carried.
    ///
    /// Rejects over-floor payloads *before* registering them as unacked (caller
    /// diverts them to the control stream). A transient bundle `TooLarge` leaves
    /// send bookkeeping untouched so the next smaller packet/flush re-carries it.
    pub fn send(&mut self, payload: Option<Payload>) -> Result<usize, LinkError> {
        let budget = self
            .connection
            .max_datagram_size()
            .ok_or(LinkError::DatagramsUnsupported)?;
        let had_fresh = payload.is_some();

        // Enforce slot bounds and static floor before registering as unacked so
        // an un-sendable payload never poisons recovery.
        if let Some(p) = &payload {
            if u8::try_from(p.slot).is_err() {
                return Err(LinkError::MalformedSlot(p.slot));
            }
            let needed = crate::ack_manager::lone_packet_len(p);
            let admission = self.datagram_admission_budget()?;
            if needed > admission {
                return Err(LinkError::PayloadTooLarge {
                    needed,
                    budget: admission,
                });
            }
        }

        let packet = self.acks.build_outgoing(payload, budget)?;
        let redundant = packet.payloads.len() - usize::from(had_fresh);
        let encoded = packet.encode_to_vec();
        let datagram_len = encoded.len();
        match self.connection.send_datagram(encoded.into()) {
            // Record carry bookkeeping only once the transport accepts the datagram.
            Ok(()) => {
                self.acks.record_sent(&packet);
                Ok(redundant)
            }
            Err(noq::SendDatagramError::TooLarge) => Err(LinkError::PayloadTooLarge {
                needed: datagram_len,
                budget,
            }),
            Err(error) => Err(error.into()),
        }
    }

    /// Sets the `turns_complete` stamp carried on outbound relay→client packets
    /// in rollback sessions (`None` omits it).
    pub fn set_turns_complete(&mut self, count: Option<u64>) {
        self.acks.set_turns_complete(count);
    }

    /// Awaits the next datagram, folds in acks, and returns newly delivered
    /// payloads (sorted by `(slot, seq)` within the packet).
    pub async fn recv(&mut self) -> Result<Received, LinkError> {
        let datagram = self.connection.read_datagram().await?;
        let packet = Packet::decode(datagram)?;
        self.process_incoming(packet)
    }

    /// Processes a decoded packet (split from [`recv`](Self::recv) for unit tests).
    fn process_incoming(&mut self, mut packet: Packet) -> Result<Received, LinkError> {
        self.acks.handle_incoming_acks(&packet)?;

        // Payload-bearing packets (even all-redundant) need an ack back;
        // ack-only packets must not provoke an ack loop.
        let carried_payloads = !packet.payloads.is_empty();

        if let Some(ingress) = self.ingress_slot {
            let wire_slot = u32::from(ingress.0);
            for payload in &mut packet.payloads {
                payload.slot = wire_slot;
            }
        }

        retain_fresh_payloads(&mut self.dedup, &mut packet.payloads)?;
        // Record receipt only after transactional dedup succeeds so a rejected
        // packet never creates an acked hole.
        self.acks.record_received(packet.seq);
        Ok(Received {
            fresh: packet.payloads,
            carried_payloads,
            turns_complete: packet.turns_complete,
        })
    }
}

/// Output of one [`Link::recv`] call.
#[derive(Debug)]
pub struct Received {
    /// Payloads delivered for the first time, ascending by `(slot, seq)`.
    pub fresh: Vec<Payload>,
    /// `true` if the packet carried any payloads (new or duplicate); `false`
    /// for ack-only packets, which must not schedule an ack in return.
    pub carried_payloads: bool,
    /// Relay-stamped `turns_complete` count in rollback sessions, if present.
    pub turns_complete: Option<u64>,
}

#[cfg(test)]
mod tests;
