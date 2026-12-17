# Data Plane & Transport

This document details the per-link unreliable datagram transport (`transport`), wire envelopes (`proto`), relay turn validation (`relay`), and client link driver (`client`).

---

## Wire envelopes (`proto/proto/wire.proto`)

Protobuf (`protox`, pure Rust) is the envelope only; SC:R command bytes inside `Payload.commands` are hand-validated.

| Message | Scope | Key fields |
|---|---|---|
| `Packet` | Per-link datagram | `seq: u32`, `ack: Option<u32>`, `ack_bits: fixed32`, `payloads: Vec<Payload>`, `turns_complete: Option<u64>` (rollback relay→client only) |
| `Payload` | One slot's turn | `seq: u64`, `slot: u32`, `commands: Bytes`, `game_frame_count: Option<u32>`, `buffer_directive: Option<BufferDirective>`, `sync_generation: Option<u64>`, `state_hash: Option<StateHashReport>` |
| `MeshPacket` | Relay↔relay datagram | `session: u64`, `packet: Packet`, `conditions: Option<LinkConditions>`, `tenant: Option<String>` |
| `ControlFrame` | Client↔relay reliable stream | Length-prefixed (4B LE, max 64 KiB): `OversizeTurn`, `LeaveDirective`, `LeaveIntent`, `GameResult`, `LobbyCommand`, `GameChat`, `SessionStart`, `SlotConnectivity`, `RequestDrop`, `PlayerSkin`, `RegionLabels`, `PhaseDirective`, `PhaseApplied`, `GameStarted`, `LoadStateProbe`/`Ack`, `LeadReport`, `RollbackStats` |
| `MeshControlFrame` | Relay↔relay reliable stream | Length-prefixed (4B LE, max 64 KiB), keyed by `session: u64`: `SlotDeparted`, `LeaveDirective`, `OversizeTurn`, `LobbyCommand`, `GameChat`, `SlotPresent`, `SessionStart`, `SlotConnectivity`, `RequestDrop`, `DeliveryCursors`, `MeshResumeCursors`, `MeshAckCursors`, `PlayerSkin`, `FinalizeDrop`/`Result`, `SlotStarted`, `EvictSlot`, `SessionClock` |

---

## Per-link transport (`transport`)

Every hop (`client ↔ home relay` and `relay ↔ relay`) runs an independent QUIC connection (`noq` + `rustls` + `ring`, `tls.enable_sni = false` on dialers) with `FlooredCubic` congestion control (`MIN_CONGESTION_WINDOW = 128 KiB`), `KEEPALIVE_INTERVAL = 5s` (dial side), and `MAX_IDLE_TIMEOUT = 10s` (both sides).

### Redundancy and `RecarryPolicy`

`AckManager` tracks up to `SENT_PACKETS_SIZE = 256` recent packets and all unacked payloads. Each outbound packet carries the fresh payload (always exempt from redundancy budgets) plus selected unacked payloads under `RecarryPolicy::default()`:

- **Redundancy byte budget:** `384` bytes per packet. The **first** redundancy payload is exempt from the byte budget (capped only by `max_packet_len`) so a wide payload can never starve.
- **Carry spacing (`CarrySpacing`):** `dense_carries = 2`, `max_spacing = 8` packets.
  - First 2 sends: re-carried every packet (gap `1`), recovering isolated loss on the very next turn.
  - Subsequent sends: geometric backoff `2^(send_count - 2)` capped at `8` packets.
  - Spacing gates **only packets carrying a fresh payload**. Maintenance flushes treat all unacked payloads as due (bounded by byte budget and `max_packet_len`) so a stalled sender recovers at the 150 ms flush cadence rather than `8 × 150 ms = 1.2s`.
- **Constrained refill & liveness:** When due payloads exceed the byte budget, candidates are packed **most-overdue-first** (packets elapsed since last carry, or since registration if never carried — monotonic wait time prevents starvation under continuous traffic). If even the most-overdue payload cannot fit beside the fresh payload in `max_packet_len`, the packet carries **no redundancy at all** so the maintenance flush stays armed and carries the wide payload alone on its next tick.
- **Bench/sim:** `transport/src/recarry_sim/` drives `AckManager` pairs through fade, burst, and blackout scenarios (`cargo test -p rally-point-transport recarry_sim -- --ignored --nocapture`).

### Selective acks and dedup

- **Ack history:** `Packet.ack` + 32-bit `ack_bits` covers `ack` and up to 32 predecessors (`ack - 1..=ack - 32`). Late arrivals with `behind < 32` are accepted; unset bits shifting past the window increment `upstream_lost_packets` (recording-only).
- **Transactional per-slot dedup (`Dedup`):** `process_incoming` folds incoming acks first (which can retire outbound payloads), then sorts incoming payloads by `(slot, seq)` and validates/dedups them transactionally. On `MalformedSlot` or `PayloadOutOfWindow`, dedup state rolls back and `record_received` is skipped so the rejected packet is never acknowledged.
  - Client edges (`Link`): strict mode (`RECEIVE_WINDOW = 4096`). A `seq` at or past `base + 4096` rejects the packet with `LinkError::PayloadOutOfWindow` without mutating dedup state or recording receipt.
  - Mesh links (`MeshLink`): forward-collapsing mode (`forward_collapse = true`), sliding `delivered_through` forward to `seq - 4096` while preserving sparse entries above it.

### Maintenance flushes (150 ms)

Every link runs a `150 ms` maintenance flush that emits an empty-fresh packet (owed acks + due redundancy) whenever `acks_owed || payloads_in_flight > 0`:

| Link type | When an outbound fresh turn resets the 150 ms timer |
|---|---|
| Client driver | Only when the packet re-carried redundancy (`redundant > 0`). On a healthy link, flushes still fire every 150 ms if a turn is in flight or acks are owed. |
| Relay client edge | When `redundant > 0 || payloads_in_flight <= 1` (healthy steady state suppresses extra flush packets). |
| Relay mesh | Per-session deadline resets only when `redundant > 0`. Deadlines are checked at the **top of every loop iteration** before the biased `select!` so saturated traffic cannot starve flushes. |

### Ack-beacon side-channel & unacked window cap

Two mechanisms bound `payloads_in_flight` under sustained loss:

1. **Ack-beacon (reverse-path ack loss):** Each side opens one reliable uni-stream carrying fixed 12-byte frames (`u32 LE slot + u64 LE delivered_through`) whenever a slot's contiguous receive prefix advances.
   - The read half runs in a dedicated task (`spawn_beacon_reader`) so `read_exact` never cancels mid-frame across a `select!`. It max-merges into `BeaconCursors` (a per-slot coalescing `Mutex<HashMap> + Notify`, never a bounded queue that could drop the latest cursor).
   - Receiving a cursor calls monotonic `retire_through(slot, cursor)`.
   - Clients push on every advance. Relays support optional egress pacing (`--beacon-min-interval-ms`, default `0`/off): advances inside the interval coalesce into one guaranteed trailing write at interval end.
2. **Hard cap (forward-path sustained loss):**
   - Client driver & relay client edge: `UNACKED_WINDOW_CAP = 1024`. Tripping exits the client driver terminally (`DriverError::UnackedWindowExhausted`, no reconnect) and closes the relay slot link with `close_codes::ISOLATED` (`0x04`).
   - Relay mesh: `MESH_UNACKED_WINDOW_CAP = 8192` per session; tripping resets the mesh link.

### Fixed datagram floor & oversize diversion

Because QUIC's black-hole detector can shrink the live `max_datagram_size()` back to the 1200-byte MTU floor during loss bursts, payloads are admitted against a **static floor** rather than the live PMTU:

- **`GUARANTEED_DATAGRAM_BUDGET = 1024` bytes**, enforced at every connection establishment (`verify_datagram_budget`). Peers advertising `< 1024` bytes are refused at the door so admitted payloads never become un-replayable after a rebind.
- Client edge checks `lone_packet_len(payload)` against `live.min(1024)`; mesh also reserves `MESH_PACKET_OVERHEAD` (16 B) + tenant tag bytes.
- If a transient bundle (e.g. with a conditions sidecar) still fails `send_datagram` with `TooLarge`, `record_sent` is skipped and the payload rides the next sidecar-free flush.
- Payloads exceeding the static floor **divert onto the reliable control stream** (`ControlFrame::OversizeTurn` / `MeshControlFrame::OversizeTurn`), bypassing `AckManager`. Receivers fold them into `Link::deliver_external(slot, seq)` so dedup and `delivered_through` advance cleanly.

---

## Relay turn validation (`relay/src/validation.rs`)

Attacker-facing and fuzzed (`relay/fuzz/`, plus property tests in `validation.rs` asserting binding, no-amplification, fixpoint, and attribution invariants):

1. **Identity & envelope:** Overwrites `payload.slot` from the authenticated token (datagrams also rewrite `slot` before dedup via `Link::with_ingress_slot`) and clears `payload.buffer_directive = None`. Preserves `seq`, `game_frame_count`, `sync_generation`, and `state_hash` (`state_hash` is stripped before client fan-out, kept on mesh).
2. **Opcode bounds check:** Walks `payload.commands` against `proto::commands::classify` (`Fixed(n)` or `Variable { stride }`). Rejects unknown opcodes (including save/load `0x06`/`0x07`), truncated commands, and oversize turns exceeding `MAX_OVERSIZE_TURN_COMMANDS_LEN = 8192`, closing the link with `close_codes::INVALID_TURN`.
3. **Command stripping** (zero-copy `Bytes` reuse when nothing is stripped):
   - Relay-owned pacing commands: `0x55`, `0x5f`, `0x66`.
   - Replay-only commands: `0x56`, `0x5d`, `0x57`.
   - Out-of-range hotkeys: `0x13` with `group >= 18`.

---

## Client link driver (`client/src/driver/`)

The client driver owns the Tokio-side QUIC link and bridges non-blocking channels (`try_send` so a stalled consumer never blocks acks) to the game DLL:

- **Per-slot ordering (`SlotReorder`):** Buffers received turns by `(slot, seq)` and releases only each slot's contiguous prefix (`next_seq`). Never skips a gap (required by counted leaves). State survives reconnects and supplies peer resume cursors.
- **Outbound retention (`RetentionRing`):** Retains the client's own recent sent turns independent of ack retirement — capped at **512 turns / 256 KiB** (drop-oldest, never evicting the last entry on bytes alone). Used on re-home to re-inject turns the dead relay may have acked before fanning out, and on same-relay resumes to re-divert oversize turns.
- **Owed oversize turns:** Oversize turns sent on the control stream remain staged until written and remain **owed** until confirmed by the relay's ack-beacon cursor for `own_slot`, ensuring every new connection re-sends them even if evicted from `RetentionRing`.
- **Outage buffer:** Up to `OUTAGE_OUTBOUND_BUFFER_CAP = 256` turns produced while disconnected. Exceeding it exits terminally (`DriverError::OutageBufferExhausted`) rather than dropping turns and silently desyncing lockstep.
- **Directive & connectivity trackers:**
  - `DirectiveTracker`: keeps highest `(decision_seq, authority_relay_id)` `BufferDirective` and surfaces it once at `apply_at_frame`.
  - `LeaveTracker`: dedups `LeaveDirective` by `slot` (first wins); triggers when `consumed(slot) >= final_turn_count`, falling back to `next_frame >= apply_at_frame`; supports `expedite(slot)` on local quit.
  - `ConnectivityFence`: mirrors the relay's equality-only connection-epoch state machine (`Up(E)` / terminal `Down(E)`, unbounded retired epochs, terminal latch on `LeaveDirective`).
- **Lobby outbox (`LobbyOutbox` / `LobbyPacer`):** Stamps authored lobby commands with monotonic `seq = 0, 1, ...` up to `proto::lobby` ceilings (1024 commands / 256 KiB), paced at half the relay's limit (`16` burst, `400 ms` refill vs. relay's `32` burst, `200 ms` refill), and replays the whole history oldest-first on every new control stream after re-asserting `GameStarted`. `LobbyReceipts` drops duplicate `(author, seq)` on receive.
- **Phase slew (`PhaseSlew`):** Holds outbound turn wire handoffs (up to `HELD_TURN_CAP = 64` queued, `MAX_DELAY_US = 100 ms`), slewing at `100..=10_000 us/s` (default `2_000 us/s`). Reset to `0` on re-home.
- **Client-edge ALPNs:** Advertises `[rp2/3, rp2/2, rp2/1]` (periodic + admission evidence, admission evidence only, legacy no-evidence).
