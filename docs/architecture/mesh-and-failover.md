# Relay Mesh & Failover

This document covers inter-relay meshing, mutual-TLS trust, descriptor installation & client admission, mid-game failover (re-home), reconnect/resume anchors, mesh recovery, and lobby command replay.

---

## One-hop relay mesh (`relay/src/mesh/`)

When a session spans multiple regions, each client connects to its own home relay and those relays connect directly over the cloud backbone.

### Topology & one-hop invariant

- **One QUIC connection per relay pair** (`MESH_ALPN = b"rp2-mesh/1"`).
- **One-hop turn forwarding:** `forward_client_turn` delivers locally and fans out to mesh peers; `deliver_mesh_turn` delivers locally only and **never re-forwards to another relay**. Every turn crosses at most one mesh link, so the arrival peer is always the origin slot's home relay.
  - *Re-home exception:* When a slot re-homes onto a relay that already holds some of its turns as mesh arrivals, `forward_adopted_turns` re-tags turns at or past the own-slot anchor as `Local` and fans them out to peers once.
  - *Control exception:* `EvictSlot` re-broadcasts once when a peer learns a new state-hash exclusion.
  - *Deployment note:* Do not mix live sessions across relays that break the one-hop rule; hop inference depends on it.
- **Tenant isolation on the mesh:** `MeshPacket` carries `optional tenant` so `transport::MeshLink` demuxes datagrams by `(session, tenant)`. Because `MeshControlFrame` and `MeshPresence` key on bare `session: u64`, a numeric `SessionId` collision across tenants on the same relay pair is **refused fail-closed** at `MeshCommand::Join` (no cross-delivery).

### Dialing, `MeshHello`, and lifecycle

- **Deterministic tie-break:** `should_dial_mesh(our_id, peer_id)` returns `our_id < peer_id`. The lower ID dials; the higher ID accepts (`MESH_ACCEPT_CONCURRENCY = 8`, shedding overflow with `MESH_CLOSE_AT_CAPACITY = 0x14`).
- **Identity & version hello:** Immediately after connecting, the dialer sends a 10-byte `MeshHello` (`8B LE RelayId + 2B LE ProtocolVersion`) on a uni-stream (which stays open for 12-byte `MeshPresence` updates; the acceptor opens its own uni-stream for outbound presence). The acceptor enforces `MESH_HELLO_TIMEOUT = 5s` (also bounding `accept_bi()` for the control stream) and validates protocol version overlap (`[1, 2]`), refusing mismatches with `MESH_CLOSE_PROTOCOL_MISMATCH = 0x10` before spawning a link driver.
- **On-demand dialing (`MeshControl` + `run_mesh_dialer`):** Production relays do not list peers at startup (`--mesh-peer` is dev/loopback only). Coordinator descriptors update `MeshControl::desired_peers()`; the dialer spawns one supervisor per higher-ID peer, walking all advertised addresses per attempt and restarting if peer addresses or `cert_der` change.
- **Idle teardown vs. QUIC idle:**
  - *QUIC idle (`10s`, with `5s` dial-side keepalives):* tears down dead connections.
  - *App-level idle (`IDLE_TIMEOUT = 60s`):* armed only when the last `Leave` empties a link that previously served at least one session (never-joined links stay parked).
  - Driver exits return `MeshLinkExit`: `Idle`, `ConnectionFailed`, `CommandChannelClosed`, or `Superseded`. The dial supervisor redials (after `MESH_REDIAL_DELAY = 2s`) only on `ConnectionFailed`; on-demand dialing re-establishes an `Idle` link when a future descriptor needs that pair.
- **Process-local link generation:** Each dial/accept attempt mints a monotonic local `u64` generation (`CurrentMeshLinks`). `claim_verified_mesh_link` runs `verify_datagram_budget` *before* claiming the slot so an under-floor peer cannot kill a healthy link. Claiming wakes the superseded driver and gates all ingress and `MeshControl` registration so slow handshakes cannot overwrite newer links.

### Mutual-TLS fingerprint pinning

Relays mint self-signed leaf certificates with no CA. Identity is the leaf cert's SHA-256 fingerprint, bound at coordinator enrollment via proof-of-possession:

- **Dial side:** Pins `RelayPeer::cert_der` from the session descriptor (falling back to `--mesh-roots` / own leaf only if empty or malformed) and always presents its own leaf cert (`mesh_client_config`).
- **Accept side:** Requests a client cert (`RequestClientCert`, no CA chain check) and verifies its SHA-256 fingerprint against the coordinator-distributed `FleetMeshPeers` map, refusing with `MESH_CLOSE_NO_CLIENT_CERT` (`0x11`), `MESH_CLOSE_UNKNOWN_PEER` (`0x12`), or `MESH_CLOSE_CERT_MISMATCH` (`0x13`).
- **Fail-closed default:** Coordinator-managed relays **always** enforce peer auth regardless of `--require-mesh-peer-auth`. That flag only affects standalone `--mesh-peer` mode (where an empty fleet set skips peer auth unless the flag is set).

---

## Descriptor installation & client admission

- **Coordinator readiness barrier (`descriptor_ack_v1`):** Capable relays acknowledge requested `ack_id`s on full `Descriptors` or `DescriptorDelta` frames via `DescriptorsApplied { ack_id }` after synchronous local installation (cumulative per ordered control connection, fenced by enrollment generation, never persisted).
  - `POST /session/create` waits up to `5s` for all capable assigned relays (including idempotent retries). Timeout or persistence failure returns `503` + `Retry-After: 1` (committed; caller retries identical body + nonempty `external_id` with a fresh signature). Capacity refusals (`NoRelaysAvailable`, `SessionCeilingReached`) and retired sessions return unmarked `503`.
  - `POST /session/rehome` waits only for the current replacement relay (re-resolved on each check under the assignment lock); other homes converge asynchronously.
  - Legacy relays without `descriptor_ack_v1` bypass the barrier immediately; new relays only emit acks when `ack_id` is requested.
- **Relay client admission (`relay/src/server/`):**
  - Shared `MAX_PENDING_HANDSHAKES = 4096` semaphore across primary and extra listen ports (dropped after `verify_evidence`; dropped immediately after TLS for mesh).
  - Total deadline `AUTH_TIMEOUT = 8s` covering auth handshake + managed descriptor wait.
  - **Managed mode:** Waits for the session's descriptor (`wait_evidence_config`) before registering routing state or replying `HANDSHAKE_OK` (already-installed descriptors return immediately; retired sessions refuse immediately with `SESSION_RETIRED`). Provisional turn journaling is **disarmed** on managed startup (library opt-in only).
  - **Standalone mode:** Descriptor-free admission remains supported.
  - Admission checks in order: `verify_datagram_budget` → auth + descriptor wait → `verify_evidence` → home-relay binding (`SLOT_NOT_HOMED`), decided departure (`SLOT_DEPARTED`), journal seal → required evidence (`EVIDENCE_UNAVAILABLE` if missing/retryable, `EVIDENCE_REJECTED` if invalid/terminal) → roster registration → assignment freshness → `HANDSHAKE_OK` → atomic `admit_reconnect`.

---

## Mid-game failover & reconnect

### Coordinator-mediated re-home (`POST /session/rehome`)

Failover is **in-game, whole-group**: every slot homed on a dead relay moves together to one live replacement. Clients never call the coordinator; the tenant app server signs `{ tenant, session, dead_relay_id }` (per-`(tenant, session)` rate limit: burst `3`, refill `5s`; bypassed for already-recorded re-homes).

1. **Recorded lookup runs first:** Decisions are idempotent per `(session, dead_relay)`. Checking recorded re-homes *before* liveness ensures a dead relay that restarted under a fresh cert never turns an already-re-homed straggler (pinned to the old cert) into a `stay` it would wedge on.
2. **Decision rules:**
   - Still enrolled *and* still serving this session → `stay` (false alarm).
   - Dead → select replacement: live non-draining relay nearest the dead relay's region by backbone RTT (same region first; an existing serving relay wins within a small margin; fallback: earliest serving relay in authority order, else lowest-ID live relay) → `newTarget` with `{ relay_id, relay_addr, cert_der }` + `relay_region`.
   - Unknown session or no live relay → `unavailable`.
3. **Resumed descriptors:** The coordinator updates the serving set (and authority order), persists before answering, rebuilds descriptors with `resumed = true` and `departed_slots` (seeding already-decided departures so a fresh relay latches started and never waits on departed slots), and pushes the replacement's descriptor first.

### Client escalation & fresh-port redials (`client/src/driver/reconnect.rs`)

- **Backoff & timeouts:** Initial connect `10s`; reconnect dial `3s`; backoff `500 ms` doubling to `5s` (jittered `[base/2, base]`); `REHOME_PROVIDER_DEADLINE = 20s`.
- **Fallback addresses:** Each failed same-relay dial rotates through `fallback_addrs` (e.g., IPv4/IPv6).
- **Fresh-port redials (`fresh_port_redials`):** The first re-dial after a drop reuses the session's UDP port; every subsequent re-dial after a failed one rebinds to a fresh ephemeral UDP port (`rebind_fresh_port`) to escape stale NAT mappings after an IP change. Turn off only when port-filtering tools pin the local port.
- **Re-home escalation:** Triggered only after `SessionStart` has been observed — **immediately** on TLS cert/pin rejection (a restarted relay serves a new cert), otherwise after `ESCALATE_AFTER = 10s` of failures (re-asking every `ESCALATE_RETRY = 15s` on `Unavailable` or failed re-home dials).
- **Relay ID ownership:** The driver tracks its current `relay_id`, advancing it only after a *successful* replacement dial so `RehomeProvider::rehome(dead_relay_id)` never names an unreachable candidate as dead.
- **Outcomes:** `Stay` resets escalation and retries same relay; `Unavailable` keeps retrying and re-escalates; `Departed` exits as `DriverError::SlotDeparted`; `NewTarget` dials the replacement, rebinds the link in place (preserving `SlotReorder` and receive dedup), re-injects `RetentionRing`, resets `PhaseSlew` to 0, and sets `own_anchor_floor`.

### Resume cursors, own-slot anchors, and turn recovery

Every reconnect (same-relay or re-home) sends peer resume cursors (`next_seq` per peer) plus an **own-slot resume anchor**:

- **Peer replay & queue floors:**
  - The relay replays peer turns from its ephemeral `TurnRing` (`30s × 24 × effective_slots × 1.5`, `1080..=12960` turns; `1..=4 MiB`) over the control stream — starting at `cursor` if present, or all retained turns for peers the client never heard from — followed by recorded departures and decided `LeaveDirective`s.
  - Peer cursors are also installed on the slot's routing entry as **queue floors**: `routing::fan_out` drops turns below a destination's cursor before charging its bounded send queue (`1024` turns / `2 MiB`).
- **Why the own-slot anchor is required:** Every new connection creates a fresh receive-side `Dedup` on the relay. Without anchoring it, a resuming client continuing from seq > 4096 would immediately trip `RECEIVE_WINDOW` (`4096`) and be disconnected.
  - **Same-relay resume:** Always sends `(own_slot, anchor)` (even at `0`), where `anchor = max(own_anchor_floor, min(oldest_replayable_datagram_seq, oldest_restaged_oversize_seq))`. The relay anchors `Dedup` (`anchor > 1_000_000_000` closes with `RESUME_ANCHOR_INVALID`) and seeds already-acked holes from its session-lifetime stores — provisional journal (if armed) first, then the forward gate's `seen` registry (`seed_delivered_through` + `seed_delivered`). An emptied never-started session retains `turn_ring` and `seen` while any reconnectable drop hold survives, sweeping terminally on descriptor retirement.
  - **Re-home:** The replacement relay has no first-hand ack history, so the client anchors at `contiguous_replayable_anchor` (retention front extended downward only through *contiguously* unacked seqs) and records that anchor as `own_anchor_floor` for future resumes. Unacked turns below an acked hole are replayed and harmlessly discarded below the window base (lockstep cannot advance past a hole a peer still needed).
  - **Client retention & mesh adoption:** On re-home, the client re-injects datagram turns from `RetentionRing` as unacked and re-stages oversize turns (keeping them owed until beacon-confirmed). If the replacement already served other slots in the session, `forward_adopted_turns` re-forwards any mesh-origin turns for that slot at or past the anchor to peers once so no peer misses turns the dead relay only partially fanned out.

### Mesh recovery (`MeshResumeCursors` & `ReplayQueue`)

- **Always ask on Join:** Every `MeshCommand::Join` (and the peer's first presence report, in case the first ask arrived before the peer joined) sends `MeshResumeCursors { cursors, resuming: true, prefer_recent: true }` using this relay's forward-gate cursors (slots with no cursor ask for all retained local-origin turns).
- **Newest-first tail priority:** When `prefer_recent` is set (and no slot's retained span exceeds `RECEIVE_WINDOW = 4096`), the sender delivers newest turns first so stalled clients unblock on the missing tail before draining older overlap.
- **Bounded, fair batching:** `ReplayQueue` services recovering sessions round-robin, up to `REPLAY_DISPATCH_LIMIT = 16` turns per loop iteration while `payloads_in_flight < REPLAY_IN_FLIGHT_LIMIT (256)`, keeping live turns on the immediate path. Repeated asks coalesce; total scheduled work is capped by `TurnRing` limits (`12960` turns / `4 MiB`); no progress for `MESH_STREAM_WRITE_TIMEOUT (10s)` resets the link.
- **One-way ack liveness:** Payload-bearing mesh packets (including duplicates) set `acks_owed`, so recovery works even without reverse turn traffic; ack-only packets never set `acks_owed`.

### Lobby command replay

Control-stream writes carry no acknowledgement, so a write lost to a dying connection would wedge lobby setup (e.g., host game-init):

- Clients stamp authored `LobbyCommand`s with monotonic `seq` (`0, 1, ...`), retain their session history up to `1024` commands / `256 KiB`, and re-send oldest-first on every new control stream (after `GameStarted`), metered by `LobbyPacer` (`16` burst / `400 ms` refill).
- Relays keep a per-author accepted-`seq` set beside the lobby log. Repeats are dropped *before* checking the rate cap (`32` burst / `200 ms` refill) and skip logging/fan-out; refused commands stay out of the set so later re-sends are judged fresh without stalling anything behind them.
- On every mesh `Join` and first peer presence, relays re-share their entire sequenced lobby log (`reconcile_lobby_on_join`). Receiving clients dedup by `(author, seq)`.
- **Guarantee:** Best-effort delivery with reconnect/mesh replay, unordered, and at-most-once application of sequenced commands (client outbox caps, relay-log refusals, and full per-member push queues can still drop messages). Unsequenced legacy commands (`seq: None`) pass through un-deduped and un-reshared. **Rollout order:** deploy relays before clients.
