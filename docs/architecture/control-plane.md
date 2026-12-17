# Control Plane (Coordinator)

The coordinator (`coordinator`) sits off the hot path. It manages relay enrollment, session placement, descriptor delivery, tenant HTTP APIs, webhooks, session lifecycle/reaps, load-state attribution, active-player presence, connection evidence, and relay provisioning. Production and staging/dev run separate isolated coordinators, signing keys, and fleets.

---

## Coordinator ↔ relay control connection (`GET /relay/control`)

Each relay opens **one persistent WebSocket** to its coordinator (logical push, physical pull — avoids exposing a control surface on ephemeral relays). Max message size is `2 MiB`; pre-enroll concurrency is capped at `512` (`1013` try-again-later on overflow).

### Auth, enrollment & relay ledger

1. **Transport & bootstrap auth:** `Authorization: Bearer <secret>` (constant-time compare; fail-closed unless `--allow-insecure-control`). Runs over `wss://` (rustls/ring public web PKI) in production or `ws://` on trusted dev transport.
2. **Version negotiation:** Relay sends `Hello` carrying `[min_protocol, protocol]` (currently `MIN_SUPPORTED = 1`, `CURRENT = 2`). Highest overlap wins (downgrade rule for rolling deploys). No overlap closes with `4001` before enrolling; relay backs off `60s` instead of the normal `2s`.
3. **Proof-of-possession (PoP):** Coordinator sends `IdentityChallenge { nonce: [u8; 32] }`; relay signs `rp2-enroll-pop-v1: ++ nonce` with its leaf cert's private key (ECDSA P-256 or Ed25519).
4. **Atomic duplicate-ID & generation fencing:** Only one live connection may hold a `relay_id` (`4004` on conflict). Each enrollment increments a monotonic **generation** token that fences deregistration, presence replacement/clear, drain marks, and descriptor acks against reconnect races.
5. **Provisioned-identity ledger (`--relay-ledger`, optional SQLite):** Removes the offline-but-claimable state. At task launch, the coordinator mints `relay_id` + a one-time enroll token (storing only its SHA-256) and resolves public dual-stack ENI addresses (overriding the hello's task-local addresses).
   - First enroll atomically consumes the token and binds the presented cert fingerprint (`launching → live`); subsequent reconnects must re-present that cert; retired IDs are refused forever.
   - Any ledger auth failure (unknown, retired, bad token/cert/peer IP) returns one generic close code `4005`; pending ENI addresses return `1013` without consuming the token.
   - Control close codes: `4001` protocol mismatch, `4002` unknown region, `4003` identity unproven, `4004` duplicate relay ID, `4005` unauthorized, `4006` retired (stops dialing), `1013` try again later.

### Dual-stack addresses, extra ports & liveness

- **Advertise contract:** `relay_addr` (primary/back-compat) + additive `relay_addrs` (complete set in preference order; `--advertise-addr` / `--extra-listen-port` in dev, ENI-derived in ECS). Extra ports (e.g., UDP/443 beside 14900) multiply **port-major** (both IP families on primary port, then both on each extra port).
- **Dial racing & timeouts:**
  - Relay (`ControlTiming`): `10s` deadlines for DNS, dial, challenge, acceptance, and writes; `250 ms` Happy-Eyeballs stagger across resolved addresses; `10s` WebSocket Ping interval with `15s` matching-Pong deadline; `10s` heartbeat cadence.
  - Coordinator: `5s` `Hello`/`IdentityProof` timeout; `30s` inbound liveness and outbound write-stall deadline.
- **Declarative descriptors:** Connect order is `TenantKeys` → `RegionBeacons` → full `Descriptors` → `MeshPeers`. Steady-state pushes `DescriptorDelta` (`upserts` + `removals`) when negotiated protocol `>= 2` (`DESCRIPTOR_DELTA_MIN`), falling back to full `Descriptors` on older relays and always sending full sets on connect and drain.

### Coordinated drain & max-age retirement

- **Coordinated drain (`SIGTERM`):** Relay keeps serving live games, sends `Draining`, and waits up to `5s` (`DRAIN_ACK_TIMEOUT`) for `DrainAck` (or retirement). Under the coordinator's outermost **assignment lock** (shared with `create_session` and `rehome`), the coordinator marks the relay ineligible for new assignments (still returning `stay` for sessions it already serves), pushes a full `Descriptors` set, and then sends `DrainAck` (**set-before-ack** contract). The relay polls every `250 ms` until **drained-idle** (no local slots AND empty applied descriptor set), bounded by `--drain-timeout-secs` (default `90s`), and then runs a bounded `10s` flight-recording flush before exiting (`5s + 90s + 10s = 105s`, safely under Fargate's `120s` `stopTimeout`; any still-running sessions fail over via re-home).
- **Max-age retirement (`--relay-max-age-secs`, default `12h`, jittered ±1/12 per `relay_id`):** Placement prefers the lowest-ID (oldest) relay in a region, so busy regions would never rotate relays. Make-before-break: an aged relay stops counting toward regional target so a replacement launches, stays placeable until a younger non-draining relay enrolls, is then marked draining under the assignment lock, and is stopped once its session count reaches zero.

---

## Tenant HTTP API (`coordinator/src/api/`)

All authenticated endpoints verify an Ed25519 signature (`x-rp2-timestamp` Unix seconds ±5 min, `x-rp2-signature` hex) over `rp2-request-v1:<ts>:<METHOD>:<path_and_query>:<raw body>` using the tenant's request-verifying key (distinct from the coordinator's token/webhook key). Auth failures map uniformly to `401`; tenant state gates run post-auth (`403`: `NewGame` requires `Active`; `LiveGame` allows `Active`/`Suspended`, blocks `Revoked`).

| Endpoint | Auth / Tier | Limits & Notes |
|---|---|---|
| `POST /session/create` | Signed / `NewGame` | Global `--max-sessions` cap. Returns `200 SessionResponse`, `202` provisioning (`retryAfterMs: 2000`), `409` mismatch, `503` (+ `Retry-After: 1` on committed persist/ack timeout; unmarked on capacity/retired). Primary home = relay with most slots (ties rotated by session ID). |
| `POST /session/rehome` | Signed / `LiveGame` | Per-`(tenant, session)`: burst `3`, refill `5s` (bypassed for recorded re-homes). Returns `{ decision: "stay"\|"unavailable"\|"newTarget", relay?, relay_region? }`. |
| `POST /sessions/alive` | Signed / `LiveGame` | Max `512` session IDs (`413`). Batch liveness check returning `{ alive }`. |
| `POST /session/load-state` | Signed / `LiveGame` | Per-tenant: burst `10`, refill `2s` (30/min, `429` + `Retry-After`). Live fenced exchange (see below). |
| `POST /session/evidence` | Signed / `LiveGame` | Per-tenant: burst `200`, refill `100 ms`. Returns up to `64` retained per-slot observations (cached, no relay exchange, cleared on session retirement). |
| `POST /presence/query` | Signed / `LiveGame` | Max `64` users (`413`). Fail-open `{ users: [{ user, in_game, sessions }] }`. |
| `POST /flight/blobs` | Signed / `LiveGame` | Lists stored flight blobs `{ relayId, pinned, size, lastModifiedMs }`. |
| `POST /flight/blob` | Signed / `LiveGame` | Returns decompressed JSON blob or `404`. |
| `POST /regions/warm` | Signed / `NewGame` | Raises warm regional demand for scale-to-zero fleet. |
| `GET /tenant/{tenant}/pubkey` | Public | Returns `{ kid, publicKey }` (`404` if unknown or `Revoked`). |
| `GET /regions` | Public | Lists configured regions and backbone RTTs. |
| `GET /metrics` | Separate Tailscale listener | Plaintext Prometheus metrics (never exposed on public listener). |

---

## Webhooks, session lifecycle & restart adoption

### Webhooks (`coordinator/src/notify/`)

Signed with the tenant's coordinator-held key (`x-rp2-timestamp` Unix ms, `x-rp2-signature` base64 over `rp2-webhook-v1:<ts_ms>:<body>`), re-signed on each retry.

- **Ordered FIFO lane (per-session queue cap `128`, reserving 1 slot for terminal `sessionClosed`):**
  - Events: `departure`, `desync`, `result`, `slotConnected`, `sessionStarted`, `slotStarted`, `lobbyViolation`, `sessionClosed`.
  - Retry: up to `6` attempts, `2s` doubling to `30s` (honoring `Retry-After <= 30s`), `10s` per-attempt timeout, `32` concurrent dispatches process-wide.
  - Deduped on first sight across redundant relay reports (relay correlation IDs preferred over in-memory refs for restart survival; `lobbyViolation` uses coordinator refs only; evidence-bearing `slotConnected` uses persisted `notified_sequence` highwater rather than `(tenant, session, slot)` dedup).
- **Periodic evidence lane (`slotEvidence`):** Separate non-queued gate (`4` concurrent global, `2` per tenant, `1` attempt, `10s` timeout); sheds when busy (recoverable via `POST /session/evidence`). May arrive after `sessionClosed` with no lifecycle effect.

### Session lifecycle & reaps (`coordinator/src/lifecycle/`)

- **`sessionClosed`:** Fires once every assigned serving relay reports `SessionClosed` (positive rosters, replacement processes, or re-homes reopen prior close evidence until the whole serving set closes).
- **Reap timers:**
  - *Link-closing reaps* (send `CloseSlot` so the normal link-death / `SessionClosed` path retires membership):
    - **Holdout reap (`60s`):** `>= 2` players, all-but-one accounted → closes the silent holdout's link.
    - **Linger reap (`60s`):** all players accounted but links still open → closes remaining links.
  - *Direct-retirement reaps* (retire membership directly so idle Fargate relays can scale to zero):
    - **Never-started reap (`15m`):** disarmed by positive presence, accounting, or `slotConnected`.
    - **Empty-roster reap (`15m`):** started session whose complete, generation-fenced heartbeats (`roster_complete: true`, freshness `35s`) prove every assigned relay continuously empty.
    - **Webhook-only reap (`5m`):** clears lazily-created webhook state for unknown/post-close sessions.

### Ledger-backed restart adoption (`coordinator/src/persist/`)

Because relay descriptors are declarative, an amnesiac coordinator restart would end every live game when relays reconnect. With `--relay-ledger`:

- Persists the intersection of live setup state and live lifecycle facts (plus relay `boot_id`s) under one hold of the assignment lock: every `1s` as a diff, synchronously before `create_session` or `rehome_session` answers (write failure returns `503`), and once more on shutdown after a `2s` HTTP grace and `5s` webhook drain.
- Restore is **all-or-nothing**: any unreadable record aborts startup (a down coordinator leaves games running; a partial restore would end them). Timers re-arm with fresh grace; heartbeats rebuild emptiness proof.

---

## Load-state pull (`POST /session/load-state`) & client fencing

The three load-progress webhooks (`slotConnected`, `sessionStarted`, `slotStarted`) are an optimization feed; `POST /session/load-state` is the **correctness signal** for load-failure attribution.

- **Cumulative ever-sets (safe to merge by union across reads):** `connectedSlots`, `startedSlots` (client-claimed `GameStarted`, re-asserted on every control stream), `forwardedSlots` (relay-observed home turns forwarded — including pre-loop pipe seeds, the tamper-proof evidence), and `lobbyViolationSlots`. `startedAtMs` is carried alongside them as a first-received timestamp (first reported start instant wins).
- **Current-state snapshots & evidence (must NOT be union-merged across reads):**
  - `liveSlots` (slots whose link to their home relay was up at snapshot time) and `closedSlots: [{ slot, epoch? }]` (slots that connected to their home and are currently disconnected without reporting `GameStarted` — a reconnecting slot leaves `closedSlots` on the next read; matching `epoch` across reads proves one unbroken disconnection).
  - Optional `evidence`: includes current-assignment admission and latest periodic observations (`historical: false`) as well as retained first/latest failure history (`historical: true`), which can include failures from previous home assignments after a re-home.
- **Durable repair & retired retention:** Every relay heartbeat restates its retained load state for every session with a `DecisionMaker` (empty-slot entries carry no presence and don't keep sessions alive). After retirement, the coordinator retains `startedAtMs` and the 4 ever-sets in memory for `5m` (forgotten across restart); reads after retirement return all completeness flags `false` with empty current-state sets and no evidence, while a read that races retirement mid-exchange can still return its pre-exchange `evidence` and gathered live/closed snapshots with all completeness flags `false`.
- **Independent completeness flags (`known`, `turnsKnown`, `closedKnown`, `setupFinal`):**
  - The pull is a **live coordinator→relay exchange** (`2.5s` timeout; concurrent reads coalesce per `(tenant, session, settleLobby)`, stamping round start *before* the first ask so newer reads take the next round). All four flags require `created_here` (preserved across ledger restart), unbroken relay `boot_id` lineage (never re-homed or restarted), and a response from every serving relay after the request arrived.
  - Before snapshotting, each relay **fences** live unstarted home slots (`1.5s` timeout, max `32` concurrent fences): sends `LoadStateProbe` bound to `(slot, connection_epoch)`, client flushes owed `GameStarted` then echoes `LoadStateProbeAck`, and relay re-verifies epochs didn't change. Never-connected slots need no fence; disconnected-after-connect slots cannot be fenced (`closedSlots`).
  - **`known`** and **`turnsKnown` are independent:**
    - `known: true` requires full client fencing (`fenced_live` + empty `closed_slots`) on every serving relay, and does **not** require `reports_turns` (so a fenced session with an older relay can return `known: true, turnsKnown: false`).
    - `turnsKnown: true` requires every serving relay's snapshot to set `reports_turns: true`, and does **not** require client fencing (so an unfenced session with current relays can return `known: false, turnsKnown: true`).
  - **`closedKnown: true`** requires both `turnsKnown` and `fenced_live: true` on every serving relay (each closed/live slot taken only from its home). Licenses reading `closedSlots` and `liveSlots` as complete, using `forwardedSlots` as the un-fenced word on how far closed slots got.
  - **`setupFinal: true`** (only when `settleLobby: true`) means every home relay closed lobby ingress before snapshotting and fenced at least its live slots.
  - Non-blocking ask queues (`64` per relay) sit below liveness/lifecycle traffic; shedding simply drops completeness claims while still returning all gathered facts.

---

## Active-player presence (`POST /presence/query`)

Piggybacks on the `10s` relay heartbeat (`roster_complete: true`, capped at `4096` sessions / `16` slots per session; truncation clears `roster_complete`).

- Generation-fenced per-relay replace; control-connection drop clears entries immediately; `35s` lazy TTL covers silent links (3.5× heartbeat, `>= 30s` liveness timeout).
- **Fail-open:** absence returns `in_game: false`. Heartbeat rosters stay slot-only and the coordinator resolves user refs at query time (note that tenant `external_ref` IDs *do* reach relays in `SessionDescriptor.slot_refs` so outgoing relay notices remain self-describing across coordinator restarts).

---

## Connection & periodic evidence

- **Admission evidence (`rp2/2`, `rp2/3`):** Optional per slot unless tenant policy requires it (`MAX_EVIDENCE_LEN = 4096`, `4028` body). Required sessions place/re-home only on capable relays (capability downgrade moves or retires affected sessions). Missing required evidence is retryable (`EVIDENCE_UNAVAILABLE`); invalid signature is terminal (`EVIDENCE_REJECTED`).
- **Periodic evidence (`rp2/3` only):** Opt-in per session; retains the handshake stream for `FullImage` challenge/response frames (`nonce` + nonzero `challenge_id`, signed with connection/session/slot/assignment revision). Never closes or gates gameplay.
  - **Cadence & budgets:** Starts after session start + (slot start or forwarded turns): first check `35–65s`, subsequent `60–90s`; `3s` exchange timeout; `32` relay-wide permits (skips if busy); client enforces `30s` cooldown across reconnects and `1` blocking provider permit (`1s` provider timeout, retained until callback returns).
  - **Obligations & history:** Relay registers an obligation before sending; disconnects/evictions settle unanswered obligations with distinct interruption causes, while administrative cancellations (revocation, retirement) record no failure. Normal `slot_departed` samples do not increment failure counts. Each slot retains admission, latest periodic, and first/latest failure + saturating cumulative count (surviving reconnects and re-homes).
  - **Delivery & retired authority:** Relay maintains a process-local failure outbox (`1024` reports, `8 MiB`, `10m` retention, `10s` per-entry retry, `16/s` fair rotation; cleared only on exact-count known receipt) plus heartbeat recovery attachments (`<= 512 KiB`, rotated). Coordinator keeps retired home-assignment authority for `10m` (`4/slot`, `64/session`, persisted) and closed-session tombstones in memory for `10m` (`4096` sessions, `65536` assignments, `80/session`). Unknown enum variants decode to `Unrecognized` and drop only that observation (or a restored history containing an unknown source).
