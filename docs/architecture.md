# Netcode v2 — Architecture Overview

This document explains how `rally-point2` works and why it is shaped this way. Detailed subsystem specs live in [`docs/architecture/`](architecture/):

| Doc | Covers |
|---|---|
| [Data plane](architecture/data-plane.md) | Per-link transport, redundancy & re-carry policy, ack beacon, MTU floor, oversize divert, turn validation, client driver |
| [Mesh and failover](architecture/mesh-and-failover.md) | One-hop relay mesh, mTLS pinning, descriptor acks & admission, re-home failover, resume anchors, mesh recovery, lobby replay |
| [Consensus and timing](architecture/consensus.md) | Latency-buffer law, send-phase alignment, rollback session clock, desync detection & eviction, synced leaves, finalized drops, silent-slot eviction |
| [Control plane](architecture/control-plane.md) | Coordinator↔relay control connection, enrollment & ledger, drain & retirement, tenant HTTP API, webhooks, lifecycle/reaps, load-state fencing, presence, evidence |
| [Observability](architecture/observability.md) | Flight recorder, samples & rollback stats, zstd presigned-PUT shipping, Spaces storage, pin sweep, read API |

> **Read this before "fixing" the transport.** The data plane is deliberately **not** a reliable-ordered protocol (TCP or QUIC streams). Out-of-order packet delivery, no relay-side reordering, ack-only packets not scheduling ack responses, and no retransmit-on-timeout are intentional choices that protect lockstep latency. See [Why not a standard reliable-ordered protocol](#why-not-a-standard-reliable-ordered-protocol).

---

## System shape

```text
  Tenant App Server ◀──── signed HTTPS + webhooks ────▶ Coordinator
         │                                                   ▲
   tokens + rehome                                   WebSocket control
         ▼                                          (descriptors, liveness)
    Game (BW/DLL)                                            │
         │ turns                                             │
  ┌──────▼──────┐   QUIC datagrams    ┌────────────┐   ┌─────┴──────┐
  │   Client    │════════════════════▶│ Home Relay │◀══│ Peer Relay │
  │  (driver)   │◀════════════════════│            │══▶│            │
  └─────────────┘  + control stream   └────────────┘   └─────▲──────┘
                                           S===S             │ QUIC
                                           (mesh)      ┌─────┴──────┐
                                                       │   Client   │
                                                       └────────────┘
```

- **Data plane (hot path):** Clients connect over QUIC to a nearby **home relay**. Relays serving different regions of the same game mesh directly over the cloud backbone (`S===S`). Every arrow is an independent unreliable link running the same `transport` machinery.
- **Consensus (on relays):** Latency-buffer sizing, rollback session clock, desync detection, and synced player-leaves run on the relay mesh, never the coordinator. Running games survive a coordinator outage.
- **Control plane (off hot path):** The **coordinator** manages relay enrollment, session placement, descriptor distribution, tenant HTTP APIs, webhooks, lifecycle reaps, and relay provisioning. Game clients never talk to the coordinator directly — everything client-initiated (session creation, re-home) is mediated by the tenant's app server.

---

## Core data-plane model

### Payloads vs. packets

Keeping these two units separate is the key to the transport:

- **Payload:** The unit of meaning — one slot's command bytes for one turn, carrying an origin `seq` (assigned by the sending client, preserved end-to-end for dedup and retirement) and source `slot`.
- **Packet:** One QUIC datagram envelope — carries a per-link packet `seq`, selective acks (`ack` + 32-bit `ack_bits`), and one or more payloads.

A packet's `seq` is **only an ack handle**. It tells the sender which payloads the peer confirmed so they can be retired. It imposes no ordering: packets may arrive in any order, and each link delivers each payload at most once.

> **Why application-level `seq` and acks on top of QUIC?** QUIC datagrams are fire-and-forget and expose no per-datagram delivery receipt. Even if QUIC exposed packet-number acks, we retire *payloads* that ride multiple packets via redundancy. QUIC gives us encryption, congestion control, MTU awareness, and connection migration; `transport` owns payload redundancy, acks, and dedup.

### Loss recovery is redundancy, not retransmission

- **Redundant re-carry:** Every outbound packet carries the fresh payload plus recent unacked payloads, bounded by `RecarryPolicy` (default: 384-byte redundancy budget, 2 dense carries, then geometric spacing up to 8 packets; the fresh payload is never crowded out). A lost packet's payloads ride the next packets automatically without waiting an RTT.
- **Ack retirement:** Receiving an ack retires every payload carried by the acked packets. **Ack-only packets** carry no payloads: they still enter receive history (and may appear in later selective acks), but receiving one never *schedules* an ack packet in return, preventing infinite ack ping-pong on idle links.
- **Maintenance flush (150 ms):** Covers gaps when no fresh turn re-carries unacked work (idle links, near-MTU turns). On the relay client edge, healthy steady state (only the fresh turn in flight) suppresses the flush timer; on clients, only an actual re-carry pushes it out.
- **Bounded unacked window:**
  - *Reverse-path ack loss* is handled by a per-slot reliable **ack-beacon** uni-stream (`(slot, delivered_through)`), which force-retires confirmed prefixes.
  - *Forward-path sustained loss* hits `UNACKED_WINDOW_CAP` (1024 on client edges, 8192 per session on mesh): the client driver exits with `UnackedWindowExhausted`, the relay isolates the client (`close_codes::ISOLATED`), and the mesh resets the link.
- **Oversize diversion:** Datagrams are admitted against a fixed `GUARANTEED_DATAGRAM_BUDGET` (1024 bytes, enforced at connection establishment). Turns that exceed the link's floor divert onto the bidirectional reliable control stream and fold back into the link's dedup so `delivered_through` stays contiguous.

### Component roles on the hot path

- **`transport`:** I/O-free per-link framing, `AckManager` (packing, re-carry, ack history), `Link` / `MeshLink` dedup, QUIC/TLS config (`noq` + `rustls` + `ring`), reliable control streams, and ack-beacon framing. Does not globally reorder across packets.
- **`relay`:** Validates every inbound turn (binds `slot` from the auth token, strips client-smuggled `buffer_directive` and relay-owned/replay-only/out-of-range-hotkey commands, bounds-checks opcodes) and fans it out immediately in arrival order — to local clients and (once, never re-forwarded) to peer relays.
- **`client`:** Portable, `unsafe`-free endpoint linked into the 32-bit Windows game DLL (`i686-pc-windows-msvc`). Dials the home relay, proves token-key possession bound to TLS, restores strict per-slot turn order (`SlotReorder`) without cross-slot head-of-line blocking, and runs reconnect/re-home recovery.

### Why not a standard reliable-ordered protocol

StarCraft is **lockstep**: no client can simulate step *N* until it has every slot's turn for *N*. Standard stream protocols penalize lockstep in two ways:

- **In-order delivery** adds head-of-line blocking: one dropped packet stalls every later turn and freezes *every* player.
- **Retransmit-on-timeout** adds at least one full RTT of detection-and-resend latency to every loss.

Because turns are tiny (typically tens of bytes), spending modest redundancy bandwidth to eliminate retransmit RTTs and relay reordering latency is the right trade.

| Looks like a bug | Why it is intentional |
|---|---|
| Turns arrive out of order across packets | Packet `seq` is only an ack handle; the client restores per-slot order |
| The relay does not reorder turns before forwarding | Peers need turns ASAP; relay reordering adds lockstep latency |
| Ack-only packets don't schedule an ack response | They carry no payloads to confirm; scheduling an ack for them would ping-pong forever |
| There is no retransmit-on-timeout timer | Redundancy re-carries unacked payloads immediately without spending an RTT |

---

## Multi-relay, consensus, and control plane at a glance

- **One-hop mesh:** Relays share one QUIC connection per pair (lower `relay_id` dials higher), authenticated with mutual TLS pinned against coordinator-distributed leaf-cert SHA-256 fingerprints. A turn received over the mesh is delivered to local clients and never re-forwarded to another relay (so the arrival peer is always the origin's home). See [Mesh and failover](architecture/mesh-and-failover.md).
- **Coordinator-mediated failover:** On mid-game relay death, the client escalates via its tenant app server to `POST /session/rehome`. The coordinator moves the dead relay's whole slot group to one live replacement and pushes **resumed** descriptors. Because clients retain their own recent outbound turns (512 turns / 256 KiB) and peer resume cursors, **clients are the turn log** — relays keep only an ephemeral turn ring, no replicated store. See [Mesh and failover](architecture/mesh-and-failover.md).
- **Authority-relay consensus:** The coordinator assigns each session a relay priority order. The highest-priority relay still serving live players (tracked via reliable mesh presence, no coordinator round-trip for handoff) is the **authority**:
  - *Lockstep latency buffer:* Sizes buffer depth from pairwise effective RTT, windowed loss/blackout bursts, end-to-end delivery lag, and arrival-interval stretch, stamped onto forwarded turns as `BufferDirective` (bounded by `GAME_SYNC_SAFE_BUFFER_MAX = 14`). Sibling per-relay **send-phase alignment** eliminates depth-1 micro-stalls without adding a turn of latency.
  - *Rollback session clock:* In rollback sessions, replaces dynamic buffer sizing and phase alignment with a shared merged `SessionClock`, per-player `LeadReport`s, and downlink `turns_complete` stamps.
  - *Desync detection:* Lockstep compares `0x37` `hash16` checksums (with optional `sync_generation`); rollback compares `StateHashReport`s and evicts diverged (or, on no-majority, all) players.
  - *Synced leaves & evictions:* `LeaveDirective` rides the reliable control stream, keyed primarily by `final_turn_count` (with home-side `FinalizeDrop` sealing for drops) and falling back to a survivor-reachable `apply_at_frame`. Silent-slot eviction closes hung clients behind live links using relay-observed forward-prefix clocks. See [Consensus and timing](architecture/consensus.md).
- **Coordinator & observability:** Relays hold one persistent WebSocket control connection (`GET /relay/control`) for enrollment (bootstrap secret + cert PoP + optional SQLite relay ledger), declarative descriptor push (full resync + steady-state deltas + `descriptor_ack_v1`), liveness heartbeats (carrying presence and retained load state), and coordinated drain. The coordinator exposes Ed25519-signed tenant APIs, signs webhooks, persists live sessions for restart adoption, fences clients for load-state attribution, manages admission/periodic connection evidence, and issues presigned PUT URLs so relays upload zstd-compressed flight recordings directly to DigitalOcean Spaces. See [Control plane](architecture/control-plane.md) and [Observability](architecture/observability.md).

---

## Workspace crates

| Crate | Role |
|---|---|
| `proto` | Frozen contracts: protobuf wire framing (`proto/proto/wire.proto`), control-plane messages, tokens, protocol versions, close codes, lobby limits, SC:R command table. |
| `transport` | Shared per-link delivery over QUIC datagrams (`AckManager`, `Link`, `MeshLink`, QUIC/TLS config, reliable control streams, ack beacon). |
| `client` | Portable, `unsafe`-free client endpoint and link driver (`SlotReorder`, `RetentionRing`, `DirectiveTracker`, `LeaveTracker`, `ConnectivityFence`, `LobbyOutbox`, reconnect/re-home). Builds for `i686-pc-windows-msvc`. |
| `relay` | Validating client edge, turn routing, one-hop mesh, consensus (latency buffer, send-phase alignment, rollback clock, desync detection/eviction, synced leaves, finalized drops, silence eviction), periodic evidence, flight recorder. |
| `coordinator` | Multi-tenant control plane: relay registry & ledger, descriptor delivery, session setup & re-home, region placement & ECS provisioning, tenant HTTP API, webhooks, lifecycle reaps & persistence, load-state fencing, presence, flight-store presigning/reads. |
| `loadgen` | End-to-end load generator driving real coordinator, relay, QUIC, mesh, and client code. |
| `infra/` | AWS Fargate/ECS Terraform stacks (not a Cargo crate; see [`infra/README.md`](../infra/README.md)). |

---

## Settled decisions (do not re-chase)

Closed choices recorded with their reasoning so future changes do not re-litigate them. Entries marked **(SB-side)** bind the ShieldBattery integration outside this repo.

- **Data plane stays unreliable/unordered with bounded re-carry.** Never replace turn datagrams with reliable-ordered streams or timeout retransmission. Re-carry redundancy uses both a byte budget (384 B) and carry spacing (2 dense carries, then geometric up to 8) to prevent congestion-edge runaway while preserving liveness via most-overdue-first scheduling and static `GUARANTEED_DATAGRAM_BUDGET` (1024 B) admission.
- **No duplicate-turn rate doubling (48 pps).** Researched and declined: internet loss is bursty (half-interval duplicates share fate with originals), FIFO jitter queues cannot be overtaken, and doubling packet rate roughly doubles relay CPU.
- **Buffer-1 micro-stalls are fixed by send-phase alignment, not extra buffer depth.** Holding depth 2 wastes a full turn of latency to mask a few ms of phase skew. Client stall telemetry never feeds relay decisions; persistent stalls use the relay-measured arrival-interval stretch (+1 turn max). Phase alignment is strictly per-relay.
- **Clients are the turn log; no replicated relay turn store.** Mid-game failover uses client outbound retention + surviving relays' rings + coordinator-mediated re-home.
- **Game clients never talk to the coordinator.** Session creation and re-home are app-server-mediated using tenant-signed requests.
- **No proxy, load balancer, or NAT in front of the coordinator or relays.** The enrollment ledger verifies transport peer IPs against task ENIs, and the coordinator resolves public relay addresses directly from ENIs (settling ECS-metadata self-discovery: provisioned relays never self-advertise). Relay IPs are stable per task and fresh per launch.
- **Two-directional tenant credentials.** Each tenant has two distinct Ed25519 keypairs: the app server signs `tenant → coordinator` HTTP requests (`rp2-request-v1`), while the coordinator's per-tenant key signs `coordinator → tenant` webhooks (`rp2-webhook-v1`) and mints player tokens.
- **Client pubkeys are per-queue-episode (SB-side).** Submitted at queue/lobby join and copied (not moved) per launched game so requeue needs no new request; orphaned keys are harmless and uncleaned. No long-lived client keypair without a security review.
- **Coordinator HA is a single restart-tolerant instance.** Running games survive coordinator outages on the relays. With `--relay-ledger`, live sessions persist and are adopted on restart; any unreadable record aborts startup (fail-closed rather than ending live games), and create/re-home refuse (`503`) if persistence fails. Hot standby remains a future option.
- **Session responses wait for descriptor installation (`descriptor_ack_v1`).** `POST /session/create` waits for all capable assigned relays (5s deadline; `503` + `Retry-After: 1` on committed timeout/persist failure, unmarked `503` on capacity/retired). Re-home waits only for the current replacement relay. Managed relay client admissions also wait for an installed descriptor within the 8s auth deadline (provisional turn journal stays disarmed in managed mode).
- **Empty sessions cannot pin the fleet.** After observing live activity, relays close once locally empty and every peer reports zero; never-started sessions close immediately on live→empty (keeping drop holds for quick re-dial). Independently, the coordinator reaps never-started or completely-empty sessions after 15 minutes.
- **No auto-drop of ordinary disconnected players while survivors remain.** Ordinary disconnects and silent-slot evictions (which only manufacture the disconnect for a hung game behind a *live* link, failing closed on missing knowledge) decide only via survivor `RequestDrop` (30s relay floor) or the 45s abandoned-session force-decide when globally empty. Rollback desync evictions are the deliberate exception: the home relay attempts finalization immediately on disconnect without waiting for a survivor request (falling back to a held drop if refused).
- **1v1 desync voids; team desync resolves from majority.** Client reports may only void or dispute, never claim a win; departure order arbitrates nothing. **(SB-side debug):** `forceUnsyncedLeave` scores as a normal drop; `forceDesync` is the test desync trigger.
- **Lobby delivery is best-effort paced re-send with unordered, at-most-once `(slot, seq)` dedup.** No acks or per-author ordering (one rate-limited or refused command must not head-of-line-block later commands). Deploy relays before clients when adding lobby/sync fields.
- **Connection & periodic evidence are opt-in and never gate live gameplay.** Admission evidence (`rp2/2`+) is required only when tenant policy mandates it for a slot (missing is retryable; invalid signature is terminal). Periodic evidence (`rp2/3`) runs on the retained handshake stream under strict budgets and never closes or stalls gameplay.
- **Presence is fail-open (35s TTL).** Letting an in-game player briefly re-queue during an infra flap is strictly better than locking healthy players out of matchmaking.
- **Relay region labels release 10s after session start on each relay's own wall clock.** Never gated on client-claimed `game_frame_count` (prevents early-quit dodging or unsealing abuse).
- **Player tokens expire (default 6h) and are checked only at (re)connect.** Mid-game expiry is harmless; minting fresh tokens on re-home is a noted future escape hatch if marathon games ever require it.
- **Coordinator notices and webhook bounds.** Relay→coordinator notice queue is unbounded (delivery over memory); coordinator per-session FIFO webhook queues are capped at 128 (reserving 1 slot for `sessionClosed`); μs-seeded session IDs fit JS safe integers until ~2255.
- **`mx` (Querétaro) ships without a GameLift beacon.** Clients fall back to TCP connect; backbone pairs populate one-directionally from `mx` relays' outbound sweeps; the formulaic hostname auto-upgrades to UDP if AWS adds a beacon.
- **Monitoring shape.** Coordinator `/metrics` is plaintext on a separate Tailscale-only listener; ephemeral relays are never Prometheus scrape targets (fleet health exports coordinator-side).
- **Client rollout rollback is fix-forward (SB-side).** No formal automated rollback gate unless user scale warrants one.
- **Downlink coalescing (if ever built)** will define its recovery-window vs. byte budget at implementation time for weak downlinks only.
