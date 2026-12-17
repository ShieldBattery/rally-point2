# Observability & Flight Recorder

The flight recorder (`relay/src/observability/`) is each relay's bounded, per-session black box for post-mortem diagnosis of desyncs, stalls, disputes, and disconnects after live session state is gone.

---

## What gets recorded

The recorder **observes only** — no consensus or routing logic reads it, hot-path counters use lock-free atomics, and rings evict oldest-first while tracking overflow drop counts (`BLOB_VERSION = 1`).

- **Discrete events (`MAX_EVENTS_PER_SESSION = 1024`):** Slot connects/disconnects/resumes, dial refusals (with close code), `SessionStart`, re-home landings, buffer directives **with derivation** (law terms, delivery cushion, stretch, shrink floor, edge-burn state, per-slot effective RTTs — gathered only when queueing a directive, omitted on one-shot re-affirms), desync detections & `SyncOrderingUnavailable`, drop holds/requests/rejections (client-edge rejections rate-limited at burst `2` / refill `2s`, independent of admission tokens), decided leaves & peer acceptance, leave/connectivity control-stream write outcomes (proves local QUIC stream acceptance, not client read/apply), silent-slot naming/eviction/quiet-close, desync eviction, rollback clock anchors and stop growths (capped at `MAX_CLOCK_STOP_EVENTS = 32` events; sample rows keep tracking total stopped time past the cap), and session close.
- **Periodic link-health samples (`MAX_SAMPLES_PER_SESSION = 512`, `SAMPLE_INTERVAL = 10s`):**
  - Per-slot QUIC RTT/loss, validated/delivered turns, newest seq, dedup drops, oversize diverts.
  - **Redundancy depth** (re-carried unacked turns), **upstream loss** (derived from gaps past the 32-bit ack window — client-numbered, recording-only), and **congestion window / congestion events** (separates transport throttling from network loss).
  - **End-to-end view:** per-session worst lag and hop count.
  - **Rollback sessions:** per-slot lead figures (`turns`, `reports`, latest report, interval max `p90` / max lateness, 10-bucket cumulative lateness histogram at `-40, -20, -10, 0, 10, 20, 40, 80, 160 ms`), total clock stopped time, and client-reported cumulative `RollbackStats` (sent every ~30s and before leave intent; histograms `> 64` entries dropped; reports over `2` per `5s` are **held** latest-wins and recorded as a `SlotRollbackStats` event on link close).
- **PII & content boundary:** Never records raw turn/command bytes, chat, or end-of-game result payloads. All blobs are **pseudonymous** (slot-keyed, content-free), so user erasure never touches flight data — session↔user joins happen tenant-side at read time.

---

## Flush & presigned-PUT shipping

Two triggers flush a session's recording into a versioned JSON blob:

1. **Session close:** Detaches and flushes when the relay reports `SessionClosed`.
2. **Relay drain:** Runs *after* the `5s` `DrainAck` wait and the `90s` drain-idle wait, concurrently flushing all remaining live recordings (`DRAIN_FLUSH_CONCURRENCY = 16`, `DRAIN_FLUSH_TIMEOUT = 10s`; total `<= 105s`, fitting under Fargate's `120s` `stopTimeout`).

### Sinks

- **Dev (`FileSink`, `--flight-dir`):** Writes pretty JSON to `<dir>/<tenant>/<session>/<relay_id>.json`. With no sink configured, flush logs and discards.
- **Production (`CoordinatorSink`, automatic when connected to a coordinator):** Relays stay **credential-free** (they never hold object-store keys). Instead, the relay compact-serializes, **zstd-compresses** the blob (capped at `MAX_SHIPPED_BLOB_BYTES = 4 MiB`, queue depth `32`, max `4` in-flight uploads), and runs a presigned-URL handshake over the control connection:
  1. Relay sends `FlightUploadRequest { request, tenant, session, desynced, bytes }` (no `relay_id` — coordinator binds the upload to the connection's enrolled ID).
  2. Coordinator returns `FlightUploadGrant { request, url }` (`5m` presigned PUT URL, `30s` grant timeout) or `FlightUploadRefused { request }`.
  3. Relay HTTP-PUTs the `.json.zst` payload directly to DigitalOcean Spaces (`3` attempts, `20s` timeout, `2s` retry delay).
  4. Relay sends `FlightUploadDone { request }` so the coordinator can run any pin sweep.

---

## Storage, pinning & read API (`coordinator/src/flight_store/`)

- **Configuration:** `--flight-store` / `COORDINATOR_FLIGHT_STORE` JSON naming the S3-compatible Spaces endpoint, region, bucket, and **env-var names** for credentials (never raw secrets; fail-closed on malformed config or missing env vars).
- **Key prefixes & lifecycle retention:**
  - Normal: `flight/<tenant>/<session>/<relay_id>.json.zst` (14-day bucket lifecycle rule).
  - Pinned (desync): `desync/<tenant>/<session>/<relay_id>.json.zst` (30-day bucket lifecycle rule).
  - Disjoint prefixes let bucket lifecycle rules expire each class independently, and tenant-first keys align with read authorization.
- **Pin mechanics:** A blob uploads to `desync/` if either the relay's `desynced` flag is set or the coordinator holds a TTL-pruned (`1h`) desync mark for `(tenant, session)`. On `FlightUploadDone` for a pinned upload, the coordinator runs an idempotent `pin_session` sweep copying any sibling blobs under `flight/` to `desync/` and deleting the originals (handles non-authority blobs arriving before a desync notice).
- **Tenant read API** (`rp2-request-v1` signed, `LiveGame` tier — tenant bound strictly by signature):
  - `POST /flight/blobs` (`{ tenant, session }`): lists `{ relayId, pinned, size, lastModifiedMs }` (`size` is compressed bytes; `desync/` wins dedup mid-sweep; empty list if unconfigured).
  - `POST /flight/blob` (`{ tenant, session, relay_id }`): fetches `desync/` then `flight/`, zstd-decompresses (capped at `MAX_DECOMPRESSED_BLOB_BYTES = 64 MiB`), and returns `application/json` (or `404`).
